//! Process/thread exit, kill/signal, fault handler trampoline, stdio query, and PID/TID syscalls.

use crate::sched::{MAX_CORES, Pid, TaskState, Tid};
use crate::state::{
    ActiveSyscallState, ChildProcRecord, FaultHandlerConfig, SCHEDULER, SYSCALL_STATE,
    USER_VA_LIMIT, current_caller_pid_registered, current_cpu_id_u16, ensure_cpu_idle_ctx,
    ensure_current_tid_on, execute_switch_plan, valid_user_range,
};
use crate::syscall::ipc::{
    collect_and_remove_extra_fds, collect_and_remove_stdio_caps, release_removed_extra_caps,
    release_removed_stdio_caps,
};
use crate::user_elf::USER_VA_MIN;
use alloc::vec::Vec;
use kernel_hal::Arch;
use runtime_abi::syscall::{ChildExtraFdDesc, Errno, MAX_SPAWN_EXTRA_FDS, StdioSlotDesc};

pub(crate) fn handle_task_exit<A: Arch>(a0: u64) -> ! {
    let code = a0 as isize;
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);

    let sched_exit_info = {
        let mut sched = SCHEDULER.lock();
        if sched.is_preemptive_mode()
            && let Some(idx) = sched.current_task(cpu_id)
            && let Some(tcb) = sched.task(idx)
            && tcb.is_user_task
            && tcb.sync_spawn_depth == 0
        {
            let tid = tcb.tid;
            let pid = tcb.pid;
            let is_thread = tcb.is_thread;
            sched.exit_current_on(cpu_id, code);
            let (sib_tids, wake_peer_cpus, plan) = if is_thread {
                let _ = sched.wake_thread_join(tid.0);
                (Vec::new(), false, sched.prepare_context_switch(cpu_id, Some(tid)))
            } else {
                // Terminate all sibling `is_thread` tasks sharing `pid` (`exit_group` semantics)
                // so background threads (e.g., Go `sysmon` / workers) do not remain runnable or
                // keep `find_by_pid(pid)` alive and stall parent `TaskWait`.
                let mut sib_tids = Vec::new();
                for i in 0..sched.allocated_task_len() {
                    if let Some(t) = sched.task(i)
                        && t.pid == pid
                        && t.is_thread
                        && !matches!(t.state, TaskState::Free | TaskState::Exited(_))
                    {
                        sib_tids.push(t.tid.0);
                    }
                }
                let _ = sched.exit_pid(pid, code);
                let wake_peers = sched.has_running_pid_on_other_cpu(pid, cpu_id);
                for &stid in &sib_tids {
                    let _ = sched.wake_thread_join(stid);
                }
                let _ = sched.wake_task_wait(pid.0);
                (sib_tids, wake_peers, sched.prepare_context_switch(cpu_id, Some(tid)))
            };
            Some((tid, pid, is_thread, sib_tids, wake_peer_cpus, plan))
        } else {
            None
        }
    };

    if let Some((_tid, pid, is_thread, sib_tids, wake_peer_cpus, plan_opt)) = sched_exit_info {
        if wake_peer_cpus {
            A::send_resched_ipi();
        }
        let (removed_stdio, removed_extra) = {
            let mut st = SYSCALL_STATE.lock();
            let mut removed_stdio = [None; 3];
            let mut removed_extra = Vec::new();
            if is_thread {
                let _ = st.mark_thread_exited(_tid.0, code);
            } else {
                if !sib_tids.is_empty() {
                    let ActiveSyscallState {
                        ref mut threads,
                        ref mut threads_ext,
                        ..
                    } = *st;
                    for rec in threads.iter_mut().chain(threads_ext.iter_mut()).flatten() {
                        if sib_tids.contains(&rec.tid) && !rec.exited {
                            rec.exited = true;
                            rec.exit_value = code;
                        }
                    }
                }
                let mut slots = [StdioSlotDesc::empty(); 3];
                let mut extra = Vec::new();
                if let Some(pcb) = st.processes.get_mut(&pid.0) {
                    pcb.exited = true;
                    pcb.exit_code = code;
                    slots = core::mem::replace(&mut pcb.stdio_slots, [StdioSlotDesc::empty(); 3]);
                    extra = core::mem::take(&mut pcb.extra_fds);
                }
                removed_stdio = collect_and_remove_stdio_caps(&mut st, &mut slots);
                removed_extra = collect_and_remove_extra_fds(&mut st, &mut extra);
                if !st.mark_child_proc_exited(pid.0, code) {
                    let ppid = st.processes.get(&pid.0).map(|p| p.parent_pid).unwrap_or(0);
                    let _ = st.alloc_child_proc_slot(ChildProcRecord {
                        pid: pid.0,
                        parent_pid: ppid,
                        exited: true,
                        exit_code: code,
                    });
                }
            }
            (removed_stdio, removed_extra)
        };
        release_removed_stdio_caps(pid.0, removed_stdio);
        release_removed_extra_caps(pid.0, removed_extra);
        crate::state::activate_kernel_idle_pt();
        if let Some(plan) = plan_opt {
            execute_switch_plan::<A>(cpu_id, plan, 0);
        }
        A::halt_loop();
    }

    A::exit_userspace(code)
}

/// `SyscallNr::TaskGetStdio` (`47`): copies the calling process's 3 inherited/redirected
/// [`StdioSlotDesc`] entries (`[stdin, stdout, stderr]`) into `a0` (with buffer size `a1`).
pub(crate) fn handle_task_get_stdio(a0: u64, a1: u64) -> isize {
    let need = core::mem::size_of::<[StdioSlotDesc; 3]>() as u64;
    if (a1 != 0 && a1 < need) || !valid_user_range(a0, need, need) {
        return Errno::Inval as isize;
    }
    let caller_pid = current_caller_pid_registered();
    let slots = {
        let st = SYSCALL_STATE.lock();
        if caller_pid != 0
            && let Some(pcb) = st.processes.get(&caller_pid)
        {
            pcb.stdio_slots
        } else {
            st.stdio_slots
        }
    };
    unsafe {
        core::ptr::write_unaligned(a0 as *mut [StdioSlotDesc; 3], slots);
    }
    0
}

/// `SyscallNr::TaskGetExtraFds` (`138`): queries or copies the calling process's inherited
/// extra FD descriptors (`fd >= 3`) into `a0` (`buf_bytes = a1`).
pub(crate) fn handle_task_get_extra_fds(a0: u64, a1: u64) -> isize {
    let caller_pid = current_caller_pid_registered();
    let extra_fds = {
        let st = SYSCALL_STATE.lock();
        if caller_pid != 0
            && let Some(pcb) = st.processes.get(&caller_pid)
        {
            pcb.extra_fds.clone()
        } else {
            st.extra_fds.clone()
        }
    };
    if a0 == 0 && a1 == 0 {
        return extra_fds.len() as isize;
    }
    let elem_sz = core::mem::size_of::<ChildExtraFdDesc>();
    let max_bytes = (MAX_SPAWN_EXTRA_FDS * elem_sz).max(4096) as u64;
    if a1 < elem_sz as u64 || !valid_user_range(a0, a1, max_bytes) {
        return Errno::Inval as isize;
    }
    let cap_elems = (a1 as usize) / elem_sz;
    let copy_n = extra_fds.len().min(cap_elems);
    for (i, item) in extra_fds.iter().take(copy_n).enumerate() {
        unsafe {
            core::ptr::write_unaligned((a0 as *mut ChildExtraFdDesc).add(i), *item);
        }
    }
    copy_n as isize
}

/// `SyscallNr::FaultHandlerRegister` (`a0 = handler_va`, `a1 = alt_stack_top`, `a2 = fault_mask`)
/// Registers or clears (`a0 == 0`) the structured userspace fault/signal trampoline.
/// Returns the previously registered `handler_va` (`0` if none).
pub(crate) fn handle_fault_handler_register(a0: u64, a1: u64, a2: u64) -> isize {
    let handler_va = a0;
    let alt_stack_top = a1;
    let fault_mask = a2;

    if handler_va != 0 && (handler_va < USER_VA_MIN || handler_va >= USER_VA_LIMIT) {
        return Errno::Inval as isize;
    }
    if alt_stack_top != 0 && (alt_stack_top < USER_VA_MIN || alt_stack_top >= USER_VA_LIMIT) {
        return Errno::Inval as isize;
    }

    let new_cfg = if handler_va == 0 {
        None
    } else {
        Some(FaultHandlerConfig {
            handler_va,
            alt_stack_top,
            fault_mask: if fault_mask == 0 { u64::MAX } else { fault_mask },
        })
    };

    let cpu_id = current_cpu_id_u16();
    let mut prev_from_task: Option<u64> = None;
    let mut has_task_mm = false;
    {
        let mut sched = SCHEDULER.lock();
        if let Some(idx) = sched.current_task(cpu_id)
            && let Some(tcb) = sched.task_mut(idx)
        {
            has_task_mm = tcb.mm.is_some();
            if let Some(prev) = tcb.fault_handler {
                prev_from_task = Some(prev.handler_va);
            } else if let Some(ref mm) = tcb.mm
                && let Some(prev) = mm.lock().fault_handler
            {
                prev_from_task = Some(prev.handler_va);
            }
            tcb.fault_handler = new_cfg;
            if let Some(ref mm) = tcb.mm {
                mm.lock().fault_handler = new_cfg;
            }
        }
    }

    if has_task_mm {
        return prev_from_task.unwrap_or(0) as isize;
    }

    let mut st = SYSCALL_STATE.lock();
    let prev = prev_from_task.unwrap_or_else(|| st.fault_handler.map(|c| c.handler_va).unwrap_or(0));
    st.fault_handler = new_cfg;
    if let Some(ref mm) = st.active_mm {
        mm.lock().fault_handler = new_cfg;
    }
    prev as isize
}

/// `SyscallNr::GetPidTid` (`122`): `(which, 0, 0, 0, 0, 0) -> id`.
/// `which == 0`: PID, `which == 1`: TID, `which == 2`: PPID, `which == 3`: `(pid << 32) | tid`.
pub(crate) fn handle_get_pid_tid<A: Arch>(a0: u64) -> isize {
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let (pid, tid) = {
        let sched = SCHEDULER.lock();
        if let Some(idx) = sched.current_task(cpu_id)
            && let Some(tcb) = sched.task(idx)
        {
            (tcb.pid.0, tcb.tid.0)
        } else {
            drop(sched);
            let tid = ensure_current_tid_on(cpu_id);
            let pid = SYSCALL_STATE.lock().active_pid;
            (pid, tid.0)
        }
    };
    match a0 {
        0 => pid as isize,
        1 => tid as isize,
        2 => {
            let st = SYSCALL_STATE.lock();
            st.processes.get(&pid).map(|p| p.parent_pid).unwrap_or(0) as isize
        }
        3 => (((pid as u64) << 32) | (tid as u64)) as isize,
        _ => Errno::Inval as isize,
    }
}

/// `SyscallNr::KillSignal` (`123`): `(pid, tid, sig, 0, 0, 0) -> 0 / -errno`.
pub(crate) fn handle_kill_signal<A: Arch>(a0: u64, a1: u64, a2: u64) -> isize {
    let target_pid = a0 as u32;
    let target_tid = a1 as u32;
    let sig = a2 as u32;
    if sig > 64 {
        return Errno::Inval as isize;
    }

    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let (cur_pid, cur_tid) = {
        let sched = SCHEDULER.lock();
        if let Some(idx) = sched.current_task(cpu_id)
            && let Some(tcb) = sched.task(idx)
        {
            (tcb.pid.0, tcb.tid.0)
        } else {
            drop(sched);
            (SYSCALL_STATE.lock().active_pid, 1)
        }
    };

    if sig == 0 {
        let exists = if target_tid != 0 {
            SCHEDULER.lock().find_by_tid(Tid(target_tid)).is_some()
        } else {
            let pid = if target_pid == 0 { cur_pid } else { target_pid };
            let in_sched = SCHEDULER.lock().find_by_pid(Pid(pid)).is_some();
            in_sched || SYSCALL_STATE.lock().processes.contains_key(&pid)
        };
        return if exists { 0 } else { Errno::NoEnt as isize };
    }

    let exit_code = -(sig as isize);
    if target_tid != 0 {
        if target_tid == cur_tid {
            handle_task_exit::<A>(exit_code as u64);
        }
        let (found, wake_peer) = {
            let mut sched = SCHEDULER.lock();
            let found = sched.exit_tid(Tid(target_tid), exit_code);
            let wake_peer = found
                && sched
                    .find_by_tid(Tid(target_tid))
                    .and_then(|idx| sched.task(idx))
                    .and_then(|t| t.running_on_cpu)
                    .is_some_and(|c| c != cpu_id);
            (found, wake_peer)
        };
        if wake_peer {
            A::send_resched_ipi();
        }
        if found {
            let mut st = SYSCALL_STATE.lock();
            let _ = st.mark_thread_exited(target_tid, exit_code);
            return 0;
        }
        return Errno::NoEnt as isize;
    }

    let pid = if target_pid == 0 { cur_pid } else { target_pid };
    if pid == cur_pid {
        handle_task_exit::<A>(exit_code as u64);
    }

    let (found_sched, wake_peer_cpus) = {
        let mut sched = SCHEDULER.lock();
        let found = sched.exit_pid(Pid(pid), exit_code);
        let wake_peers = found && sched.has_running_pid_on_other_cpu(Pid(pid), cpu_id);
        (found, wake_peers)
    };
    if wake_peer_cpus {
        A::send_resched_ipi();
    }
    let mut found_proc = false;
    let (removed_stdio, removed_extra) = {
        let mut st = SYSCALL_STATE.lock();
        let mut slots = [StdioSlotDesc::empty(); 3];
        let mut extra = Vec::new();
        if let Some(pcb) = st.processes.get_mut(&pid) {
            pcb.exited = true;
            pcb.exit_code = exit_code;
            slots = core::mem::replace(&mut pcb.stdio_slots, [StdioSlotDesc::empty(); 3]);
            extra = core::mem::take(&mut pcb.extra_fds);
            found_proc = true;
        }
        let removed_stdio = collect_and_remove_stdio_caps(&mut st, &mut slots);
        let removed_extra = collect_and_remove_extra_fds(&mut st, &mut extra);
        if st.mark_child_proc_exited(pid, exit_code) {
            found_proc = true;
        }
        (removed_stdio, removed_extra)
    };
    release_removed_stdio_caps(pid, removed_stdio);
    release_removed_extra_caps(pid, removed_extra);
    if found_sched || found_proc {
        0
    } else {
        Errno::NoEnt as isize
    }
}
