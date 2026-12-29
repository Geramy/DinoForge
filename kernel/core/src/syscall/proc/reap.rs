//! Child process/thread reaping, page-table cleanup, and `TaskWait` syscall.

use crate::mm::frame::BitmapFrameAllocator;
use crate::sched::{Pid, TaskState};
use crate::state::{
    ActiveSyscallState, ChildProcRecord, ProcessMm, SCHEDULER, SYSCALL_STATE,
    current_caller_pid_registered, current_cpu_id_u16, ensure_current_tid_on,
    execute_plan_registered, halt_once_registered, prepare_switch_ctx_registered,
    send_resched_ipi_registered,
};
use crate::sync::SpinLock;
use crate::syscall::ipc::{
    RemovedStdioCap, collect_and_remove_extra_fds, collect_and_remove_process_caps,
    collect_and_remove_stdio_caps, release_removed_extra_caps, release_removed_stdio_caps,
};
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_hal::{Arch, FrameAllocator};
use runtime_abi::syscall::Errno;

pub(super) fn reap_child_threads_before_reclaim<A: Arch>(child_pid: u32) -> Vec<u32> {
    let mut reaped_tids = Vec::new();
    for iter in 0..100_000usize {
        let pending = SCHEDULER
            .lock()
            .reap_threads_for_pid(Pid(child_pid), &mut reaped_tids);
        if !pending {
            break;
        }
        if (iter & 0x3ff) == 0 {
            A::send_resched_ipi();
        }
        A::spin_hint();
    }
    reaped_tids
}

pub(super) fn cleanup_reaped_thread_records(st: &mut ActiveSyscallState, reaped_tids: &[u32]) {
    if reaped_tids.is_empty() {
        return;
    }
    for slot in st.threads.iter_mut().chain(st.threads_ext.iter_mut()) {
        if let Some(rec) = *slot
            && reaped_tids.contains(&rec.tid)
        {
            *slot = None;
        }
    }
}

pub(super) fn release_mm_shared_ro_and_pt(
    st: &mut ActiveSyscallState,
    child_mm: &Arc<SpinLock<ProcessMm>>,
) {
    let (va_map, vmo_maps, pt_opt) = {
        let mut mm_g = child_mm.lock();
        let va_map = core::mem::take(&mut mm_g.shared_ro_vas);
        let vmo_maps = core::mem::take(&mut mm_g.mapped_vmos);
        // Unmap all shared RO and VMO-backed PTEs BEFORE `child_pt.reclaim_lower_half` runs so
        // live shared frames referenced by parent/sibling processes are NEVER double-freed.
        for &va in va_map.keys() {
            let _ = mm_g.unmap_pt_page(va);
        }
        for (&va_base, &(_, mapped_len, page_size)) in &vmo_maps {
            let ps = page_size.max(1) as u64;
            let pages = (mapped_len as usize).div_ceil(ps as usize);
            for p in 0..pages {
                let _ = mm_g.unmap_pt_page(va_base + (p as u64) * ps);
            }
        }
        let pt_opt = mm_g.pt.take();
        (va_map, vmo_maps, pt_opt)
    };
    let alloc_ptr = st.alloc_ptr;
    for (_va, key) in va_map {
        if let Some(pa) = st.shared_ro_vmos.release(&key)
            && alloc_ptr != 0
        {
            let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
            alloc.dealloc_frame(pa);
            st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(1);
        }
    }
    for (_va_base, (vmo_key, _, _)) in vmo_maps {
        st.release_vmo_mapping(vmo_key);
    }
    if let Some(pt) = pt_opt {
        let freed = pt.reclaim_and_drop(alloc_ptr);
        st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
    }
}

fn reap_child_threads_outside_st(pid: u32) -> Vec<u32> {
    let mut reaped_tids = Vec::new();
    for iter in 0..100_000usize {
        let pending = SCHEDULER
            .lock()
            .reap_threads_for_pid(Pid(pid), &mut reaped_tids);
        if !pending {
            break;
        }
        if (iter & 0x3ff) == 0 {
            send_resched_ipi_registered();
        }
        core::hint::spin_loop();
    }
    reaped_tids
}

fn reap_pcb_and_mm(
    st: &mut ActiveSyscallState,
    pid: u32,
    reaped_tids: &[u32],
) -> ([Option<RemovedStdioCap>; 3], Vec<RemovedStdioCap>) {
    cleanup_reaped_thread_records(st, reaped_tids);
    let mut removed_stdio = [None; 3];
    let mut removed_extra = Vec::new();
    if let Some(mut pcb) = st.processes.remove(&pid) {
        removed_stdio = collect_and_remove_stdio_caps(st, &mut pcb.stdio_slots);
        removed_extra = collect_and_remove_extra_fds(st, &mut pcb.extra_fds);
        removed_extra.extend(collect_and_remove_process_caps(st, pid));
        let (va_map, vmo_maps, pt_opt) = {
            let mut mm_g = pcb.mm.lock();
            let va_map = core::mem::take(&mut mm_g.shared_ro_vas);
            let vmo_maps = core::mem::take(&mut mm_g.mapped_vmos);
            // Unmap all shared RO and VMO-backed PTEs BEFORE `pt.reclaim_and_drop` walks the
            // page table so shared `.so` / `SCM_RIGHTS` frames stay intact for live owners!
            for &va in va_map.keys() {
                let _ = mm_g.unmap_pt_page(va);
            }
            for (&va_base, &(_, mapped_len, page_size)) in &vmo_maps {
                let ps = page_size.max(1) as u64;
                let pages = (mapped_len as usize).div_ceil(ps as usize);
                for p in 0..pages {
                    let _ = mm_g.unmap_pt_page(va_base + (p as u64) * ps);
                }
            }
            (va_map, vmo_maps, mm_g.pt.take())
        };
        let alloc_ptr = st.alloc_ptr;
        for (_va, key) in va_map {
            if let Some(pa) = st.shared_ro_vmos.release(&key)
                && alloc_ptr != 0
            {
                let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
                alloc.dealloc_frame(pa);
                st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(1);
            }
        }
        for (_va_base, (vmo_key, _, _)) in vmo_maps {
            st.release_vmo_mapping(vmo_key);
        }
        if let Some(pt) = pt_opt {
            let freed = pt.reclaim_and_drop(alloc_ptr);
            st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
        }
    }
    (removed_stdio, removed_extra)
}

pub(super) fn reap_async_child_process(
    st: &mut ActiveSyscallState,
    pid: u32,
) -> ([Option<RemovedStdioCap>; 3], Vec<RemovedStdioCap>) {
    reap_pcb_and_mm(st, pid, &[])
}

fn find_proc_task_idx<C: kernel_hal::TaskContext>(
    sched: &crate::sched::Scheduler<C>,
    pid: Pid,
) -> Option<usize> {
    let total = sched.allocated_task_len();
    if let Some(main_idx) = (0..total).find(|&i| {
        sched
            .task(i)
            .is_some_and(|t| t.state != TaskState::Free && t.pid == pid && !t.is_thread)
    }) {
        return Some(main_idx);
    }
    sched.find_by_pid(pid)
}

fn has_unreaped_main_task<C: kernel_hal::TaskContext>(
    sched: &crate::sched::Scheduler<C>,
    pid: Pid,
) -> bool {
    let total = sched.allocated_task_len();
    (0..total).any(|i| {
        sched
            .task(i)
            .is_some_and(|t| t.state != TaskState::Free && t.pid == pid && !t.is_thread)
    })
}

fn finish_reap(slot_idx: Option<usize>, pid: u32, exit_code: isize) -> isize {
    let reaped_tids = reap_child_threads_outside_st(pid);
    let (removed_stdio, removed_extra) = {
        let mut st = SYSCALL_STATE.lock();
        if let Some(idx) = slot_idx
            && st.get_child_proc_at(idx).is_some_and(|r| r.pid == pid)
        {
            st.clear_child_proc_at(idx);
        }
        reap_pcb_and_mm(&mut st, pid, &reaped_tids)
    };
    release_removed_stdio_caps(pid, removed_stdio);
    release_removed_extra_caps(pid, removed_extra);
    exit_code
}

/// `SyscallNr::TaskWait` (`a0 = pid`, or `0` for any exited child; `(a1 & 1) != 0` => `WNOHANG`) -> returns reaped exit code.
pub(crate) fn handle_task_wait(a0: u64, a1: u64) -> isize {
    let target_pid = a0 as u32;
    let nohang = (a1 & 1) != 0;
    let sched_caller = current_caller_pid_registered();
    loop {
        let mut found_running = false;
        let mut owned_child_pids: Vec<u32> = Vec::new();
        let mut foreign_target = false;
        let mut candidates: Vec<(usize, ChildProcRecord)> = Vec::new();
        {
            let st = SYSCALL_STATE.lock();
            let caller_pid = if sched_caller != 0 { sched_caller } else { st.active_pid };
            let slot_count = st.child_proc_slot_len();
            for slot_idx in 0..slot_count {
                let Some(rec) = st.get_child_proc_at(slot_idx) else {
                    continue;
                };
                if target_pid == 0 {
                    if rec.parent_pid == caller_pid || rec.parent_pid == 0 || caller_pid == 0 {
                        candidates.push((slot_idx, rec));
                    }
                } else if rec.pid == target_pid {
                    if rec.parent_pid != 0 && caller_pid != 0 && rec.parent_pid != caller_pid {
                        foreign_target = true;
                    } else {
                        candidates.push((slot_idx, rec));
                    }
                    break;
                }
            }
        }

        if foreign_target {
            return Errno::NoEnt as isize;
        }

        let mut ready_reap: Option<(Option<usize>, u32, isize)> = None;
        if !candidates.is_empty() {
            let mut sched = SCHEDULER.lock();
            for &(slot_idx, rec) in &candidates {
                if rec.exited {
                    let r = sched.wait_pid(Pid(rec.pid));
                    let sw = r.is_none() && has_unreaped_main_task(&sched, Pid(rec.pid));
                    if sw {
                        found_running = true;
                        owned_child_pids.push(rec.pid);
                        continue;
                    }
                    ready_reap = Some((Some(slot_idx), rec.pid, r.unwrap_or(rec.exit_code)));
                    break;
                }
                let main_alive = (0..sched.allocated_task_len()).any(|i| {
                    sched.task(i).is_some_and(|t| {
                        t.pid.0 == rec.pid
                            && !t.is_thread
                            && !matches!(t.state, TaskState::Free | TaskState::Exited(_))
                    })
                });
                let sched_reap = if main_alive { None } else { sched.wait_pid(Pid(rec.pid)) };
                if let Some(code) = sched_reap {
                    ready_reap = Some((Some(slot_idx), rec.pid, code));
                    break;
                }
                found_running = true;
                owned_child_pids.push(rec.pid);
            }
        }

        if let Some((slot_idx, pid, code)) = ready_reap {
            return finish_reap(slot_idx, pid, code);
        }

        if !found_running && target_pid != 0 {
            let (sched_reap, alive) = {
                let mut sched = SCHEDULER.lock();
                if let Some(code) = sched.wait_pid(Pid(target_pid)) {
                    (Some(code), false)
                } else {
                    (None, find_proc_task_idx(&sched, Pid(target_pid)).is_some())
                }
            };
            if let Some(code) = sched_reap {
                return finish_reap(None, target_pid, code);
            }
            if alive {
                found_running = true;
            }
        }

        if !found_running {
            return Errno::NoEnt as isize;
        }
        if nohang {
            return Errno::Again as isize;
        }

        let preemptive = SCHEDULER.lock().is_preemptive_mode();
        if !preemptive {
            return Errno::Again as isize;
        }

        let cpu_id = current_cpu_id_u16();
        let cur_tid = ensure_current_tid_on(cpu_id);
        let cur_tls = prepare_switch_ctx_registered(cpu_id);
        let (sync_spawn_wait, target_exited_switching, plan_opt) = {
            let mut sched = SCHEDULER.lock();
            let sync_active = sched
                .find_by_tid(cur_tid)
                .and_then(|idx| sched.task(idx))
                .is_some_and(|t| t.sync_spawn_depth > 0);
            let mut exited_switching = false;
            let already_exited = if target_pid == 0 {
                let mut ready_now = false;
                for idx in 0..sched.allocated_task_len() {
                    if let Some(t) = sched.task(idx)
                        && !t.is_thread
                        && owned_child_pids.contains(&t.pid.0)
                        && matches!(t.state, TaskState::Exited(_))
                    {
                        if t.switching_away || t.running_on_cpu.is_some() {
                            exited_switching = true;
                        } else {
                            ready_now = true;
                            break;
                        }
                    }
                }
                ready_now
            } else {
                match find_proc_task_idx(&sched, Pid(target_pid)).and_then(|idx| sched.task(idx)) {
                    Some(t) => {
                        if matches!(t.state, TaskState::Exited(_)) {
                            if t.switching_away || t.running_on_cpu.is_some() {
                                exited_switching = true;
                                false
                            } else {
                                true
                            }
                        } else {
                            false
                        }
                    }
                    // Task vanished from scheduler (exited/reaped concurrently) before arming wait.
                    None => true,
                }
            };
            if sync_active {
                (true, false, None)
            } else if already_exited {
                (false, false, None)
            } else if exited_switching {
                (false, true, None)
            } else {
                let mut blocked_or_yielded = false;
                if cur_tid.0 != 0 {
                    if sched.block_on_task_wait(cur_tid, target_pid).is_ok() {
                        blocked_or_yielded = true;
                    } else {
                        sched.yield_current_on(cpu_id);
                        blocked_or_yielded = true;
                    }
                }
                if let Some(idx) = sched.find_by_tid(cur_tid)
                    && let Some(tcb) = sched.task_mut(idx)
                {
                    tcb.user_tls = cur_tls;
                }
                let plan = sched.prepare_context_switch(cpu_id, Some(cur_tid));
                if plan.is_none() && blocked_or_yielded {
                    sched.restore_current_running_tid(cpu_id, cur_tid);
                }
                (false, false, plan)
            }
        };
        if sync_spawn_wait {
            halt_once_registered();
        } else if target_exited_switching {
            send_resched_ipi_registered();
            core::hint::spin_loop();
        } else if let Some(plan) = plan_opt {
            execute_plan_registered(cpu_id, plan);
        } else {
            halt_once_registered();
        }
    }
}
