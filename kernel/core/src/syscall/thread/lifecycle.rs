//! Userspace thread creation and join syscalls.

use crate::mm::frame::BitmapFrameAllocator;
use crate::sched::{DEFAULT_QUANTUM_TICKS, MAX_CORES, Pid, TaskState, Tid};
use crate::state::{
    ActiveSyscallState, SCHEDULER, SYSCALL_STATE, USER_VA_LIMIT, UserThreadRecord,
    current_cpu_id_u16, ensure_current_tid_on, execute_plan_registered, halt_once_registered,
    prepare_switch_ctx_registered, user_thread_trampoline,
};
use crate::user_elf::USER_VA_MIN;
use alloc::sync::Arc;
use kernel_hal::{Arch, FrameAllocator, PageTable, PhysAddr, VirtAddr};
use runtime_abi::syscall::Errno;

/// `SyscallNr::ThreadCreate` (`a0 = entry_pc`, `a1 = stack_top`, `a2 = tls_ptr`, `a3 = arg`)
/// Creates a shared-address-space thread in the kernel scheduler and thread table -> returns `tid`.
pub(crate) fn handle_thread_create<A: Arch>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let entry_pc = a0;
    let stack_top = a1;
    let tls_ptr = a2;
    let arg = a3;

    if entry_pc < USER_VA_MIN
        || entry_pc >= USER_VA_LIMIT
        || stack_top < USER_VA_MIN
        || stack_top >= USER_VA_LIMIT
        || tls_ptr >= USER_VA_LIMIT
    {
        return Errno::Inval as isize;
    }

    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let (sched_tid, preemptive) = {
        let mut sched = SCHEDULER.lock();
        let mut st = SYSCALL_STATE.lock();
        let cap = st.effective_max_threads();
        enum ThreadSlot {
            Primary(usize),
            ExtExisting(usize),
            ExtPush,
        }
        let slot_loc = if let Some(i) = st.threads.iter().take(cap).position(|s| s.is_none()) {
            ThreadSlot::Primary(i)
        } else if cap > st.threads.len() {
            let ext_cap = cap - st.threads.len();
            if let Some(i) = st.threads_ext.iter().take(ext_cap).position(|s| s.is_none()) {
                ThreadSlot::ExtExisting(i)
            } else if st.threads_ext.len() < ext_cap {
                ThreadSlot::ExtPush
            } else {
                return Errno::NoMem as isize;
            }
        } else {
            return Errno::NoMem as isize;
        };
        let fallback_pid = Pid(st.active_pid);
        let fallback_mm = st.active_mm.as_ref().map(Arc::clone);

        let (parent_pid, parent_mm, parent_prof) = if let Some(idx) = sched.current_task(cpu_id)
            && let Some(tcb) = sched.task(idx)
        {
            if tcb.sync_spawn_depth > 0 {
                (
                    fallback_pid,
                    fallback_mm.or_else(|| tcb.mm.as_ref().map(Arc::clone)),
                    tcb.sched_profile,
                )
            } else {
                (
                    tcb.pid,
                    tcb.mm.as_ref().map(Arc::clone).or(fallback_mm),
                    tcb.sched_profile,
                )
            }
        } else {
            (fallback_pid, fallback_mm, None)
        };
        let num_cores = sched.topology().num_cores().max(1);
        let all_cores_mask = if num_cores >= 64 {
            u64::MAX
        } else {
            (1u64 << num_cores) - 1
        };
        let sched_tid = match sched.spawn_user_task::<A>(
            Some(parent_pid),
            true,
            128,
            DEFAULT_QUANTUM_TICKS,
            all_cores_mask,
            parent_mm,
            entry_pc,
            stack_top,
            tls_ptr,
            arg,
            user_thread_trampoline::<A>,
        ) {
            Ok((_pid, tid)) => {
                if let Some(prof) = parent_prof {
                    let _ = sched.bind_sched_profile(tid, prof);
                }
                tid.0
            }
            Err(_) => return Errno::NoMem as isize,
        };

        let rec = UserThreadRecord {
            tid: sched_tid,
            entry_pc,
            stack_top,
            tls_ptr,
            arg,
            exited: false,
            exit_value: 0,
        };
        match slot_loc {
            ThreadSlot::Primary(i) => st.threads[i] = Some(rec),
            ThreadSlot::ExtExisting(i) => st.threads_ext[i] = Some(rec),
            ThreadSlot::ExtPush => st.threads_ext.push(Some(rec)),
        }
        (sched_tid, sched.is_preemptive_mode())
    };
    if preemptive {
        A::send_resched_ipi();
    }
    sched_tid as isize
}

/// `SyscallNr::ThreadJoin` (`a0 = tid`) -> blocks until target thread exits, reaps it, and returns its exit value.
pub(crate) fn handle_thread_join<A: Arch>(a0: u64) -> isize {
    let tid = a0 as u32;
    if tid == 0 {
        return Errno::Inval as isize;
    }

    loop {
        let (preempt_cleanup, sched_exit, sched_alive, preemptive) = {
            let mut sched = SCHEDULER.lock();
            let cleanup = sched.find_by_tid(Tid(tid)).and_then(|idx| {
                let t = sched.task(idx)?;
                if !t.switching_away
                    && t.running_on_cpu.is_none()
                    && matches!(t.state, TaskState::Exited(_))
                    && (t.mapped_preempt_va != 0 || t.preempt_ctl_pa.is_some())
                {
                    Some((t.mm.as_ref().map(Arc::clone), t.mapped_preempt_va, t.preempt_ctl_pa))
                } else {
                    None
                }
            });
            let exit = sched.wait_tid(Tid(tid));
            let alive = if exit.is_some() {
                false
            } else {
                sched.find_by_tid(Tid(tid)).is_some()
            };
            (cleanup, exit, alive, sched.is_preemptive_mode())
        };
        if let Some((mm_opt, va, pa_opt)) = preempt_cleanup {
            let ps = A::PAGE_SIZE as u64;
            let mut st = SYSCALL_STATE.lock();
            if st.alloc_ptr != 0 {
                let mut unmapped = None;
                if va != 0 {
                    if let Some(ref mm) = mm_opt.or_else(|| st.active_mm.as_ref().map(Arc::clone)) {
                        let mut mm_g = mm.lock();
                        unmapped = mm_g.unmap_pt_page(va);
                        mm_g.demand_aspace.remove_range(va, va + ps);
                    } else {
                        unmapped = A::active_page_table().unmap(VirtAddr::new(va)).ok();
                        st.demand_aspace.remove_range(va, va + ps);
                    }
                    A::PageTable::flush_page_local(VirtAddr::new(va));
                    A::flush_tlb_shootdown_ipi();
                }
                if let Some(pa) = unmapped.or_else(|| pa_opt.map(PhysAddr::new)) {
                    let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
                    alloc.dealloc_frame(pa);
                }
            }
        }
        let mut found_running = sched_alive;

        {
            let mut st = SYSCALL_STATE.lock();
            let ActiveSyscallState {
                ref mut threads,
                ref mut threads_ext,
                ..
            } = *st;
            for slot in threads.iter_mut().chain(threads_ext.iter_mut()) {
                if let Some(rec) = *slot
                    && rec.tid == tid
                {
                    if let Some(code) = sched_exit {
                        *slot = None;
                        return code;
                    }
                    if rec.exited && !sched_alive {
                        let val = rec.exit_value;
                        *slot = None;
                        return val;
                    }
                    found_running = true;
                    break;
                }
            }
        }

        if let Some(code) = sched_exit {
            return code;
        }
        if !found_running {
            return Errno::NoEnt as isize;
        }
        if !preemptive {
            return Errno::Again as isize;
        }

        let cpu_id = current_cpu_id_u16();
        let cur_tid = ensure_current_tid_on(cpu_id);
        if cur_tid.0 == tid {
            return Errno::Inval as isize;
        }
        let cur_tls = prepare_switch_ctx_registered(cpu_id);

        let (sync_spawn_wait, target_exited_switching, plan_opt) = {
            let mut sched = SCHEDULER.lock();
            let sync_active = sched
                .find_by_tid(cur_tid)
                .and_then(|idx| sched.task(idx))
                .is_some_and(|t| t.sync_spawn_depth > 0);
            let mut exited_switching = false;
            let target_done = sched
                .find_by_tid(Tid(tid))
                .and_then(|idx| sched.task(idx))
                .is_none_or(|t| {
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
                });
            if sync_active {
                (true, false, None)
            } else if target_done {
                (false, false, None)
            } else if exited_switching {
                (false, true, None)
            } else {
                let mut blocked_or_yielded = false;
                if cur_tid.0 != 0 {
                    if sched.block_on_thread_join(cur_tid, tid).is_ok() {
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
            core::hint::spin_loop();
        } else if let Some(plan) = plan_opt {
            execute_plan_registered(cpu_id, plan);
        } else {
            halt_once_registered();
        }
    }
}
