//! Futex wait, timed wait, and wake syscalls.

use crate::sched::MAX_CORES;
use crate::state::{
    SCHEDULER, SYSCALL_STATE, ensure_cpu_idle_ctx, ensure_current_tid_on, execute_switch_plan,
    valid_user_range,
};
use core::sync::atomic::{AtomicU32, Ordering};
use kernel_hal::{Arch, PageTable, VirtAddr};
use runtime_abi::syscall::Errno;

fn phys_key<A: Arch>(uaddr: u64) -> u64 {
    if let Some(pa) = A::active_page_table().translate(VirtAddr::new(uaddr & !0xFFF)) {
        ((pa.as_u64() & !0xFFF) | (uaddr & 0xFFF)) | 1
    } else {
        0
    }
}

pub(crate) fn handle_futex_wait<A: Arch>(a0: u64, a1: u64) -> isize {
    futex_wait_impl::<A>(a0, a1, None)
}

pub(crate) fn handle_futex_wait_timeout<A: Arch>(a0: u64, a1: u64, a2: u64) -> isize {
    futex_wait_impl::<A>(a0, a1, Some(a2))
}

fn futex_wait_impl<A: Arch>(a0: u64, a1: u64, timeout_ns_opt: Option<u64>) -> isize {
    if !valid_user_range(a0, 4, 4) || (a0 & 3) != 0 {
        return Errno::Inval as isize;
    }
    let expected_val = a1 as u32;
    if let Some(0) = timeout_ns_opt {
        let word = unsafe { &*(a0 as *const AtomicU32) };
        return if word.load(Ordering::Acquire) != expected_val {
            Errno::Again as isize
        } else {
            Errno::TimedOut as isize
        };
    }

    let deadline_ns = timeout_ns_opt.map(|ns| A::now_ns().saturating_add(ns));

    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let tid = ensure_current_tid_on(cpu_id);
    let cur_tls = A::get_user_tls();
    let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);
    let (blocked, sync_spawn_wait, preemptive, plan_opt) = {
        let mut sched = SCHEDULER.lock();
        // Atomic check-and-block under scheduler lock to eliminate lost-wakeup races.
        let word = unsafe { &*(a0 as *const AtomicU32) };
        let current_val = word.load(Ordering::Acquire);
        let pre = sched.is_preemptive_mode();
        let sync_active = sched
            .find_by_tid(tid)
            .and_then(|idx| sched.task(idx))
            .is_some_and(|t| t.sync_spawn_depth > 0);
        if sync_active {
            (current_val == expected_val, true, pre, None)
        } else {
            let key = phys_key::<A>(a0);
            match sched.futex_wait_timeout_keyed(
                tid,
                a0,
                key,
                current_val,
                expected_val,
                deadline_ns,
            ) {
                Ok(b) => {
                    let plan = if pre && b {
                        if let Some(idx) = sched.find_by_tid(tid)
                            && let Some(tcb) = sched.task_mut(idx)
                        {
                            tcb.user_tls = cur_tls;
                        }
                        let p = sched.prepare_context_switch(cpu_id, Some(tid));
                        if p.is_none() {
                            sched.restore_current_running_tid(cpu_id, tid);
                        }
                        p
                    } else {
                        None
                    };
                    (b, false, pre, plan)
                }
                Err(_) => return Errno::Inval as isize,
            }
        }
    };
    if !blocked {
        return Errno::Again as isize;
    }
    if sync_spawn_wait {
        // Synchronous TaskSpawn parent on CPU 0 cannot context-switch off its nested kernel
        // stack; wait via A::halt_once() while secondary SMP cores execute sibling threads.
        loop {
            let word = unsafe { &*(a0 as *const AtomicU32) };
            if word.load(Ordering::Acquire) != expected_val {
                return 0;
            }
            if let Some(dl) = deadline_ns {
                let now = A::now_ns();
                if now >= dl {
                    return Errno::TimedOut as isize;
                }
                let rem = dl - now;
                if rem < 10_000_000 {
                    A::arm_subtick_timer_ns(rem);
                }
            }
            A::halt_once();
        }
    }
    if preemptive {
        if let Some(ns) = timeout_ns_opt
            && ns < 10_000_000
        {
            A::arm_subtick_timer_ns(ns);
        }
        if let Some(plan) = plan_opt {
            execute_switch_plan::<A>(cpu_id, plan, 0);
        }
        if deadline_ns.is_some() && SCHEDULER.lock().take_futex_timed_out(tid) {
            return Errno::TimedOut as isize;
        }
    } else {
        A::spin_hint();
    }
    0
}

pub(crate) fn handle_futex_wake<A: Arch>(a0: u64, a1: u64) -> isize {
    if a0 == 0 || (a0 & 3) != 0 {
        return Errno::Inval as isize;
    }
    let max_wake = a1 as usize;
    let key = phys_key::<A>(a0);
    let woken = SCHEDULER.lock().futex_wake_keyed(a0, key, max_wake);
    if woken > 0 {
        A::send_resched_ipi();
    }
    let mut st = SYSCALL_STATE.lock();
    st.futex_wakes = st.futex_wakes.saturating_add(woken as u64);
    woken as isize
}
