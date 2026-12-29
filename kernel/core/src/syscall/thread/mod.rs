//! Thread scheduling, sleep, TLS, futex synchronization, and userspace thread lifecycle syscalls.

mod futex;
mod lifecycle;

pub(crate) use futex::{handle_futex_wait, handle_futex_wait_timeout, handle_futex_wake};
pub(crate) use lifecycle::{handle_thread_create, handle_thread_join};

use crate::sched::MAX_CORES;
use crate::state::{SCHEDULER, ensure_cpu_idle_ctx, ensure_current_tid_on, execute_switch_plan};
use kernel_hal::Arch;
use runtime_abi::sched::PREEMPT_CTL_SPIN_WAIT;

pub(crate) fn handle_task_yield<A: Arch>() -> isize {
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let cur_tls = A::get_user_tls();
    let now_ns = A::now_ns();
    let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);
    let (preemptive, plan_opt) = {
        let mut sched = SCHEDULER.lock();
        let cur = sched.current_tid(cpu_id);
        let pre = sched.is_preemptive_mode();
        let spin_wait = cur
            .and_then(|t| sched.find_by_tid(t))
            .and_then(|i| sched.task(i))
            .is_some_and(|t| {
                t.spin_wait_active || (t.preempt_ctl_ref().flags & PREEMPT_CTL_SPIN_WAIT) != 0
            });
        let plan = if pre {
            if let Some(tid) = cur
                && let Some(idx) = sched.find_by_tid(tid)
                && let Some(tcb) = sched.task_mut(idx)
            {
                tcb.user_tls = cur_tls;
            }
            if spin_wait {
                sched.donate_spin_wait_slice(cpu_id, now_ns, 0)
            } else {
                if cpu_id == 0 {
                    sched.yield_current();
                } else {
                    sched.yield_current_on(cpu_id);
                }
                let p = sched.prepare_context_switch(cpu_id, cur);
                if p.is_none()
                    && let Some(tid) = cur
                {
                    sched.restore_current_running_tid(cpu_id, tid);
                }
                p
            }
        } else {
            if cpu_id == 0 {
                sched.yield_current();
            } else {
                sched.yield_current_on(cpu_id);
            }
            if sched.pick_next(cpu_id).is_none()
                && let Some(tid) = cur
            {
                sched.restore_current_running_tid(cpu_id, tid);
            }
            None
        };
        (pre, plan)
    };
    if let Some(plan) = plan_opt {
        execute_switch_plan::<A>(cpu_id, plan, 0);
    } else if !preemptive {
        A::spin_hint();
    }
    0
}

pub(crate) fn handle_sleep_ns<A: Arch>(a0: u64) -> isize {
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let start_ns = A::now_ns();
    let wake_ns = start_ns.saturating_add(a0);
    let cur_tls = A::get_user_tls();
    let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);
    enum SleepOutcome {
        Switched,
        WaitLocal { preemptive: bool, sync_active: bool },
    }

    let (outcome, plan_opt) = {
        let mut sched = SCHEDULER.lock();
        let pre = sched.is_preemptive_mode();
        let cur_tid_opt = sched.current_tid(cpu_id);
        let sync_active = cur_tid_opt
            .and_then(|t| sched.find_by_tid(t))
            .and_then(|idx| sched.task(idx))
            .is_some_and(|t| t.sync_spawn_depth > 0);

        if pre && !sync_active && a0 == 0 {
            let plan = if let Some(tid) = cur_tid_opt {
                if let Some(idx) = sched.find_by_tid(tid)
                    && let Some(tcb) = sched.task_mut(idx)
                {
                    tcb.user_tls = cur_tls;
                }
                sched.yield_current_on(cpu_id);
                let p = sched.prepare_context_switch(cpu_id, Some(tid));
                if p.is_none() {
                    sched.restore_current_running_tid(cpu_id, tid);
                }
                p
            } else {
                None
            };
            (SleepOutcome::Switched, plan)
        } else if pre && !sync_active && a0 > 0 {
            let plan = if let Some(tid) = cur_tid_opt {
                sched.sleep_until_on(cpu_id, wake_ns);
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
            if plan.is_some() {
                (SleepOutcome::Switched, plan)
            } else {
                (
                    SleepOutcome::WaitLocal {
                        preemptive: true,
                        sync_active: false,
                    },
                    None,
                )
            }
        } else {
            if !pre && !sync_active {
                drop(sched);
                let _ = ensure_current_tid_on(cpu_id);
                let mut sched = SCHEDULER.lock();
                sched.sleep_until_on(cpu_id, wake_ns);
            }
            (
                SleepOutcome::WaitLocal {
                    preemptive: pre,
                    sync_active,
                },
                None,
            )
        }
    };

    if let Some(plan) = plan_opt {
        if a0 > 0 && a0 < 10_000_000 {
            A::arm_subtick_timer_ns(a0);
        }
        execute_switch_plan::<A>(cpu_id, plan, 0);
        return 0;
    }
    if matches!(outcome, SleepOutcome::Switched) {
        return 0;
    }
    let SleepOutcome::WaitLocal {
        preemptive,
        sync_active,
    } = outcome
    else {
        return 0;
    };

    let mut spins = 0u32;
    while A::now_ns() < wake_ns && spins < 1_000_000 {
        let rem = wake_ns.saturating_sub(A::now_ns());
        if rem > 0 && rem < 10_000_000 {
            A::arm_subtick_timer_ns(rem);
        }
        A::halt_once();
        spins += 1;
    }
    if !preemptive && !sync_active {
        let mut sched = SCHEDULER.lock();
        if !sched.is_preemptive_mode() {
            let final_ns = A::now_ns().max(wake_ns);
            let _ = sched.on_timer_tick(final_ns);
            let _ = sched.pick_next(cpu_id);
        }
    }
    0
}

pub(crate) fn handle_proc_set_tls<A: Arch>(a0: u64) -> isize {
    A::set_user_tls(a0);
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let mut sched = SCHEDULER.lock();
    if let Some(idx) = sched.current_task(cpu_id)
        && let Some(tcb) = sched.task_mut(idx)
    {
        tcb.user_tls = a0;
    }
    0
}

pub(crate) fn handle_proc_get_tls<A: Arch>() -> isize {
    A::get_user_tls() as isize
}
