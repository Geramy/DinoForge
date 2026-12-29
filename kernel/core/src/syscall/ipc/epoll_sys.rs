//! `epoll_create`, `epoll_ctl`, and `epoll_wait` syscall handlers.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use crate::cap::CapObject;
use crate::net_runtime::poll_net_nonblocking;
use crate::sched::SwitchPlan;
use crate::state::{
    SCHEDULER, SYSCALL_STATE, current_cpu_id_u16, ensure_cpu_idle_ctx, execute_switch_plan,
    valid_user_range,
};
use kernel_hal::Arch;
use runtime_abi::syscall::{
    CapId, CapRights, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EpollEvent, Errno,
};

use super::cap_stdio::register_cap_for_pid;
use super::current_pid_and_tid;
use super::epoll_reg::{EPOLL_REGISTRY, EPOLL_WAKE_SEQ, EpollTargetKind, poll_target_kind};

pub(crate) fn handle_epoll_create(a0: u64) -> isize {
    let flags = a0 as u32;
    if (flags & !EPOLL_CLOEXEC) != 0 {
        return Errno::Inval as isize;
    }
    let ep_res = EPOLL_REGISTRY.lock().create();
    let ep_id = match ep_res {
        Ok(id) => id,
        Err(e) => return e as isize,
    };
    let (pid, _) = current_pid_and_tid();
    let obj = CapObject::EpollFd { ep_id, flags };
    let rights = CapRights(CapRights::READ.0 | CapRights::WRITE.0);
    let cid = {
        let mut st = SYSCALL_STATE.lock();
        let Some(cid) = st.caps.insert_with_flags(obj, rights, flags) else {
            EPOLL_REGISTRY.lock().close(ep_id);
            return Errno::NoMem as isize;
        };
        cid
    };
    register_cap_for_pid(pid, cid, obj, rights, flags);
    cid.0 as isize
}

pub(crate) fn handle_epoll_ctl(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let ep_cap = CapId(a0 as u32);
    let op = a1 as u32;
    let target_cap = CapId(a2 as u32);
    if target_cap == ep_cap {
        return Errno::Inval as isize;
    }
    let event = if op == EPOLL_CTL_DEL {
        None
    } else {
        if !valid_user_range(a3, core::mem::size_of::<EpollEvent>() as u64, 64) {
            return Errno::Inval as isize;
        }
        Some(unsafe { core::ptr::read_unaligned(a3 as *const EpollEvent) })
    };

    let (ep_id, target_kind_opt) = {
        let st = SYSCALL_STATE.lock();
        let ep_id = match st.caps.get_any(ep_cap) {
            Some(e) => match e.object {
                CapObject::EpollFd { ep_id, .. } => ep_id,
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        };
        let target_kind_opt = if op == EPOLL_CTL_ADD {
            let Some(te) = st.caps.get_any(target_cap) else {
                return Errno::BadCap as isize;
            };
            match te.object {
                CapObject::PipeRead { pipe_id, .. } => Some(EpollTargetKind::Pipe {
                    pipe_id,
                    is_write: false,
                }),
                CapObject::PipeWrite { pipe_id, .. } => Some(EpollTargetKind::Pipe {
                    pipe_id,
                    is_write: true,
                }),
                CapObject::EventFd { efd_id } => Some(EpollTargetKind::EventFd { efd_id }),
                CapObject::UnixSocket { sock_id, .. } => {
                    Some(EpollTargetKind::UnixSocket { sock_id })
                }
                CapObject::Socket { .. } => {
                    let Some(sock_idx) = st.find_socket_slot(target_cap) else {
                        return Errno::BadCap as isize;
                    };
                    Some(EpollTargetKind::NetSocket { sock_idx })
                }
                CapObject::Channel { channel_id } => Some(EpollTargetKind::Channel { channel_id }),
                CapObject::PtyMaster { pty_id } => Some(EpollTargetKind::Pty {
                    pty_id,
                    is_master: true,
                }),
                CapObject::PtySlave { pty_id } => Some(EpollTargetKind::Pty {
                    pty_id,
                    is_master: false,
                }),
                _ => return Errno::Inval as isize,
            }
        } else {
            None
        };
        (ep_id, target_kind_opt)
    };

    let ctl_res = EPOLL_REGISTRY
        .lock()
        .ctl(ep_id, op, target_cap, target_kind_opt, event);
    match ctl_res {
        Ok(()) => 0,
        Err(e) => e as isize,
    }
}

pub(crate) fn handle_epoll_wait<A: Arch>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let ep_cap = CapId(a0 as u32);
    let max_events = a2 as usize;
    let timeout_ms = a3 as i64 as i32;
    if max_events == 0
        || max_events > 256
        || !valid_user_range(
            a1,
            (max_events * core::mem::size_of::<EpollEvent>()) as u64,
            16_384,
        )
    {
        return Errno::Inval as isize;
    }

    let ep_id = {
        let st = SYSCALL_STATE.lock();
        match st.caps.get_any(ep_cap) {
            Some(e) => match e.object {
                CapObject::EpollFd { ep_id, .. } => ep_id,
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        }
    };

    let start_ns = A::now_ns();
    let deadline_ns = if timeout_ms > 0 {
        start_ns.saturating_add((timeout_ms as u64).saturating_mul(1_000_000))
    } else {
        start_ns
    };

    let mut stalled_halts = 0u32;
    let mut last_ticks = start_ns / 10_000_000;

    loop {
        let observed_seq = EPOLL_WAKE_SEQ.load(Ordering::Acquire);
        let snap_res = EPOLL_REGISTRY.lock().snapshot_watches(ep_id);
        let (watches, has_net) = match snap_res {
            Ok(w) => w,
            Err(e) => return e as isize,
        };
        if has_net {
            poll_net_nonblocking();
        }
        let mut observed = Vec::with_capacity(watches.len());
        for w in &watches {
            let live = poll_target_kind(w.kind);
            observed.push((w.target_cap.0, live));
        }
        let ready = EPOLL_REGISTRY
            .lock()
            .commit_ready(ep_id, &observed, max_events);
        if !ready.is_empty() {
            for (i, ev) in ready.iter().enumerate() {
                unsafe { core::ptr::write_unaligned((a1 as *mut EpollEvent).add(i), *ev) };
            }
            return ready.len() as isize;
        }

        if timeout_ms == 0 {
            return 0;
        }
        let now_ns = A::now_ns();
        if timeout_ms > 0 && now_ns >= deadline_ns {
            return 0;
        }

        let cpu_id = current_cpu_id_u16();
        let cur_tls = A::get_user_tls();
        let epoll_deadline = (timeout_ms > 0).then_some(deadline_ns);
        let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);

        enum EpollWaitAction {
            Retry,
            Switch(SwitchPlan),
            HaltLocal,
            SyncYield,
            PollIdle,
        }

        let action = {
            let mut sched = SCHEDULER.lock();
            let pre = sched.is_preemptive_mode();
            let info = sched
                .current_task(cpu_id)
                .and_then(|idx| sched.task(idx))
                .map(|t| (t.tid, t.sync_spawn_depth > 0));
            let sync_active = info.is_some_and(|(_, s)| s);
            if pre && !sync_active {
                if EPOLL_WAKE_SEQ.load(Ordering::Acquire) != observed_seq {
                    EpollWaitAction::Retry
                } else if let Some((tid, _)) = info {
                    match sched.commit_epoll_block(cpu_id, tid, ep_id, epoll_deadline, cur_tls) {
                        Some(plan) => EpollWaitAction::Switch(plan),
                        None => EpollWaitAction::HaltLocal,
                    }
                } else {
                    EpollWaitAction::HaltLocal
                }
            } else if pre && sync_active {
                EpollWaitAction::SyncYield
            } else {
                EpollWaitAction::PollIdle
            }
        };

        match action {
            EpollWaitAction::Retry => continue,
            EpollWaitAction::Switch(plan) => {
                if timeout_ms > 0 {
                    let rem = deadline_ns.saturating_sub(A::now_ns());
                    if rem > 0 && rem < 10_000_000 {
                        A::arm_subtick_timer_ns(rem);
                    }
                }
                execute_switch_plan::<A>(cpu_id, plan, 0);
            }
            EpollWaitAction::HaltLocal => {
                if timeout_ms > 0 {
                    let rem = deadline_ns.saturating_sub(A::now_ns());
                    if rem > 0 && rem < 10_000_000 {
                        A::arm_subtick_timer_ns(rem);
                    }
                }
                A::halt_once();
                A::spin_hint();
            }
            EpollWaitAction::SyncYield | EpollWaitAction::PollIdle => {
                let sync_active = matches!(action, EpollWaitAction::SyncYield);
                if sync_active {
                    let poke_peers = {
                        let sched = SCHEDULER.lock();
                        (0..sched.allocated_task_len()).any(|i| {
                            sched.task(i).is_some_and(|t| {
                                t.state == crate::sched::TaskState::Ready
                                    && t.sync_spawn_depth == 0
                            })
                        })
                    };
                    if poke_peers {
                        A::send_resched_ipi();
                    }
                    if has_net {
                        poll_net_nonblocking();
                    }
                }
                if timeout_ms > 0 {
                    let rem = deadline_ns.saturating_sub(A::now_ns());
                    if rem > 0 && rem < 10_000_000 {
                        A::arm_subtick_timer_ns(rem);
                    }
                }
                A::halt_once();
                A::spin_hint();
                let cur_ticks = A::now_ns() / 10_000_000;
                if cur_ticks == last_ticks {
                    stalled_halts += 1;
                    if (!sync_active && stalled_halts >= 8)
                        || (sync_active && stalled_halts >= 100_000)
                    {
                        return 0;
                    }
                } else {
                    last_ticks = cur_ticks;
                    stalled_halts = 0;
                }
            }
        }
    }
}
