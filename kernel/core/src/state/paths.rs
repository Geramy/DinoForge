use alloc::string::String;

use crate::sched::{KernelSchedCtx, SwitchPlan, Tid};
use kernel_hal::Arch;
use super::{MAX_PATH_LEN, SCHEDULER, USER_VA_LIMIT, ensure_cpu_idle_ctx};

pub(crate) fn ensure_current_tid_on(cpu_id: u16) -> Tid {
    let mut sched = SCHEDULER.lock();
    if let Some(tid) = sched.current_tid(cpu_id) {
        return tid;
    }
    if let Some(idx) = (0..sched.allocated_task_len()).find(|&i| {
        sched.task(i).is_some_and(|t| {
            t.state == crate::sched::TaskState::Running
                && t.running_on_cpu == Some(cpu_id)
                && !t.switching_away
        })
    }) {
        let tid = sched.task(idx).unwrap().tid;
        sched.restore_current_running_tid(cpu_id, tid);
        return tid;
    }
    if sched.is_preemptive_mode() {
        // Never call `pick_next(cpu_id)` in preemptive mode: stealing an arbitrary Ready
        // thread's TCB onto a running kernel stack causes dual-CPU TCB/TLS corruption.
        return Tid(0);
    }
    if let Some(idx) = sched.pick_next(cpu_id)
        && let Some(tcb) = sched.task(idx)
    {
        return tcb.tid;
    }
    let mask = 1u64 << ((cpu_id as usize).min(63));
    if let Ok(pid) = sched.spawn_task(
        128,
        crate::sched::DEFAULT_QUANTUM_TICKS,
        mask,
        KernelSchedCtx::empty_const(),
    ) && let Some(idx) = sched.pick_next(cpu_id)
        && let Some(tcb) = sched.task(idx)
    {
        let _ = pid;
        return tcb.tid;
    }
    Tid(1)
}

pub(crate) fn arm_current_net_rx_block<A: Arch>(cpu_id: u16) -> (bool, bool, Tid) {
    let cur_tls = A::get_user_tls();
    let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);
    let mut sched = SCHEDULER.lock();
    if !sched.is_preemptive_mode() {
        return (false, false, Tid(0));
    }
    if let Some(t) = sched.current_tid(cpu_id) {
        let ok = sched.arm_net_rx_block(cpu_id, t, 0, cur_tls);
        return (true, ok, t);
    }
    drop(sched);
    let t = ensure_current_tid_on(cpu_id);
    let ok = t.0 != 0 && SCHEDULER.lock().arm_net_rx_block(cpu_id, t, 0, cur_tls);
    (true, ok, t)
}

pub(crate) fn commit_current_net_rx_block<A: Arch>(cpu_id: u16) -> (bool, Option<SwitchPlan>) {
    let cur_tls = A::get_user_tls();
    let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);
    let mut sched = SCHEDULER.lock();
    if !sched.is_preemptive_mode() {
        return (false, None);
    }
    if let Some(t) = sched.current_tid(cpu_id) {
        return (true, sched.commit_net_rx_block(cpu_id, t, 0, cur_tls));
    }
    drop(sched);
    let t = ensure_current_tid_on(cpu_id);
    let plan = if t.0 != 0 {
        SCHEDULER.lock().commit_net_rx_block(cpu_id, t, 0, cur_tls)
    } else {
        None
    };
    (true, plan)
}

pub(crate) fn finish_armed_net_rx_block<A: Arch>(cpu_id: u16, tid: Tid) {
    let plan_opt = {
        let mut sched = SCHEDULER.lock();
        let plan = sched.prepare_context_switch(cpu_id, Some(tid));
        if plan.is_none() {
            sched.restore_current_running_tid(cpu_id, tid);
        }
        plan
    };
    if let Some(plan) = plan_opt {
        super::execute_switch_plan::<A>(cpu_id, plan, 0);
    } else {
        A::halt_once();
    }
}

#[inline]
pub(crate) fn valid_user_range(ptr: u64, len: u64, max_len: u64) -> bool {
    ptr != 0
        && len <= max_len
        && ptr
            .checked_add(len)
            .is_some_and(|end| end < USER_VA_LIMIT)
}

pub(crate) fn normalize_path(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.len() > MAX_PATH_LEN {
        None
    } else {
        Some(trimmed)
    }
}

/// Normalizes an absolute or relative path against `cwd` into a canonical absolute path
/// starting with `'/'` (handling `.` and `..` components cleanly).
pub(crate) fn resolve_abs_cwd(cwd: &str, raw: &str, out: &mut [u8]) -> Option<usize> {
    if raw.is_empty() || raw.contains('\0') || out.is_empty() {
        return None;
    }
    let mut parts: [&str; 64] = [""; 64];
    let mut depth = 0usize;

    if !raw.starts_with('/') {
        for comp in cwd.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                depth = depth.saturating_sub(1);
            } else if depth < parts.len() {
                parts[depth] = comp;
                depth += 1;
            } else {
                return None;
            }
        }
    }

    for comp in raw.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            depth = depth.saturating_sub(1);
        } else if depth < parts.len() {
            parts[depth] = comp;
            depth += 1;
        } else {
            return None;
        }
    }

    if depth == 0 {
        out[0] = b'/';
        return Some(1);
    }

    let mut pos = 0usize;
    for comp in parts.iter().take(depth) {
        let cb = comp.as_bytes();
        if pos + 1 + cb.len() > out.len() {
            return None;
        }
        out[pos] = b'/';
        pos += 1;
        out[pos..pos + cb.len()].copy_from_slice(cb);
        pos += cb.len();
    }
    Some(pos)
}

/// Resolves an absolute or relative path against `cwd` into a DinoFS-relative path
/// (without leading `'/'`, up to `out.len()` bytes). Rejects root `"/"` or empty paths.
pub(crate) fn resolve_rel_path(cwd: &str, raw: &str, out: &mut [u8]) -> Option<usize> {
    let mut abs = [0u8; 512];
    let abs_len = resolve_abs_cwd(cwd, raw, &mut abs)?;
    if abs_len <= 1 {
        return None;
    }
    let rel_len = abs_len - 1;
    if rel_len > out.len() {
        return None;
    }
    out[..rel_len].copy_from_slice(&abs[1..abs_len]);
    Some(rel_len)
}

/// Heap-allocated path resolver supporting `>= 256`-byte DinoFS paths.
pub fn resolve_rel_path_string(cwd: &str, raw: &str) -> Option<String> {
    let mut buf = alloc::vec![0u8; 1024];
    let len = resolve_rel_path(cwd, raw, &mut buf)?;
    core::str::from_utf8(&buf[..len]).ok().map(String::from)
}

/// Heap-allocated canonical absolute path resolver supporting `>= 256`-byte paths.
pub fn resolve_abs_cwd_string(cwd: &str, raw: &str) -> Option<String> {
    let mut buf = alloc::vec![0u8; 1024];
    let len = resolve_abs_cwd(cwd, raw, &mut buf)?;
    core::str::from_utf8(&buf[..len]).ok().map(String::from)
}

