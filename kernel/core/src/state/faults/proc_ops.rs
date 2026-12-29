use alloc::string::String;
use kernel_hal::PlatformDevices;
use runtime_abi::syscall::{DeviceId, Errno};

use super::super::{ChildProcRecord, FaultHandlerConfig, SCHEDULER, SYSCALL_STATE};
use crate::sched::Tid;

pub(super) fn read_demand_file_page<P: PlatformDevices>(
    file_path: Option<&String>,
    dev_ptr: usize,
    file_id: u32,
    file_off: u64,
    dst: &mut [u8],
) -> Result<usize, i64> {
    if file_id == 0 {
        return Ok(0);
    }
    let Some(path) = file_path else {
        return Err(Errno::NoEnt as i64);
    };
    crate::syscall::fs::fs_read_file_range::<P>(dev_ptr, path.as_str(), file_off as usize, dst)
        .map_err(|e| match e {
            kernel_hal::HalError::NotMapped => Errno::NoEnt as i64,
            _ => Errno::Fault as i64,
        })
}

/// Returns the currently registered userspace fault/signal handler trampoline, if any.
pub fn active_fault_handler() -> Option<FaultHandlerConfig> {
    SYSCALL_STATE.lock().fault_handler
}

/// Marks a shared-address-space userspace thread as exited with `exit_value` so `ThreadJoin`
/// can reap and return its exit value.
pub fn complete_user_thread(tid: u32, exit_value: isize) -> bool {
    let mut found = {
        let mut st = SYSCALL_STATE.lock();
        st.mark_thread_exited(tid, exit_value)
    };
    {
        let mut sched = SCHEDULER.lock();
        if let Some(idx) = sched.find_by_tid(Tid(tid))
            && let Some(tcb) = sched.task_mut(idx)
        {
            tcb.state = crate::sched::TaskState::Exited(exit_value);
            found = true;
        }
        let _ = sched.wake_thread_join(tid);
    }
    found
}

/// Records a child process exit code in the kernel child exit table so `TaskWait(pid)` can reap it.
pub fn record_child_exit(pid: u32, exit_code: isize) -> bool {
    let recorded = {
        let mut st = SYSCALL_STATE.lock();
        let ppid = st.processes.get(&pid).map(|p| p.parent_pid).unwrap_or(0);
        st.mark_child_proc_exited(pid, exit_code)
            || st.alloc_child_proc_slot(ChildProcRecord {
                pid,
                parent_pid: ppid,
                exited: true,
                exit_code,
            })
    };
    if recorded {
        let mut sched = SCHEDULER.lock();
        if let Some(idx) = sched.find_by_pid(crate::sched::Pid(pid))
            && let Some(tcb) = sched.task_mut(idx)
            && !tcb.is_thread
            && !matches!(tcb.state, crate::sched::TaskState::Exited(_))
        {
            tcb.state = crate::sched::TaskState::Exited(exit_code);
        }
        let _ = sched.wake_task_wait(pid);
    }
    recorded
}

pub(crate) fn resolve_device_by_name<P: PlatformDevices>(devs: &P, query: &str) -> Option<DeviceId> {
    for rec in devs.device_table() {
        let nlen = rec.name.iter().position(|&b| b == 0).unwrap_or(rec.name.len());
        let name = core::str::from_utf8(&rec.name[..nlen]).unwrap_or("");
        let mlen = rec
            .mount_or_iface
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(rec.mount_or_iface.len());
        let mount = core::str::from_utf8(&rec.mount_or_iface[..mlen]).unwrap_or("");
        if name == query || (!mount.is_empty() && mount == query) {
            return Some(rec.id);
        }
    }
    None
}
