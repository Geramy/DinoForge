//! Multi-domain DVFS & System Power Mode syscall handlers:
//! - `SyscallNr::PowerSetMode` (`142`)
//! - `SyscallNr::PowerGetState` (`143`)
//! - `SyscallNr::DvfsVote` (`144`)

use kernel_driver_kit::power_crtp::MAX_DVFS_VOTE_SLOTS;
use kernel_hal::{Arch, PlatformDevices};
use runtime_abi::syscall::{Errno, PowerStateAbi};

use crate::power::{
    apply_dvfs_vote, set_system_power_mode, set_system_power_mode_detached, snapshot_power_state,
};
use crate::state::{SYSCALL_STATE, current_caller_pid, valid_user_range};

/// `SyscallNr::PowerSetMode` (`142`): `(mode_u8, 0, 0, 0, 0, 0) -> 0 | -errno`.
pub(crate) fn handle_power_set_mode<A: Arch, P: PlatformDevices>(a0: u64) -> isize {
    if a0 > 4 {
        return Errno::Inval as isize;
    }
    let sched_pid = current_caller_pid::<A>();
    let now_ns = A::now_ns();
    let st = SYSCALL_STATE.lock();
    let caller_pid = if sched_pid != 0 {
        sched_pid
    } else {
        st.active_pid
    };
    if st.is_revoked_for(caller_pid) {
        return Errno::Perm as isize;
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr != 0 {
        let _fs_guard = crate::syscall::fs::lock_fs_io();
        let devices = unsafe { &mut *(dev_ptr as *mut P) };
        match set_system_power_mode::<P>(a0 as u8, now_ns, devices) {
            Ok(()) => 0,
            Err(e) => e as isize,
        }
    } else {
        drop(st);
        match set_system_power_mode_detached(a0 as u8) {
            Ok(()) => 0,
            Err(e) => e as isize,
        }
    }
}

/// `SyscallNr::PowerGetState` (`143`): `(user_out_ptr, 0, 0, 0, 0, 0) -> 0 | -errno`.
pub(crate) fn handle_power_get_state<A: Arch>(a0: u64) -> isize {
    let out_len = core::mem::size_of::<PowerStateAbi>() as u64;
    if a0 == 0 || !valid_user_range(a0, out_len, out_len) {
        return Errno::Fault as isize;
    }
    let sched_pid = current_caller_pid::<A>();
    {
        let st = SYSCALL_STATE.lock();
        let caller_pid = if sched_pid != 0 {
            sched_pid
        } else {
            st.active_pid
        };
        if st.is_revoked_for(caller_pid) {
            return Errno::Perm as isize;
        }
    }
    let state = snapshot_power_state();
    unsafe {
        core::ptr::write_unaligned(a0 as *mut PowerStateAbi, state);
    }
    0
}

/// `SyscallNr::DvfsVote` (`144`): `(slot, domain, min_khz, 0, 0, 0) -> 0 | -errno`.
pub(crate) fn handle_dvfs_vote<A: Arch>(a0: u64, a1: u64, a2: u64) -> isize {
    if a0 >= MAX_DVFS_VOTE_SLOTS as u64 || a1 > u8::MAX as u64 || a2 > u32::MAX as u64 {
        return Errno::Inval as isize;
    }
    let sched_pid = current_caller_pid::<A>();
    {
        let st = SYSCALL_STATE.lock();
        let caller_pid = if sched_pid != 0 {
            sched_pid
        } else {
            st.active_pid
        };
        if st.is_revoked_for(caller_pid) {
            return Errno::Perm as isize;
        }
    }
    match apply_dvfs_vote(a0 as usize, a1 as u8, a2 as u32) {
        Ok(()) => 0,
        Err(e) => e as isize,
    }
}
