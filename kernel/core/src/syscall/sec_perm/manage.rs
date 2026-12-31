//! Trusted Settings / Shell grant management syscalls (`PermManage = 134`, `PermListGrants = 135`).
//!
//! Enforces strict OS-broker authorization (`check_perm_decide_allowed`), updates BOTH persistent
//! `data/services/userd/grants.db` and active per-PID `SandboxContext` grants immediately without
//! reboot, and never silently auto-approves (`PERM_OP_REMOVE_DENY` removes `!deny:` only).

use super::{
    activate_sandbox_grant, format_grant_line, read_grants_db_io, revoke_sandbox_grant,
    write_grants_db_io,
};
use crate::state::{GRANTS_DB_PATH, SYSCALL_STATE, current_caller_pid_registered, valid_user_range};
use crate::syscall::fs::fs_is_mounted;
use alloc::format;
use alloc::string::String;
use core::fmt::Write;
use kernel_hal::{PlatformConsole, PlatformDevices};
use runtime_abi::syscall::{
    Errno, PERM_OP_ALLOW, PERM_OP_DENY, PERM_OP_REMOVE_DENY, PERM_OP_REVOKE, PermGrantOpAbi,
};

pub(crate) fn handle_perm_manage<P: PlatformDevices>(a0: u64, _a1: u64) -> isize {
    let abi_sz = core::mem::size_of::<PermGrantOpAbi>() as u64;
    if !valid_user_range(a0, abi_sz, abi_sz) {
        return Errno::Inval as isize;
    }
    let abi = unsafe { core::ptr::read_unaligned(a0 as *const PermGrantOpAbi) };
    let app_len = (abi.app_id_len as usize).min(abi.app_id.len());
    let spec_len = (abi.spec_len as usize).min(abi.spec.len());
    let Ok(app_id) = core::str::from_utf8(&abi.app_id[..app_len]) else {
        return Errno::Inval as isize;
    };
    let Ok(spec) = core::str::from_utf8(&abi.spec[..spec_len]) else {
        return Errno::Inval as isize;
    };
    let Some(grant_line) = format_grant_line(app_id, abi.perm_kind, abi.arg0, spec) else {
        return Errno::Inval as isize;
    };
    if !matches!(
        abi.op,
        PERM_OP_ALLOW | PERM_OP_REVOKE | PERM_OP_REMOVE_DENY | PERM_OP_DENY
    ) {
        return Errno::Inval as isize;
    }
    let deny_line = format!("!deny:{}", grant_line);

    let caller_pid = current_caller_pid_registered();
    let dev_ptr = {
        let st = SYSCALL_STATE.lock();
        if !st.sandbox_for(caller_pid).check_perm_decide_allowed() {
            return Errno::Perm as isize;
        }
        st.devices_ptr
    };
    if dev_ptr != 0 {
        if fs_is_mounted() {
            let db = read_grants_db_io::<P>(dev_ptr);
            let mut updated = String::new();
            for line in db.lines() {
                if line.is_empty() {
                    continue;
                }
                let drop_line = match abi.op {
                    PERM_OP_ALLOW | PERM_OP_DENY => line == grant_line || line == deny_line,
                    PERM_OP_REVOKE => line == grant_line,
                    PERM_OP_REMOVE_DENY => line == deny_line,
                    _ => false,
                };
                if !drop_line {
                    updated.push_str(line);
                    updated.push('\n');
                }
            }
            match abi.op {
                PERM_OP_ALLOW => {
                    updated.push_str(&grant_line);
                    updated.push('\n');
                }
                PERM_OP_DENY => {
                    updated.push_str(&deny_line);
                    updated.push('\n');
                }
                _ => {}
            }
            if !write_grants_db_io::<P>(dev_ptr, &updated) {
                return Errno::NoMem as isize;
            }
        }

        let verb = match abi.op {
            PERM_OP_ALLOW => "ALLOW",
            PERM_OP_REVOKE => "REVOKE",
            PERM_OP_REMOVE_DENY => "REMOVE_DENY",
            PERM_OP_DENY => "DENY",
            _ => "UNKNOWN",
        };
        let devs = unsafe { &mut *(dev_ptr as *mut P) };
        let mut con = PlatformConsole(devs);
        let _ = writeln!(
            con,
            "[perm]     Settings {} {} (grants store {})",
            verb, grant_line, GRANTS_DB_PATH
        );
    }

    if abi.op == PERM_OP_ALLOW && abi.perm_kind == runtime_abi::syscall::PERM_KIND_SYSCONFIG {
        crate::sysconfig_rt::record_approved_sysconfig_generation(app_id, abi.arg0);
    }

    let mut st = SYSCALL_STATE.lock();

    let active_matches = {
        let len = st.active_app_id_len.min(24);
        core::str::from_utf8(&st.active_app_id[..len]).ok() == Some(app_id)
    };
    match abi.op {
        PERM_OP_ALLOW => {
            if active_matches || st.active_app_id_len == 0 {
                activate_sandbox_grant(&mut st.active_sandbox, abi.perm_kind, abi.arg0, spec);
                if active_matches {
                    st.active_revoked = false;
                }
            }
            for pcb in st.processes.values_mut() {
                if pcb.app_id == app_id {
                    activate_sandbox_grant(&mut pcb.sandbox, abi.perm_kind, abi.arg0, spec);
                    pcb.revoked = false;
                }
            }
        }
        PERM_OP_REVOKE | PERM_OP_DENY => {
            if active_matches || st.active_app_id_len == 0 {
                revoke_sandbox_grant(&mut st.active_sandbox, abi.perm_kind, abi.arg0, spec);
            }
            for pcb in st.processes.values_mut() {
                if pcb.app_id == app_id {
                    revoke_sandbox_grant(&mut pcb.sandbox, abi.perm_kind, abi.arg0, spec);
                }
            }
        }
        // PERM_OP_REMOVE_DENY deletes `!deny:` only; NEVER pre-grants `SandboxContext`.
        _ => {}
    }

    0
}

pub(crate) fn handle_perm_list_grants<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 16384) || a1 == 0 {
        return Errno::Inval as isize;
    }
    let caller_pid = current_caller_pid_registered();
    let dev_ptr = {
        let st = SYSCALL_STATE.lock();
        if !st.sandbox_for(caller_pid).check_perm_decide_allowed() {
            return Errno::Perm as isize;
        }
        st.devices_ptr
    };
    if dev_ptr == 0 || !fs_is_mounted() {
        return 0;
    }
    let db = read_grants_db_io::<P>(dev_ptr);
    let bytes = db.as_bytes();
    let n = bytes.len().min(a1 as usize);
    let out = unsafe { core::slice::from_raw_parts_mut(a0 as *mut u8, n) };
    out.copy_from_slice(&bytes[..n]);
    n as isize
}
