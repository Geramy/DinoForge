//! Trusted upper-layer consent UI syscalls (`PermPollPending`, `PermDecide`).

use super::{activate_sandbox_grant, format_grant_line, read_grants_db_io, write_grants_db_io};
use crate::state::{GRANTS_DB_PATH, SYSCALL_STATE, current_caller_pid_registered, valid_user_range};
use crate::syscall::fs::fs_is_mounted;
use alloc::format;
use alloc::string::String;
use core::fmt::Write;
use kernel_hal::{PlatformConsole, PlatformDevices};
use runtime_abi::syscall::Errno;

/// Polls the oldest pending interactive consent request for the trusted upper-layer shell UI
/// (`service_id == 2` / `sessiond` or unrestricted root). Untrusted apps receive `Errno::Perm`.
pub(crate) fn handle_perm_poll_pending(a0: u64) -> isize {
    if !valid_user_range(
        a0,
        core::mem::size_of::<runtime_abi::syscall::PendingConsentAbi>() as u64,
        128,
    ) {
        return Errno::Inval as isize;
    }
    let caller_pid = current_caller_pid_registered();
    let st = SYSCALL_STATE.lock();
    let sb = st.sandbox_for(caller_pid);
    if !sb.check_perm_decide_allowed() {
        return Errno::Perm as isize;
    }
    let Some(req) = st.consent_queue.peek_pending() else {
        return 0;
    };
    let mut path_abi = [0u8; 32];
    let path_copy = (req.path_arg_len as usize).min(32);
    path_abi[..path_copy].copy_from_slice(&req.path_arg[..path_copy]);
    let abi = runtime_abi::syscall::PendingConsentAbi {
        req_id: req.req_id,
        uid: req.uid as u32,
        perm_kind: req.perm_kind,
        app_id_len: req.app_id_len as u32,
        path_len: path_copy as u32,
        _pad: 0,
        arg0: req.arg0,
        app_id: req.app_id,
        path_arg: path_abi,
    };
    unsafe { core::ptr::write_unaligned(a0 as *mut runtime_abi::syscall::PendingConsentAbi, abi) };
    1
}

/// Applies an explicit user Allow (`a1 != 0`) or Deny (`a1 == 0`) decision from the trusted
/// upper-layer shell UI (`service_id == 2` / `sessiond` or unrestricted root) to `req_id` (`a0`).
/// Never silently auto-approves; untrusted callers receive `Errno::Perm`.
pub(crate) fn handle_perm_decide<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    let req_id = a0 as u32;
    let approve = a1 != 0;
    let caller_pid = current_caller_pid_registered();

    // Remove/approve the pending entry under `SYSCALL_STATE`, then DROP `SYSCALL_STATE`
    // before performing blocking DinoFS / SDMMC I/O so InputPoll, GfxSubmit, and other
    // cores never stall waiting on `SYSCALL_STATE` while `grants.db` is persisted.
    let (req, dev_ptr) = {
        let mut st = SYSCALL_STATE.lock();
        if !st.sandbox_for(caller_pid).check_perm_decide_allowed() {
            return Errno::Perm as isize;
        }
        let dev_ptr = st.devices_ptr;
        if !approve {
            let Some(req) = st.consent_queue.peek_pending().filter(|r| r.req_id == req_id) else {
                return Errno::NoEnt as isize;
            };
            if !st.consent_queue.deny_pending_consent(req_id) {
                return Errno::NoEnt as isize;
            }
            (req, dev_ptr)
        } else {
            let Some(req) = st.consent_queue.approve_pending_consent(req_id) else {
                return Errno::NoEnt as isize;
            };
            (req, dev_ptr)
        }
    };

    let app_id = req.app_id_str();
    let path_arg = req.path_arg_str();
    if !approve {
        if let Some(grant_line) = format_grant_line(app_id, req.perm_kind, req.arg0, path_arg) {
            let deny_line = format!("!deny:{}", grant_line);
            if dev_ptr != 0 {
                if fs_is_mounted() {
                    let db = read_grants_db_io::<P>(dev_ptr);
                    let mut updated = String::new();
                    for line in db.lines() {
                        if line != grant_line && line != deny_line && !line.is_empty() {
                            updated.push_str(line);
                            updated.push('\n');
                        }
                    }
                    updated.push_str(&deny_line);
                    updated.push('\n');
                    let _ = write_grants_db_io::<P>(dev_ptr, &updated);
                }
                let devs = unsafe { &mut *(dev_ptr as *mut P) };
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[perm]     User DENIED consent prompt req_id={} -> persisted in system store {}: {}",
                    req_id, GRANTS_DB_PATH, deny_line
                );
            }
        }
        return 0;
    }

    let Some(grant_line) = format_grant_line(app_id, req.perm_kind, req.arg0, path_arg) else {
        return Errno::Inval as isize;
    };
    let deny_line = format!("!deny:{}", grant_line);
    if dev_ptr != 0 {
        if fs_is_mounted() {
            let db = read_grants_db_io::<P>(dev_ptr);
            let mut updated = String::new();
            for line in db.lines() {
                if line != deny_line && line != grant_line && !line.is_empty() {
                    updated.push_str(line);
                    updated.push('\n');
                }
            }
            updated.push_str(&grant_line);
            updated.push('\n');
            if !write_grants_db_io::<P>(dev_ptr, &updated) {
                return Errno::NoMem as isize;
            }
        }
        let devs = unsafe { &mut *(dev_ptr as *mut P) };
        let mut con = PlatformConsole(devs);
        let _ = writeln!(
            con,
            "[perm]     User APPROVED consent prompt req_id={} -> sealed in system store {}: {}",
            req_id, GRANTS_DB_PATH, grant_line
        );
    }
    if req.perm_kind == runtime_abi::syscall::PERM_KIND_SYSCONFIG {
        crate::sysconfig_rt::record_approved_sysconfig_generation(app_id, req.arg0);
    }
    let mut st = SYSCALL_STATE.lock();
    let active_matches = {
        let len = st.active_app_id_len.min(24);
        core::str::from_utf8(&st.active_app_id[..len]).ok() == Some(app_id)
    };
    if active_matches || st.active_app_id_len == 0 {
        activate_sandbox_grant(&mut st.active_sandbox, req.perm_kind, req.arg0, path_arg);
    }
    for pcb in st.processes.values_mut() {
        if pcb.app_id == app_id {
            activate_sandbox_grant(&mut pcb.sandbox, req.perm_kind, req.arg0, path_arg);
        }
    }
    1
}
