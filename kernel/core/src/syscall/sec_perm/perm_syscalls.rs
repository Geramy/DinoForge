//! Permission request, check, and uninstall-revocation syscalls (`PermRequest`/`Check`/`RevokeApp`).

use super::{activate_sandbox_grant, format_grant_line, read_grants_db_io, write_grants_db_io};
use crate::sandbox::{ConsentDecision, MAX_SANDBOX_PATH_LEN};
use crate::state::{GRANTS_DB_PATH, SYSCALL_STATE, current_caller_pid_registered, valid_user_range};
use crate::syscall::fs::fs_is_mounted;
use alloc::format;
use alloc::string::String;
use core::fmt::Write;
use kernel_hal::{PlatformConsole, PlatformDevices};
use runtime_abi::syscall::{
    DeviceId, Errno, PERM_KIND_DEVICE, PERM_KIND_LISTEN, PERM_KIND_NET, PERM_KIND_PATH,
};

pub(crate) fn handle_perm_request<P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    if !valid_user_range(a0, a1, 32) || a1 == 0 {
        return Errno::Inval as isize;
    }
    let app_bytes = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(app_id) = core::str::from_utf8(app_bytes) else {
        return Errno::Inval as isize;
    };
    let kind = a2 as u32;
    let path_arg = if kind == PERM_KIND_PATH {
        if !valid_user_range(a3, a4, MAX_SANDBOX_PATH_LEN as u64) || a4 == 0 {
            return Errno::Inval as isize;
        }
        let pb = unsafe { core::slice::from_raw_parts(a3 as *const u8, a4 as usize) };
        match core::str::from_utf8(pb) {
            Ok(s) => s,
            Err(_) => return Errno::Inval as isize,
        }
    } else {
        ""
    };
    let Some(grant_line) = format_grant_line(app_id, kind, a3, path_arg) else {
        return Errno::Inval as isize;
    };
    let arg0_eval = if kind == PERM_KIND_DEVICE || kind == PERM_KIND_LISTEN {
        a3
    } else {
        0
    };
    let approval_token = if a5 != 0 { Some(a5) } else { None };

    let caller_pid = current_caller_pid_registered();
    let mut st = SYSCALL_STATE.lock();
    let dev_ptr = st.devices_ptr;
    let mut db = if dev_ptr != 0 {
        read_grants_db_io::<P>(dev_ptr)
    } else {
        String::new()
    };
    let already_granted = db.lines().any(|l| l == grant_line);
    let (policy, uid) = {
        let sb = st.sandbox_for(caller_pid);
        (sb.consent_policy, sb.uid)
    };
    let decision = st.consent_queue.evaluate_request(
        policy,
        already_granted,
        approval_token,
        uid,
        app_id,
        kind,
        arg0_eval,
        path_arg,
    );
    match decision {
        ConsentDecision::Approved => {
            if !already_granted && dev_ptr != 0 {
                if fs_is_mounted() {
                    if !db.is_empty() && !db.ends_with('\n') {
                        db.push('\n');
                    }
                    db.push_str(&grant_line);
                    db.push('\n');
                    if !write_grants_db_io::<P>(dev_ptr, &db) {
                        return Errno::NoMem as isize;
                    }
                }
                let devs = unsafe { &mut *(dev_ptr as *mut P) };
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[perm]     Explicit consent APPROVED (verified token) -> sealed in Class-S {}: {}",
                    GRANTS_DB_PATH, grant_line
                );
            }
            activate_sandbox_grant(st.sandbox_mut_for(caller_pid), kind, arg0_eval, path_arg);
            for pcb in st.processes.values_mut() {
                if pcb.app_id == app_id {
                    activate_sandbox_grant(&mut pcb.sandbox, kind, arg0_eval, path_arg);
                }
            }
            1
        }
        ConsentDecision::Pending(req_id) => {
            if dev_ptr != 0 {
                let devs = unsafe { &mut *(dev_ptr as *mut P) };
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[perm]     Consent PROMPT queued req_id={} app={} grant={} (awaiting explicit user approval)",
                    req_id, app_id, grant_line
                );
            }
            Errno::Again as isize
        }
        ConsentDecision::Denied => {
            if dev_ptr != 0 {
                let devs = unsafe { &mut *(dev_ptr as *mut P) };
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[perm]     Consent DENIED app={} grant={} (policy={:?})",
                    app_id, grant_line, policy
                );
            }
            Errno::Perm as isize
        }
    }
}

pub(crate) fn handle_perm_check<P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
) -> isize {
    if !valid_user_range(a0, a1, 32) || a1 == 0 {
        return Errno::Inval as isize;
    }
    let app_bytes = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(app_id) = core::str::from_utf8(app_bytes) else {
        return Errno::Inval as isize;
    };
    let kind = a2 as u32;
    let path_arg = if kind == PERM_KIND_PATH {
        if !valid_user_range(a3, a4, MAX_SANDBOX_PATH_LEN as u64) || a4 == 0 {
            return Errno::Inval as isize;
        }
        let pb = unsafe { core::slice::from_raw_parts(a3 as *const u8, a4 as usize) };
        match core::str::from_utf8(pb) {
            Ok(s) => s,
            Err(_) => return Errno::Inval as isize,
        }
    } else {
        ""
    };
    let Some(grant_line) = format_grant_line(app_id, kind, a3, path_arg) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid_registered();
    let st = SYSCALL_STATE.lock();
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 || !fs_is_mounted() {
        let active_app = st.app_id_for(caller_pid);
        let active_match = active_app == app_id || active_app.is_empty();
        if active_match {
            let sb = st.sandbox_for(caller_pid);
            let allowed = match kind {
                PERM_KIND_DEVICE => a3 < 64 && sb.allows_device(DeviceId(a3 as u32)),
                PERM_KIND_NET => sb.allows_net(),
                PERM_KIND_PATH => sb.allows_path(path_arg, false),
                _ => false,
            };
            return if allowed { 1 } else { 0 };
        }
        return 0;
    }
    let deny_line = format!("!deny:{}", grant_line);
    let db = read_grants_db_io::<P>(dev_ptr);
    if db.lines().any(|l| l == deny_line) {
        Errno::Perm as isize
    } else if db.lines().any(|l| l == grant_line) {
        1
    } else {
        0
    }
}

pub(crate) fn handle_perm_revoke_app<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 32) || a1 == 0 {
        return Errno::Inval as isize;
    }
    let app_bytes = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(app_id) = core::str::from_utf8(app_bytes) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid_registered();
    let mut st = SYSCALL_STATE.lock();
    {
        let sb = st.sandbox_for(caller_pid);
        if !sb.check_revoke_allowed(sb.uid) {
            return Errno::Perm as isize;
        }
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 || !fs_is_mounted() {
        return Errno::NoEnt as isize;
    }
    let db = read_grants_db_io::<P>(dev_ptr);
    let prefix = format!("{}:", app_id);
    let mut filtered = String::new();
    let mut removed = 0usize;
    for line in db.lines() {
        if line.starts_with(prefix.as_str()) {
            removed += 1;
        } else if !line.is_empty() {
            filtered.push_str(line);
            filtered.push('\n');
        }
    }
    if !write_grants_db_io::<P>(dev_ptr, &filtered) {
        return Errno::NoMem as isize;
    }
    // Immediately revoke runtime capabilities from matching processes & legacy active sandbox
    for pcb in st.processes.values_mut() {
        if pcb.app_id == app_id && !pcb.sandbox.unrestricted {
            pcb.sandbox.allowed_devices_mask = 0;
            pcb.sandbox.allow_net = false;
            pcb.revoked = true;
        }
    }
    let active_matches = {
        let len = st.active_app_id_len.min(24);
        core::str::from_utf8(&st.active_app_id[..len]).ok() == Some(app_id) || len == 0
    };
    if active_matches && !st.active_sandbox.unrestricted {
        st.active_sandbox.allowed_devices_mask = 0;
        st.active_sandbox.allow_net = false;
        st.active_revoked = true;
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let mut con = PlatformConsole(devs);
    let _ = writeln!(
        con,
        "[perm]     Uninstall revocation: stripped {} encrypted grant(s) for app={} from {}",
        removed, app_id, GRANTS_DB_PATH
    );
    0
}
