//! Hardware security (TPM2/PSP/SEP), encrypted consent grant store, permission syscalls, and input polling.

mod auto_consent;
mod consent_ui;
mod crypto_sec;
mod manage;
mod perm_syscalls;

pub(crate) use auto_consent::{
    try_auto_consent_device, try_auto_consent_net, try_auto_consent_path, try_auto_consent_socket,
};
pub(crate) use consent_ui::{handle_perm_decide, handle_perm_poll_pending};
pub(crate) use crypto_sec::{
    handle_get_random, handle_input_poll, handle_sec_attest, handle_sec_lock_vault,
    handle_sec_status, handle_sec_unlock_user,
};
pub(crate) use manage::{handle_perm_list_grants, handle_perm_manage};
pub(crate) use perm_syscalls::{handle_perm_check, handle_perm_request, handle_perm_revoke_app};

use crate::sandbox::{MAX_SANDBOX_PATH_LEN, PendingConsentRequest, SandboxContext};
use crate::state::{GRANTS_DB_PATH, SYSCALL_STATE};
use crate::syscall::fs::{fs_is_mounted, with_fs_blk};
use alloc::format;
use alloc::string::String;
use core::fmt::Write;
use kernel_hal::{PlatformConsole, PlatformDevices};
use runtime_abi::syscall::{
    PERM_KIND_AUDIO, PERM_KIND_CAMERA, PERM_KIND_DEVICE, PERM_KIND_LISTEN, PERM_KIND_NET,
    PERM_KIND_PATH, PERM_KIND_SYSCONFIG,
};

/// Configures the active sandbox context and app ID for integration tests.
pub fn test_set_sandbox(ctx: SandboxContext, app_id: &str) {
    let mut st = SYSCALL_STATE.lock();
    st.active_sandbox = ctx;
    st.active_app_id = [0u8; 24];
    let n = app_id.len().min(24);
    st.active_app_id[..n].copy_from_slice(&app_id.as_bytes()[..n]);
    st.active_app_id_len = n;
    st.active_has_manifest = false;
    st.active_audit = None;
    st.active_revoked = false;
}

/// Registers (or updates) a per-PID [`ProcessControlBlock`] sandbox entry for multi-process tests.
pub fn test_register_process_sandbox(pid: u32, ctx: SandboxContext, app_id: &str) {
    let mut st = SYSCALL_STATE.lock();
    let pcb = st
        .processes
        .entry(pid)
        .or_insert_with(|| crate::state::ProcessControlBlock::new(pid, 1, 0));
    pcb.sandbox = ctx;
    pcb.app_id = String::from(app_id);
    pcb.has_manifest = false;
    pcb.audit = None;
    pcb.revoked = false;
}

/// Issues a single-use desktop/shell user-approval token scoped strictly to `(app_id, perm_kind, arg0, path_arg)`.
pub fn issue_consent_approval_token(
    app_id: &str,
    perm_kind: u32,
    arg0: u64,
    path_arg: &str,
) -> Option<u64> {
    SYSCALL_STATE
        .lock()
        .consent_queue
        .issue_approval_token(app_id, perm_kind, arg0, path_arg)
}

/// Explicitly approves a queued consent request from the trusted desktop/shell consent handler,
/// sealing it in Class-S encrypted `grants.db` and activating it in `active_sandbox` when matching.
pub fn approve_consent_request<P: PlatformDevices>(req_id: u32) -> Option<PendingConsentRequest> {
    let mut st = SYSCALL_STATE.lock();
    let approved = st.consent_queue.approve_pending_consent(req_id)?;
    let app_id = approved.app_id_str();
    let path_arg = approved.path_arg_str();
    if let Some(grant_line) = format_grant_line(app_id, approved.perm_kind, approved.arg0, path_arg)
    {
        let dev_ptr = st.devices_ptr;
        if dev_ptr != 0 && fs_is_mounted() {
            let mut db = read_grants_db_io::<P>(dev_ptr);
            if !db.lines().any(|l| l == grant_line) {
                if !db.is_empty() && !db.ends_with('\n') {
                    db.push('\n');
                }
                db.push_str(&grant_line);
                db.push('\n');
                let _ = write_grants_db_io::<P>(dev_ptr, &db);
                let devs = unsafe { &mut *(dev_ptr as *mut P) };
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[perm]     Explicit user consent APPROVED req_id={} -> sealed in Class-S {}: {}",
                    req_id, GRANTS_DB_PATH, grant_line
                );
            }
        }
    }
    {
        let len = st.active_app_id_len.min(24);
        if core::str::from_utf8(&st.active_app_id[..len]).ok() == Some(approved.app_id_str()) {
            activate_sandbox_grant(
                &mut st.active_sandbox,
                approved.perm_kind,
                approved.arg0,
                approved.path_arg_str(),
            );
        }
    }
    let app_str = String::from(approved.app_id_str());
    let path_str = String::from(approved.path_arg_str());
    for pcb in st.processes.values_mut() {
        if pcb.app_id == app_str {
            activate_sandbox_grant(&mut pcb.sandbox, approved.perm_kind, approved.arg0, &path_str);
        }
    }
    Some(approved)
}

/// Explicitly denies a queued consent request from the trusted desktop/shell consent handler.
pub fn deny_consent_request(req_id: u32) -> bool {
    SYSCALL_STATE
        .lock()
        .consent_queue
        .deny_pending_consent(req_id)
}

pub(crate) fn activate_sandbox_grant(
    ctx: &mut SandboxContext,
    kind: u32,
    arg0: u64,
    path_arg: &str,
) {
    match kind {
        PERM_KIND_DEVICE => {
            if arg0 < 64 {
                ctx.allowed_devices_mask |= 1u64 << arg0;
            }
        }
        PERM_KIND_NET | PERM_KIND_LISTEN => {
            ctx.allow_net = true;
        }
        PERM_KIND_PATH => {
            ctx.add_path_prefix(path_arg);
        }
        _ => {}
    }
}

pub(crate) fn revoke_sandbox_grant(
    ctx: &mut SandboxContext,
    kind: u32,
    arg0: u64,
    path_arg: &str,
) {
    match kind {
        PERM_KIND_DEVICE => {
            if arg0 < 64 {
                ctx.allowed_devices_mask &= !(1u64 << arg0);
            }
        }
        PERM_KIND_NET => {
            ctx.allow_net = false;
        }
        PERM_KIND_PATH => {
            ctx.remove_path_prefix(path_arg);
        }
        _ => {}
    }
}

pub(crate) fn format_grant_line(
    app_id: &str,
    kind: u32,
    arg0: u64,
    path_arg: &str,
) -> Option<String> {
    if app_id.is_empty()
        || app_id.len() > 24
        || app_id.contains(':')
        || app_id.bytes().any(|b| b < 0x20 || b == b'\r' || b == b'\n')
    {
        return None;
    }
    match kind {
        PERM_KIND_DEVICE => Some(format!("{}:dev:{}", app_id, arg0)),
        PERM_KIND_NET => Some(format!("{}:net", app_id)),
        PERM_KIND_PATH => {
            let p = path_arg.trim().trim_start_matches('/');
            if p.is_empty()
                || p.len() > MAX_SANDBOX_PATH_LEN
                || p.contains("..")
                || p.contains('\n')
                || p.contains('\r')
            {
                None
            } else {
                Some(format!("{}:path:{}", app_id, p))
            }
        }
        PERM_KIND_SYSCONFIG => Some(format!("{}:sysconfig", app_id)),
        PERM_KIND_CAMERA => Some(format!("{}:camera", app_id)),
        PERM_KIND_AUDIO => Some(format!("{}:audio", app_id)),
        PERM_KIND_LISTEN => {
            if arg0 == 0 {
                Some(format!("{}:listen", app_id))
            } else {
                Some(format!("{}:listen:{}", app_id, arg0))
            }
        }
        _ => None,
    }
}

pub(crate) fn read_grants_db_io<P: PlatformDevices>(dev_ptr: usize) -> String {
    let mut buf = alloc::vec![0u8; 8192];
    with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return String::new();
        };
        match fs.read_file(blk, GRANTS_DB_PATH, &mut buf) {
            Ok(n) => core::str::from_utf8(&buf[..n])
                .map(String::from)
                .unwrap_or_default(),
            Err(_) => String::new(),
        }
    })
}

pub(crate) fn write_grants_db_io<P: PlatformDevices>(dev_ptr: usize, content: &str) -> bool {
    let payload = if content.is_empty() {
        "# grants\n"
    } else {
        content
    };
    with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return false;
        };
        fs.write_file(blk, GRANTS_DB_PATH, payload.as_bytes(), 0)
            .is_ok()
    })
}

pub(crate) fn apply_persisted_grants_for_app_io<P: PlatformDevices>(
    dev_ptr: usize,
    app_id: &str,
    ctx: &mut SandboxContext,
) {
    let db = read_grants_db_io::<P>(dev_ptr);
    let prefix = format!("{}:", app_id);
    for line in db.lines() {
        let Some(rest) = line.strip_prefix(prefix.as_str()) else {
            continue;
        };
        if let Some(dev_str) = rest.strip_prefix("dev:") {
            if let Ok(dev_num) = dev_str.trim().parse::<u32>()
                && dev_num < 64
            {
                ctx.allowed_devices_mask |= 1u64 << dev_num;
            }
        } else if rest == "net" {
            ctx.allow_net = true;
        } else if let Some(path_pref) = rest.strip_prefix("path:") {
            ctx.add_path_prefix(path_pref);
        }
    }
}
