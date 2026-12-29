//! Syscall interception helpers routing capability checks through `PendingConsentQueue`.

use super::{format_grant_line, read_grants_db_io};
use crate::sandbox::{ConsentDecision, ConsentPolicy, MAX_SANDBOX_PATH_LEN};
use crate::state::ActiveSyscallState;
use crate::syscall::fs::fs_is_mounted;
use alloc::format;
use alloc::string::String;
use core::fmt::Write;
use kernel_hal::{PlatformConsole, PlatformDevices};
use runtime_abi::syscall::{DeviceId, Errno, PERM_KIND_DEVICE, PERM_KIND_NET, PERM_KIND_PATH};

/// Evaluates first-use consent for a zero-manifest app when ELF64 static analysis confirmed
/// the binary uses that capability class. Routes strictly through `PendingConsentQueue` —
/// approves only if a pre-existing encrypted Class-S grant exists in `grants.db`, otherwise
/// queues an explicit prompt and never silently bypasses!
pub(crate) fn try_auto_consent_device<P: PlatformDevices>(
    st: &mut ActiveSyscallState,
    dev: DeviceId,
) -> bool {
    let caller_pid = st.active_pid;
    if st.has_manifest_for(caller_pid)
        || st.is_revoked_for(caller_pid)
        || dev.0 >= 64
        || !st.audit_for(caller_pid).is_some_and(|a| a.needs_gpu_dma)
    {
        return false;
    }
    let app_id = String::from(st.app_id_for(caller_pid));
    if app_id.is_empty() {
        return false;
    }
    let Some(grant_line) = format_grant_line(&app_id, PERM_KIND_DEVICE, dev.0 as u64, "") else {
        return false;
    };
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 || !fs_is_mounted() {
        return false;
    }
    let already_granted = read_grants_db_io::<P>(dev_ptr)
        .lines()
        .any(|l| l == grant_line);
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let (policy, uid) = {
        let sb = st.sandbox_for(caller_pid);
        (sb.consent_policy, sb.uid)
    };
    let decision = st.consent_queue.evaluate_request(
        policy,
        already_granted,
        None,
        uid,
        &app_id,
        PERM_KIND_DEVICE,
        dev.0 as u64,
        "",
    );
    let mut con = PlatformConsole(devs);
    match decision {
        ConsentDecision::Approved => {
            st.sandbox_mut_for(caller_pid).allowed_devices_mask |= 1u64 << dev.0;
            let _ = writeln!(
                con,
                "[perm]     Auto-detected (static ELF64) -> existing Class-S grant VERIFIED: {}",
                grant_line
            );
            true
        }
        ConsentDecision::Pending(req_id) => {
            let _ = writeln!(
                con,
                "[perm]     Auto-detected (static ELF64) -> consent PROMPT queued req_id={} (awaiting explicit approval): {}",
                req_id, grant_line
            );
            false
        }
        ConsentDecision::Denied => {
            let _ = writeln!(
                con,
                "[perm]     Auto-detected (static ELF64) -> consent DENIED: {}",
                grant_line
            );
            false
        }
    }
}

/// Kernel syscall interception helper for network syscalls (`connect`, `socket`, `bind`,
/// `listen`, `accept`, `dns`, `tcp_exchange`, `ping`). Checks the system permissions store
/// (`data/services/userd/grants.db`) for persisted Allow or Deny records; if undecided,
/// bubbles a `PendingConsentQueue` prompt up to the user UI and returns `Err(Errno::Again)`.
/// Never silently auto-approves!
pub(crate) fn try_auto_consent_net<P: PlatformDevices>(
    st: &mut ActiveSyscallState,
    caller_pid: u32,
) -> Result<(), Errno> {
    if st.has_manifest_for(caller_pid) || st.is_revoked_for(caller_pid) {
        return Err(Errno::Perm);
    }
    if let Some(audit) = st.audit_for(caller_pid)
        && !audit.needs_net
    {
        return Err(Errno::Perm);
    }
    let app_id = String::from(st.app_id_for(caller_pid));
    if app_id.is_empty() {
        return Err(Errno::Perm);
    }
    let Some(grant_line) = format_grant_line(&app_id, PERM_KIND_NET, 0, "") else {
        return Err(Errno::Perm);
    };
    let deny_line = format!("!deny:{}", grant_line);
    let dev_ptr = st.devices_ptr;
    let db = if dev_ptr != 0 {
        read_grants_db_io::<P>(dev_ptr)
    } else {
        String::new()
    };
    // Respect explicit persisted user DENY stored in the system permissions database!
    if db.lines().any(|l| l == deny_line) {
        if dev_ptr != 0 {
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            let mut con = PlatformConsole(devs);
            let _ = writeln!(
                con,
                "[perm]     Kernel intercepted net syscall -> persisted DENY in system store: {}",
                grant_line
            );
        }
        return Err(Errno::Perm);
    }
    let already_granted = db.lines().any(|l| l == grant_line);
    let (policy, uid) = {
        let sb = st.sandbox_for(caller_pid);
        (sb.consent_policy, sb.uid)
    };
    let decision = st.consent_queue.evaluate_request(
        policy,
        already_granted,
        None,
        uid,
        &app_id,
        PERM_KIND_NET,
        0,
        "",
    );
    match decision {
        ConsentDecision::Approved => {
            st.sandbox_mut_for(caller_pid).allow_net = true;
            if dev_ptr != 0 {
                let devs = unsafe { &mut *(dev_ptr as *mut P) };
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[perm]     Static ELF64 + system store -> approved grant VERIFIED: {}",
                    grant_line
                );
            }
            Ok(())
        }
        ConsentDecision::Pending(req_id) => {
            if dev_ptr != 0 {
                let devs = unsafe { &mut *(dev_ptr as *mut P) };
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[perm]     Kernel intercepted net syscall -> bubbled consent PROMPT req_id={} to user UI: {}",
                    req_id, grant_line
                );
            }
            Err(Errno::Again)
        }
        ConsentDecision::Denied => {
            if dev_ptr != 0 {
                let devs = unsafe { &mut *(dev_ptr as *mut P) };
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[perm]     Kernel intercepted net syscall -> DENIED: {}",
                    grant_line
                );
            }
            Err(Errno::Perm)
        }
    }
}

/// Kernel syscall interception helper for `FsOpen` calls targeting paths outside the
/// process's `SandboxContext`. Evaluates persisted grants or queues an explicit
/// `PendingConsentQueue` prompt (`Err(Errno::Again)`), never auto-approving.
pub(crate) fn try_auto_consent_path<P: PlatformDevices>(
    st: &mut ActiveSyscallState,
    caller_pid: u32,
    path: &str,
    write: bool,
) -> Result<(), Errno> {
    let (policy, uid) = {
        let sb = st.sandbox_for(caller_pid);
        (sb.consent_policy, sb.uid)
    };
    if st.has_manifest_for(caller_pid)
        || st.is_revoked_for(caller_pid)
        || policy != ConsentPolicy::InteractivePromptRequired
    {
        return Err(Errno::Perm);
    }
    let norm = path.trim_start_matches('/');
    if norm.is_empty() || norm.contains("..") || norm.len() > MAX_SANDBOX_PATH_LEN {
        return Err(Errno::Perm);
    }
    if norm == "data/services" || norm.starts_with("data/services/") {
        return Err(Errno::Perm);
    }
    if write
        && (norm.starts_with("bin/")
            || norm.starts_with("services/")
            || norm.ends_with("/manifest.toml")
            || norm == "manifest.toml")
    {
        return Err(Errno::Perm);
    }
    let app_id = String::from(st.app_id_for(caller_pid));
    if app_id.is_empty() {
        return Err(Errno::Perm);
    }
    let Some(grant_line) = format_grant_line(&app_id, PERM_KIND_PATH, 0, norm) else {
        return Err(Errno::Perm);
    };
    let deny_line = format!("!deny:{}", grant_line);
    let dev_ptr = st.devices_ptr;
    let db = if dev_ptr != 0 {
        read_grants_db_io::<P>(dev_ptr)
    } else {
        String::new()
    };
    if db.lines().any(|l| l == deny_line) {
        return Err(Errno::Perm);
    }
    let already_granted = db.lines().any(|l| l == grant_line);
    let decision = st.consent_queue.evaluate_request(
        policy,
        already_granted,
        None,
        uid,
        &app_id,
        PERM_KIND_PATH,
        0,
        norm,
    );
    match decision {
        ConsentDecision::Approved => {
            st.sandbox_mut_for(caller_pid).add_path_prefix(norm);
            Ok(())
        }
        ConsentDecision::Pending(_) => Err(Errno::Again),
        ConsentDecision::Denied => Err(Errno::Perm),
    }
}

/// Kernel syscall interception helper for socket bind/listen/accept/connect operations.
pub(crate) fn try_auto_consent_socket<P: PlatformDevices>(
    st: &mut ActiveSyscallState,
    caller_pid: u32,
) -> Result<(), Errno> {
    if st.sandbox_for(caller_pid).allows_net() {
        return Ok(());
    }
    try_auto_consent_net::<P>(st, caller_pid)
}
