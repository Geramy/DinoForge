//! Hardware security (TPM2/PSP/SEP), encrypted consent grant store, permission syscalls, and input polling.

use crate::sandbox::{ConsentDecision, PendingConsentRequest, SandboxContext};
use crate::state::{
    ActiveSyscallState, GRANTS_DB_PATH, SECURITY_ENGINE, SYSCALL_STATE, valid_user_range,
};
use alloc::format;
use alloc::string::String;
use core::fmt::Write;
use drv_virtio_input::DecodedInputEvent;
use kernel_dino_fs::DinoFs;
use kernel_hal::{PlatformConsole, PlatformDevices};
use runtime_abi::syscall::{
    DeviceId, Errno, InputEventAbi, PERM_KIND_DEVICE, PERM_KIND_NET, PERM_KIND_PATH,
    SecAttestReport, SecStatusInfo,
};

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
        if dev_ptr != 0
            && let Some(ref mut fs) = st.dinofs
        {
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            let mut db = read_grants_db(fs, devs);
            if !db.lines().any(|l| l == grant_line) {
                if !db.is_empty() && !db.ends_with('\n') {
                    db.push('\n');
                }
                db.push_str(&grant_line);
                db.push('\n');
                let _ = write_grants_db(fs, devs, &db);
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[perm]     Explicit user consent APPROVED req_id={} -> sealed in Class-S {}: {}",
                    req_id, GRANTS_DB_PATH, grant_line
                );
            }
        }
    }
    let active_matches = {
        let len = st.active_app_id_len.min(24);
        core::str::from_utf8(&st.active_app_id[..len]).ok() == Some(approved.app_id_str())
    };
    if active_matches {
        activate_sandbox_grant(
            &mut st.active_sandbox,
            approved.perm_kind,
            approved.arg0,
            approved.path_arg_str(),
        );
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
        PERM_KIND_NET => {
            ctx.allow_net = true;
        }
        PERM_KIND_PATH => {
            ctx.add_path_prefix(path_arg);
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
    if app_id.is_empty() || app_id.len() > 24 || app_id.contains(':') || app_id.contains('\n') {
        return None;
    }
    match kind {
        PERM_KIND_DEVICE => Some(format!("{}:dev:{}", app_id, arg0)),
        PERM_KIND_NET => Some(format!("{}:net", app_id)),
        PERM_KIND_PATH => {
            let p = path_arg.trim().trim_start_matches('/');
            if p.is_empty() || p.len() > 32 || p.contains("..") || p.contains('\n') {
                None
            } else {
                Some(format!("{}:path:{}", app_id, p))
            }
        }
        _ => None,
    }
}

pub(crate) fn read_grants_db<P: PlatformDevices>(fs: &DinoFs, devs: &mut P) -> String {
    let mut buf = [0u8; 4096];
    let Some(blk) = devs.boot_block_mut() else {
        return String::new();
    };
    match fs.read_file(blk, GRANTS_DB_PATH, &mut buf) {
        Ok(n) => core::str::from_utf8(&buf[..n])
            .map(String::from)
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

pub(crate) fn write_grants_db<P: PlatformDevices>(
    fs: &mut DinoFs,
    devs: &mut P,
    content: &str,
) -> bool {
    let Some(blk) = devs.boot_block_mut() else {
        return false;
    };
    let payload = if content.is_empty() {
        "# grants\n"
    } else {
        content
    };
    fs.write_file(blk, GRANTS_DB_PATH, payload.as_bytes(), 0)
        .is_ok()
}

pub(crate) fn apply_persisted_grants_for_app<P: PlatformDevices>(
    fs: &DinoFs,
    devs: &mut P,
    app_id: &str,
    ctx: &mut SandboxContext,
) {
    let db = read_grants_db(fs, devs);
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

/// Evaluates first-use consent for a zero-manifest app when ELF64 static analysis confirmed
/// the binary uses that capability class. Routes strictly through `PendingConsentQueue` —
/// approves only if a pre-existing encrypted Class-S grant exists in `grants.db`, otherwise
/// queues an explicit prompt and never silently bypasses!
pub(crate) fn try_auto_consent_device<P: PlatformDevices>(
    st: &mut ActiveSyscallState,
    dev: DeviceId,
) -> bool {
    if st.active_has_manifest
        || st.active_revoked
        || st.active_app_id_len == 0
        || dev.0 >= 64
        || !st.active_audit.is_some_and(|a| a.needs_gpu_dma)
    {
        return false;
    }
    let app_buf = st.active_app_id;
    let app_len = st.active_app_id_len;
    let Ok(app_id) = core::str::from_utf8(&app_buf[..app_len]) else {
        return false;
    };
    let Some(grant_line) = format_grant_line(app_id, PERM_KIND_DEVICE, dev.0 as u64, "") else {
        return false;
    };
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return false;
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let already_granted = match st.dinofs {
        Some(ref fs) => read_grants_db(fs, devs).lines().any(|l| l == grant_line),
        None => return false,
    };
    let decision = st.consent_queue.evaluate_request(
        st.active_sandbox.consent_policy,
        already_granted,
        None,
        st.active_sandbox.uid,
        app_id,
        PERM_KIND_DEVICE,
        dev.0 as u64,
        "",
    );
    let mut con = PlatformConsole(devs);
    match decision {
        ConsentDecision::Approved => {
            st.active_sandbox.allowed_devices_mask |= 1u64 << dev.0;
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

/// Kernel syscall interception helper for network syscalls (`connect`, `socket`, `dns`,
/// `tcp_exchange`, `ping`). Checks the system permissions store (`data/services/userd/grants.db`)
/// for persisted Allow or Deny records; if undecided and static ELF64 analysis detected network
/// capability, bubbles a `PendingConsentQueue` prompt up to the user UI and returns `Err(Errno::Again)`.
pub(crate) fn try_auto_consent_net<P: PlatformDevices>(st: &mut ActiveSyscallState) -> Result<(), Errno> {
    if st.active_has_manifest
        || st.active_revoked
        || st.active_app_id_len == 0
        || !st.active_audit.is_some_and(|a| a.needs_net)
    {
        return Err(Errno::Perm);
    }
    let app_buf = st.active_app_id;
    let app_len = st.active_app_id_len;
    let Ok(app_id) = core::str::from_utf8(&app_buf[..app_len]) else {
        return Err(Errno::Perm);
    };
    let Some(grant_line) = format_grant_line(app_id, PERM_KIND_NET, 0, "") else {
        return Err(Errno::Perm);
    };
    let deny_line = format!("!deny:{}", grant_line);
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Err(Errno::Perm);
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let db = match st.dinofs {
        Some(ref fs) => read_grants_db(fs, devs),
        None => return Err(Errno::Perm),
    };
    // Respect explicit persisted user DENY stored in the system permissions database!
    if db.lines().any(|l| l == deny_line) {
        let mut con = PlatformConsole(devs);
        let _ = writeln!(
            con,
            "[perm]     Kernel intercepted net syscall -> persisted DENY in system store: {}",
            grant_line
        );
        return Err(Errno::Perm);
    }
    let already_granted = db.lines().any(|l| l == grant_line);
    let decision = st.consent_queue.evaluate_request(
        st.active_sandbox.consent_policy,
        already_granted,
        None,
        st.active_sandbox.uid,
        app_id,
        PERM_KIND_NET,
        0,
        "",
    );
    let mut con = PlatformConsole(devs);
    match decision {
        ConsentDecision::Approved => {
            st.active_sandbox.allow_net = true;
            let _ = writeln!(
                con,
                "[perm]     Static ELF64 + system store -> approved grant VERIFIED: {}",
                grant_line
            );
            Ok(())
        }
        ConsentDecision::Pending(req_id) => {
            let _ = writeln!(
                con,
                "[perm]     Kernel intercepted net syscall -> bubbled consent PROMPT req_id={} to user UI: {}",
                req_id, grant_line
            );
            Err(Errno::Again)
        }
        ConsentDecision::Denied => {
            let _ = writeln!(
                con,
                "[perm]     Kernel intercepted net syscall -> DENIED: {}",
                grant_line
            );
            Err(Errno::Perm)
        }
    }
}

// --- Input, Hardware Security & Permission Syscall Handlers ---

pub(crate) fn handle_input_poll(a0: u64) -> isize {
    if !valid_user_range(a0, core::mem::size_of::<InputEventAbi>() as u64, 32) {
        return Errno::Inval as isize;
    }
    let mut st = SYSCALL_STATE.lock();
    let w = st.gfx_info.width.max(320);
    let h = st.gfx_info.height.max(200);
    for slot in &mut st.virtio_inputs {
        if let Some(inp) = slot.as_mut()
            && let Some(decoded) = inp.poll_decoded(w, h)
        {
            let abi = match decoded {
                DecodedInputEvent::KeyChar(c) => InputEventAbi {
                    kind: 1,
                    a: c as u32,
                    b: 0,
                    _pad: 0,
                },
                DecodedInputEvent::KeyEnter => InputEventAbi {
                    kind: 2,
                    a: 0,
                    b: 0,
                    _pad: 0,
                },
                DecodedInputEvent::KeyBackspace => InputEventAbi {
                    kind: 3,
                    a: 0,
                    b: 0,
                    _pad: 0,
                },
                DecodedInputEvent::MouseMoveAbs { x, y } => InputEventAbi {
                    kind: 4,
                    a: x,
                    b: y,
                    _pad: 0,
                },
                DecodedInputEvent::MouseButton { left, pressed } => InputEventAbi {
                    kind: 5,
                    a: left as u32,
                    b: pressed as u32,
                    _pad: 0,
                },
            };
            unsafe { core::ptr::write_unaligned(a0 as *mut InputEventAbi, abi) };
            return 1;
        }
    }
    if let Ok((Some(touch_ev), _)) = st.touch_engine.poll() {
        unsafe { core::ptr::write_unaligned(a0 as *mut InputEventAbi, touch_ev) };
        return 1;
    }
    0
}

pub(crate) fn handle_sec_status(a0: u64) -> isize {
    if !valid_user_range(a0, core::mem::size_of::<SecStatusInfo>() as u64, 128) {
        return Errno::Inval as isize;
    }
    let guard = SECURITY_ENGINE.lock();
    let Some(ref sec) = *guard else {
        return Errno::NoEnt as isize;
    };
    let caps = sec.capabilities();
    let mut cname = [0u8; 24];
    let nb = caps.chip_name.as_bytes();
    let n = nb.len().min(24);
    cname[..n].copy_from_slice(&nb[..n]);
    let mut flags = 0u32;
    if caps.measured_boot {
        flags |= 1 << 0;
    }
    if caps.hw_tpm2 {
        flags |= 1 << 1;
    }
    if caps.amd_sev_snp {
        flags |= 1 << 2;
    }
    if caps.apple_sep_pac {
        flags |= 1 << 3;
    }
    let out = SecStatusInfo {
        chip_name: cname,
        unlocked_mask: sec.unlocked_mask(),
        flags,
        pcr_root: sec.pcr_root(),
    };
    unsafe { core::ptr::write_unaligned(a0 as *mut SecStatusInfo, out) };
    0
}

pub(crate) fn handle_sec_unlock_user(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a1, a2, 128) {
        return Errno::Inval as isize;
    }
    if !SYSCALL_STATE.lock().active_sandbox.check_vault_op_allowed() {
        return Errno::Perm as isize;
    }
    let uid = a0 as u16;
    let pass = unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
    let mut guard = SECURITY_ENGINE.lock();
    let Some(ref mut sec) = *guard else {
        return Errno::NoEnt as isize;
    };
    match sec.unlock_user(uid, pass) {
        Ok(()) => 0,
        Err(_) => Errno::Perm as isize,
    }
}

pub(crate) fn handle_sec_lock_vault(a0: u64) -> isize {
    if !SYSCALL_STATE.lock().active_sandbox.check_vault_op_allowed() {
        return Errno::Perm as isize;
    }
    let uid = a0 as u16;
    let mut guard = SECURITY_ENGINE.lock();
    let Some(ref mut sec) = *guard else {
        return Errno::NoEnt as isize;
    };
    if sec.lock_user_vault(uid) {
        0
    } else {
        Errno::NoEnt as isize
    }
}

pub(crate) fn handle_sec_attest(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, 16, 16)
        || !valid_user_range(a1, core::mem::size_of::<SecAttestReport>() as u64, 128)
    {
        return Errno::Inval as isize;
    }
    let mut nonce = [0u8; 16];
    unsafe {
        core::ptr::copy_nonoverlapping(a0 as *const u8, nonce.as_mut_ptr(), 16);
    }
    let mut guard = SECURITY_ENGINE.lock();
    let Some(ref mut sec) = *guard else {
        return Errno::NoEnt as isize;
    };
    let q = sec.attest(&nonce);
    let mut flags = 0u32;
    if q.measured_boot {
        flags |= 1 << 0;
    }
    if q.sev_snp_active {
        flags |= 1 << 2;
    }
    let rep = SecAttestReport {
        pcr_root: q.pcr_root,
        signature: q.signature,
        flags,
        _pad: 0,
    };
    unsafe { core::ptr::write_unaligned(a1 as *mut SecAttestReport, rep) };
    0
}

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
        if !valid_user_range(a3, a4, 48) || a4 == 0 {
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
    let arg0_eval = if kind == PERM_KIND_DEVICE { a3 } else { 0 };
    let approval_token = if a5 != 0 { Some(a5) } else { None };

    let mut st = SYSCALL_STATE.lock();
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let mut db = match st.dinofs {
        Some(ref fs) => read_grants_db(fs, devs),
        None => return Errno::NoEnt as isize,
    };
    let already_granted = db.lines().any(|l| l == grant_line);
    let policy = st.active_sandbox.consent_policy;
    let uid = st.active_sandbox.uid;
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
            if !already_granted {
                if !db.is_empty() && !db.ends_with('\n') {
                    db.push('\n');
                }
                db.push_str(&grant_line);
                db.push('\n');
                let sealed = match st.dinofs {
                    Some(ref mut fs) => write_grants_db(fs, devs, &db),
                    None => false,
                };
                if !sealed {
                    return Errno::NoMem as isize;
                }
                let mut con = PlatformConsole(devs);
                let _ = writeln!(
                    con,
                    "[perm]     Explicit consent APPROVED (verified token) -> sealed in Class-S {}: {}",
                    GRANTS_DB_PATH, grant_line
                );
            }
            activate_sandbox_grant(&mut st.active_sandbox, kind, arg0_eval, path_arg);
            1
        }
        ConsentDecision::Pending(req_id) => {
            let mut con = PlatformConsole(devs);
            let _ = writeln!(
                con,
                "[perm]     Consent PROMPT queued req_id={} app={} grant={} (awaiting explicit user approval)",
                req_id, app_id, grant_line
            );
            Errno::Again as isize
        }
        ConsentDecision::Denied => {
            let mut con = PlatformConsole(devs);
            let _ = writeln!(
                con,
                "[perm]     Consent DENIED app={} grant={} (policy={:?})",
                app_id, grant_line, policy
            );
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
        if !valid_user_range(a3, a4, 48) || a4 == 0 {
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
    let st = SYSCALL_STATE.lock();
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return 0;
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(ref fs) = st.dinofs else {
        return 0;
    };
    let db = read_grants_db(fs, devs);
    if db.lines().any(|l| l == grant_line) {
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
    let mut st = SYSCALL_STATE.lock();
    if !st
        .active_sandbox
        .check_revoke_allowed(st.active_sandbox.uid)
    {
        return Errno::Perm as isize;
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(ref mut fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    let db = read_grants_db(fs, devs);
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
    if !write_grants_db(fs, devs, &filtered) {
        return Errno::NoMem as isize;
    }
    // Immediately revoke runtime capabilities from the active sandbox if sandboxed
    if !st.active_sandbox.unrestricted {
        st.active_sandbox.allowed_devices_mask = 0;
        st.active_sandbox.allow_net = false;
        st.active_revoked = true;
    }
    let mut con = PlatformConsole(devs);
    let _ = writeln!(
        con,
        "[perm]     Uninstall revocation: stripped {} encrypted grant(s) for app={} from {}",
        removed, app_id, GRANTS_DB_PATH
    );
    0
}

/// Polls the oldest pending interactive consent request for the trusted upper-layer shell UI
/// (`service_id == 2` / `sessiond` or unrestricted root). Untrusted apps receive `Errno::Perm`.
pub(crate) fn handle_perm_poll_pending(a0: u64) -> isize {
    if !valid_user_range(a0, core::mem::size_of::<runtime_abi::syscall::PendingConsentAbi>() as u64, 128) {
        return Errno::Inval as isize;
    }
    let st = SYSCALL_STATE.lock();
    if !st.active_sandbox.unrestricted && st.active_sandbox.service_id != 2 {
        return Errno::Perm as isize;
    }
    let Some(req) = st.consent_queue.peek_pending() else {
        return 0;
    };
    let abi = runtime_abi::syscall::PendingConsentAbi {
        req_id: req.req_id,
        uid: req.uid as u32,
        perm_kind: req.perm_kind,
        app_id_len: req.app_id_len as u32,
        path_len: req.path_arg_len as u32,
        _pad: 0,
        arg0: req.arg0,
        app_id: req.app_id,
        path_arg: req.path_arg,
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
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.unrestricted && st.active_sandbox.service_id != 2 {
        return Errno::Perm as isize;
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    if !approve {
        let Some(req) = st.consent_queue.peek_pending().filter(|r| r.req_id == req_id) else {
            return Errno::NoEnt as isize;
        };
        if !st.consent_queue.deny_pending_consent(req_id) {
            return Errno::NoEnt as isize;
        }
        let app_id = req.app_id_str();
        let path_arg = req.path_arg_str();
        if let Some(grant_line) = format_grant_line(app_id, req.perm_kind, req.arg0, path_arg) {
            let deny_line = format!("!deny:{}", grant_line);
            if let Some(ref mut fs) = st.dinofs {
                let db = read_grants_db(fs, devs);
                let mut updated = String::new();
                for line in db.lines() {
                    if line != grant_line && line != deny_line && !line.is_empty() {
                        updated.push_str(line);
                        updated.push('\n');
                    }
                }
                updated.push_str(&deny_line);
                updated.push('\n');
                let _ = write_grants_db(fs, devs, &updated);
            }
            let mut con = PlatformConsole(devs);
            let _ = writeln!(
                con,
                "[perm]     User DENIED consent prompt req_id={} -> persisted in system store {}: {}",
                req_id, GRANTS_DB_PATH, deny_line
            );
        }
        return 0;
    }
    let Some(req) = st.consent_queue.approve_pending_consent(req_id) else {
        return Errno::NoEnt as isize;
    };
    let app_id = req.app_id_str();
    let path_arg = req.path_arg_str();
    let Some(grant_line) = format_grant_line(app_id, req.perm_kind, req.arg0, path_arg) else {
        return Errno::Inval as isize;
    };
    let deny_line = format!("!deny:{}", grant_line);
    let db = match st.dinofs {
        Some(ref fs) => read_grants_db(fs, devs),
        None => return Errno::NoEnt as isize,
    };
    let mut updated = String::new();
    for line in db.lines() {
        if line != deny_line && line != grant_line && !line.is_empty() {
            updated.push_str(line);
            updated.push('\n');
        }
    }
    updated.push_str(&grant_line);
    updated.push('\n');
    let sealed = match st.dinofs {
        Some(ref mut fs) => write_grants_db(fs, devs, &updated),
        None => false,
    };
    if !sealed {
        return Errno::NoMem as isize;
    }
    activate_sandbox_grant(&mut st.active_sandbox, req.perm_kind, req.arg0, path_arg);
    let mut con = PlatformConsole(devs);
    let _ = writeln!(
        con,
        "[perm]     User APPROVED consent prompt req_id={} -> sealed in system store {}: {}",
        req_id, GRANTS_DB_PATH, grant_line
    );
    1
}
