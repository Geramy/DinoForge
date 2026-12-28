//! Kernel-enforced per-process `SandboxContext` & explicit user-consent queue (zero-alloc `#![no_std]`).
//!
//! Enforces capability-like filesystem prefix isolation (including strict per-service
//! `data/services/<svc>/` ownership), 1:1 hardware `DeviceId` bitmask access control,
//! networking permission, VMO memory ceilings, privileged syscall guards (list, snapshot,
//! vault lock/unlock, grant revocation), and non-auto-approving consent prompts for
//! `/apps/*` and `/services/*`.

use runtime_abi::syscall::DeviceId;

/// Default VMO allocation ceiling (16 MiB) for sandboxed manifests that omit `max_vmo_mib`.
pub const DEFAULT_SANDBOX_VMO_BYTES: u64 = 16 * 1024 * 1024;

/// Default VMO allocation ceiling (32 MiB) for isolated system services.
pub const DEFAULT_SERVICE_VMO_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum concurrent queued interactive consent requests awaiting desktop/shell approval.
pub const MAX_PENDING_CONSENTS: usize = 16;

/// Maximum pre-issued single-use user-approval tokens.
pub const MAX_APPROVAL_TOKENS: usize = 16;

/// Explicit consent policy governing `SyscallNr::PermRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentPolicy {
    /// Requests without a pre-existing encrypted grant or valid user-approval token are
    /// queued in [`PendingConsentQueue`] and MUST be explicitly approved via
    /// [`PendingConsentQueue::approve_pending_consent`]. Never silently auto-approves.
    InteractivePromptRequired,
    /// Succeeds ONLY if a pre-existing encrypted grant or valid user-approval token exists;
    /// otherwise denied without queuing an interactive prompt.
    PreApprovedGrant,
    /// Unconditionally denies permission expansion requests.
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentDecision {
    Approved,
    /// Request queued for explicit desktop/shell user approval under the given `req_id`.
    Pending(u32),
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingConsentStatus {
    Pending,
    Approved,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingConsentRequest {
    pub req_id: u32,
    pub uid: u16,
    pub app_id: [u8; 24],
    pub app_id_len: u8,
    pub perm_kind: u32,
    pub arg0: u64,
    pub path_arg: [u8; 32],
    pub path_arg_len: u8,
    pub status: PendingConsentStatus,
}

impl PendingConsentRequest {
    pub fn app_id_str(&self) -> &str {
        let len = (self.app_id_len as usize).min(24);
        core::str::from_utf8(&self.app_id[..len]).unwrap_or("")
    }

    pub fn path_arg_str(&self) -> &str {
        let len = (self.path_arg_len as usize).min(32);
        core::str::from_utf8(&self.path_arg[..len]).unwrap_or("")
    }

    fn matches(&self, app_id: &str, perm_kind: u32, arg0: u64, path_arg: &str) -> bool {
        self.app_id_str() == app_id
            && self.perm_kind == perm_kind
            && self.arg0 == arg0
            && self.path_arg_str() == path_arg
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ApprovalTokenEntry {
    token: u64,
    app_id: [u8; 24],
    app_id_len: u8,
    perm_kind: u32,
    arg0: u64,
    path_arg: [u8; 32],
    path_arg_len: u8,
}

impl ApprovalTokenEntry {
    fn matches(&self, token: u64, app_id: &str, perm_kind: u32, arg0: u64, path_arg: &str) -> bool {
        let a = core::str::from_utf8(&self.app_id[..(self.app_id_len as usize).min(24)]).unwrap_or("");
        let p =
            core::str::from_utf8(&self.path_arg[..(self.path_arg_len as usize).min(32)]).unwrap_or("");
        self.token == token
            && a == app_id
            && self.perm_kind == perm_kind
            && self.arg0 == arg0
            && p == path_arg
    }
}

/// Zero-alloc kernel queue tracking interactive user consent prompts and one-time
/// desktop/shell approval tokens so `PermRequest` never silently auto-approves.
pub struct PendingConsentQueue {
    requests: [Option<PendingConsentRequest>; MAX_PENDING_CONSENTS],
    tokens: [Option<ApprovalTokenEntry>; MAX_APPROVAL_TOKENS],
    next_req_id: u32,
    next_token: u64,
}

impl PendingConsentQueue {
    pub const fn new() -> Self {
        Self {
            requests: [None; MAX_PENDING_CONSENTS],
            tokens: [None; MAX_APPROVAL_TOKENS],
            next_req_id: 1,
            next_token: 0xC0A5_E470_0000_0001,
        }
    }

    /// Evaluates a `PermRequest` against `policy`, pre-existing encrypted grant presence, and
    /// an optional single-use user-approval token.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_request(
        &mut self,
        policy: ConsentPolicy,
        has_existing_grant: bool,
        approval_token: Option<u64>,
        uid: u16,
        app_id: &str,
        perm_kind: u32,
        arg0: u64,
        path_arg: &str,
    ) -> ConsentDecision {
        if policy == ConsentPolicy::Denied {
            return ConsentDecision::Denied;
        }
        if app_id.is_empty() || app_id.len() > 24 || path_arg.len() > 32 {
            return ConsentDecision::Denied;
        }

        // 1. Pre-existing persisted encrypted grant in grants.db is immediately honored.
        if has_existing_grant {
            return ConsentDecision::Approved;
        }

        // 2. Explicit one-time user-approved token issued by the desktop/shell consent handler.
        if let Some(tok) = approval_token {
            if self.consume_approval_token(tok, app_id, perm_kind, arg0, path_arg) {
                return ConsentDecision::Approved;
            }
        }

        // 3. PreApprovedGrant rejects anything without a pre-existing grant or valid token.
        if policy == ConsentPolicy::PreApprovedGrant {
            return ConsentDecision::Denied;
        }

        // 4. InteractivePromptRequired: NEVER silently auto-approve — queue for explicit user action!
        for slot in self.requests.iter() {
            if let Some(req) = slot {
                if req.status == PendingConsentStatus::Pending
                    && req.matches(app_id, perm_kind, arg0, path_arg)
                {
                    return ConsentDecision::Pending(req.req_id);
                }
            }
        }

        let Some(empty_slot) = self.requests.iter_mut().find(|s| s.is_none()) else {
            return ConsentDecision::Denied;
        };

        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);

        let mut app_buf = [0u8; 24];
        app_buf[..app_id.len()].copy_from_slice(app_id.as_bytes());
        let mut path_buf = [0u8; 32];
        path_buf[..path_arg.len()].copy_from_slice(path_arg.as_bytes());

        *empty_slot = Some(PendingConsentRequest {
            req_id,
            uid,
            app_id: app_buf,
            app_id_len: app_id.len() as u8,
            perm_kind,
            arg0,
            path_arg: path_buf,
            path_arg_len: path_arg.len() as u8,
            status: PendingConsentStatus::Pending,
        });
        ConsentDecision::Pending(req_id)
    }

    /// Returns the most recently queued pending consent request (highest `req_id`) without removing it,
    /// so the active foreground app's prompt is surfaced immediately to the upper-layer UI.
    pub fn peek_pending(&self) -> Option<PendingConsentRequest> {
        let mut best: Option<PendingConsentRequest> = None;
        for slot in self.requests.iter() {
            if let Some(req) = slot
                && req.status == PendingConsentStatus::Pending
                && best.is_none_or(|b| req.req_id > b.req_id)
            {
                best = Some(*req);
            }
        }
        best
    }

    /// Explicit approval API invoked by the trusted desktop/shell consent handler once the
    /// user confirms the prompt. Removes the pending entry and returns it for persistence
    /// into encrypted `grants.db` and live `SandboxContext` activation.
    pub fn approve_pending_consent(&mut self, req_id: u32) -> Option<PendingConsentRequest> {
        for slot in self.requests.iter_mut() {
            if let Some(req) = slot {
                if req.req_id == req_id && req.status == PendingConsentStatus::Pending {
                    let mut approved = *req;
                    approved.status = PendingConsentStatus::Approved;
                    *slot = None;
                    return Some(approved);
                }
            }
        }
        None
    }

    /// Explicit denial API invoked by the trusted desktop/shell consent handler.
    pub fn deny_pending_consent(&mut self, req_id: u32) -> bool {
        for slot in self.requests.iter_mut() {
            if let Some(req) = slot {
                if req.req_id == req_id && req.status == PendingConsentStatus::Pending {
                    *slot = None;
                    return true;
                }
            }
        }
        false
    }

    /// Issues a single-use approval token scoped strictly to `(app_id, perm_kind, arg0, path_arg)`.
    pub fn issue_approval_token(
        &mut self,
        app_id: &str,
        perm_kind: u32,
        arg0: u64,
        path_arg: &str,
    ) -> Option<u64> {
        if app_id.is_empty() || app_id.len() > 24 || path_arg.len() > 32 {
            return None;
        }
        let slot = self.tokens.iter_mut().find(|s| s.is_none())?;
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(0x9E37_79B9_7F4A_7C15).max(1);

        let mut app_buf = [0u8; 24];
        app_buf[..app_id.len()].copy_from_slice(app_id.as_bytes());
        let mut path_buf = [0u8; 32];
        path_buf[..path_arg.len()].copy_from_slice(path_arg.as_bytes());

        *slot = Some(ApprovalTokenEntry {
            token,
            app_id: app_buf,
            app_id_len: app_id.len() as u8,
            perm_kind,
            arg0,
            path_arg: path_buf,
            path_arg_len: path_arg.len() as u8,
        });
        Some(token)
    }

    fn consume_approval_token(
        &mut self,
        token: u64,
        app_id: &str,
        perm_kind: u32,
        arg0: u64,
        path_arg: &str,
    ) -> bool {
        for slot in self.tokens.iter_mut() {
            if let Some(entry) = slot {
                if entry.matches(token, app_id, perm_kind, arg0, path_arg) {
                    *slot = None;
                    return true;
                }
            }
        }
        false
    }

    pub fn get_pending(&self, req_id: u32) -> Option<&PendingConsentRequest> {
        self.requests
            .iter()
            .flatten()
            .find(|r| r.req_id == req_id && r.status == PendingConsentStatus::Pending)
    }

    pub fn pending_count(&self) -> usize {
        self.requests
            .iter()
            .flatten()
            .filter(|r| r.status == PendingConsentStatus::Pending)
            .count()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxContext {
    pub uid: u16,
    /// `0` = not a service; non-zero = isolated system service ID (e.g. `1=userd`, `2=sessiond`).
    pub service_id: u16,
    /// `true` for `/bin/*` core admin/init processes; `false` for sandboxed `/apps/*` and `/services/*`.
    pub unrestricted: bool,
    /// Bitmask of allowed 1:1 `DeviceId.0`s (`bit dev.0`).
    pub allowed_devices_mask: u64,
    pub allow_net: bool,
    pub max_vmo_bytes: u64,
    pub path_prefixes: [[u8; 32]; 4],
    pub path_prefix_lens: [u8; 4],
    pub path_prefix_count: usize,
    pub consent_policy: ConsentPolicy,
}

impl SandboxContext {
    /// Creates an unrestricted root context for core `/bin/*` admin/init processes.
    pub const fn unrestricted_root() -> Self {
        Self {
            uid: 0,
            service_id: 0,
            unrestricted: true,
            allowed_devices_mask: u64::MAX,
            allow_net: true,
            max_vmo_bytes: u64::MAX,
            path_prefixes: [[0u8; 32]; 4],
            path_prefix_lens: [0u8; 4],
            path_prefix_count: 0,
            consent_policy: ConsentPolicy::PreApprovedGrant,
        }
    }

    /// Creates a sandboxed context for a system service (`service_id = sid`) scoped to `data_prefix`.
    pub fn for_service(sid: u16, data_prefix: &str, dev_mask: u64, allow_net: bool) -> Self {
        let mut ctx = Self {
            uid: 0,
            service_id: sid,
            unrestricted: false,
            allowed_devices_mask: dev_mask,
            allow_net,
            max_vmo_bytes: DEFAULT_SERVICE_VMO_BYTES,
            path_prefixes: [[0u8; 32]; 4],
            path_prefix_lens: [0u8; 4],
            path_prefix_count: 0,
            consent_policy: ConsentPolicy::Denied,
        };
        ctx.add_path_prefix(data_prefix);
        ctx
    }

    /// Appends an allowed DinoFS path prefix (up to 4 prefixes, max 32 bytes each).
    pub fn add_path_prefix(&mut self, raw_prefix: &str) -> bool {
        let p = raw_prefix.trim().trim_start_matches('/');
        if p.is_empty() || p.len() > 32 || p.contains("..") || self.path_prefix_count >= 4 {
            return false;
        }
        let idx = self.path_prefix_count;
        self.path_prefixes[idx][..p.len()].copy_from_slice(p.as_bytes());
        self.path_prefix_lens[idx] = p.len() as u8;
        self.path_prefix_count += 1;
        true
    }

    /// Zero-alloc TOML manifest parser for sandboxed apps:
    /// - `allow_net = true | false`
    /// - `allow_devices = ["gpu0", "net0"]`
    /// - `allow_paths = ["apps/hello-app/", "users/geramy/"]`
    /// - `max_vmo_mib = 16`
    pub fn parse_manifest(
        toml_text: &str,
        uid: u16,
        resolve_dev: impl Fn(&str) -> Option<DeviceId>,
    ) -> Self {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum ArrayField {
            None,
            Devices,
            Paths,
        }

        let mut ctx = Self {
            uid,
            service_id: 0,
            unrestricted: false,
            allowed_devices_mask: 0,
            allow_net: false,
            max_vmo_bytes: DEFAULT_SANDBOX_VMO_BYTES,
            path_prefixes: [[0u8; 32]; 4],
            path_prefix_lens: [0u8; 4],
            path_prefix_count: 0,
            consent_policy: ConsentPolicy::InteractivePromptRequired,
        };

        let mut active_array = ArrayField::None;

        for raw_line in toml_text.lines() {
            let line = strip_comment(raw_line).trim();
            if line.is_empty() || line.starts_with('[') {
                continue;
            }

            if active_array != ArrayField::None {
                parse_quoted_items(line, |item| match active_array {
                    ArrayField::Devices => {
                        if let Some(dev) = resolve_dev(item) {
                            if dev.0 < 64 {
                                ctx.allowed_devices_mask |= 1u64 << dev.0;
                            }
                        }
                    }
                    ArrayField::Paths => {
                        ctx.add_path_prefix(item);
                    }
                    ArrayField::None => {}
                });
                if line.contains(']') {
                    active_array = ArrayField::None;
                }
                continue;
            }

            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();

            match key {
                "allow_net" => {
                    if val == "true" {
                        ctx.allow_net = true;
                    } else if val == "false" {
                        ctx.allow_net = false;
                    }
                }
                "max_vmo_mib" => {
                    if let Some(mib) = parse_u64(val) {
                        ctx.max_vmo_bytes = mib.saturating_mul(1024 * 1024);
                    }
                }
                "allow_devices" => {
                    parse_quoted_items(val, |item| {
                        if let Some(dev) = resolve_dev(item) {
                            if dev.0 < 64 {
                                ctx.allowed_devices_mask |= 1u64 << dev.0;
                            }
                        }
                    });
                    if val.contains('[') && !val.contains(']') {
                        active_array = ArrayField::Devices;
                    }
                }
                "allow_paths" => {
                    parse_quoted_items(val, |item| {
                        ctx.add_path_prefix(item);
                    });
                    if val.contains('[') && !val.contains(']') {
                        active_array = ArrayField::Paths;
                    }
                }
                _ => {}
            }
        }

        ctx
    }

    /// Checks whether this context may access `path` (read or write).
    ///
    /// Enforces:
    /// - Unrestricted contexts always pass.
    /// - Path traversal (`..`) and empty paths are denied.
    /// - `data/services/<svc>/` may ONLY be accessed by a matching `service_id` (or unrestricted),
    ///   never by non-service apps (`service_id == 0`) or another service.
    /// - Sandboxed processes cannot overwrite core binaries (`bin/`, `services/`) or `manifest.toml`.
    /// - Path must match one of the configured `path_prefixes`.
    pub fn allows_path(&self, path: &str, write: bool) -> bool {
        if self.unrestricted {
            return true;
        }
        let norm = path.trim_start_matches('/');
        if norm.is_empty() || norm.contains("..") {
            return false;
        }

        // Strict per-service data isolation for `data/services/<svc>/`.
        if norm == "data/services" || norm.starts_with("data/services/") {
            if self.service_id == 0 {
                return false;
            }
            if let Some(rest) = norm.strip_prefix("data/services/") {
                if let Some(expected_sid) = known_service_id_for_dir(rest) {
                    if self.service_id != expected_sid {
                        return false;
                    }
                }
            }
        }

        // Prevent sandboxed processes from mutating executable trees or their own manifests.
        if write
            && (norm.starts_with("bin/")
                || norm.starts_with("services/")
                || norm.ends_with("/manifest.toml")
                || norm == "manifest.toml")
        {
            return false;
        }

        for i in 0..self.path_prefix_count.min(4) {
            let len = (self.path_prefix_lens[i] as usize).min(32);
            if let Ok(prefix) = core::str::from_utf8(&self.path_prefixes[i][..len]) {
                if prefix_matches(norm, prefix) {
                    return true;
                }
            }
        }
        false
    }

    /// Checks whether this context may access/DMA-map hardware device `dev`.
    pub const fn allows_device(&self, dev: DeviceId) -> bool {
        if self.unrestricted {
            return true;
        }
        if dev.0 >= 64 {
            return false;
        }
        (self.allowed_devices_mask & (1u64 << dev.0)) != 0
    }

    /// Checks whether this context may perform network syscalls.
    pub const fn allows_net(&self) -> bool {
        self.unrestricted || self.allow_net
    }

    /// Checks whether this context may allocate a VMO of `bytes` bytes.
    pub const fn allows_vmo_bytes(&self, bytes: u64) -> bool {
        self.unrestricted || bytes <= self.max_vmo_bytes
    }

    /// Guards `SyscallNr::FsList`: unrestricted root may list any directory; sandboxed
    /// processes may ONLY list directories within their allowed path prefixes (never `/` or
    /// other services' directories).
    pub fn check_list_allowed(&self, dir_path: &str) -> bool {
        if self.unrestricted {
            return true;
        }
        let norm = dir_path.trim().trim_start_matches('/');
        if norm.contains("..") {
            return false;
        }
        if norm.is_empty() {
            // Trusted desktop session manager (`sessiond`, service_id=2) may browse top-level entries
            return self.service_id == 2;
        }
        self.allows_path(norm, false)
    }

    /// Guards `SyscallNr::FsSnapshot`: only unrestricted root admin processes may create
    /// filesystem snapshots.
    pub const fn check_snapshot_allowed(&self) -> bool {
        self.unrestricted && self.uid == 0
    }

    /// Guards `SyscallNr::SecUnlockUser` / `SyscallNr::SecLockVault`: only unrestricted
    /// root or trusted identity/session services (`userd=1`, `sessiond=2`) may unlock or
    /// lock FBE Class-C/Class-A vaults.
    pub const fn check_vault_op_allowed(&self) -> bool {
        self.unrestricted || self.service_id == 1 || self.service_id == 2
    }

    /// Guards `SyscallNr::PermRevokeApp`: only root (`uid == 0`, unrestricted) or `userd`
    /// (`service_id == 1`, `caller_uid == 0`) may revoke application grants.
    pub const fn check_revoke_allowed(&self, caller_uid: u16) -> bool {
        caller_uid == 0 && (self.unrestricted || self.service_id == 1)
    }
}

/// Maps well-known DinoFS `data/services/<svc>/` directories to their canonical `service_id`.
fn known_service_id_for_dir(rest: &str) -> Option<u16> {
    let svc = rest.split('/').next().unwrap_or("");
    match svc {
        "userd" => Some(1),
        "sessiond" => Some(2),
        _ => None,
    }
}

/// Boundary-safe path prefix check (so `"apps/hello"` never matches `"apps/hello-evil/x"`).
fn prefix_matches(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if let Some(dir) = prefix.strip_suffix('/') {
        path.starts_with(prefix) || path == dir
    } else {
        path == prefix
            || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, b) in line.bytes().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b'#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_u64(s: &str) -> Option<u64> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        if b == b'_' {
            continue;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

fn parse_quoted_items(s: &str, mut f: impl FnMut(&str)) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            i = start;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            if i < bytes.len() {
                if let Ok(item) = core::str::from_utf8(&bytes[start..i]) {
                    f(item);
                }
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runtime_abi::syscall::{PERM_KIND_DEVICE, PERM_KIND_NET, PERM_KIND_PATH};

    fn mock_resolve(name: &str) -> Option<DeviceId> {
        match name {
            "gpu0" => Some(DeviceId(1)),
            "net0" => Some(DeviceId(2)),
            "nvme0" => Some(DeviceId(3)),
            _ => None,
        }
    }

    #[test]
    fn unrestricted_root_allows_everything() {
        let root = SandboxContext::unrestricted_root();
        assert!(root.allows_path("/data/services/userd/db", true));
        assert!(root.allows_path("bin/init", true));
        assert!(root.allows_device(DeviceId(1)));
        assert!(root.allows_device(DeviceId(63)));
        assert!(root.allows_net());
        assert!(root.allows_vmo_bytes(1024 * 1024 * 1024));
        assert!(root.check_list_allowed("/"));
        assert!(root.check_snapshot_allowed());
        assert!(root.check_vault_op_allowed());
        assert!(root.check_revoke_allowed(0));
        assert!(!root.check_revoke_allowed(1000));
    }

    #[test]
    fn manifest_parsing_and_enforcement() {
        let toml = r#"
            # Hello app sandbox manifest
            [sandbox]
            allow_net = true
            allow_devices = ["gpu0", "net0"]
            allow_paths = ["apps/hello-app/", "users/geramy/"]
            max_vmo_mib = 16
        "#;
        let ctx = SandboxContext::parse_manifest(toml, 1000, mock_resolve);
        assert_eq!(ctx.uid, 1000);
        assert_eq!(ctx.service_id, 0);
        assert!(!ctx.unrestricted);
        assert_eq!(ctx.consent_policy, ConsentPolicy::InteractivePromptRequired);
        assert!(ctx.allows_net());
        assert!(ctx.allows_device(DeviceId(1)));
        assert!(ctx.allows_device(DeviceId(2)));
        assert!(!ctx.allows_device(DeviceId(3)));
        assert!(ctx.allows_vmo_bytes(16 * 1024 * 1024));
        assert!(!ctx.allows_vmo_bytes(16 * 1024 * 1024 + 1));

        assert!(ctx.allows_path("/apps/hello-app/assets.bin", false));
        assert!(ctx.allows_path("users/geramy/notes.txt", true));
        assert!(!ctx.allows_path("apps/hello-app/manifest.toml", true));
        assert!(!ctx.allows_path("apps/hello-app-other/secret", false));
        assert!(!ctx.allows_path("users/geramy/../other/secret", false));
        assert!(!ctx.allows_path("data/services/userd/accounts", false));

        // Syscall sandbox checks: sandboxed app cannot list root, snapshot, touch vault, or revoke!
        assert!(ctx.check_list_allowed("apps/hello-app/"));
        assert!(ctx.check_list_allowed("users/geramy"));
        assert!(!ctx.check_list_allowed("/"));
        assert!(!ctx.check_list_allowed(""));
        assert!(!ctx.check_list_allowed("data/services/userd/"));
        assert!(!ctx.check_snapshot_allowed());
        assert!(!ctx.check_vault_op_allowed());
        assert!(!ctx.check_revoke_allowed(1000));
        assert!(!ctx.check_revoke_allowed(0));
    }

    #[test]
    fn service_data_isolation_enforced() {
        let userd = SandboxContext::for_service(1, "data/services/userd/", 1 << 3, false);
        assert!(userd.allows_path("data/services/userd/accounts.db", true));
        assert!(!userd.allows_path("data/services/sessiond/tokens", false));
        assert!(!userd.allows_net());
        assert!(userd.allows_device(DeviceId(3)));
        assert!(!userd.allows_device(DeviceId(1)));
        assert!(userd.check_list_allowed("data/services/userd/"));
        assert!(!userd.check_list_allowed("/"));
        assert!(!userd.check_snapshot_allowed());
        assert!(userd.check_vault_op_allowed());
        assert!(userd.check_revoke_allowed(0));
        assert!(!userd.check_revoke_allowed(1000));

        let sessiond = SandboxContext::for_service(2, "data/services/sessiond/", 0, false);
        assert!(sessiond.check_vault_op_allowed());
        assert!(!sessiond.check_revoke_allowed(0));
        assert!(!sessiond.check_snapshot_allowed());

        // Even if an app manifest tries to list data/services/userd/, non-service is blocked!
        let malicious = SandboxContext::parse_manifest(
            r#"allow_paths = ["data/services/userd/"]"#,
            1000,
            mock_resolve,
        );
        assert!(!malicious.allows_path("data/services/userd/accounts.db", false));
        assert!(!malicious.check_list_allowed("data/services/userd/"));
    }

    #[test]
    fn consent_queue_never_silently_auto_approves() {
        let mut q = PendingConsentQueue::new();

        // 1. InteractivePromptRequired without existing grant or token MUST queue Pending (not Approved!).
        let d1 = q.evaluate_request(
            ConsentPolicy::InteractivePromptRequired,
            false,
            None,
            1000,
            "demo-app",
            PERM_KIND_DEVICE,
            1,
            "",
        );
        let req_id = match d1 {
            ConsentDecision::Pending(id) => id,
            other => panic!("expected Pending, got {:?}", other),
        };
        assert_eq!(q.pending_count(), 1);
        assert_eq!(q.get_pending(req_id).unwrap().app_id_str(), "demo-app");

        // Duplicate request deduplicates to the same req_id.
        assert_eq!(
            q.evaluate_request(
                ConsentPolicy::InteractivePromptRequired,
                false,
                None,
                1000,
                "demo-app",
                PERM_KIND_DEVICE,
                1,
                "",
            ),
            ConsentDecision::Pending(req_id)
        );
        assert_eq!(q.pending_count(), 1);

        // Explicit approval by desktop/shell handler succeeds and drains from queue.
        let approved = q.approve_pending_consent(req_id).unwrap();
        assert_eq!(approved.status, PendingConsentStatus::Approved);
        assert_eq!(approved.app_id_str(), "demo-app");
        assert_eq!(q.pending_count(), 0);
        // Second approval of same req_id returns None.
        assert!(q.approve_pending_consent(req_id).is_none());

        // 2. Pre-existing encrypted grant in grants.db approves immediately.
        assert_eq!(
            q.evaluate_request(
                ConsentPolicy::PreApprovedGrant,
                true,
                None,
                1000,
                "demo-app",
                PERM_KIND_NET,
                0,
                "",
            ),
            ConsentDecision::Approved
        );

        // 3. PreApprovedGrant without grant or token denies immediately (no silent approval).
        assert_eq!(
            q.evaluate_request(
                ConsentPolicy::PreApprovedGrant,
                false,
                None,
                1000,
                "demo-app",
                PERM_KIND_NET,
                0,
                "",
            ),
            ConsentDecision::Denied
        );

        // 4. Single-use user-approved token works once for matching scope only.
        let tok = q
            .issue_approval_token("demo-app", PERM_KIND_PATH, 0, "users/geramy/docs/")
            .unwrap();
        // Mismatched path must NOT consume or approve!
        assert_eq!(
            q.evaluate_request(
                ConsentPolicy::PreApprovedGrant,
                false,
                Some(tok),
                1000,
                "demo-app",
                PERM_KIND_PATH,
                0,
                "users/other/",
            ),
            ConsentDecision::Denied
        );
        // Matching request succeeds once...
        assert_eq!(
            q.evaluate_request(
                ConsentPolicy::PreApprovedGrant,
                false,
                Some(tok),
                1000,
                "demo-app",
                PERM_KIND_PATH,
                0,
                "users/geramy/docs/",
            ),
            ConsentDecision::Approved
        );
        // ...and replay of the same token is denied!
        assert_eq!(
            q.evaluate_request(
                ConsentPolicy::PreApprovedGrant,
                false,
                Some(tok),
                1000,
                "demo-app",
                PERM_KIND_PATH,
                0,
                "users/geramy/docs/",
            ),
            ConsentDecision::Denied
        );

        // 5. Denied policy always rejects even with existing grant.
        assert_eq!(
            q.evaluate_request(
                ConsentPolicy::Denied,
                true,
                None,
                1000,
                "demo-app",
                PERM_KIND_NET,
                0,
                "",
            ),
            ConsentDecision::Denied
        );
    }
}
