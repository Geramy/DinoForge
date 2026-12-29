use alloc::vec::Vec;
use super::{MAX_APPROVAL_TOKENS, MAX_PENDING_CONSENTS, MAX_SANDBOX_PATH_LEN};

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
    pub path_arg: [u8; MAX_SANDBOX_PATH_LEN],
    pub path_arg_len: u16,
    pub status: PendingConsentStatus,
}

impl PendingConsentRequest {
    pub fn app_id_str(&self) -> &str {
        let len = (self.app_id_len as usize).min(24);
        core::str::from_utf8(&self.app_id[..len]).unwrap_or("")
    }

    pub fn path_arg_str(&self) -> &str {
        let len = (self.path_arg_len as usize).min(MAX_SANDBOX_PATH_LEN);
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
    path_arg: [u8; MAX_SANDBOX_PATH_LEN],
    path_arg_len: u16,
}

impl ApprovalTokenEntry {
    fn matches(&self, token: u64, app_id: &str, perm_kind: u32, arg0: u64, path_arg: &str) -> bool {
        let a = core::str::from_utf8(&self.app_id[..(self.app_id_len as usize).min(24)]).unwrap_or("");
        let p = core::str::from_utf8(
            &self.path_arg[..(self.path_arg_len as usize).min(MAX_SANDBOX_PATH_LEN)],
        )
        .unwrap_or("");
        self.token == token
            && a == app_id
            && self.perm_kind == perm_kind
            && self.arg0 == arg0
            && p == path_arg
    }
}

/// Heap-backed kernel queue tracking interactive user consent prompts and one-time
/// desktop/shell approval tokens so `PermRequest` never silently auto-approves.
pub struct PendingConsentQueue {
    requests: Vec<PendingConsentRequest>,
    tokens: Vec<ApprovalTokenEntry>,
    next_req_id: u32,
    next_token: u64,
}

impl PendingConsentQueue {
    pub const fn new() -> Self {
        Self {
            requests: Vec::new(),
            tokens: Vec::new(),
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
        if app_id.is_empty() || app_id.len() > 24 || path_arg.len() > MAX_SANDBOX_PATH_LEN {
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
        for req in self.requests.iter() {
            if req.status == PendingConsentStatus::Pending
                && req.matches(app_id, perm_kind, arg0, path_arg)
            {
                return ConsentDecision::Pending(req.req_id);
            }
        }

        if self.requests.len() >= MAX_PENDING_CONSENTS {
            return ConsentDecision::Denied;
        }

        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);

        let mut app_buf = [0u8; 24];
        app_buf[..app_id.len()].copy_from_slice(app_id.as_bytes());
        let mut path_buf = [0u8; MAX_SANDBOX_PATH_LEN];
        path_buf[..path_arg.len()].copy_from_slice(path_arg.as_bytes());

        self.requests.push(PendingConsentRequest {
            req_id,
            uid,
            app_id: app_buf,
            app_id_len: app_id.len() as u8,
            perm_kind,
            arg0,
            path_arg: path_buf,
            path_arg_len: path_arg.len() as u16,
            status: PendingConsentStatus::Pending,
        });
        ConsentDecision::Pending(req_id)
    }

    /// Returns the most recently queued pending consent request (highest `req_id`) without removing it,
    /// so the active foreground app's prompt is surfaced immediately to the upper-layer UI.
    pub fn peek_pending(&self) -> Option<PendingConsentRequest> {
        let mut best: Option<PendingConsentRequest> = None;
        for req in self.requests.iter() {
            if req.status == PendingConsentStatus::Pending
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
        let pos = self
            .requests
            .iter()
            .position(|r| r.req_id == req_id && r.status == PendingConsentStatus::Pending)?;
        let mut approved = self.requests.remove(pos);
        approved.status = PendingConsentStatus::Approved;
        Some(approved)
    }

    /// Explicit denial API invoked by the trusted desktop/shell consent handler.
    pub fn deny_pending_consent(&mut self, req_id: u32) -> bool {
        if let Some(pos) = self
            .requests
            .iter()
            .position(|r| r.req_id == req_id && r.status == PendingConsentStatus::Pending)
        {
            self.requests.remove(pos);
            true
        } else {
            false
        }
    }

    /// Issues a single-use approval token scoped strictly to `(app_id, perm_kind, arg0, path_arg)`.
    pub fn issue_approval_token(
        &mut self,
        app_id: &str,
        perm_kind: u32,
        arg0: u64,
        path_arg: &str,
    ) -> Option<u64> {
        if app_id.is_empty() || app_id.len() > 24 || path_arg.len() > MAX_SANDBOX_PATH_LEN {
            return None;
        }
        if self.tokens.len() >= MAX_APPROVAL_TOKENS {
            return None;
        }
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(0x9E37_79B9_7F4A_7C15).max(1);

        let mut app_buf = [0u8; 24];
        app_buf[..app_id.len()].copy_from_slice(app_id.as_bytes());
        let mut path_buf = [0u8; MAX_SANDBOX_PATH_LEN];
        path_buf[..path_arg.len()].copy_from_slice(path_arg.as_bytes());

        self.tokens.push(ApprovalTokenEntry {
            token,
            app_id: app_buf,
            app_id_len: app_id.len() as u8,
            perm_kind,
            arg0,
            path_arg: path_buf,
            path_arg_len: path_arg.len() as u16,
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
        if let Some(pos) = self
            .tokens
            .iter()
            .position(|entry| entry.matches(token, app_id, perm_kind, arg0, path_arg))
        {
            self.tokens.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn get_pending(&self, req_id: u32) -> Option<&PendingConsentRequest> {
        self.requests
            .iter()
            .find(|r| r.req_id == req_id && r.status == PendingConsentStatus::Pending)
    }

    pub fn pending_count(&self) -> usize {
        self.requests
            .iter()
            .filter(|r| r.status == PendingConsentStatus::Pending)
            .count()
    }
}
