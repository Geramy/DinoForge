use runtime_abi::elf_sig::TrustTier;
use runtime_abi::syscall::DeviceId;

use super::{
    ConsentPolicy, DEFAULT_SANDBOX_VMO_BYTES, DEFAULT_SERVICE_VMO_BYTES,
    MAX_SANDBOX_PATH_LEN, MAX_SANDBOX_PATH_PREFIXES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxContext {
    pub uid: u16,
    /// `0` = not a service; non-zero = isolated system service ID (e.g. `1=userd`, `2=sessiond`).
    pub service_id: u16,
    /// `true` for `/bin/*` core admin/init processes; `false` for sandboxed `/apps/*` and `/services/*`.
    pub unrestricted: bool,
    /// Kernel-enforced cryptographic trust tier bound at `exec` (never user-forged).
    pub trust_tier: TrustTier,
    /// SHA-256 of the verified leaf signer's SPKI (`[0; 32]` when unverified/dev).
    pub publisher_spki_sha256: [u8; 32],
    /// `true` when `publisher_spki_sha256` was cryptographically bound from a verified X.509 cert.
    pub has_publisher_identity: bool,
    /// CommonName (`CN`) from the verified publisher X.509 certificate (for same-publisher IPC & audit).
    pub publisher_cn: [u8; 64],
    pub publisher_cn_len: u8,
    /// Bitmask of allowed 1:1 `DeviceId.0`s (`bit dev.0`).
    pub allowed_devices_mask: u64,
    pub allow_net: bool,
    pub max_vmo_bytes: u64,
    pub path_prefixes: [[u8; MAX_SANDBOX_PATH_LEN]; MAX_SANDBOX_PATH_PREFIXES],
    pub path_prefix_lens: [u16; MAX_SANDBOX_PATH_PREFIXES],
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
            trust_tier: TrustTier::Tier0Kernel,
            publisher_spki_sha256: [0; 32],
            has_publisher_identity: false,
            publisher_cn: [0; 64],
            publisher_cn_len: 0,
            allowed_devices_mask: u64::MAX,
            allow_net: true,
            max_vmo_bytes: u64::MAX,
            path_prefixes: [[0u8; MAX_SANDBOX_PATH_LEN]; MAX_SANDBOX_PATH_PREFIXES],
            path_prefix_lens: [0u16; MAX_SANDBOX_PATH_PREFIXES],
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
            trust_tier: TrustTier::Tier2System,
            publisher_spki_sha256: [0; 32],
            has_publisher_identity: false,
            publisher_cn: [0; 64],
            publisher_cn_len: 0,
            allowed_devices_mask: dev_mask,
            allow_net,
            max_vmo_bytes: DEFAULT_SERVICE_VMO_BYTES,
            path_prefixes: [[0u8; MAX_SANDBOX_PATH_LEN]; MAX_SANDBOX_PATH_PREFIXES],
            path_prefix_lens: [0u16; MAX_SANDBOX_PATH_PREFIXES],
            path_prefix_count: 0,
            consent_policy: ConsentPolicy::Denied,
        };
        ctx.add_path_prefix(data_prefix);
        ctx
    }

    /// Creates a strictly confined Developer Mode sandbox (`TrustTier::UnlockedDevSandbox`) with
    /// ZERO Tier 0/1/2 OS broker privileges and mandatory `PendingConsentQueue` prompting.
    pub fn unlocked_dev_sandbox(uid: u16) -> Self {
        Self {
            uid,
            service_id: 0,
            unrestricted: false,
            trust_tier: TrustTier::UnlockedDevSandbox,
            publisher_spki_sha256: [0; 32],
            has_publisher_identity: false,
            publisher_cn: [0; 64],
            publisher_cn_len: 0,
            allowed_devices_mask: 0,
            allow_net: false,
            max_vmo_bytes: DEFAULT_SANDBOX_VMO_BYTES,
            path_prefixes: [[0u8; MAX_SANDBOX_PATH_LEN]; MAX_SANDBOX_PATH_PREFIXES],
            path_prefix_lens: [0u16; MAX_SANDBOX_PATH_PREFIXES],
            path_prefix_count: 0,
            consent_policy: ConsentPolicy::InteractivePromptRequired,
        }
    }

    /// Binds a cryptographically verified [`TrustTier`] and X.509 publisher identity onto this token.
    pub fn bind_verified_identity(
        &mut self,
        tier: TrustTier,
        spki_sha256: [u8; 32],
        subject_cn: Option<&str>,
    ) {
        self.trust_tier = tier;
        self.publisher_spki_sha256 = spki_sha256;
        self.has_publisher_identity = tier.is_cryptographically_verified();
        self.publisher_cn = [0; 64];
        self.publisher_cn_len = 0;
        if let Some(cn) = subject_cn {
            let bytes = cn.as_bytes();
            let n = bytes.len().min(64);
            self.publisher_cn[..n].copy_from_slice(&bytes[..n]);
            self.publisher_cn_len = n as u8;
        }
        if !tier.may_call_os_broker() {
            self.unrestricted = false;
            self.service_id = 0;
        }
    }

    #[inline]
    pub fn publisher_cn_str(&self) -> &str {
        let n = (self.publisher_cn_len as usize).min(64);
        core::str::from_utf8(&self.publisher_cn[..n]).unwrap_or("")
    }

    /// Enforces same-publisher IPC binding for Tier-3 apps (`publisher_spki_sha256` + `subject_cn`).
    pub fn can_ipc_connect(&self, peer: &Self) -> bool {
        if self.trust_tier == TrustTier::Tier3VerifiedApp
            || peer.trust_tier == TrustTier::Tier3VerifiedApp
        {
            if self.trust_tier.may_call_os_broker() || peer.trust_tier.may_call_os_broker() {
                return true;
            }
            if self.trust_tier != TrustTier::Tier3VerifiedApp
                || peer.trust_tier != TrustTier::Tier3VerifiedApp
            {
                return false;
            }
            if !self.has_publisher_identity || !peer.has_publisher_identity {
                return false;
            }
            if self.publisher_spki_sha256 != peer.publisher_spki_sha256 {
                return false;
            }
            let a_cn = self.publisher_cn_str();
            let b_cn = peer.publisher_cn_str();
            if !a_cn.is_empty() && !b_cn.is_empty() && a_cn != b_cn {
                return false;
            }
        }
        true
    }

    /// Appends an allowed DinoFS path prefix (up to `MAX_SANDBOX_PATH_PREFIXES`, max `MAX_SANDBOX_PATH_LEN` bytes each).
    pub fn add_path_prefix(&mut self, raw_prefix: &str) -> bool {
        let p = raw_prefix.trim().trim_start_matches('/');
        if p.is_empty()
            || p.len() > MAX_SANDBOX_PATH_LEN
            || p.contains("..")
            || self.path_prefix_count >= MAX_SANDBOX_PATH_PREFIXES
        {
            return false;
        }
        let idx = self.path_prefix_count;
        self.path_prefixes[idx][..p.len()].copy_from_slice(p.as_bytes());
        self.path_prefix_lens[idx] = p.len() as u16;
        self.path_prefix_count += 1;
        true
    }

    /// Removes an allowed DinoFS path prefix (compacting remaining entries in order).
    pub fn remove_path_prefix(&mut self, raw_prefix: &str) -> bool {
        let p = raw_prefix.trim().trim_start_matches('/');
        if p.is_empty() {
            return false;
        }
        let mut removed = false;
        let mut write_idx = 0usize;
        let count = self.path_prefix_count.min(MAX_SANDBOX_PATH_PREFIXES);
        for i in 0..count {
            let len = (self.path_prefix_lens[i] as usize).min(MAX_SANDBOX_PATH_LEN);
            let existing = core::str::from_utf8(&self.path_prefixes[i][..len]).unwrap_or("");
            if existing == p {
                removed = true;
                continue;
            }
            if write_idx != i {
                self.path_prefixes[write_idx] = self.path_prefixes[i];
                self.path_prefix_lens[write_idx] = self.path_prefix_lens[i];
            }
            write_idx += 1;
        }
        for j in write_idx..count {
            self.path_prefixes[j] = [0u8; MAX_SANDBOX_PATH_LEN];
            self.path_prefix_lens[j] = 0;
        }
        self.path_prefix_count = write_idx;
        removed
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
            trust_tier: TrustTier::Tier3VerifiedApp,
            publisher_spki_sha256: [0; 32],
            has_publisher_identity: false,
            publisher_cn: [0; 64],
            publisher_cn_len: 0,
            allowed_devices_mask: 0,
            allow_net: false,
            max_vmo_bytes: DEFAULT_SANDBOX_VMO_BYTES,
            path_prefixes: [[0u8; MAX_SANDBOX_PATH_LEN]; MAX_SANDBOX_PATH_PREFIXES],
            path_prefix_lens: [0u16; MAX_SANDBOX_PATH_PREFIXES],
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
}

/// Maps well-known DinoFS `data/services/<svc>/` directories to their canonical `service_id`.
pub(super) fn known_service_id_for_dir(rest: &str) -> Option<u16> {
    let svc = rest.split('/').next().unwrap_or("");
    match svc {
        "userd" => Some(1),
        "sessiond" => Some(2),
        _ => None,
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

