use runtime_abi::syscall::DeviceId;

use super::context::known_service_id_for_dir;
use super::{ConsentPolicy, MAX_SANDBOX_PATH_LEN, MAX_SANDBOX_PATH_PREFIXES, SandboxContext};

impl SandboxContext {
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

        // Prevent sandboxed processes from mutating executable trees, shared libs, or their own manifests.
        if write
            && (norm.starts_with("bin/")
                || norm.starts_with("services/")
                || norm.starts_with("lib/")
                || norm.ends_with("/manifest.toml")
                || norm == "manifest.toml")
        {
            return false;
        }

        for i in 0..self.path_prefix_count.min(MAX_SANDBOX_PATH_PREFIXES) {
            let len = (self.path_prefix_lens[i] as usize).min(MAX_SANDBOX_PATH_LEN);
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

    /// Guards OS broker operations (`PermDecide`, `SysConfigApply`, `FbeVaultBroker`).
    /// Requires Tier-2 System or higher (`Tier0Kernel`, `Tier1Driver`, `Tier2System`);
    /// Tier-3 apps and `UnlockedDevSandbox` callers are ALWAYS rejected.
    #[inline]
    pub const fn check_os_broker_allowed(&self) -> bool {
        self.trust_tier.may_call_os_broker()
    }

    /// Guards `SyscallNr::PermPollPending` / `SyscallNr::PermDecide`.
    pub const fn check_perm_decide_allowed(&self) -> bool {
        self.check_os_broker_allowed() && (self.unrestricted || self.service_id == 2)
    }

    /// Guards `SyscallNr::SysConfigApply`.
    pub const fn check_sysconfig_apply_allowed(&self) -> bool {
        self.check_os_broker_allowed()
            && !matches!(self.consent_policy, ConsentPolicy::Denied)
            && (self.uid == 0 || self.unrestricted)
    }

    /// Guards `SyscallNr::FsSnapshot`: only unrestricted root admin processes may create
    /// filesystem snapshots.
    pub const fn check_snapshot_allowed(&self) -> bool {
        self.check_os_broker_allowed() && self.unrestricted && self.uid == 0
    }

    /// Guards `SyscallNr::SecUnlockUser` / `SyscallNr::SecLockVault` (FBE Vault Broker):
    /// only Tier-2+ unrestricted root or trusted identity/session services (`userd=1`, `sessiond=2`)
    /// may unlock or lock FBE Class-C/Class-A vaults.
    pub const fn check_vault_op_allowed(&self) -> bool {
        self.check_os_broker_allowed()
            && (self.unrestricted || self.service_id == 1 || self.service_id == 2)
    }

    /// Guards `SyscallNr::PermRevokeApp`: only Tier-2+ root (`uid == 0`, unrestricted) or `userd`
    /// (`service_id == 1`, `caller_uid == 0`) may revoke application grants.
    pub const fn check_revoke_allowed(&self, caller_uid: u16) -> bool {
        self.check_os_broker_allowed() && caller_uid == 0 && (self.unrestricted || self.service_id == 1)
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

