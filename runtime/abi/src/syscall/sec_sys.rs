/// Permission kind for `SyscallNr::PermRequest` / `PermCheck` / `PermManage`.
pub const PERM_KIND_DEVICE: u32 = 1;
pub const PERM_KIND_NET: u32 = 2;
pub const PERM_KIND_PATH: u32 = 3;
pub const PERM_KIND_SYSCONFIG: u32 = 4;
pub const PERM_KIND_CAMERA: u32 = 5;
pub const PERM_KIND_AUDIO: u32 = 6;
pub const PERM_KIND_LISTEN: u32 = 7;

/// Operations for `SyscallNr::PermManage` (`134`).
pub const PERM_OP_ALLOW: u32 = 1;
pub const PERM_OP_REVOKE: u32 = 2;
pub const PERM_OP_REMOVE_DENY: u32 = 3;
pub const PERM_OP_DENY: u32 = 4;

/// Trusted shell / Settings request passed to `SyscallNr::PermManage` (`134`).
///
/// Updates both persistent `data/services/userd/grants.db` and active per-PID
/// `SandboxContext` grants immediately without reboot.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PermGrantOpAbi {
    pub op: u32,
    pub perm_kind: u32,
    pub app_id_len: u32,
    pub spec_len: u32,
    pub arg0: u64,
    pub app_id: [u8; 24],
    pub spec: [u8; 32],
}

impl PermGrantOpAbi {
    pub const fn empty() -> Self {
        Self {
            op: 0,
            perm_kind: 0,
            app_id_len: 0,
            spec_len: 0,
            arg0: 0,
            app_id: [0; 24],
            spec: [0; 32],
        }
    }
}

/// Success return flag from `SyscallNr::SysConfigApply` (`130`) when reboot-only fields changed.
pub const SYSCONFIG_APPLY_REBOOT_REQUIRED: u64 = 1 << 0;

/// Status flags reported in [`SysConfigQueryInfo::flags`].
pub const SYSCONFIG_STATUS_REBOOT_REQUIRED: u32 = 1 << 0;
pub const SYSCONFIG_STATUS_BOOT_LKG_FALLBACK: u32 = 1 << 1;
pub const SYSCONFIG_STATUS_SIGNED_VERIFIED: u32 = 1 << 2;
pub const SYSCONFIG_STATUS_HW_RO_MAPPED: u32 = 1 << 3;

/// Descriptor populated by `SyscallNr::SysConfigQuery` (`131`) and optionally `SysConfigApply` (`130`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysConfigQueryInfo {
    pub abi_version: u32,
    pub vmo_cap_id: u32,
    pub generation: u64,
    pub rcu_epoch: u64,
    pub kernel_ro_va: u64,
    pub user_ro_va: u64,
    pub blob_bytes: u32,
    pub flags: u32,
    pub pending_generation: u64,
}

impl SysConfigQueryInfo {
    pub const fn empty() -> Self {
        Self {
            abi_version: 0,
            vmo_cap_id: 0,
            generation: 0,
            rcu_epoch: 0,
            kernel_ro_va: 0,
            user_ro_va: 0,
            blob_bytes: 0,
            flags: 0,
            pending_generation: 0,
        }
    }
}

/// Decoded hardware keyboard/mouse/touch event returned by `SyscallNr::InputPoll`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputEventAbi {
    pub kind: u32,
    pub a: u32,
    pub b: u32,
    pub _pad: u32,
}

/// Pending interactive user consent prompt returned to the trusted shell by `SyscallNr::PermPollPending`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingConsentAbi {
    pub req_id: u32,
    pub uid: u32,
    pub perm_kind: u32,
    pub app_id_len: u32,
    pub path_len: u32,
    pub _pad: u32,
    pub arg0: u64,
    pub app_id: [u8; 24],
    pub path_arg: [u8; 32],
}

impl PendingConsentAbi {
    pub const fn empty() -> Self {
        Self {
            req_id: 0,
            uid: 0,
            perm_kind: 0,
            app_id_len: 0,
            path_len: 0,
            _pad: 0,
            arg0: 0,
            app_id: [0; 24],
            path_arg: [0; 32],
        }
    }
}

/// Status flags reported in [`SecStatusInfo::flags`].
pub const SEC_STATUS_FLAG_MEASURED_BOOT: u32 = 1 << 0;
pub const SEC_STATUS_FLAG_TPM2: u32 = 1 << 1;
pub const SEC_STATUS_FLAG_SEV_SNP: u32 = 1 << 2;
pub const SEC_STATUS_FLAG_APPLE_SEP_PAC: u32 = 1 << 3;
pub const SEC_STATUS_FLAG_VERIFIED_BOOT: u32 = 1 << 4;
pub const SEC_STATUS_FLAG_DEV_MODE_ACTIVE: u32 = 1 << 5;
pub const SEC_STATUS_FLAG_BOOT_ENFORCING: u32 = 1 << 6;

/// Hardware security & 4-class FBE status returned by `SyscallNr::SecStatus`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecStatusInfo {
    pub chip_name: [u8; 24],
    pub unlocked_mask: u32,
    pub flags: u32,
    pub pcr_root: [u8; 32],
}

/// Flags reported in [`SecAttestReport::flags`].
pub const SEC_ATTEST_FLAG_MEASURED_BOOT: u32 = 1 << 0;
pub const SEC_ATTEST_FLAG_SEV_SNP: u32 = 1 << 2;
pub const SEC_ATTEST_FLAG_VERIFIED_BOOT: u32 = 1 << 3;
pub const SEC_ATTEST_FLAG_BOOT_SIG_PRESENT: u32 = 1 << 4;
pub const SEC_ATTEST_FLAG_BOOT_ENFORCING: u32 = 1 << 5;
pub const SEC_ATTEST_FLAG_DEV_MODE_ACTIVE: u32 = 1 << 6;

/// Hardware attestation quote returned by `SyscallNr::SecAttest`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecAttestReport {
    pub pcr_root: [u8; 32],
    pub signature: [u8; 32],
    pub flags: u32,
    pub _pad: u32,
}
