use drv_sec_tpm2::Tpm2Device;
use kernel_crypto_pki::{PkiVerifier, ValidityClock};
use kernel_driver_kit::sec_crtp::ProtectionClass;
use kernel_hal::HalError;
use runtime_abi::BootInfo;
use runtime_abi::elf_sig::{
    BOOT_VERIFY_HANDOFF_MAGIC, BootVerifyHandoff, BootVerifyStatus, DINO_SIG_VERSION,
    ElfVerifyPolicy, TrustTier,
};

use crate::sync::SpinLock;

pub(crate) static SECURITY_ENGINE: SpinLock<Option<Tpm2Device>> = SpinLock::new(None);

/// Honest kernel-side copy of [`BootVerifyHandoff`] + active ELF verification policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootVerifyState {
    pub handoff_present: bool,
    pub boot_verified: bool,
    pub signature_present: bool,
    pub boot_status: BootVerifyStatus,
    pub boot_policy: ElfVerifyPolicy,
    pub boot_tier: Option<u8>,
    pub payload_len: u64,
    pub elf_verify_policy: ElfVerifyPolicy,
    pub developer_mode: bool,
}

impl BootVerifyState {
    pub const fn default_dev() -> Self {
        Self {
            handoff_present: false,
            boot_verified: false,
            signature_present: false,
            boot_status: BootVerifyStatus::UnlockedDev,
            boot_policy: ElfVerifyPolicy::UnlockedDev,
            boot_tier: None,
            payload_len: 0,
            elf_verify_policy: ElfVerifyPolicy::UnlockedDev,
            developer_mode: true,
        }
    }
}

pub(crate) static BOOT_VERIFY_STATE: SpinLock<BootVerifyState> =
    SpinLock::new(BootVerifyState::default_dev());
pub(crate) static CUSTOM_EXEC_PKI: SpinLock<Option<(PkiVerifier, ValidityClock)>> =
    SpinLock::new(None);

/// Parses `BootInfo::_pad0` and the mapped read-only [`BootVerifyHandoff`] page (if `handoff_vaddr`
/// is mapped/provided) into kernel attestation state without ever spoofing `Verified`.
pub fn init_boot_verify_from_boot_info(
    boot_info: &BootInfo,
    handoff_vaddr: Option<u64>,
) -> BootVerifyState {
    let info_status = BootVerifyStatus::from_u8(boot_info._pad0[0]).unwrap_or(BootVerifyStatus::UnlockedDev);
    let info_sig_present = boot_info._pad0[1] != 0;
    let info_policy =
        ElfVerifyPolicy::from_u8(boot_info._pad0[2]).unwrap_or(ElfVerifyPolicy::UnlockedDev);

    let handoff_opt = handoff_vaddr.and_then(|va| {
        if va == 0 {
            return None;
        }
        let h = unsafe { core::ptr::read_unaligned(va as *const BootVerifyHandoff) };
        if h.magic == BOOT_VERIFY_HANDOFF_MAGIC
            && h.version == DINO_SIG_VERSION
            && h.validate()
        {
            Some(h)
        } else {
            None
        }
    });

    let state = if let Some(h) = handoff_opt {
        let verified = h.is_verified_boot()
            && info_status == BootVerifyStatus::Verified
            && info_sig_present
            && h.tier == TrustTier::Tier0Kernel as u8;
        let h_policy = ElfVerifyPolicy::from_u8(h.policy).unwrap_or(info_policy);
        let eff_policy = if h_policy == ElfVerifyPolicy::Enforcing
            || info_policy == ElfVerifyPolicy::Enforcing
        {
            ElfVerifyPolicy::Enforcing
        } else {
            ElfVerifyPolicy::UnlockedDev
        };
        BootVerifyState {
            handoff_present: true,
            boot_verified: verified,
            signature_present: h.signature_present != 0 && info_sig_present,
            boot_status: if verified {
                BootVerifyStatus::Verified
            } else {
                BootVerifyStatus::UnlockedDev
            },
            boot_policy: eff_policy,
            boot_tier: if h.tier == 0xFF { None } else { Some(h.tier) },
            payload_len: h.payload_len,
            elf_verify_policy: eff_policy,
            developer_mode: eff_policy == ElfVerifyPolicy::UnlockedDev,
        }
    } else {
        // Without a validated BootVerifyHandoff page, NEVER claim Verified boot!
        BootVerifyState {
            handoff_present: false,
            boot_verified: false,
            signature_present: info_sig_present,
            boot_status: BootVerifyStatus::UnlockedDev,
            boot_policy: info_policy,
            boot_tier: None,
            payload_len: 0,
            elf_verify_policy: info_policy,
            developer_mode: info_policy == ElfVerifyPolicy::UnlockedDev,
        }
    };

    *BOOT_VERIFY_STATE.lock() = state;
    state
}

pub fn boot_verify_state() -> BootVerifyState {
    *BOOT_VERIFY_STATE.lock()
}

pub fn elf_verify_policy() -> ElfVerifyPolicy {
    BOOT_VERIFY_STATE.lock().elf_verify_policy
}

pub fn is_developer_mode_enabled() -> bool {
    let g = BOOT_VERIFY_STATE.lock();
    g.developer_mode && g.elf_verify_policy == ElfVerifyPolicy::UnlockedDev
}

/// Configures kernel ELF verification policy and Developer Mode (for runtime policy / tests).
pub fn set_elf_verify_policy(policy: ElfVerifyPolicy) {
    let mut g = BOOT_VERIFY_STATE.lock();
    g.elf_verify_policy = policy;
    g.developer_mode = policy == ElfVerifyPolicy::UnlockedDev;
}

/// Installs an explicit `PkiVerifier` + `ValidityClock` for ELF64 `exec` signature verification
/// (used for runtime CRL updates and deterministic PKI tests).
pub fn set_exec_pki_verifier(verifier: PkiVerifier, clock: ValidityClock) {
    *CUSTOM_EXEC_PKI.lock() = Some((verifier, clock));
}

/// Restores default pinned Root CA + Tier-0..3 CA ELF64 `exec` verification.
pub fn clear_exec_pki_verifier() {
    *CUSTOM_EXEC_PKI.lock() = None;
}

pub(crate) fn kernel_fbe_cipher(
    class: u8,
    owner_id: u16,
    file_nonce: u64,
    buf: &mut [u8],
) -> Result<(), HalError> {
    let guard = SECURITY_ENGINE.lock();
    let Some(ref sec) = *guard else {
        return Ok(());
    };
    sec.transform_fbe(ProtectionClass::from_u8(class), owner_id, file_nonce, buf)
}

