use alloc::string::String;
use alloc::vec::Vec;
use kernel_crypto_pki::{PkiTier, ValidityClock};
use runtime_abi::sysconfig::{SysConfigBlob, SysConfigError};

/// Dedicated higher-half kernel virtual base for hardware `R--` `SysConfigBlob` double-buffering.
/// Placed at `+64 KiB` so slot 0/1 (`0xFFFF_D000_0001_0000`/`_1000`) never overlap the bootloader's
/// `SysConfigBootHandoff` (`0xFFFF_D000_0000_0000`) or `BOOT_VERIFY_HANDOFF_VADDR` (`0xFFFF_D000_0000_1000`).
pub const KERNEL_SYSCONFIG_RO_VA_BASE: u64 = 0xFFFF_D000_0001_0000;

/// Virtual address where UEFI bootloader maps [`SysConfigBootHandoff`] strictly `R--`.
pub const SYSCONFIG_BOOT_HANDOFF_VADDR: u64 = 0xFFFF_D000_0000_0000;

/// Boot handoff magic matching `dinoforge/boot/src/sysconfig_boot.rs`.
pub const SYSCONFIG_BOOT_HANDOFF_MAGIC: [u8; 8] = *b"DFSBHO\0\0";

/// Maximum failed boots before bootloader / early-kernel watchdog forces `sysconfig.lkg` fallback.
pub const SYSCONFIG_MAX_DIRTY_BOOTS: u8 = 2;

/// Attached Tier-1 P-384 X.509 trailer magic appended immediately after 384-byte [`SysConfigBlob`].
pub const SYSCONFIG_PKI_ATTACHED_MAGIC: [u8; 8] = *b"DFSPKI1\0";

/// Expected JSON bundle schema string inside attached/detached `SysConfigPki` bundles.
pub const SYSCONFIG_PKI_SCHEMA: &str = "dinoforge.sysconfig.pki.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysConfigVerifyError {
    InvalidLength,
    SchemaOrBounds(SysConfigError),
    PayloadShaMismatch,
    SignatureMissing,
    SignatureInvalid,
    GenerationRollback,
    BootFallbackExhausted,
    PkiPolicyViolation,
    PkiRevoked,
    PkiChainOrValidity,
}

/// Honest kernel PKI trust state for `DinoSysConfig` (`ArtifactClass::Tier1Driver`, `1.3.6.1.4.1.61337.1.1`).
/// Unsigned configurations in permissive dev mode return [`Self::UnlockedDev`], NEVER spoofing [`Self::Verified`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SysConfigPkiTrustState {
    Verified {
        tier: PkiTier,
        subject_cn: Option<String>,
        serial_hex: String,
    },
    UnlockedDev {
        reason: &'static str,
    },
}

/// Parsed Tier-1 ECDSA P-384 X.509 signature trailer (`DFSPKI1\0`) extracted from `sysconfig.bin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysConfigPkiTrailer {
    pub schema: String,
    pub tier: u8,
    pub policy_oid: String,
    pub blob_sha384: String,
    pub signature_der: Vec<u8>,
    pub cert_chain_pem: String,
    pub crl_pem: Option<String>,
}

/// Kernel verification policy & trust anchors for Tier-1 `DinoSysConfig` P-384 bundles.
pub struct SysConfigPkiTrustConfig<'a> {
    pub custom_root_pem_or_der: Option<&'a [u8]>,
    pub tier1_cas_pem_or_der: &'a [&'a [u8]],
    pub crls_pem_or_der: &'a [&'a [u8]],
    pub clock: ValidityClock,
    pub enforcing: bool,
}

impl<'a> SysConfigPkiTrustConfig<'a> {
    pub const fn enforcing_pinned(clock: ValidityClock) -> Self {
        Self {
            custom_root_pem_or_der: None,
            tier1_cas_pem_or_der: &[],
            crls_pem_or_der: &[],
            clock,
            enforcing: true,
        }
    }

    pub const fn dev_pinned(clock: ValidityClock) -> Self {
        Self {
            custom_root_pem_or_der: None,
            tier1_cas_pem_or_der: &[],
            crls_pem_or_der: &[],
            clock,
            enforcing: false,
        }
    }

    pub const fn custom_root(
        root_pem_or_der: &'a [u8],
        clock: ValidityClock,
        enforcing: bool,
    ) -> Self {
        Self {
            custom_root_pem_or_der: Some(root_pem_or_der),
            tier1_cas_pem_or_der: &[],
            crls_pem_or_der: &[],
            clock,
            enforcing,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysConfigSwapReport {
    pub generation: u64,
    pub rcu_epoch: u64,
    pub kernel_ro_va: u64,
    pub phys_pa: u64,
    pub reboot_required: bool,
    pub hw_ro_mapped: bool,
    pub signed_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootFallbackReport {
    pub blob: SysConfigBlob,
    pub fallback_to_lkg: bool,
    pub signed_verified: bool,
}

/// Bootloader handoff layout mapped at [`SYSCONFIG_BOOT_HANDOFF_VADDR`] by `dinoforge/boot`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysConfigBootHandoff {
    pub magic: [u8; 8],
    pub usable_ram_bytes: u64,
    pub fallback_used: u8,
    pub dirty_boot_count: u8,
    pub signed_verified: u8,
    pub _pad: [u8; 5],
    pub _reserved: [u8; 40],
    pub blob: SysConfigBlob,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysConfigBootInitReport {
    pub handoff_present: bool,
    pub fallback_used: bool,
    pub signed_verified: bool,
    pub generation: u64,
    pub usable_ram_bytes: u64,
    pub kernel_ro_va: u64,
}
