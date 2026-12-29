use crate::DriverMeta;
use kernel_hal::HalError;

/// DinoFS File-Based Encryption (FBE) Protection Classes (iOS + Android model).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionClass {
    Plain = 0,
    /// Class D (Android DE): unlocked at boot once Secure Boot PCRs pass (`/config/`, boot services)
    DeviceD = 1,
    /// Class S (Per-Service): bound to service binary hash (`/data/services/<svc>/`)
    ServiceS = 2,
    /// Class C (Android CE / iOS AFU): unlocked on user login (`/users/<u>/files/`, `apps/`)
    UserAfuC = 3,
    /// Class A (iOS Complete Vault): zeroized from RAM instantly on lock (`/users/<u>/vault/`)
    UserVaultA = 4,
}

impl ProtectionClass {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::DeviceD,
            2 => Self::ServiceS,
            3 => Self::UserAfuC,
            4 => Self::UserVaultA,
            _ => Self::Plain,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SecurityCapabilities {
    pub vendor: &'static str,
    pub chip_name: &'static str,
    pub hw_tpm2: bool,
    pub amd_sev_snp: bool,
    pub apple_sep_pac: bool,
    pub measured_boot: bool,
    pub hw_rng: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct AttestationQuote {
    pub pcr_root: [u8; 32],
    pub signature: [u8; 32],
    pub sev_snp_active: bool,
    pub measured_boot: bool,
}

/// Silicon-specific CRTP leaf trait implemented by TPM 2.0, AMD PSP/SEV-SNP, and Apple SEP.
pub trait SecurityHw: DriverMeta {
    fn hw_capabilities(&self) -> SecurityCapabilities;
    fn hw_random_32(&mut self) -> [u8; 32];
    fn hw_derive_huk(&mut self) -> [u8; 32];
    fn hw_extend_pcr(&mut self, pcr_index: u8, digest: &[u8; 32]) -> Result<(), HalError>;
    fn hw_sign_quote(&mut self, pcr_root: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32];
}

#[derive(Clone, Copy)]
pub(crate) struct KeySlot {
    pub(crate) active: bool,
    pub(crate) id: u16,
    pub(crate) key: [u8; 32],
}

impl KeySlot {
    pub(crate) const EMPTY: Self = Self {
        active: false,
        id: 0,
        key: [0; 32],
    };

    pub(crate) fn zeroize(&mut self) {
        self.active = false;
        self.id = 0;
        for b in self.key.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}
