/// ELF64 section name carrying the `.dinoforge.sig` envelope (`DFSIG01\0` ... `DFSIGEND`).
pub const DINOFORGE_SIG_SECTION_NAME: &str = ".dinoforge.sig";

/// Envelope start magic: `"DFSIG01\0"`.
pub const DINO_SIG_HEADER_MAGIC: [u8; 8] = *b"DFSIG01\0";

/// Envelope end magic: `"DFSIGEND"`.
pub const DINO_SIG_END_MAGIC: [u8; 8] = *b"DFSIGEND";

/// Supported `.dinoforge.sig` format version.
pub const DINO_SIG_VERSION: u32 = 1;

/// Fixed 40-byte little-endian envelope header size.
pub const DINO_SIG_HEADER_LEN: usize = 40;

/// Fixed 16-byte little-endian envelope footer size (`total_len: u64` + `DFSIGEND`).
pub const DINO_SIG_FOOTER_LEN: usize = 16;

/// Envelope flag: signer certificate is the Tier-0 Intermediate CA directly (e.g., SSH oracle).
pub const DINO_SIG_FLAG_TIER0_CA_SIGNER: u32 = 1 << 0;

/// Envelope flag: covered payload uses canonical ELF64 `Ehdr + Phdr[] + PT_LOAD` byte stream
/// (prefix `"DFELFPT1"`, invariant under `llvm-objcopy --add-section` and `strip`).
pub const DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE: u32 = 1 << 1;

/// Envelope flag: ECDSA signature covers the 48-byte SHA-384 digest of the canonical payload.
pub const DINO_SIG_FLAG_DIGEST_SHA384: u32 = 1 << 2;

/// Bitmask of all recognized `.dinoforge.sig` header flags.
pub const DINO_SIG_FLAGS_VALID_MASK: u32 = DINO_SIG_FLAG_TIER0_CA_SIGNER
    | DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE
    | DINO_SIG_FLAG_DIGEST_SHA384;

/// Maximum `.dinoforge.sig` envelope size in bytes (256 KiB).
pub const DINO_SIG_MAX_ENVELOPE_BYTES: usize = 256 * 1024;

/// Domain prefix prepended to canonical `DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE` streams.
pub const DINO_ELF_PT_LOAD_COVERAGE_DOMAIN: [u8; 8] = *b"DFELFPT1";

/// Read-only (`R--`) boot verification handoff magic (`"DFVBOOT1"` LE).
pub const BOOT_VERIFY_HANDOFF_MAGIC: u64 = u64::from_le_bytes(*b"DFVBOOT1");

/// Virtual address where `BootVerifyHandoff` is mapped read-only (`R--`) for the kernel.
pub const BOOT_VERIFY_HANDOFF_VADDR: u64 = 0xFFFF_D000_0000_1000;

/// SysV `auxv` keys propagated from kernel `exec` to `/lib/ld-dino.so`.
pub const AT_DINO_BOOT_CAP: u64 = 0x4449_4e4f;
pub const AT_DINO_TRUST_TIER: u64 = 0x4449_4e50;
pub const AT_DINO_VERIFY_POLICY: u64 = 0x4449_4e51;
pub const AT_DINO_BOOT_STATUS: u64 = 0x4449_4e52;

/// Process and artifact trust tier bound into kernel `SandboxContext` and `auxv`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustTier {
    Tier0Kernel = 0,
    Tier1Driver = 1,
    Tier2System = 2,
    Tier3VerifiedApp = 3,
    UnlockedDevSandbox = 4,
}

impl TrustTier {
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Tier0Kernel),
            1 => Some(Self::Tier1Driver),
            2 => Some(Self::Tier2System),
            3 => Some(Self::Tier3VerifiedApp),
            4 => Some(Self::UnlockedDevSandbox),
            _ => None,
        }
    }

    #[inline]
    pub const fn from_pki_tier_raw(pki_tier: u32) -> Option<Self> {
        match pki_tier {
            0 => Some(Self::Tier0Kernel),
            1 => Some(Self::Tier1Driver),
            2 => Some(Self::Tier2System),
            3 => Some(Self::Tier3VerifiedApp),
            _ => None,
        }
    }

    #[inline]
    pub const fn may_call_os_broker(self) -> bool {
        matches!(
            self,
            Self::Tier0Kernel | Self::Tier1Driver | Self::Tier2System
        )
    }

    #[inline]
    pub const fn is_cryptographically_verified(self) -> bool {
        !matches!(self, Self::UnlockedDevSandbox)
    }
}

/// ELF / DSO signature enforcement policy (`UnlockedDev` Developer Mode vs `Enforcing`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfVerifyPolicy {
    UnlockedDev = 0,
    Enforcing = 1,
}

impl ElfVerifyPolicy {
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::UnlockedDev),
            1 => Some(Self::Enforcing),
            _ => None,
        }
    }
}

/// Honest bootloader attestation state matching `dinoforge/boot/src/kernel_sig.rs`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootVerifyStatus {
    UnlockedDev = 0,
    Verified = 1,
}

impl BootVerifyStatus {
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::UnlockedDev),
            1 => Some(Self::Verified),
            _ => None,
        }
    }
}

/// Read-only (`R--`) boot verification handoff mapped by `boot` at [`BOOT_VERIFY_HANDOFF_VADDR`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootVerifyHandoff {
    pub magic: u64,
    pub version: u32,
    pub status: u8,
    pub policy: u8,
    pub tier: u8,
    pub signature_present: u8,
    pub payload_len: u64,
    pub _reserved: [u8; 40],
}

const _: () = {
    assert!(core::mem::size_of::<BootVerifyHandoff>() == 64);
    assert!(core::mem::align_of::<BootVerifyHandoff>() == 8);
};

impl BootVerifyHandoff {
    #[inline]
    pub const fn empty_dev() -> Self {
        Self {
            magic: BOOT_VERIFY_HANDOFF_MAGIC,
            version: DINO_SIG_VERSION,
            status: BootVerifyStatus::UnlockedDev as u8,
            policy: ElfVerifyPolicy::UnlockedDev as u8,
            tier: 0xFF,
            signature_present: 0,
            payload_len: 0,
            _reserved: [0; 40],
        }
    }

    #[inline]
    pub fn validate(&self) -> bool {
        self.magic == BOOT_VERIFY_HANDOFF_MAGIC
            && self.version == DINO_SIG_VERSION
            && BootVerifyStatus::from_u8(self.status).is_some()
            && ElfVerifyPolicy::from_u8(self.policy).is_some()
    }

    #[inline]
    pub const fn is_verified_boot(&self) -> bool {
        self.magic == BOOT_VERIFY_HANDOFF_MAGIC
            && self.version == DINO_SIG_VERSION
            && self.status == BootVerifyStatus::Verified as u8
            && self.signature_present != 0
            && self.tier == TrustTier::Tier0Kernel as u8
    }
}

/// Decoded `.dinoforge.sig` 40-byte envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DinoSigHeader {
    pub version: u32,
    pub tier: u32,
    pub payload_len: u64,
    pub signer_cert_len: u32,
    pub chain_len: u32,
    pub sig_len: u32,
    pub flags: u32,
}

/// Zero-copy view over a parsed `.dinoforge.sig` envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedDinoSig<'a> {
    pub header: DinoSigHeader,
    pub signer_cert_bytes: &'a [u8],
    pub chain_bytes: &'a [u8],
    pub sig_der: &'a [u8],
}

/// Location where `.dinoforge.sig` was extracted inside an ELF64 binary or DSO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfSigLocation {
    Section { offset: usize, size: usize },
    AttachedTrailer { offset: usize, size: usize },
}

/// Errors encountered while encoding, locating, or parsing `.dinoforge.sig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DinoSigParseError {
    TooShort,
    TooLarge,
    BadStartMagic,
    BadFooter,
    UnsupportedVersion,
    MissingSignerOrSig,
    LengthOverflow,
    LengthMismatch,
    UnknownFlags,
    InvalidElf,
    BufferTooSmall,
}
