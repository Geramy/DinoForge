use alloc::string::String;
use alloc::vec::Vec;
use kernel_crypto_pki::{PkiError, PkiTier, PkiVerifier, ValidityClock, X509Certificate};
use kernel_driver_kit::sec_crtp::hash_256;
use runtime_abi::elf_sig::TrustTier;

use super::{
    PINNED_TIER0_CA_PEM, PINNED_TIER1_CA_PEM, PINNED_TIER2_CA_PEM, PINNED_TIER3_CA_PEM,
};

/// Monotonic floor timestamp (2025-01-01T00:00:00Z) for early-boot verification before RTC sync.
pub const EXEC_MONOTONIC_FLOOR_UNIX: u64 = 1_735_689_600;

/// Maximum ELF size eagerly loaded into heap for non-`DIGEST_SHA384` in-memory verification.
pub const MAX_EAGER_SIG_VERIFY_BYTES: u64 = 16 * 1024 * 1024;

/// Streaming FIPS 180-4 SHA-384 hasher (`#![no_std]`, bounded 128-byte block buffer).
#[derive(Clone)]
pub struct Sha384Hasher {
    state: [u64; 8],
    block: [u8; 128],
    block_len: usize,
    total_bytes: u128,
}

impl Default for Sha384Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha384Hasher {
    pub const fn new() -> Self {
        Self {
            state: [
                0xcbbb9d5dc1059ed8,
                0x629a292a367cd507,
                0x9159015a3070dd17,
                0x152fecd8f70e5939,
                0x67332667ffc00b31,
                0x8eb44a8768581511,
                0xdb0c2e0d64f98fa7,
                0x47b5481dbefa4fa4,
            ],
            block: [0u8; 128],
            block_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u128);
        if self.block_len > 0 {
            let need = 128 - self.block_len;
            let take = data.len().min(need);
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 128 {
                crate::sysconfig_rt::sha512_compress(&mut self.state, &self.block);
                self.block_len = 0;
            }
        }
        while data.len() >= 128 {
            let blk: &[u8; 128] = data[..128].try_into().unwrap();
            crate::sysconfig_rt::sha512_compress(&mut self.state, blk);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 48] {
        let bit_len = self.total_bytes.saturating_mul(8);
        let rem = self.block_len;
        self.block[rem] = 0x80;
        if rem + 1 <= 112 {
            self.block[rem + 1..112].fill(0);
            self.block[112..128].copy_from_slice(&bit_len.to_be_bytes());
            crate::sysconfig_rt::sha512_compress(&mut self.state, &self.block);
        } else {
            self.block[rem + 1..128].fill(0);
            crate::sysconfig_rt::sha512_compress(&mut self.state, &self.block);
            let mut pad = [0u8; 128];
            pad[112..128].copy_from_slice(&bit_len.to_be_bytes());
            crate::sysconfig_rt::sha512_compress(&mut self.state, &pad);
        }
        let mut out = [0u8; 48];
        for i in 0..6 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_be_bytes());
        }
        out
    }
}

/// Cryptographic ELF64 trust outcome bound onto the process kernel security token (`SandboxContext`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfTrustVerdict {
    pub trust_tier: TrustTier,
    pub signature_present: bool,
    pub publisher_spki_sha256: [u8; 32],
    pub has_publisher_identity: bool,
    pub publisher_cn: Option<String>,
    pub leaf_serial_hex: Option<String>,
}

impl ElfTrustVerdict {
    pub const fn unlocked_dev_sandbox() -> Self {
        Self {
            trust_tier: TrustTier::UnlockedDevSandbox,
            signature_present: false,
            publisher_spki_sha256: [0; 32],
            has_publisher_identity: false,
            publisher_cn: None,
            leaf_serial_hex: None,
        }
    }
}

/// Constructs a `#![no_std]` `PkiVerifier` anchored on the pinned `DinoForgeOS Root CA` and
/// pre-loaded with the pinned Tier-0, Tier-1, Tier-2, and Tier-3 public CA certificates.
pub fn pinned_exec_pki_verifier(clock: ValidityClock) -> Result<PkiVerifier, PkiError> {
    let mut verifier = PkiVerifier::with_pinned_root(clock)?;
    for (tier, pem) in [
        (PkiTier::Tier0Kernel, PINNED_TIER0_CA_PEM),
        (PkiTier::Tier1Driver, PINNED_TIER1_CA_PEM),
        (PkiTier::Tier2System, PINNED_TIER2_CA_PEM),
        (PkiTier::Tier3App, PINNED_TIER3_CA_PEM),
    ] {
        let ca = X509Certificate::from_pem_or_der(pem.as_bytes())?;
        verifier.add_tier_ca(tier, ca, clock)?;
    }
    Ok(verifier)
}

/// Computes a deterministic SHA-256 publisher fingerprint over a verified X.509 certificate's
/// SPKI algorithm, curve OID, and SEC1 uncompressed public key.
pub fn compute_publisher_spki_sha256(cert: &X509Certificate) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        cert.spki_alg_oid.len()
            + cert.spki_curve_oid.as_deref().map_or(0, str::len)
            + cert.public_key_bytes.len()
            + 4,
    );
    buf.extend_from_slice(cert.spki_alg_oid.as_bytes());
    buf.push(0);
    if let Some(ref c) = cert.spki_curve_oid {
        buf.extend_from_slice(c.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&cert.public_key_bytes);
    hash_256(&buf, b"DF-SPKI-V1")
}
