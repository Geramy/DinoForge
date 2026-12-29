//! Tier-1 Driver, Firmware Blob & Manifest ECDSA P-384 Verification (`#![no_std]`).
//!
//! Enforces DinoForgeOS 5-Tier PKI isolation for hardware drivers, firmware binaries, and
//! firmware manifests against **Tier-1 Driver & SysConfig CA (`1.3.6.1.4.1.61337.1.1`)** via
//! `kernel_crypto_pki::PkiVerifier`.

pub mod envelope;
pub mod verifier;

pub use envelope::{
    FIRMWARE_ENVELOPE_HEADER_LEN, FIRMWARE_ENVELOPE_MAGIC, FIRMWARE_ENVELOPE_VERSION,
    FirmwareSignatureEnvelope,
};
pub use verifier::{FirmwareVerificationReport, FirmwareVerifier, Tier1ArtifactVerifier};

use alloc::string::String;
use kernel_crypto_pki::PkiError;

/// Artifact kind carried inside a signed Tier-1 envelope or detached verification call.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedArtifactKind {
    FirmwareBlob = 1,
    FirmwareManifest = 2,
    DriverModule = 3,
}

impl SignedArtifactKind {
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::FirmwareBlob),
            2 => Some(Self::FirmwareManifest),
            3 => Some(Self::DriverModule),
            _ => None,
        }
    }
}

/// Boot/loader enforcement policy for Tier-1 driver & firmware verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationMode {
    /// Production enforcement: rejects unsigned, tampered, revoked, expired, or wrong-tier blobs.
    Enforcing,
    /// Explicit developer opt-in: allows unsigned/untrusted blobs ONLY as `UnlockedDev`,
    /// never falsifying `Verified`, while still rejecting explicitly revoked certificates.
    UnlockedDev,
}

/// Honest cryptographic trust state reported by [`FirmwareVerifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustState {
    /// Cryptographically verified against Tier-1 Driver CA (`1.3.6.1.4.1.61337.1.1`) + CRL.
    Verified,
    /// Loaded under explicit `VerificationMode::UnlockedDev` opt-in without Tier-1 verification.
    UnlockedDev,
}

/// Errors returned by Tier-1 firmware/driver envelope parsing and PKI verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirmwarePkiError {
    MalformedEnvelope(&'static str),
    UnsignedArtifact,
    RevokedCertificate(String),
    Pki(PkiError),
}

impl From<PkiError> for FirmwarePkiError {
    #[inline]
    fn from(err: PkiError) -> Self {
        match err {
            PkiError::CertificateRevoked { serial_hex } => Self::RevokedCertificate(serial_hex),
            other => Self::Pki(other),
        }
    }
}
