use super::envelope::{FIRMWARE_ENVELOPE_MAGIC, FirmwareSignatureEnvelope};
use super::{FirmwarePkiError, SignedArtifactKind, TrustState, VerificationMode};
use alloc::string::String;
use alloc::vec::Vec;
use kernel_crypto_pki::{
    ArtifactClass, PkiTier, PkiVerifier, ValidityClock, X509Certificate,
};

/// Verification report returned by [`Tier1ArtifactVerifier`] / [`FirmwareVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareVerificationReport {
    pub trust: TrustState,
    pub kind: SignedArtifactKind,
    pub tier: Option<PkiTier>,
    pub leaf_subject_cn: Option<String>,
    pub leaf_serial: Vec<u8>,
    pub payload_len: usize,
}

/// Static trait (zero `dyn`) implemented by Tier-1 firmware, manifest, and driver verifiers.
pub trait Tier1ArtifactVerifier {
    /// Verifies a signed envelope containing payload, ECDSA P-384 DER signature, and X.509 chain.
    fn verify_signed_envelope(
        &self,
        envelope_bytes: &[u8],
    ) -> Result<FirmwareVerificationReport, FirmwarePkiError>;

    /// Verifies a raw payload with optional detached signature + leaf/intermediate cert bytes.
    fn verify_detached(
        &self,
        kind: SignedArtifactKind,
        payload: &[u8],
        signature_der: Option<&[u8]>,
        leaf_cert_bytes: Option<&[u8]>,
        intermediate_cert_bytes: Option<&[u8]>,
    ) -> Result<FirmwareVerificationReport, FirmwarePkiError>;
}

/// Shared `#![no_std]` Tier-1 Driver & Firmware PKI Verifier (`1.3.6.1.4.1.61337.1.1`).
pub struct FirmwareVerifier<'a> {
    pki: &'a PkiVerifier,
    mode: VerificationMode,
    clock: ValidityClock,
}

impl<'a> FirmwareVerifier<'a> {
    #[inline]
    pub const fn new(pki: &'a PkiVerifier, mode: VerificationMode, clock: ValidityClock) -> Self {
        Self { pki, mode, clock }
    }

    #[inline]
    pub const fn mode(&self) -> VerificationMode {
        self.mode
    }

    #[inline]
    pub const fn clock(&self) -> ValidityClock {
        self.clock
    }

    /// Parses and verifies either a `DFPKI1` signed envelope or (when unsigned) enforces
    /// `VerificationMode::Enforcing` vs `VerificationMode::UnlockedDev`.
    pub fn verify_optional_envelope(
        &self,
        kind: SignedArtifactKind,
        raw_bytes: &[u8],
    ) -> Result<FirmwareVerificationReport, FirmwarePkiError> {
        if raw_bytes.len() >= 8 && raw_bytes[0..8] == FIRMWARE_ENVELOPE_MAGIC {
            return self.verify_signed_envelope(raw_bytes);
        }
        match self.mode {
            VerificationMode::Enforcing => Err(FirmwarePkiError::UnsignedArtifact),
            VerificationMode::UnlockedDev => Ok(FirmwareVerificationReport {
                trust: TrustState::UnlockedDev,
                kind,
                tier: None,
                leaf_subject_cn: None,
                leaf_serial: Vec::new(),
                payload_len: raw_bytes.len(),
            }),
        }
    }

    fn verify_cryptographic_tier1(
        &self,
        kind: SignedArtifactKind,
        payload: &[u8],
        signature_der: &[u8],
        leaf_cert_bytes: &[u8],
        intermediate_cert_bytes: &[u8],
    ) -> Result<FirmwareVerificationReport, FirmwarePkiError> {
        let leaf = X509Certificate::from_pem_or_der(leaf_cert_bytes)?;
        if self.pki.is_serial_revoked(&leaf.serial_number) {
            return Err(FirmwarePkiError::RevokedCertificate(leaf.serial_hex()));
        }
        let mut intermediates = Vec::new();
        if !intermediate_cert_bytes.is_empty() {
            let ca = X509Certificate::from_pem_or_der(intermediate_cert_bytes)?;
            if self.pki.is_serial_revoked(&ca.serial_number) {
                return Err(FirmwarePkiError::RevokedCertificate(ca.serial_hex()));
            }
            intermediates.push(ca);
        }
        let chain = self.pki.verify_artifact_signature(
            &leaf,
            &intermediates,
            ArtifactClass::Tier1Driver,
            payload,
            signature_der,
            self.clock,
        )?;
        Ok(FirmwareVerificationReport {
            trust: TrustState::Verified,
            kind,
            tier: Some(chain.tier),
            leaf_subject_cn: chain.leaf.subject_cn,
            leaf_serial: chain.leaf.serial_number,
            payload_len: payload.len(),
        })
    }
}

impl<'a> Tier1ArtifactVerifier for FirmwareVerifier<'a> {
    fn verify_signed_envelope(
        &self,
        envelope_bytes: &[u8],
    ) -> Result<FirmwareVerificationReport, FirmwarePkiError> {
        let env = match FirmwareSignatureEnvelope::parse(envelope_bytes) {
            Ok(env) => env,
            Err(FirmwarePkiError::UnsignedArtifact)
                if self.mode == VerificationMode::UnlockedDev =>
            {
                return Ok(FirmwareVerificationReport {
                    trust: TrustState::UnlockedDev,
                    kind: SignedArtifactKind::FirmwareBlob,
                    tier: None,
                    leaf_subject_cn: None,
                    leaf_serial: Vec::new(),
                    payload_len: 0,
                });
            }
            Err(e) => return Err(e),
        };
        match self.verify_cryptographic_tier1(
            env.kind,
            env.payload,
            env.signature_der,
            env.leaf_cert_bytes,
            env.intermediate_cert_bytes,
        ) {
            Ok(report) => Ok(report),
            Err(FirmwarePkiError::RevokedCertificate(s)) => {
                Err(FirmwarePkiError::RevokedCertificate(s))
            }
            Err(_) if self.mode == VerificationMode::UnlockedDev => Ok(FirmwareVerificationReport {
                trust: TrustState::UnlockedDev,
                kind: env.kind,
                tier: None,
                leaf_subject_cn: None,
                leaf_serial: Vec::new(),
                payload_len: env.payload.len(),
            }),
            Err(e) => Err(e),
        }
    }

    fn verify_detached(
        &self,
        kind: SignedArtifactKind,
        payload: &[u8],
        signature_der: Option<&[u8]>,
        leaf_cert_bytes: Option<&[u8]>,
        intermediate_cert_bytes: Option<&[u8]>,
    ) -> Result<FirmwareVerificationReport, FirmwarePkiError> {
        let (Some(sig), Some(leaf)) = (signature_der, leaf_cert_bytes) else {
            return match self.mode {
                VerificationMode::Enforcing => Err(FirmwarePkiError::UnsignedArtifact),
                VerificationMode::UnlockedDev => Ok(FirmwareVerificationReport {
                    trust: TrustState::UnlockedDev,
                    kind,
                    tier: None,
                    leaf_subject_cn: None,
                    leaf_serial: Vec::new(),
                    payload_len: payload.len(),
                }),
            };
        };
        let int_bytes = intermediate_cert_bytes.unwrap_or(&[]);
        match self.verify_cryptographic_tier1(kind, payload, sig, leaf, int_bytes) {
            Ok(report) => Ok(report),
            Err(FirmwarePkiError::RevokedCertificate(s)) => {
                Err(FirmwarePkiError::RevokedCertificate(s))
            }
            Err(_) if self.mode == VerificationMode::UnlockedDev => Ok(FirmwareVerificationReport {
                trust: TrustState::UnlockedDev,
                kind,
                tier: None,
                leaf_subject_cn: None,
                leaf_serial: Vec::new(),
                payload_len: payload.len(),
            }),
            Err(e) => Err(e),
        }
    }
}
