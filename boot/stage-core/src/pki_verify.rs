//! Tier-0 Verified Boot policy evaluation and ECDSA P-384 / SHA-384 verification.
//!
//! Pins ONLY public X.509 certificates (`dinoforge-root-ca.crt` and `dinoforge-tier0-kernel-ca.crt`)
//! — never private key material.

use alloc::string::String;

use kernel_crypto_pki::{
    ArtifactClass, PkiError, PkiTier, PkiVerifier, ValidityClock, VerifiedChain, X509Certificate,
};

use crate::sig_envelope::parse_cert_bundle;
pub use crate::sig_envelope::{
    BootVerifyError, DINO_SIG_END_MAGIC, DINO_SIG_FLAG_TIER0_CA_SIGNER, DINO_SIG_FOOTER_LEN,
    DINO_SIG_HEADER_LEN, DINO_SIG_HEADER_MAGIC, DINO_SIG_MAX_ENVELOPE_BYTES, DINO_SIG_VERSION,
    DinoSigHeader, ParsedDinoSig, encode_envelope, parse_envelope, split_attached_trailer,
};

/// Public PEM of the pinned `DinoForgeOS Root CA`.
#[cfg(not(feature = "ephemeral-test-trust"))]
pub const PINNED_ROOT_CA_PEM: &str = include_str!("../../../config/certs/dinoforge-root-ca.crt");
#[cfg(feature = "ephemeral-test-trust")]
pub const PINNED_ROOT_CA_PEM: &str = include_str!(env!("STAGE1_TEST_ROOT_CERT_FILE"));

/// Public PEM of the pinned `DinoForgeOS Tier-0 Kernel CA`.
#[cfg(not(feature = "ephemeral-test-trust"))]
pub const PINNED_TIER0_CA_PEM: &str = include_str!("../../../config/certs/dinoforge-tier0-kernel-ca.crt");
#[cfg(feature = "ephemeral-test-trust")]
pub const PINNED_TIER0_CA_PEM: &str = include_str!(env!("STAGE1_TEST_TIER0_CERT_FILE"));

/// Early-boot monotonic floor (2025-01-01T00:00:00Z) used when firmware RTC is untrusted.
pub const BOOT_MONOTONIC_FLOOR_UNIX: u64 = 1_735_689_600;

/// ARM64/Switch Linux-style `Image` magic (`"ARM\x64"` at offset `0x38`).
pub const ARM64_IMAGE_MAGIC_OFFSET: usize = 0x38;
pub const ARM64_IMAGE_MAGIC: [u8; 4] = *b"ARM\x64";

/// Magic for read-only verified boot handoff page (`"DFVBOOT1"` LE).
pub const BOOT_VERIFY_HANDOFF_MAGIC: u64 = u64::from_le_bytes(*b"DFVBOOT1");

/// Virtual address where `BootVerifyHandoff` is mapped read-only (`R--`) for the kernel.
pub const BOOT_VERIFY_HANDOFF_VADDR: u64 = 0xFFFF_D000_0000_1000;

/// Verification policy configured for bootloader execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BootVerifyPolicy {
    /// Hard-refuse unsigned, tampered, revoked, or wrong-tier kernels.
    Enforcing = 1,
    /// Allow genuinely unsigned local development builds with honest `UnlockedDev` attestation;
    /// still reject malformed, tampered, or wrong-tier signatures.
    UnlockedDev = 0,
}

/// Honest attestation status communicated to the kernel via `BootInfo::_pad0[0]` and handoff page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BootVerifyStatus {
    /// Unsigned dev/local kernel booted under `UnlockedDev` policy (never falsified as `Verified`).
    UnlockedDev = 0,
    /// Kernel payload cryptographically verified under `DinoForgeOS Root CA -> Tier-0 Kernel CA`.
    Verified = 1,
}

/// Read-only (`R--`) boot verification handoff structure mapped at `BOOT_VERIFY_HANDOFF_VADDR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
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

impl BootVerifyHandoff {
    pub fn from_outcome(outcome: &BootVerifyOutcome) -> Self {
        Self {
            magic: BOOT_VERIFY_HANDOFF_MAGIC,
            version: DINO_SIG_VERSION,
            status: outcome.status as u8,
            policy: outcome.policy as u8,
            tier: outcome.tier.map(|t| t as u8).unwrap_or(0xFF),
            signature_present: u8::from(outcome.signature_present),
            payload_len: outcome.payload_len as u64,
            _reserved: [0; 40],
        }
    }
}

/// Outcome returned after verifying (or permitting dev-unsigned) kernel boot artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootVerifyOutcome {
    pub status: BootVerifyStatus,
    pub policy: BootVerifyPolicy,
    pub payload_len: usize,
    pub tier: Option<PkiTier>,
    pub signature_present: bool,
    pub signer_cn: Option<String>,
}

/// Constructs a `#![no_std]` `PkiVerifier` anchored to the pinned `DinoForgeOS Root CA`
/// and pre-loaded with the pinned public `DinoForgeOS Tier-0 Kernel CA`.
pub fn pinned_tier0_verifier(clock: ValidityClock) -> Result<PkiVerifier, BootVerifyError> {
    #[cfg(not(feature = "ephemeral-test-trust"))]
    let mut verifier = PkiVerifier::with_pinned_root(clock)?;
    #[cfg(feature = "ephemeral-test-trust")]
    let mut verifier = PkiVerifier::with_custom_root(
        X509Certificate::from_pem_or_der(PINNED_ROOT_CA_PEM.as_bytes())?,
        clock,
    )?;
    let tier0_ca = X509Certificate::from_pem_or_der(PINNED_TIER0_CA_PEM.as_bytes())?;
    verifier.add_tier_ca(PkiTier::Tier0Kernel, tier0_ca, clock)?;
    Ok(verifier)
}

/// Resolves `BootVerifyPolicy` from optional `BOOT.POLICY` text or `MACHINE.TOML` content.
pub fn parse_boot_policy(
    policy_bytes: Option<&[u8]>,
    machine_toml: Option<&[u8]>,
) -> BootVerifyPolicy {
    if let Some(raw) = policy_bytes
        && let Ok(text) = core::str::from_utf8(raw)
    {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.eq_ignore_ascii_case("enforcing")
                || trimmed.eq_ignore_ascii_case("verified_boot=enforcing")
                || trimmed.eq_ignore_ascii_case("verified_boot = \"enforcing\"")
            {
                return BootVerifyPolicy::Enforcing;
            }
            if trimmed.eq_ignore_ascii_case("unlocked")
                || trimmed.eq_ignore_ascii_case("unlocked_dev")
                || trimmed.eq_ignore_ascii_case("permissive")
            {
                return BootVerifyPolicy::UnlockedDev;
            }
        }
    }

    if let Some(raw) = machine_toml
        && let Ok(text) = core::str::from_utf8(raw)
    {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == "verified_boot"
                && v.trim().trim_matches('"').eq_ignore_ascii_case("enforcing")
            {
                return BootVerifyPolicy::Enforcing;
            }
        }
    }

    BootVerifyPolicy::UnlockedDev
}

fn verify_parsed_tier0_sig(
    verifier: &PkiVerifier,
    payload: &[u8],
    parsed: &ParsedDinoSig<'_>,
    clock: ValidityClock,
) -> Result<(PkiTier, Option<String>), BootVerifyError> {
    if parsed.header.payload_len != payload.len() as u64 {
        return Err(BootVerifyError::PayloadLengthMismatch {
            expected: parsed.header.payload_len,
            actual: payload.len() as u64,
        });
    }
    if parsed.header.tier != PkiTier::Tier0Kernel as u32 {
        return Err(BootVerifyError::TierViolation(alloc::format!(
            "envelope declares tier={} instead of Tier-0 Kernel (0)",
            parsed.header.tier
        )));
    }

    let signer_cert = X509Certificate::from_pem_or_der(parsed.signer_cert_bytes)?;
    let signer_tiers = PkiTier::tiers_of(&signer_cert);
    if signer_tiers.contains(&PkiTier::Tier4Tls) {
        return Err(BootVerifyError::TierViolation(
            "Tier-4 TLS certificate is strictly forbidden from Tier-0 kernel signing".into(),
        ));
    }
    if signer_tiers.as_slice() != [PkiTier::Tier0Kernel] {
        return Err(BootVerifyError::TierViolation(alloc::format!(
            "signer certificate policies {:?} do not strictly match Tier-0 Kernel",
            signer_tiers
        )));
    }
    if !signer_cert.has_code_signing_eku() {
        return Err(BootVerifyError::TierViolation(
            "Tier-0 signer certificate missing id-kp-codeSigning EKU".into(),
        ));
    }
    if let Some(ku) = signer_cert.key_usage
        && !ku.digital_signature
    {
        return Err(BootVerifyError::TierViolation(
            "Tier-0 signer certificate missing digitalSignature KeyUsage".into(),
        ));
    }

    let intermediates = parse_cert_bundle(parsed.chain_bytes)?;
    let signer_is_ca = signer_cert.basic_constraints.is_some_and(|bc| bc.is_ca);

    if signer_is_ca {
        let mut local_verifier = verifier.clone();
        local_verifier.add_tier_ca(PkiTier::Tier0Kernel, signer_cert.clone(), clock)?;
        if local_verifier.is_serial_revoked(&signer_cert.serial_number) {
            return Err(PkiError::CertificateRevoked {
                serial_hex: signer_cert.serial_hex(),
            }
            .into());
        }
        signer_cert.verify_payload_signature(payload, parsed.sig_der)?;
        Ok((PkiTier::Tier0Kernel, signer_cert.subject_cn))
    } else {
        let verified: VerifiedChain = verifier.verify_artifact_signature(
            &signer_cert,
            &intermediates,
            ArtifactClass::Tier0Kernel,
            payload,
            parsed.sig_der,
            clock,
        )?;
        Ok((verified.tier, verified.leaf.subject_cn))
    }
}

/// Verifies a kernel image against `verifier`, checking an attached `.dinoforge.sig` trailer first
/// and otherwise falling back to `detached_sig`.
pub fn verify_kernel_with_verifier<'a>(
    verifier: &PkiVerifier,
    image: &'a [u8],
    detached_sig: Option<&[u8]>,
    policy: BootVerifyPolicy,
    clock: ValidityClock,
) -> Result<(&'a [u8], BootVerifyOutcome), BootVerifyError> {
    if let Some((payload, parsed)) = split_attached_trailer(image)? {
        let (tier, signer_cn) = verify_parsed_tier0_sig(verifier, payload, &parsed, clock)?;
        return Ok((
            payload,
            BootVerifyOutcome {
                status: BootVerifyStatus::Verified,
                policy,
                payload_len: payload.len(),
                tier: Some(tier),
                signature_present: true,
                signer_cn,
            },
        ));
    }

    if let Some(sig_bytes) = detached_sig {
        let parsed = parse_envelope(sig_bytes)?;
        let (tier, signer_cn) = verify_parsed_tier0_sig(verifier, image, &parsed, clock)?;
        return Ok((
            image,
            BootVerifyOutcome {
                status: BootVerifyStatus::Verified,
                policy,
                payload_len: image.len(),
                tier: Some(tier),
                signature_present: true,
                signer_cn,
            },
        ));
    }

    match policy {
        BootVerifyPolicy::Enforcing => Err(BootVerifyError::MissingSignature),
        BootVerifyPolicy::UnlockedDev => Ok((
            image,
            BootVerifyOutcome {
                status: BootVerifyStatus::UnlockedDev,
                policy,
                payload_len: image.len(),
                tier: None,
                signature_present: false,
                signer_cn: None,
            },
        )),
    }
}

/// Convenience helper using the compiled-in pinned `DinoForgeOS Root CA` + `Tier-0 Kernel CA`.
pub fn verify_kernel_image<'a>(
    image: &'a [u8],
    detached_sig: Option<&[u8]>,
    policy: BootVerifyPolicy,
    clock: ValidityClock,
) -> Result<(&'a [u8], BootVerifyOutcome), BootVerifyError> {
    let verifier = pinned_tier0_verifier(clock)?;
    verify_kernel_with_verifier(&verifier, image, detached_sig, policy, clock)
}

/// Early-boot wrapper using `ValidityClock::MonotonicFloor(BOOT_MONOTONIC_FLOOR_UNIX)`.
pub fn verify_kernel_image_early<'a>(
    image: &'a [u8],
    detached_sig: Option<&[u8]>,
    policy: BootVerifyPolicy,
) -> Result<(&'a [u8], BootVerifyOutcome), BootVerifyError> {
    verify_kernel_image(
        image,
        detached_sig,
        policy,
        ValidityClock::MonotonicFloor(BOOT_MONOTONIC_FLOOR_UNIX),
    )
}

/// Verifies an ARM64/Switch Linux-style `Image` payload (`"ARM\x64"` at offset `0x38`).
pub fn verify_arm64_image_with_verifier<'a>(
    verifier: &PkiVerifier,
    image: &'a [u8],
    detached_sig: Option<&[u8]>,
    policy: BootVerifyPolicy,
    clock: ValidityClock,
) -> Result<(&'a [u8], BootVerifyOutcome), BootVerifyError> {
    let (payload, outcome) =
        verify_kernel_with_verifier(verifier, image, detached_sig, policy, clock)?;
    if payload.len() < ARM64_IMAGE_MAGIC_OFFSET + 4
        || payload[ARM64_IMAGE_MAGIC_OFFSET..ARM64_IMAGE_MAGIC_OFFSET + 4] != ARM64_IMAGE_MAGIC
    {
        return Err(BootVerifyError::InvalidArm64ImageHeader);
    }
    Ok((payload, outcome))
}

/// Verifies an ARM64/Switch `Image` payload against the compiled-in pinned Root + Tier-0 CA.
pub fn verify_arm64_image<'a>(
    image: &'a [u8],
    detached_sig: Option<&[u8]>,
    policy: BootVerifyPolicy,
    clock: ValidityClock,
) -> Result<(&'a [u8], BootVerifyOutcome), BootVerifyError> {
    let verifier = pinned_tier0_verifier(clock)?;
    verify_arm64_image_with_verifier(&verifier, image, detached_sig, policy, clock)
}
