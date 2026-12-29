use super::json_no_std::{decode_base64_no_std, extract_json_string_field, extract_json_u64_field};
use super::types::{
    SYSCONFIG_PKI_ATTACHED_MAGIC, SYSCONFIG_PKI_SCHEMA, SysConfigPkiTrailer,
    SysConfigPkiTrustConfig, SysConfigPkiTrustState, SysConfigVerifyError,
};
use super::verify::{parse_blob_bytes, verify_candidate_blob};
use alloc::vec::Vec;
use kernel_crypto_pki::{
    ArtifactClass, OID_DINOFORGE_TIER_1, PkiError, PkiTier, PkiVerifier, X509Certificate, X509Crl,
    parse_pem_blocks,
};
use runtime_abi::sysconfig::SysConfigBlob;

/// Parses either a plain 384-byte `SysConfigBlob` or an extended `DFSPKI1\0` container carrying
/// an attached Tier-1 ECDSA P-384 X.509 signature bundle trailer.
pub fn parse_sysconfig_with_pki_trailer(
    raw: &[u8],
) -> Result<(SysConfigBlob, Option<SysConfigPkiTrailer>), SysConfigVerifyError> {
    let expected = core::mem::size_of::<SysConfigBlob>();
    if raw.len() < expected {
        return Err(SysConfigVerifyError::InvalidLength);
    }
    let blob = parse_blob_bytes(&raw[..expected])?;
    if raw.len() == expected {
        return Ok((blob, None));
    }
    if raw.len() < expected + 16 || raw[expected..expected + 8] != SYSCONFIG_PKI_ATTACHED_MAGIC {
        return Err(SysConfigVerifyError::InvalidLength);
    }
    let json_len = u32::from_le_bytes([
        raw[expected + 8],
        raw[expected + 9],
        raw[expected + 10],
        raw[expected + 11],
    ]) as usize;
    let payload_start = expected + 16;
    if payload_start.checked_add(json_len) != Some(raw.len()) {
        return Err(SysConfigVerifyError::InvalidLength);
    }
    let json_str = core::str::from_utf8(&raw[payload_start..])
        .map_err(|_| SysConfigVerifyError::SignatureInvalid)?;
    let trailer = parse_pki_bundle_json_no_std(json_str)?;
    Ok((blob, Some(trailer)))
}

/// Strictly verifies a Tier-1 ECDSA P-384 X.509 signature bundle over `blob` via
/// `kernel_crypto_pki::PkiVerifier` (`ArtifactClass::Tier1Driver`, `1.3.6.1.4.1.61337.1.1`).
pub fn verify_candidate_pki_tier1(
    blob: &SysConfigBlob,
    trailer: Option<&SysConfigPkiTrailer>,
    cfg: &SysConfigPkiTrustConfig<'_>,
) -> Result<SysConfigPkiTrustState, SysConfigVerifyError> {
    let Some(t) = trailer else {
        if cfg.enforcing {
            return Err(SysConfigVerifyError::SignatureMissing);
        }
        return Ok(SysConfigPkiTrustState::UnlockedDev {
            reason: "unsigned SysConfig in permissive dev mode",
        });
    };

    if t.schema != SYSCONFIG_PKI_SCHEMA || t.tier != 1 || t.policy_oid != OID_DINOFORGE_TIER_1 {
        return Err(SysConfigVerifyError::PkiPolicyViolation);
    }

    let cert_ders = parse_pem_blocks(&t.cert_chain_pem, "CERTIFICATE")
        .map_err(|_| SysConfigVerifyError::PkiChainOrValidity)?;
    if cert_ders.is_empty() {
        return Err(SysConfigVerifyError::PkiChainOrValidity);
    }
    let mut certs = Vec::with_capacity(cert_ders.len());
    for der in &cert_ders {
        let cert = X509Certificate::from_der(der)
            .map_err(|_| SysConfigVerifyError::PkiChainOrValidity)?;
        certs.push(cert);
    }
    let leaf = &certs[0];
    let intermediates = &certs[1..];

    let mut verifier = match cfg.custom_root_pem_or_der {
        Some(root_raw) => {
            let root = X509Certificate::from_pem_or_der(root_raw).map_err(map_pki_error)?;
            PkiVerifier::with_custom_root(root, cfg.clock).map_err(map_pki_error)?
        }
        None => PkiVerifier::with_pinned_root(cfg.clock).map_err(map_pki_error)?,
    };

    for ca_raw in cfg.tier1_cas_pem_or_der {
        if let Ok(text) = core::str::from_utf8(ca_raw)
            && text.contains("-----BEGIN CERTIFICATE-----")
        {
            let ders = parse_pem_blocks(text, "CERTIFICATE").map_err(map_pki_error)?;
            for d in ders {
                let ca = X509Certificate::from_der(&d).map_err(map_pki_error)?;
                verifier
                    .add_tier_ca(PkiTier::Tier1Driver, ca, cfg.clock)
                    .map_err(map_pki_error)?;
            }
        } else {
            let ca = X509Certificate::from_der(ca_raw).map_err(map_pki_error)?;
            verifier
                .add_tier_ca(PkiTier::Tier1Driver, ca, cfg.clock)
                .map_err(map_pki_error)?;
        }
    }

    for ca in intermediates {
        if ca.basic_constraints.is_some_and(|bc| bc.is_ca)
            && ca.issuer_raw == verifier.root_ca.subject_raw
            && PkiTier::tiers_of(ca) == [PkiTier::Tier1Driver]
        {
            let _ = verifier.add_tier_ca(PkiTier::Tier1Driver, ca.clone(), cfg.clock);
        }
    }

    if let Some(ref crl_pem) = t.crl_pem {
        add_crls_no_std(&mut verifier, crl_pem.as_bytes())?;
    }
    for crl_raw in cfg.crls_pem_or_der {
        add_crls_no_std(&mut verifier, crl_raw)?;
    }

    let verified = verifier
        .verify_artifact_signature(
            leaf,
            intermediates,
            ArtifactClass::Tier1Driver,
            blob.as_bytes(),
            &t.signature_der,
            cfg.clock,
        )
        .map_err(map_pki_error)?;

    let serial_hex = verified.leaf.serial_hex();
    Ok(SysConfigPkiTrustState::Verified {
        tier: verified.tier,
        subject_cn: verified.leaf.subject_cn,
        serial_hex,
    })
}

/// Verifies an attached `sysconfig.bin` (plain 384B or `DFSPKI1\0` container) end-to-end:
/// ABI bounds, RAM budget, SHA-256 digest, Ed25519 (if configured), and Tier-1 P-384 X.509 PKI.
pub fn verify_attached_sysconfig_container(
    raw: &[u8],
    current: Option<&SysConfigBlob>,
    ram_bytes: u64,
    release_mode: bool,
    ed25519_vk: Option<&[u8; 32]>,
    pki_cfg: &SysConfigPkiTrustConfig<'_>,
) -> Result<(SysConfigBlob, bool, SysConfigPkiTrustState), SysConfigVerifyError> {
    let (blob, trailer) = parse_sysconfig_with_pki_trailer(raw)?;
    let ed_verified = verify_candidate_blob(&blob, current, ram_bytes, release_mode, ed25519_vk)?;
    let pki_state = verify_candidate_pki_tier1(&blob, trailer.as_ref(), pki_cfg)?;
    Ok((blob, ed_verified, pki_state))
}

fn map_pki_error(err: PkiError) -> SysConfigVerifyError {
    match err {
        PkiError::CertificateRevoked { .. } => SysConfigVerifyError::PkiRevoked,
        PkiError::PolicyViolation(_) => SysConfigVerifyError::PkiPolicyViolation,
        PkiError::InvalidSignature(_) => SysConfigVerifyError::SignatureInvalid,
        PkiError::ExpiredOrNotYetValid { .. }
        | PkiError::ChainError(_)
        | PkiError::RootPinMismatch
        | PkiError::InvalidCertificate(_)
        | PkiError::InvalidCrl(_)
        | PkiError::InvalidDer(_)
        | PkiError::InvalidPem(_) => SysConfigVerifyError::PkiChainOrValidity,
    }
}

fn add_crls_no_std(verifier: &mut PkiVerifier, raw: &[u8]) -> Result<(), SysConfigVerifyError> {
    if let Ok(text) = core::str::from_utf8(raw)
        && text.contains("-----BEGIN X509 CRL-----")
    {
        let ders = parse_pem_blocks(text, "X509 CRL").map_err(map_pki_error)?;
        for d in ders {
            let crl = X509Crl::from_der(&d).map_err(map_pki_error)?;
            verifier.add_verified_crl(crl).map_err(map_pki_error)?;
        }
    } else {
        let crl = X509Crl::from_der(raw).map_err(map_pki_error)?;
        verifier.add_verified_crl(crl).map_err(map_pki_error)?;
    }
    Ok(())
}

fn parse_pki_bundle_json_no_std(json: &str) -> Result<SysConfigPkiTrailer, SysConfigVerifyError> {
    let schema = extract_json_string_field(json, "schema")
        .ok_or(SysConfigVerifyError::SignatureInvalid)?;
    let policy_oid = extract_json_string_field(json, "policy_oid")
        .ok_or(SysConfigVerifyError::SignatureInvalid)?;
    let blob_sha384 = extract_json_string_field(json, "blob_sha384")
        .ok_or(SysConfigVerifyError::SignatureInvalid)?;
    let sig_b64 = extract_json_string_field(json, "signature_der_b64")
        .ok_or(SysConfigVerifyError::SignatureInvalid)?;
    let cert_chain_pem = extract_json_string_field(json, "cert_chain_pem")
        .ok_or(SysConfigVerifyError::SignatureInvalid)?;
    let crl_pem = extract_json_string_field(json, "crl_pem");
    let tier_u64 = extract_json_u64_field(json, "tier")
        .ok_or(SysConfigVerifyError::SignatureInvalid)?;
    let tier = u8::try_from(tier_u64).map_err(|_| SysConfigVerifyError::PkiPolicyViolation)?;
    let signature_der = decode_base64_no_std(&sig_b64)
        .ok_or(SysConfigVerifyError::SignatureInvalid)?;

    Ok(SysConfigPkiTrailer {
        schema,
        tier,
        policy_oid,
        blob_sha384,
        signature_der,
        cert_chain_pem,
        crl_pem,
    })
}
