use alloc::vec;
use alloc::vec::Vec;
use kernel_crypto_pki::{
    ArtifactClass, PkiError, PkiTier, PkiVerifier, ValidityClock, X509Certificate,
};
use runtime_abi::elf_sig::{
    DINO_SIG_FLAG_DIGEST_SHA384, DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE, ElfSigLocation,
    ElfVerifyPolicy, ParsedDinoSig, TrustTier, find_elf64_signature, visit_elf64_covered_payload,
};
use runtime_abi::syscall::Errno;

use super::sha384::{ElfTrustVerdict, Sha384Hasher, compute_publisher_spki_sha256};

fn parse_cert_bundle_bytes(bytes: &[u8]) -> Result<Vec<X509Certificate>, PkiError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(text) = core::str::from_utf8(bytes)
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        let mut out = Vec::new();
        let begin_marker = "-----BEGIN CERTIFICATE-----";
        let end_marker = "-----END CERTIFICATE-----";
        let mut cursor = 0usize;
        while let Some(rel_start) = text[cursor..].find(begin_marker) {
            let start = cursor + rel_start;
            let rel_end = text[start..]
                .find(end_marker)
                .ok_or_else(|| PkiError::InvalidPem("unterminated PEM block".into()))?;
            let end = start + rel_end + end_marker.len();
            out.push(X509Certificate::from_pem_or_der(
                text[start..end].as_bytes(),
            )?);
            cursor = end;
        }
        return Ok(out);
    }
    Ok(vec![X509Certificate::from_pem_or_der(bytes)?])
}

pub(super) fn validate_parsed_sig_envelope<'a>(
    verifier: &PkiVerifier,
    parsed: &ParsedDinoSig<'a>,
    required_class: Option<ArtifactClass>,
) -> Result<(X509Certificate, Vec<X509Certificate>, ArtifactClass, TrustTier), Errno> {
    let signer_cert =
        X509Certificate::from_pem_or_der(parsed.signer_cert_bytes).map_err(|_| Errno::Perm)?;
    let intermediates = parse_cert_bundle_bytes(parsed.chain_bytes).map_err(|_| Errno::Perm)?;

    if parsed.header.tier >= PkiTier::Tier4Tls as u32
        || PkiTier::tiers_of(&signer_cert).contains(&PkiTier::Tier4Tls)
    {
        return Err(Errno::Perm);
    }

    let declared_trust =
        TrustTier::from_pki_tier_raw(parsed.header.tier).ok_or(Errno::Perm)?;
    let artifact_class = match declared_trust {
        TrustTier::Tier0Kernel => ArtifactClass::Tier0Kernel,
        TrustTier::Tier1Driver => ArtifactClass::Tier1Driver,
        TrustTier::Tier2System => ArtifactClass::Tier2System,
        TrustTier::Tier3VerifiedApp => ArtifactClass::Tier3App,
        TrustTier::UnlockedDevSandbox => return Err(Errno::Perm),
    };

    if let Some(req) = required_class
        && artifact_class != req
    {
        return Err(Errno::Perm);
    }

    if verifier.is_serial_revoked(&signer_cert.serial_number) {
        return Err(Errno::Perm);
    }
    for ca in &intermediates {
        if verifier.is_serial_revoked(&ca.serial_number) {
            return Err(Errno::Perm);
        }
    }

    Ok((signer_cert, intermediates, artifact_class, declared_trust))
}

/// Verifies an in-memory ELF64 binary's `.dinoforge.sig` signature via `PkiVerifier`.
pub fn verify_elf64_signature_bytes(
    verifier: &PkiVerifier,
    elf: &[u8],
    required_class: Option<ArtifactClass>,
    clock: ValidityClock,
    policy: ElfVerifyPolicy,
) -> Result<ElfTrustVerdict, Errno> {
    let sig_found = find_elf64_signature(elf).map_err(|_| Errno::Perm)?;
    let Some((sig_loc, parsed)) = sig_found else {
        return match policy {
            ElfVerifyPolicy::Enforcing => Err(Errno::Perm),
            ElfVerifyPolicy::UnlockedDev => Ok(ElfTrustVerdict::unlocked_dev_sandbox()),
        };
    };

    let (signer_cert, intermediates, artifact_class, declared_trust) =
        validate_parsed_sig_envelope(verifier, &parsed, required_class)?;

    let verified = if (parsed.header.flags & DINO_SIG_FLAG_DIGEST_SHA384) != 0 {
        let mut hasher = Sha384Hasher::new();
        let covered_len =
            visit_elf64_covered_payload(elf, sig_loc, parsed.header.flags, |chunk| {
                hasher.update(chunk);
            })
            .map_err(|_| Errno::Perm)?;
        if covered_len != parsed.header.payload_len {
            return Err(Errno::Perm);
        }
        let digest = hasher.finalize();
        verifier
            .verify_artifact_signature(
                &signer_cert,
                &intermediates,
                artifact_class,
                &digest,
                parsed.sig_der,
                clock,
            )
            .map_err(|_| Errno::Perm)?
    } else if (parsed.header.flags & DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE) == 0
        && matches!(sig_loc, ElfSigLocation::AttachedTrailer { .. })
    {
        let ElfSigLocation::AttachedTrailer { offset, .. } = sig_loc else {
            unreachable!();
        };
        if offset as u64 != parsed.header.payload_len {
            return Err(Errno::Perm);
        }
        verifier
            .verify_artifact_signature(
                &signer_cert,
                &intermediates,
                artifact_class,
                &elf[..offset],
                parsed.sig_der,
                clock,
            )
            .map_err(|_| Errno::Perm)?
    } else {
        let mut covered = Vec::new();
        let covered_len =
            visit_elf64_covered_payload(elf, sig_loc, parsed.header.flags, |chunk| {
                covered.extend_from_slice(chunk);
            })
            .map_err(|_| Errno::Perm)?;
        if covered_len != parsed.header.payload_len {
            return Err(Errno::Perm);
        }
        verifier
            .verify_artifact_signature(
                &signer_cert,
                &intermediates,
                artifact_class,
                &covered,
                parsed.sig_der,
                clock,
            )
            .map_err(|_| Errno::Perm)?
    };

    let verified_trust =
        TrustTier::from_pki_tier_raw(verified.tier as u32).ok_or(Errno::Perm)?;
    if verified_trust != declared_trust {
        return Err(Errno::Perm);
    }

    let spki_sha256 = compute_publisher_spki_sha256(&verified.leaf);
    let serial_hex = verified.leaf.serial_hex();
    Ok(ElfTrustVerdict {
        trust_tier: verified_trust,
        signature_present: true,
        publisher_spki_sha256: spki_sha256,
        has_publisher_identity: true,
        publisher_cn: verified.leaf.subject_cn,
        leaf_serial_hex: Some(serial_hex),
    })
}
