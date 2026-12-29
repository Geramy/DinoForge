use alloc::format;
use alloc::vec::Vec;

use crate::error::{PkiError, Result};
use crate::tier_policy::{PkiTier, PkiVerifier};
use crate::x509::{ValidityClock, X509Certificate};

pub(crate) fn verify_chain_common(
    verifier: &PkiVerifier,
    leaf: &X509Certificate,
    supplied_intermediates: &[X509Certificate],
    required_tier: PkiTier,
    is_code_signing: bool,
    clock: ValidityClock,
) -> Result<Vec<X509Certificate>> {
    verifier.root_ca.check_validity(clock)?;
    if verifier.is_serial_revoked(&verifier.root_ca.serial_number) {
        return Err(PkiError::CertificateRevoked {
            serial_hex: verifier.root_ca.serial_hex(),
        });
    }

    leaf.check_validity(clock)?;
    if verifier.is_serial_revoked(&leaf.serial_number) {
        return Err(PkiError::CertificateRevoked {
            serial_hex: leaf.serial_hex(),
        });
    }
    if let Some(bc) = leaf.basic_constraints
        && bc.is_ca
    {
        return Err(PkiError::PolicyViolation(
            "leaf certificate must have BasicConstraints CA:FALSE".into(),
        ));
    }
    if let Some(ku) = leaf.key_usage
        && !ku.digital_signature
    {
        return Err(PkiError::PolicyViolation(
            "leaf certificate KeyUsage missing digitalSignature".into(),
        ));
    }

    let mut pool: Vec<&X509Certificate> = supplied_intermediates.iter().collect();
    for ca in verifier.tier_cas.values() {
        if !pool.iter().any(|c| c.raw_der == ca.raw_der) {
            pool.push(ca);
        }
    }

    if leaf.issuer_raw == verifier.root_ca.subject_raw {
        leaf.verify_signature_by(&verifier.root_ca)?;
        return Ok(Vec::new());
    }

    let mut verified_ints = Vec::new();
    let mut current = leaf;

    for depth in 0..4usize {
        let issuer = pool
            .iter()
            .copied()
            .find(|ca| ca.subject_raw == current.issuer_raw)
            .ok_or_else(|| {
                PkiError::ChainError(format!(
                    "missing intermediate CA for '{}'",
                    current.subject_cn.as_deref().unwrap_or("<leaf>")
                ))
            })?;

        if verifier.is_serial_revoked(&issuer.serial_number) {
            return Err(PkiError::CertificateRevoked {
                serial_hex: issuer.serial_hex(),
            });
        }
        if verified_ints
            .iter()
            .any(|c: &X509Certificate| c.raw_der == issuer.raw_der)
        {
            return Err(PkiError::ChainError("cycle in certificate chain".into()));
        }

        issuer.check_validity(clock)?;
        let bc = issuer.basic_constraints.ok_or_else(|| {
            PkiError::PolicyViolation("intermediate CA missing BasicConstraints".into())
        })?;
        if !bc.is_ca {
            return Err(PkiError::PolicyViolation(
                "intermediate certificate must have BasicConstraints CA:TRUE".into(),
            ));
        }
        if let Some(pl) = bc.path_len_constraint
            && (depth as u32) > pl
        {
            return Err(PkiError::PolicyViolation(format!(
                "BasicConstraints pathlen={pl} exceeded at depth {depth}"
            )));
        }
        if let Some(ku) = issuer.key_usage
            && !ku.key_cert_sign
        {
            return Err(PkiError::PolicyViolation(
                "intermediate CA missing keyCertSign KeyUsage".into(),
            ));
        }

        let int_tiers = PkiTier::tiers_of(issuer);
        if int_tiers.is_empty() || !int_tiers.contains(&required_tier) {
            return Err(PkiError::PolicyViolation(format!(
                "intermediate CA '{}' tier {:?} does not match required tier {:?}",
                issuer.subject_cn.as_deref().unwrap_or("<ca>"),
                int_tiers,
                required_tier
            )));
        }
        if is_code_signing {
            if !issuer.ext_key_usage.is_empty() && !issuer.has_code_signing_eku() {
                return Err(PkiError::PolicyViolation(
                    "intermediate CA EKU omits id-kp-codeSigning".into(),
                ));
            }
        } else if issuer.has_code_signing_eku() {
            return Err(PkiError::PolicyViolation(
                "Tier-4 TLS intermediate CA must NOT carry id-kp-codeSigning EKU".into(),
            ));
        }

        current.verify_signature_by(issuer)?;
        verified_ints.push(issuer.clone());

        if issuer.issuer_raw == verifier.root_ca.subject_raw {
            if let Some(root_bc) = verifier.root_ca.basic_constraints
                && let Some(root_pl) = root_bc.path_len_constraint
                && (verified_ints.len() as u32) - 1 > root_pl
            {
                return Err(PkiError::PolicyViolation(
                    "Root CA pathlen constraint exceeded".into(),
                ));
            }
            issuer.verify_signature_by(&verifier.root_ca)?;
            return Ok(verified_ints);
        }
        current = issuer;
    }

    Err(PkiError::ChainError(
        "certificate chain exceeded max depth without reaching Root CA".into(),
    ))
}

pub(crate) fn validate_intermediate_ca(
    ca: &X509Certificate,
    root: &X509Certificate,
    expected_tier: PkiTier,
    clock: ValidityClock,
) -> Result<()> {
    ca.check_validity(clock)?;
    let bc = ca
        .basic_constraints
        .ok_or_else(|| PkiError::PolicyViolation("tier CA missing BasicConstraints".into()))?;
    if !bc.is_ca {
        return Err(PkiError::PolicyViolation(
            "tier CA must have BasicConstraints CA:TRUE".into(),
        ));
    }
    if let Some(ku) = ca.key_usage
        && !ku.key_cert_sign
    {
        return Err(PkiError::PolicyViolation(
            "tier CA missing keyCertSign KeyUsage".into(),
        ));
    }
    let tiers = PkiTier::tiers_of(ca);
    if !tiers.contains(&expected_tier) {
        return Err(PkiError::PolicyViolation(format!(
            "tier CA missing expected policy OID {}",
            expected_tier.oid_str()
        )));
    }
    if expected_tier == PkiTier::Tier4Tls && ca.has_code_signing_eku() {
        return Err(PkiError::PolicyViolation(
            "Tier-4 TLS CA must NOT carry id-kp-codeSigning EKU".into(),
        ));
    }
    if expected_tier != PkiTier::Tier4Tls
        && !ca.ext_key_usage.is_empty()
        && !ca.has_code_signing_eku()
    {
        return Err(PkiError::PolicyViolation(
            "code-signing tier CA EKU missing id-kp-codeSigning".into(),
        ));
    }
    if ca.issuer_raw != root.subject_raw {
        return Err(PkiError::ChainError(
            "tier CA issuer does not match Root CA subject".into(),
        ));
    }
    ca.verify_signature_by(root)
}

pub(crate) fn resolve_single_tier(cert: &X509Certificate, role: &str) -> Result<PkiTier> {
    let tiers = PkiTier::tiers_of(cert);
    match tiers.as_slice() {
        [t] => Ok(*t),
        [] => Err(PkiError::PolicyViolation(format!(
            "{role} certificate missing DinoForgeOS tier policy OID (1.3.6.1.4.1.61337.1.<tier>)"
        ))),
        _ => Err(PkiError::PolicyViolation(format!(
            "{role} certificate declares ambiguous multiple tier OIDs: {tiers:?}"
        ))),
    }
}
