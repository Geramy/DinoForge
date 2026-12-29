use sha2::{Digest, Sha256};

use crate::error::{PkiError, Result};
use crate::x509::{DINOFORGE_ROOT_CA_CN, ValidityClock, X509Certificate};

/// Public PEM of the pinned `DinoForgeOS Root CA` (`config/certs/dinoforge-root-ca.crt`).
/// Contains ONLY the public X.509 certificate — NEVER any private key material.
pub const PINNED_ROOT_CA_PEM: &str =
    include_str!("../../../../config/certs/dinoforge-root-ca.crt");

/// Pinned SHA-256 fingerprint of the DER-encoded `DinoForgeOS Root CA` certificate:
/// `A3:1D:F6:84:4C:75:E4:19:87:9A:98:B7:78:02:80:74:06:84:12:D8:70:D6:4A:64:2D:1B:0B:38:93:76:FC:69`.
pub const PINNED_ROOT_CA_SHA256: [u8; 32] = [
    0xa3, 0x1d, 0xf6, 0x84, 0x4c, 0x75, 0xe4, 0x19, 0x87, 0x9a, 0x98, 0xb7, 0x78, 0x02, 0x80, 0x74,
    0x06, 0x84, 0x12, 0xd8, 0x70, 0xd6, 0x4a, 0x64, 0x2d, 0x1b, 0x0b, 0x38, 0x93, 0x76, 0xfc, 0x69,
];

/// Parses, fingerprint-pins, and self-verifies the built-in public `DinoForgeOS Root CA`.
pub fn pinned_root_ca(clock: ValidityClock) -> Result<X509Certificate> {
    let root = X509Certificate::from_pem_or_der(PINNED_ROOT_CA_PEM.as_bytes())?;
    verify_pinned_root_ca(&root, clock)?;
    Ok(root)
}

/// Verifies that `root` matches [`PINNED_ROOT_CA_SHA256`], has `CN=DinoForgeOS Root CA`,
/// `BasicConstraints CA:TRUE`, valid key usage, validity window, and valid P-384 self-signature.
pub fn verify_pinned_root_ca(root: &X509Certificate, clock: ValidityClock) -> Result<()> {
    let digest: [u8; 32] = Sha256::digest(&root.raw_der).into();
    if digest != PINNED_ROOT_CA_SHA256 {
        return Err(PkiError::RootPinMismatch);
    }
    validate_root_ca_invariants(root, clock)
}

pub(crate) fn validate_root_ca_invariants(
    root: &X509Certificate,
    clock: ValidityClock,
) -> Result<()> {
    root.check_validity(clock)?;
    let bc = root.basic_constraints.ok_or_else(|| {
        PkiError::PolicyViolation("Root CA missing BasicConstraints".into())
    })?;
    if !bc.is_ca {
        return Err(PkiError::PolicyViolation(
            "Root CA must declare BasicConstraints CA:TRUE".into(),
        ));
    }
    if let Some(ku) = root.key_usage
        && !ku.key_cert_sign
    {
        return Err(PkiError::PolicyViolation(
            "Root CA missing keyCertSign KeyUsage".into(),
        ));
    }
    if root.subject_cn.as_deref() != Some(DINOFORGE_ROOT_CA_CN) {
        return Err(PkiError::PolicyViolation(alloc::format!(
            "Root CA CN must be '{DINOFORGE_ROOT_CA_CN}', got {:?}",
            root.subject_cn
        )));
    }
    if root.issuer_raw != root.subject_raw {
        return Err(PkiError::ChainError("Root CA must be self-issued".into()));
    }
    root.verify_signature_by(root)
}
