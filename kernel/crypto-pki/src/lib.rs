#![no_std]

//! Pure `#![no_std]` + `alloc` ECDSA P-384 X.509 Chain, 5-Tier OID, and CRL Verifier
//! for the DinoForgeOS kernel.

extern crate alloc;

pub mod chain_verify;
pub mod crl;
pub mod der;
pub mod error;
pub mod p384;
pub mod root_ca;
pub mod tier_policy;
pub mod x509;
pub mod x509_parse;

pub use crl::X509Crl;
pub use der::parse_pem_blocks;
pub use error::{PkiError, Result};
pub use p384::{verify_ecdsa_p256_sha256, verify_ecdsa_p384_sha384};
pub use root_ca::{
    PINNED_ROOT_CA_PEM, PINNED_ROOT_CA_SHA256, pinned_root_ca, verify_pinned_root_ca,
};
pub use tier_policy::{ArtifactClass, PkiTier, PkiVerifier, TlsUsage, VerifiedChain};
pub use x509::{
    BasicConstraints, DINOFORGE_ROOT_CA_CN, KeyUsageBits, OID_DINOFORGE_TIER_0,
    OID_DINOFORGE_TIER_1, OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3, OID_DINOFORGE_TIER_4,
    OID_KP_CLIENT_AUTH, OID_KP_CODE_SIGNING, OID_KP_SERVER_AUTH, ValidityClock, X509Certificate,
};
