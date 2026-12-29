use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use der::asn1::BitStringRef;
use der::{AnyRef, Decode, Encode, Reader, SliceReader};

use crate::der::{
    encode_lower_hex, parse_algorithm_identifier, parse_pem_blocks, strip_leading_zeros,
};
use crate::error::{PkiError, Result};
use crate::p384::{verify_ecdsa_p256_sha256, verify_ecdsa_p384_sha384};
use crate::x509_parse::parse_tbs_certificate;

pub const DINOFORGE_ROOT_CA_CN: &str = "DinoForgeOS Root CA";

pub const OID_DINOFORGE_TIER_0: &str = "1.3.6.1.4.1.61337.1.0";
pub const OID_DINOFORGE_TIER_1: &str = "1.3.6.1.4.1.61337.1.1";
pub const OID_DINOFORGE_TIER_2: &str = "1.3.6.1.4.1.61337.1.2";
pub const OID_DINOFORGE_TIER_3: &str = "1.3.6.1.4.1.61337.1.3";
pub const OID_DINOFORGE_TIER_4: &str = "1.3.6.1.4.1.61337.1.4";

pub const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub const OID_SECP384R1: &str = "1.3.132.0.34";
pub const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
pub const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
pub const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";

pub const OID_KP_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
pub const OID_KP_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
pub const OID_KP_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";

/// Parsed X.509 `BasicConstraints` extension (`2.5.29.19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicConstraints {
    pub is_ca: bool,
    pub path_len_constraint: Option<u32>,
}

/// Parsed X.509 `KeyUsage` extension (`2.5.29.15`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyUsageBits {
    pub digital_signature: bool,
    pub non_repudiation: bool,
    pub key_encipherment: bool,
    pub key_cert_sign: bool,
    pub crl_sign: bool,
}

/// Validity evaluation strategy (`UnixTime` wall clock vs `MonotonicFloor` early-boot).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidityClock {
    UnixTime(u64),
    MonotonicFloor(u64),
}

/// Parsed X.509 v3 certificate (`#![no_std]` + `alloc`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Certificate {
    pub raw_der: Vec<u8>,
    pub tbs_raw: Vec<u8>,
    pub version: u8,
    pub serial_number: Vec<u8>,
    pub signature_alg_oid: String,
    pub issuer_raw: Vec<u8>,
    pub subject_raw: Vec<u8>,
    pub subject_cn: Option<String>,
    pub not_before: u64,
    pub not_after: u64,
    pub spki_alg_oid: String,
    pub spki_curve_oid: Option<String>,
    pub public_key_bytes: Vec<u8>,
    pub basic_constraints: Option<BasicConstraints>,
    pub key_usage: Option<KeyUsageBits>,
    pub ext_key_usage: Vec<String>,
    pub certificate_policies: Vec<String>,
    pub signature_bytes: Vec<u8>,
}

impl X509Certificate {
    /// Parses either PEM (`-----BEGIN CERTIFICATE-----`) or raw DER bytes.
    pub fn from_pem_or_der(input: &[u8]) -> Result<Self> {
        if let Ok(text) = core::str::from_utf8(input)
            && text.contains("-----BEGIN CERTIFICATE-----")
        {
            let ders = parse_pem_blocks(text, "CERTIFICATE")?;
            let first = ders
                .into_iter()
                .next()
                .ok_or_else(|| PkiError::InvalidPem("empty PEM certificate".into()))?;
            return Self::from_der(&first);
        }
        Self::from_der(input)
    }

    /// Parses a DER-encoded X.509 certificate.
    pub fn from_der(der_bytes: &[u8]) -> Result<Self> {
        let mut reader = SliceReader::new(der_bytes)
            .map_err(|e| PkiError::InvalidDer(format!("invalid certificate DER: {e}")))?;
        let cert = reader
            .sequence(|outer| {
                let tbs_any = AnyRef::decode(outer)?;
                let tbs_raw = tbs_any.to_der()?;
                let sig_alg_oid = parse_algorithm_identifier(outer)?.0;
                let sig_bits = BitStringRef::decode(outer)?;
                let signature_bytes = sig_bits.raw_bytes().to_vec();
                parse_tbs_certificate(&tbs_raw, der_bytes.to_vec(), sig_alg_oid, signature_bytes)
            })
            .map_err(|e| PkiError::InvalidCertificate(format!("X.509 decode failed: {e}")))?;

        if !reader.is_finished() {
            return Err(PkiError::InvalidDer(
                "trailing bytes after X.509 certificate".into(),
            ));
        }
        Ok(cert)
    }

    pub fn normalized_serial(&self) -> &[u8] {
        strip_leading_zeros(&self.serial_number)
    }

    pub fn serial_hex(&self) -> String {
        encode_lower_hex(self.normalized_serial())
    }

    pub fn has_code_signing_eku(&self) -> bool {
        self.ext_key_usage.iter().any(|o| o == OID_KP_CODE_SIGNING)
    }

    pub fn has_server_auth_eku(&self) -> bool {
        self.ext_key_usage.iter().any(|o| o == OID_KP_SERVER_AUTH)
    }

    pub fn has_client_auth_eku(&self) -> bool {
        self.ext_key_usage.iter().any(|o| o == OID_KP_CLIENT_AUTH)
    }

    pub fn check_validity(&self, clock: ValidityClock) -> Result<()> {
        if self.not_before > self.not_after {
            return Err(PkiError::InvalidCertificate(
                "notBefore exceeds notAfter".into(),
            ));
        }
        match clock {
            ValidityClock::UnixTime(now_unix) => {
                if now_unix < self.not_before || now_unix > self.not_after {
                    return Err(PkiError::ExpiredOrNotYetValid {
                        subject: self
                            .subject_cn
                            .clone()
                            .unwrap_or_else(|| "<unknown>".into()),
                        now_unix,
                    });
                }
            }
            ValidityClock::MonotonicFloor(floor_unix) => {
                if floor_unix > self.not_after {
                    return Err(PkiError::ExpiredOrNotYetValid {
                        subject: self
                            .subject_cn
                            .clone()
                            .unwrap_or_else(|| "<unknown>".into()),
                        now_unix: floor_unix,
                    });
                }
            }
        }
        Ok(())
    }

    /// Verifies this certificate's ECDSA signature against `issuer`'s public key.
    pub fn verify_signature_by(&self, issuer: &X509Certificate) -> Result<()> {
        verify_ecdsa_by_alg(
            &self.signature_alg_oid,
            issuer.spki_curve_oid.as_deref(),
            &issuer.public_key_bytes,
            &self.tbs_raw,
            &self.signature_bytes,
        )
    }

    /// Verifies a detached signature created by this certificate's key over `payload`.
    pub fn verify_payload_signature(&self, payload: &[u8], signature_der: &[u8]) -> Result<()> {
        if self.spki_alg_oid != OID_EC_PUBLIC_KEY {
            return Err(PkiError::InvalidCertificate(format!(
                "unsupported SPKI algorithm '{}'",
                self.spki_alg_oid
            )));
        }
        match self.spki_curve_oid.as_deref() {
            Some(OID_SECP384R1) => {
                verify_ecdsa_p384_sha384(&self.public_key_bytes, payload, signature_der)
            }
            Some(OID_PRIME256V1) => {
                verify_ecdsa_p256_sha256(&self.public_key_bytes, payload, signature_der)
            }
            other => Err(PkiError::InvalidCertificate(format!(
                "unsupported EC curve OID {other:?}"
            ))),
        }
    }
}

pub(crate) fn verify_ecdsa_by_alg(
    sig_alg_oid: &str,
    curve_oid: Option<&str>,
    pubkey: &[u8],
    tbs: &[u8],
    sig_der: &[u8],
) -> Result<()> {
    match (sig_alg_oid, curve_oid) {
        (OID_ECDSA_WITH_SHA384, Some(OID_SECP384R1)) => {
            verify_ecdsa_p384_sha384(pubkey, tbs, sig_der)
        }
        (OID_ECDSA_WITH_SHA256, Some(OID_PRIME256V1)) => {
            verify_ecdsa_p256_sha256(pubkey, tbs, sig_der)
        }
        _ => Err(PkiError::InvalidSignature(format!(
            "unsupported signature/curve pair ({sig_alg_oid}, {curve_oid:?})"
        ))),
    }
}
