use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use der::asn1::{BitStringRef, UintRef};
use der::{AnyRef, Decode, Encode, Reader, SliceReader, Tag};

use crate::der::{
    decode_asn1_time, parse_algorithm_identifier, parse_pem_blocks, strip_leading_zeros,
};
use crate::error::{PkiError, Result};
use crate::x509::{X509Certificate, verify_ecdsa_by_alg};

/// Parsed X.509 Certificate Revocation List (`CertificateList`, `#![no_std]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Crl {
    pub tbs_raw: Vec<u8>,
    pub signature_alg_oid: String,
    pub issuer_raw: Vec<u8>,
    pub this_update: u64,
    pub next_update: Option<u64>,
    pub revoked_serials: Vec<Vec<u8>>,
    pub signature_bytes: Vec<u8>,
}

impl X509Crl {
    /// Parses either PEM (`-----BEGIN X509 CRL-----`) or raw DER CRL bytes.
    pub fn from_pem_or_der(input: &[u8]) -> Result<Self> {
        if let Ok(text) = core::str::from_utf8(input)
            && text.contains("-----BEGIN X509 CRL-----")
        {
            let ders = parse_pem_blocks(text, "X509 CRL")?;
            let first = ders
                .into_iter()
                .next()
                .ok_or_else(|| PkiError::InvalidPem("empty PEM CRL".into()))?;
            return Self::from_der(&first);
        }
        Self::from_der(input)
    }

    /// Parses a DER-encoded RFC 5280 `CertificateList`.
    pub fn from_der(der_bytes: &[u8]) -> Result<Self> {
        let mut reader = SliceReader::new(der_bytes)
            .map_err(|e| PkiError::InvalidDer(format!("invalid CRL DER: {e}")))?;
        let crl = reader
            .sequence(|outer| {
                let tbs_any = AnyRef::decode(outer)?;
                let tbs_raw = tbs_any.to_der()?;
                let sig_alg_oid = parse_algorithm_identifier(outer)?.0;
                let sig_bits = BitStringRef::decode(outer)?;
                let signature_bytes = sig_bits.raw_bytes().to_vec();
                parse_tbs_cert_list(&tbs_raw, sig_alg_oid, signature_bytes)
            })
            .map_err(|e| PkiError::InvalidCrl(format!("CRL decode failed: {e}")))?;

        if !reader.is_finished() {
            return Err(PkiError::InvalidDer("trailing bytes after CRL".into()));
        }
        Ok(crl)
    }

    /// Verifies the CRL's ECDSA signature against `issuer` (requires `cRLSign` when KeyUsage set).
    pub fn verify_signature_by(&self, issuer: &X509Certificate) -> Result<()> {
        if self.issuer_raw != issuer.subject_raw {
            return Err(PkiError::InvalidCrl(
                "CRL issuer does not match CA subject".into(),
            ));
        }
        if let Some(ku) = issuer.key_usage
            && !ku.crl_sign
        {
            return Err(PkiError::PolicyViolation(
                "CRL issuer certificate lacks cRLSign KeyUsage".into(),
            ));
        }
        verify_ecdsa_by_alg(
            &self.signature_alg_oid,
            issuer.spki_curve_oid.as_deref(),
            &issuer.public_key_bytes,
            &self.tbs_raw,
            &self.signature_bytes,
        )
    }

    /// Returns `true` if `serial` matches any revoked entry in this CRL.
    pub fn is_serial_revoked(&self, serial: &[u8]) -> bool {
        let norm = strip_leading_zeros(serial);
        self.revoked_serials
            .iter()
            .any(|s| strip_leading_zeros(s) == norm)
    }
}

fn parse_tbs_cert_list(
    tbs_raw: &[u8],
    outer_sig_alg_oid: String,
    signature_bytes: Vec<u8>,
) -> der::Result<X509Crl> {
    let mut r = SliceReader::new(tbs_raw)?;
    r.sequence(|tbs| {
        if tbs.peek_tag()? == Tag::Integer {
            let _version = UintRef::decode(tbs)?;
        }
        let inner_alg = parse_algorithm_identifier(tbs)?.0;
        if inner_alg != outer_sig_alg_oid {
            return Err(der::ErrorKind::Value {
                tag: Tag::ObjectIdentifier,
            }
            .into());
        }
        let issuer_raw = AnyRef::decode(tbs)?.to_der()?;
        let this_update = decode_asn1_time(tbs)?;

        let mut next_update = None;
        if !tbs.is_finished() && matches!(tbs.peek_tag()?, Tag::UtcTime | Tag::GeneralizedTime) {
            next_update = Some(decode_asn1_time(tbs)?);
        }

        let mut revoked_serials = Vec::new();
        if !tbs.is_finished() && tbs.peek_tag()? == Tag::Sequence {
            tbs.sequence(|rev_seq| {
                while !rev_seq.is_finished() {
                    rev_seq.sequence(|entry| {
                        let serial = UintRef::decode(entry)?.as_bytes().to_vec();
                        let _rev_date = decode_asn1_time(entry)?;
                        if !entry.is_finished() {
                            let _ext = AnyRef::decode(entry)?;
                        }
                        revoked_serials.push(serial);
                        Ok(())
                    })?;
                }
                Ok(())
            })?;
        }

        while !tbs.is_finished() {
            let _ = AnyRef::decode(tbs)?;
        }

        Ok(X509Crl {
            tbs_raw: tbs_raw.to_vec(),
            signature_alg_oid: outer_sig_alg_oid,
            issuer_raw,
            this_update,
            next_update,
            revoked_serials,
            signature_bytes,
        })
    })
}
