use alloc::vec::Vec;

use der::asn1::{BitStringRef, ObjectIdentifier, OctetStringRef, UintRef};
use der::{AnyRef, Decode, Encode, Reader, SliceReader, Tag, TagNumber};

use crate::der::{decode_asn1_time, extract_cn_from_name, parse_algorithm_identifier};
use crate::x509::{BasicConstraints, KeyUsageBits, X509Certificate};

const OID_EXT_KEY_USAGE: &str = "2.5.29.15";
const OID_EXT_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_EXT_CERT_POLICIES: &str = "2.5.29.32";
const OID_EXT_EKU: &str = "2.5.29.37";

pub(crate) fn parse_tbs_certificate(
    tbs_raw: &[u8],
    raw_der: Vec<u8>,
    outer_sig_alg_oid: alloc::string::String,
    signature_bytes: Vec<u8>,
) -> der::Result<X509Certificate> {
    let mut r = SliceReader::new(tbs_raw)?;
    r.sequence(|tbs| {
        let version = if matches!(
            tbs.peek_tag()?,
            Tag::ContextSpecific { number, .. } if number == TagNumber::new(0)
        ) {
            let ctx =
                der::asn1::ContextSpecific::<u8>::decode_explicit(tbs, TagNumber::new(0))?;
            ctx.map(|c| c.value).unwrap_or(0)
        } else {
            0
        };

        let serial_number = UintRef::decode(tbs)?.as_bytes().to_vec();
        let inner_sig_alg = parse_algorithm_identifier(tbs)?.0;
        if inner_sig_alg != outer_sig_alg_oid {
            return Err(der::ErrorKind::Value {
                tag: Tag::ObjectIdentifier,
            }
            .into());
        }

        let issuer_raw = AnyRef::decode(tbs)?.to_der()?;
        let (not_before, not_after) = tbs.sequence(|val| {
            let nb = decode_asn1_time(val)?;
            let na = decode_asn1_time(val)?;
            Ok((nb, na))
        })?;
        let subject_raw = AnyRef::decode(tbs)?.to_der()?;
        let subject_cn = extract_cn_from_name(&subject_raw);

        let (spki_alg_oid, spki_curve_oid, public_key_bytes) = tbs.sequence(|spki| {
            let (alg_oid, param_oid) = parse_algorithm_identifier(spki)?;
            let pk_bits = BitStringRef::decode(spki)?;
            Ok((alg_oid, param_oid, pk_bits.raw_bytes().to_vec()))
        })?;

        let mut basic_constraints = None;
        let mut key_usage = None;
        let mut ext_key_usage = Vec::new();
        let mut certificate_policies = Vec::new();

        while !tbs.is_finished() {
            let hdr = tbs.peek_header()?;
            if let Tag::ContextSpecific { number, .. } = hdr.tag {
                let any = AnyRef::decode(tbs)?;
                if number == TagNumber::new(3) {
                    let mut ext_reader = SliceReader::new(any.value())?;
                    ext_reader.sequence(|exts| {
                        while !exts.is_finished() {
                            exts.sequence(|ext| {
                                let ext_oid =
                                    alloc::string::ToString::to_string(&ObjectIdentifier::decode(ext)?);
                                if ext.peek_tag()? == Tag::Boolean {
                                    let _critical = bool::decode(ext)?;
                                }
                                let val_octets = OctetStringRef::decode(ext)?;
                                parse_cert_extension(
                                    &ext_oid,
                                    val_octets.as_bytes(),
                                    &mut basic_constraints,
                                    &mut key_usage,
                                    &mut ext_key_usage,
                                    &mut certificate_policies,
                                )?;
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })?;
                }
            } else {
                let _ = AnyRef::decode(tbs)?;
            }
        }

        Ok(X509Certificate {
            raw_der,
            tbs_raw: tbs_raw.to_vec(),
            version,
            serial_number,
            signature_alg_oid: outer_sig_alg_oid,
            issuer_raw,
            subject_raw,
            subject_cn,
            not_before,
            not_after,
            spki_alg_oid,
            spki_curve_oid,
            public_key_bytes,
            basic_constraints,
            key_usage,
            ext_key_usage,
            certificate_policies,
            signature_bytes,
        })
    })
}

fn parse_cert_extension(
    oid: &str,
    val: &[u8],
    basic_constraints: &mut Option<BasicConstraints>,
    key_usage: &mut Option<KeyUsageBits>,
    ext_key_usage: &mut Vec<alloc::string::String>,
    certificate_policies: &mut Vec<alloc::string::String>,
) -> der::Result<()> {
    match oid {
        OID_EXT_BASIC_CONSTRAINTS => {
            let mut r = SliceReader::new(val)?;
            let bc = r.sequence(|seq| {
                let is_ca = if !seq.is_finished() && seq.peek_tag()? == Tag::Boolean {
                    bool::decode(seq)?
                } else {
                    false
                };
                let path_len_constraint = if !seq.is_finished() && seq.peek_tag()? == Tag::Integer {
                    Some(u32::decode(seq)?)
                } else {
                    None
                };
                Ok(BasicConstraints {
                    is_ca,
                    path_len_constraint,
                })
            })?;
            *basic_constraints = Some(bc);
        }
        OID_EXT_KEY_USAGE => {
            let mut r = SliceReader::new(val)?;
            let bs = BitStringRef::decode(&mut r)?;
            let bytes = bs.raw_bytes();
            let bit = |idx: usize| -> bool {
                let byte_idx = idx / 8;
                let bit_in_byte = 7 - (idx % 8);
                bytes
                    .get(byte_idx)
                    .is_some_and(|b| ((b >> bit_in_byte) & 1) != 0)
            };
            *key_usage = Some(KeyUsageBits {
                digital_signature: bit(0),
                non_repudiation: bit(1),
                key_encipherment: bit(2),
                key_cert_sign: bit(5),
                crl_sign: bit(6),
            });
        }
        OID_EXT_EKU => {
            let mut r = SliceReader::new(val)?;
            r.sequence(|seq| {
                while !seq.is_finished() {
                    ext_key_usage.push(alloc::string::ToString::to_string(
                        &ObjectIdentifier::decode(seq)?,
                    ));
                }
                Ok(())
            })?;
        }
        OID_EXT_CERT_POLICIES => {
            let mut r = SliceReader::new(val)?;
            r.sequence(|seq| {
                while !seq.is_finished() {
                    seq.sequence(|pi| {
                        certificate_policies.push(alloc::string::ToString::to_string(
                            &ObjectIdentifier::decode(pi)?,
                        ));
                        while !pi.is_finished() {
                            let _ = AnyRef::decode(pi)?;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            })?;
        }
        _ => {}
    }
    Ok(())
}
