use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use base64::Engine as _;
use der::asn1::{
    GeneralizedTime, Ia5StringRef, ObjectIdentifier, PrintableStringRef, UtcTime, Utf8StringRef,
};
use der::{AnyRef, Decode, Encode, Reader, SliceReader, Tag, Tagged};

use crate::error::{PkiError, Result};

const OID_CN: &str = "2.5.4.3";

/// Parses all PEM blocks matching `label` (e.g. `"CERTIFICATE"`, `"X509 CRL"`) into DER bytes.
pub fn parse_pem_blocks(pem: &str, label: &str) -> Result<Vec<Vec<u8>>> {
    let begin_marker = format!("-----BEGIN {label}-----");
    let end_marker = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == begin_marker {
            in_block = true;
            b64.clear();
        } else if line == end_marker {
            if !in_block {
                return Err(PkiError::InvalidPem(format!(
                    "unexpected {end_marker} without BEGIN"
                )));
            }
            let der = base64::engine::general_purpose::STANDARD
                .decode(&b64)
                .map_err(|e| PkiError::InvalidPem(format!("base64 decode failed: {e}")))?;
            blocks.push(der);
            in_block = false;
            b64.clear();
        } else if in_block {
            b64.push_str(line);
        }
    }
    if in_block {
        return Err(PkiError::InvalidPem(format!(
            "unterminated PEM block {begin_marker}"
        )));
    }
    Ok(blocks)
}

pub(crate) fn parse_algorithm_identifier<'a, R: Reader<'a>>(
    r: &mut R,
) -> der::Result<(String, Option<String>)> {
    r.sequence(|alg| {
        let oid = ObjectIdentifier::decode(alg)?.to_string();
        let param = if !alg.is_finished() {
            let tag = alg.peek_tag()?;
            if tag == Tag::ObjectIdentifier {
                Some(ObjectIdentifier::decode(alg)?.to_string())
            } else {
                let _ = AnyRef::decode(alg)?;
                None
            }
        } else {
            None
        };
        Ok((oid, param))
    })
}

pub(crate) fn decode_asn1_time<'a, R: Reader<'a>>(r: &mut R) -> der::Result<u64> {
    match r.peek_tag()? {
        Tag::UtcTime => Ok(UtcTime::decode(r)?.to_unix_duration().as_secs()),
        Tag::GeneralizedTime => Ok(GeneralizedTime::decode(r)?.to_unix_duration().as_secs()),
        tag => Err(der::ErrorKind::TagUnexpected {
            expected: Some(Tag::UtcTime),
            actual: tag,
        }
        .into()),
    }
}

pub(crate) fn extract_cn_from_name(name_der: &[u8]) -> Option<String> {
    let mut r = SliceReader::new(name_der).ok()?;
    r.sequence(|rdns| {
        while !rdns.is_finished() {
            let set_any = AnyRef::decode(rdns)?;
            let mut set_r = SliceReader::new(set_any.value())?;
            while !set_r.is_finished() {
                if let Ok(Some(cn)) = set_r.sequence(|atv| {
                    let oid = ObjectIdentifier::decode(atv)?.to_string();
                    let val_any = AnyRef::decode(atv)?;
                    if oid == OID_CN {
                        let raw_val = val_any.to_der()?;
                        let mut vr = SliceReader::new(&raw_val)?;
                        let text = match val_any.tag() {
                            Tag::Utf8String => Utf8StringRef::decode(&mut vr)?.as_str().to_owned(),
                            Tag::PrintableString => {
                                PrintableStringRef::decode(&mut vr)?.as_str().to_owned()
                            }
                            Tag::Ia5String => Ia5StringRef::decode(&mut vr)?.as_str().to_owned(),
                            _ => String::from_utf8_lossy(val_any.value()).into_owned(),
                        };
                        return Ok(Some(text));
                    }
                    Ok(None)
                }) {
                    return Ok(Some(cn));
                }
            }
        }
        Ok(None)
    })
    .ok()
    .flatten()
}

pub(crate) fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    if first_nonzero == bytes.len() && !bytes.is_empty() {
        &bytes[bytes.len() - 1..]
    } else {
        &bytes[first_nonzero..]
    }
}

pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
