//! Binary `.dinoforge.sig` envelope (`DFSIG01\0` ... `DFSIGEND`) encoder, parser, and trailer splitter.
//!
//! Strictly `#![no_std]` (`alloc`), zero `dyn`, zero `#[cfg(target_arch)]`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use kernel_crypto_pki::{PkiError, PkiTier, X509Certificate};

/// Envelope start magic: `"DFSIG01\0"`.
pub const DINO_SIG_HEADER_MAGIC: [u8; 8] = *b"DFSIG01\0";

/// Envelope end magic: `"DFSIGEND"`.
pub const DINO_SIG_END_MAGIC: [u8; 8] = *b"DFSIGEND";

/// Envelope format version.
pub const DINO_SIG_VERSION: u32 = 1;

/// Fixed 40-byte little-endian header size.
pub const DINO_SIG_HEADER_LEN: usize = 40;

/// Fixed 16-byte little-endian footer size.
pub const DINO_SIG_FOOTER_LEN: usize = 16;

/// Flag indicating the signer certificate is the Tier-0 Intermediate CA directly (e.g. SSH oracle).
pub const DINO_SIG_FLAG_TIER0_CA_SIGNER: u32 = 1 << 0;

/// Upper bound on embedded certificate / chain / signature envelope bytes (256 KiB).
pub const DINO_SIG_MAX_ENVELOPE_BYTES: usize = 256 * 1024;

/// Parsed `.dinoforge.sig` header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DinoSigHeader {
    pub version: u32,
    pub tier: u32,
    pub payload_len: u64,
    pub signer_cert_len: u32,
    pub chain_len: u32,
    pub sig_len: u32,
    pub flags: u32,
}

/// Borrowed view over a parsed `.dinoforge.sig` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDinoSig<'a> {
    pub header: DinoSigHeader,
    pub signer_cert_bytes: &'a [u8],
    pub chain_bytes: &'a [u8],
    pub sig_der: &'a [u8],
}

/// Errors produced by bootloader Tier-0 verified-boot checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootVerifyError {
    MissingSignature,
    MalformedEnvelope(&'static str),
    PayloadLengthMismatch { expected: u64, actual: u64 },
    InvalidArm64ImageHeader,
    TierViolation(String),
    Pki(PkiError),
}

impl From<PkiError> for BootVerifyError {
    fn from(err: PkiError) -> Self {
        Self::Pki(err)
    }
}

impl fmt::Display for BootVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSignature => write!(
                f,
                "Tier-0 verified boot enforcing mode: kernel has no .dinoforge.sig signature"
            ),
            Self::MalformedEnvelope(msg) => write!(f, "malformed .dinoforge.sig envelope: {msg}"),
            Self::PayloadLengthMismatch { expected, actual } => write!(
                f,
                ".dinoforge.sig payload length mismatch: header={expected}, image={actual}"
            ),
            Self::InvalidArm64ImageHeader => {
                write!(f, "ARM64 kernel Image missing 'ARM\\x64' magic at offset 0x38")
            }
            Self::TierViolation(msg) => write!(f, "Tier-0 verified boot policy violation: {msg}"),
            Self::Pki(err) => write!(f, "PKI verification failed: {err}"),
        }
    }
}

/// Encodes a `.dinoforge.sig` envelope suitable either for appending to a kernel image or writing
/// as a standalone `.dinoforge.sig` / `KERNEL.SIG` file.
pub fn encode_envelope(
    payload_len: u64,
    signer_cert_bytes: &[u8],
    chain_bytes: &[u8],
    sig_der: &[u8],
    is_tier0_ca_signer: bool,
) -> Result<Vec<u8>, BootVerifyError> {
    let total_len = DINO_SIG_HEADER_LEN
        .checked_add(signer_cert_bytes.len())
        .and_then(|v| v.checked_add(chain_bytes.len()))
        .and_then(|v| v.checked_add(sig_der.len()))
        .and_then(|v| v.checked_add(DINO_SIG_FOOTER_LEN))
        .ok_or(BootVerifyError::MalformedEnvelope("size overflow"))?;

    if total_len > DINO_SIG_MAX_ENVELOPE_BYTES {
        return Err(BootVerifyError::MalformedEnvelope(
            "envelope exceeds maximum allowed size",
        ));
    }

    let flags = if is_tier0_ca_signer {
        DINO_SIG_FLAG_TIER0_CA_SIGNER
    } else {
        0
    };

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&DINO_SIG_HEADER_MAGIC);
    out.extend_from_slice(&DINO_SIG_VERSION.to_le_bytes());
    out.extend_from_slice(&(PkiTier::Tier0Kernel as u32).to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&(signer_cert_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(chain_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(sig_der.len() as u32).to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(signer_cert_bytes);
    out.extend_from_slice(chain_bytes);
    out.extend_from_slice(sig_der);
    out.extend_from_slice(&(total_len as u64).to_le_bytes());
    out.extend_from_slice(&DINO_SIG_END_MAGIC);
    Ok(out)
}

/// Parses a `.dinoforge.sig` envelope buffer (starting at `DFSIG01\0` and ending at `DFSIGEND`).
pub fn parse_envelope(envelope: &[u8]) -> Result<ParsedDinoSig<'_>, BootVerifyError> {
    if envelope.len() < DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN {
        return Err(BootVerifyError::MalformedEnvelope("envelope too short"));
    }
    if envelope.len() > DINO_SIG_MAX_ENVELOPE_BYTES {
        return Err(BootVerifyError::MalformedEnvelope("envelope too large"));
    }
    if envelope[..8] != DINO_SIG_HEADER_MAGIC {
        return Err(BootVerifyError::MalformedEnvelope("bad start magic"));
    }
    let end_off = envelope.len() - DINO_SIG_FOOTER_LEN;
    let footer_total_len = u64::from_le_bytes(
        envelope[end_off..end_off + 8]
            .try_into()
            .map_err(|_| BootVerifyError::MalformedEnvelope("bad footer length"))?,
    );
    if footer_total_len != envelope.len() as u64 {
        return Err(BootVerifyError::MalformedEnvelope("footer length mismatch"));
    }
    if envelope[end_off + 8..] != DINO_SIG_END_MAGIC {
        return Err(BootVerifyError::MalformedEnvelope("bad end magic"));
    }

    let version = u32::from_le_bytes(envelope[8..12].try_into().unwrap());
    if version != DINO_SIG_VERSION {
        return Err(BootVerifyError::MalformedEnvelope("unsupported version"));
    }
    let tier = u32::from_le_bytes(envelope[12..16].try_into().unwrap());
    let payload_len = u64::from_le_bytes(envelope[16..24].try_into().unwrap());
    let signer_cert_len = u32::from_le_bytes(envelope[24..28].try_into().unwrap());
    let chain_len = u32::from_le_bytes(envelope[28..32].try_into().unwrap());
    let sig_len = u32::from_le_bytes(envelope[32..36].try_into().unwrap());
    let flags = u32::from_le_bytes(envelope[36..40].try_into().unwrap());

    if signer_cert_len == 0 || sig_len == 0 {
        return Err(BootVerifyError::MalformedEnvelope(
            "missing signer cert or signature bytes",
        ));
    }

    let expected_total = DINO_SIG_HEADER_LEN
        .checked_add(signer_cert_len as usize)
        .and_then(|v| v.checked_add(chain_len as usize))
        .and_then(|v| v.checked_add(sig_len as usize))
        .and_then(|v| v.checked_add(DINO_SIG_FOOTER_LEN))
        .ok_or(BootVerifyError::MalformedEnvelope("body length overflow"))?;
    if expected_total != envelope.len() {
        return Err(BootVerifyError::MalformedEnvelope(
            "header field lengths do not sum to envelope size",
        ));
    }

    let cert_start = DINO_SIG_HEADER_LEN;
    let cert_end = cert_start + signer_cert_len as usize;
    let chain_end = cert_end + chain_len as usize;
    let sig_end = chain_end + sig_len as usize;

    Ok(ParsedDinoSig {
        header: DinoSigHeader {
            version,
            tier,
            payload_len,
            signer_cert_len,
            chain_len,
            sig_len,
            flags,
        },
        signer_cert_bytes: &envelope[cert_start..cert_end],
        chain_bytes: &envelope[cert_end..chain_end],
        sig_der: &envelope[chain_end..sig_end],
    })
}

/// Splits an attached `.dinoforge.sig` trailer from `image`, returning
/// `Some((unsigned_payload, parsed_sig))` if an authentic trailer magic is present.
pub fn split_attached_trailer<'a>(
    image: &'a [u8],
) -> Result<Option<(&'a [u8], ParsedDinoSig<'a>)>, BootVerifyError> {
    let min_len = DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN;
    if image.len() < min_len {
        return Ok(None);
    }
    if image[image.len() - 8..] != DINO_SIG_END_MAGIC {
        return Ok(None);
    }

    let len_off = image.len() - DINO_SIG_FOOTER_LEN;
    let total_len_u64 = u64::from_le_bytes(image[len_off..len_off + 8].try_into().unwrap());
    let total_len = usize::try_from(total_len_u64)
        .map_err(|_| BootVerifyError::MalformedEnvelope("trailer length out of bounds"))?;
    if total_len < min_len || total_len > image.len() || total_len > DINO_SIG_MAX_ENVELOPE_BYTES {
        return Err(BootVerifyError::MalformedEnvelope(
            "invalid trailer length at EOF",
        ));
    }

    let split_at = image.len() - total_len;
    let payload = &image[..split_at];
    let parsed = parse_envelope(&image[split_at..])?;
    if parsed.header.payload_len != payload.len() as u64 {
        return Err(BootVerifyError::PayloadLengthMismatch {
            expected: parsed.header.payload_len,
            actual: payload.len() as u64,
        });
    }
    Ok(Some((payload, parsed)))
}

/// Parses one or more concatenated PEM certificates or a single DER certificate from `bytes`.
pub(crate) fn parse_cert_bundle(bytes: &[u8]) -> Result<Vec<X509Certificate>, BootVerifyError> {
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
                .ok_or(BootVerifyError::MalformedEnvelope("unterminated PEM block"))?;
            let end = start + rel_end + end_marker.len();
            let cert = X509Certificate::from_pem_or_der(text[start..end].as_bytes())?;
            out.push(cert);
            cursor = end;
        }
        if out.is_empty() {
            return Err(BootVerifyError::MalformedEnvelope("empty PEM chain"));
        }
        return Ok(out);
    }

    Ok(alloc::vec![X509Certificate::from_pem_or_der(bytes)?])
}
