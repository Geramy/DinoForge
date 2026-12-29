use super::types::{
    DINO_SIG_END_MAGIC, DINO_SIG_FLAGS_VALID_MASK, DINO_SIG_FOOTER_LEN, DINO_SIG_HEADER_LEN,
    DINO_SIG_HEADER_MAGIC, DINO_SIG_MAX_ENVELOPE_BYTES, DINO_SIG_VERSION, DinoSigHeader,
    DinoSigParseError, ParsedDinoSig,
};

#[inline]
pub(super) fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
pub(super) fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
pub(super) fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Computes the exact serialized byte size for a `.dinoforge.sig` envelope.
pub fn required_envelope_len(
    signer_cert_len: usize,
    chain_len: usize,
    sig_len: usize,
) -> Result<usize, DinoSigParseError> {
    let total = DINO_SIG_HEADER_LEN
        .checked_add(signer_cert_len)
        .and_then(|v| v.checked_add(chain_len))
        .and_then(|v| v.checked_add(sig_len))
        .and_then(|v| v.checked_add(DINO_SIG_FOOTER_LEN))
        .ok_or(DinoSigParseError::LengthOverflow)?;
    if total > DINO_SIG_MAX_ENVELOPE_BYTES {
        return Err(DinoSigParseError::TooLarge);
    }
    Ok(total)
}

/// Encodes a `.dinoforge.sig` (`DFSIG01\0` ... `DFSIGEND`) envelope into `out`, returning bytes written.
pub fn encode_envelope_into(
    tier: u32,
    payload_len: u64,
    signer_cert_bytes: &[u8],
    chain_bytes: &[u8],
    sig_der: &[u8],
    flags: u32,
    out: &mut [u8],
) -> Result<usize, DinoSigParseError> {
    if signer_cert_bytes.is_empty() || sig_der.is_empty() {
        return Err(DinoSigParseError::MissingSignerOrSig);
    }
    if (flags & !DINO_SIG_FLAGS_VALID_MASK) != 0 {
        return Err(DinoSigParseError::UnknownFlags);
    }
    let signer_len_u32 =
        u32::try_from(signer_cert_bytes.len()).map_err(|_| DinoSigParseError::LengthOverflow)?;
    let chain_len_u32 =
        u32::try_from(chain_bytes.len()).map_err(|_| DinoSigParseError::LengthOverflow)?;
    let sig_len_u32 = u32::try_from(sig_der.len()).map_err(|_| DinoSigParseError::LengthOverflow)?;

    let total_len =
        required_envelope_len(signer_cert_bytes.len(), chain_bytes.len(), sig_der.len())?;
    if out.len() < total_len {
        return Err(DinoSigParseError::BufferTooSmall);
    }

    out[0..8].copy_from_slice(&DINO_SIG_HEADER_MAGIC);
    out[8..12].copy_from_slice(&DINO_SIG_VERSION.to_le_bytes());
    out[12..16].copy_from_slice(&tier.to_le_bytes());
    out[16..24].copy_from_slice(&payload_len.to_le_bytes());
    out[24..28].copy_from_slice(&signer_len_u32.to_le_bytes());
    out[28..32].copy_from_slice(&chain_len_u32.to_le_bytes());
    out[32..36].copy_from_slice(&sig_len_u32.to_le_bytes());
    out[36..40].copy_from_slice(&flags.to_le_bytes());

    let mut pos = DINO_SIG_HEADER_LEN;
    out[pos..pos + signer_cert_bytes.len()].copy_from_slice(signer_cert_bytes);
    pos += signer_cert_bytes.len();
    out[pos..pos + chain_bytes.len()].copy_from_slice(chain_bytes);
    pos += chain_bytes.len();
    out[pos..pos + sig_der.len()].copy_from_slice(sig_der);
    pos += sig_der.len();

    out[pos..pos + 8].copy_from_slice(&(total_len as u64).to_le_bytes());
    out[pos + 8..pos + 16].copy_from_slice(&DINO_SIG_END_MAGIC);

    Ok(total_len)
}

/// Parses a `.dinoforge.sig` envelope buffer (`DFSIG01\0` ... `DFSIGEND`).
pub fn parse_envelope(envelope: &[u8]) -> Result<ParsedDinoSig<'_>, DinoSigParseError> {
    if envelope.len() < DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN {
        return Err(DinoSigParseError::TooShort);
    }
    if envelope.len() > DINO_SIG_MAX_ENVELOPE_BYTES {
        return Err(DinoSigParseError::TooLarge);
    }
    if envelope[..8] != DINO_SIG_HEADER_MAGIC {
        return Err(DinoSigParseError::BadStartMagic);
    }
    let end_off = envelope.len() - DINO_SIG_FOOTER_LEN;
    let footer_total_len =
        read_u64_le(envelope, end_off).ok_or(DinoSigParseError::BadFooter)?;
    if footer_total_len != envelope.len() as u64 {
        return Err(DinoSigParseError::BadFooter);
    }
    if envelope[end_off + 8..] != DINO_SIG_END_MAGIC {
        return Err(DinoSigParseError::BadFooter);
    }

    let version = read_u32_le(envelope, 8).unwrap_or(0);
    if version != DINO_SIG_VERSION {
        return Err(DinoSigParseError::UnsupportedVersion);
    }
    let tier = read_u32_le(envelope, 12).unwrap_or(u32::MAX);
    let payload_len = read_u64_le(envelope, 16).unwrap_or(0);
    let signer_cert_len = read_u32_le(envelope, 24).unwrap_or(0);
    let chain_len = read_u32_le(envelope, 28).unwrap_or(0);
    let sig_len = read_u32_le(envelope, 32).unwrap_or(0);
    let flags = read_u32_le(envelope, 36).unwrap_or(0);

    if signer_cert_len == 0 || sig_len == 0 {
        return Err(DinoSigParseError::MissingSignerOrSig);
    }
    if (flags & !DINO_SIG_FLAGS_VALID_MASK) != 0 {
        return Err(DinoSigParseError::UnknownFlags);
    }

    let expected_total = DINO_SIG_HEADER_LEN
        .checked_add(signer_cert_len as usize)
        .and_then(|v| v.checked_add(chain_len as usize))
        .and_then(|v| v.checked_add(sig_len as usize))
        .and_then(|v| v.checked_add(DINO_SIG_FOOTER_LEN))
        .ok_or(DinoSigParseError::LengthOverflow)?;
    if expected_total != envelope.len() {
        return Err(DinoSigParseError::LengthMismatch);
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

/// Splits an attached `.dinoforge.sig` trailer from `image` if `DFSIGEND` footer magic is present.
pub fn split_attached_trailer<'a>(
    image: &'a [u8],
) -> Result<Option<(&'a [u8], ParsedDinoSig<'a>)>, DinoSigParseError> {
    let min_len = DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN;
    if image.len() < min_len {
        return Ok(None);
    }
    if image[image.len() - 8..] != DINO_SIG_END_MAGIC {
        return Ok(None);
    }

    let len_off = image.len() - DINO_SIG_FOOTER_LEN;
    let total_len_u64 = read_u64_le(image, len_off).ok_or(DinoSigParseError::BadFooter)?;
    let total_len = usize::try_from(total_len_u64).map_err(|_| DinoSigParseError::TooLarge)?;
    if total_len < min_len || total_len > image.len() || total_len > DINO_SIG_MAX_ENVELOPE_BYTES {
        return Err(DinoSigParseError::BadFooter);
    }

    let split_at = image.len() - total_len;
    let payload = &image[..split_at];
    let parsed = parse_envelope(&image[split_at..])?;
    Ok(Some((payload, parsed)))
}
