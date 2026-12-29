use crate::qmi::{
    FixedStr, QmiError, 
    
    
    
};

/// SMS User Data encoding scheme (DCS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmsEncoding {
    Gsm7Bit,
    Ucs2,
}

/// 3GPP SMS Service Centre Timestamp (SCTS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmsTimestamp {
    pub year: u8,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub tz_quarter_hours: i8,
}

/// Decoded/composed SMS message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmsMessage {
    pub peer_number: FixedStr<24>,
    pub text: FixedStr<160>,
    pub encoding: SmsEncoding,
    pub timestamp: Option<SmsTimestamp>,
    pub msg_ref: u8,
}

/// Maps a Unicode scalar to the 3GPP TS 23.038 GSM 7-bit default alphabet septet (`0..=127`).
pub const fn char_to_gsm7(ch: char) -> Option<u8> {
    match ch {
        '@' => Some(0x00),
        '£' => Some(0x01),
        '$' => Some(0x02),
        '¥' => Some(0x03),
        '\n' => Some(0x0A),
        '\r' => Some(0x0D),
        '_' => Some(0x11),
        ' '..='?' if ch != '$' => Some(ch as u8),
        'A'..='Z' => Some(ch as u8),
        'a'..='z' => Some(ch as u8),
        '¡' => Some(0x40),
        '¿' => Some(0x60),
        _ => None,
    }
}

/// Maps a 3GPP TS 23.038 GSM 7-bit septet back to a Unicode scalar.
pub const fn gsm7_to_char(s: u8) -> char {
    match s & 0x7F {
        0x00 => '@',
        0x01 => '£',
        0x02 => '$',
        0x03 => '¥',
        0x0A => '\n',
        0x0D => '\r',
        0x11 => '_',
        0x40 => '¡',
        0x60 => '¿',
        b @ (0x20..=0x3F | 0x41..=0x5A | 0x61..=0x7A) => b as char,
        _ => '?',
    }
}

/// Automatically picks `Gsm7Bit` when every char fits the GSM-7 default alphabet, else `Ucs2`.
pub fn select_sms_encoding(text: &str) -> SmsEncoding {
    for ch in text.chars() {
        if char_to_gsm7(ch).is_none() {
            return SmsEncoding::Ucs2;
        }
    }
    SmsEncoding::Gsm7Bit
}

/// Packs UTF-8 text into 3GPP TS 23.038 GSM 7-bit septets, returning `(septet_count, packed_byte_len)`.
pub fn pack_gsm7(text: &str, out: &mut [u8]) -> Result<(usize, usize), QmiError> {
    let mut septets = [0u8; 160];
    let mut count = 0usize;
    for ch in text.chars() {
        if count >= 160 {
            return Err(QmiError::CapacityExceeded);
        }
        septets[count] = char_to_gsm7(ch).ok_or(QmiError::UnsupportedEncoding)?;
        count += 1;
    }
    let byte_len = (count * 7).div_ceil(8);
    if out.len() < byte_len {
        return Err(QmiError::BufferTooSmall);
    }
    out[..byte_len].fill(0);
    for (i, &septet) in septets[..count].iter().enumerate() {
        let bit_off = i * 7;
        let byte_idx = bit_off / 8;
        let shift = bit_off % 8;
        out[byte_idx] |= (septet & 0x7F) << shift;
        if shift > 1 {
            out[byte_idx + 1] |= (septet & 0x7F) >> (8 - shift);
        }
    }
    Ok((count, byte_len))
}

/// Unpacks `septet_count` GSM 7-bit septets into a `FixedStr<160>`.
pub fn unpack_gsm7(packed: &[u8], septet_count: usize) -> Result<FixedStr<160>, QmiError> {
    let need = (septet_count * 7).div_ceil(8);
    if packed.len() < need || septet_count > 160 {
        return Err(QmiError::InvalidSmsPdu);
    }
    let mut out = FixedStr::new();
    for i in 0..septet_count {
        let bit_off = i * 7;
        let byte_idx = bit_off / 8;
        let shift = bit_off % 8;
        let mut val = (packed[byte_idx] >> shift) & 0x7F;
        if shift > 1 {
            val |= (packed[byte_idx + 1] << (8 - shift)) & 0x7F;
        }
        out.push_char(gsm7_to_char(val))?;
    }
    Ok(out)
}

/// Encodes UTF-8 text into big-endian UCS-2 (UTF-16BE) bytes for SMS DCS `0x08`.
pub fn encode_ucs2(text: &str, out: &mut [u8]) -> Result<usize, QmiError> {
    let mut pos = 0usize;
    let mut u16_buf = [0u16; 2];
    for ch in text.chars() {
        let units = ch.encode_utf16(&mut u16_buf);
        for &u in units.iter() {
            if pos + 2 > out.len() || pos + 2 > 140 {
                return Err(QmiError::CapacityExceeded);
            }
            out[pos..pos + 2].copy_from_slice(&u.to_be_bytes());
            pos += 2;
        }
    }
    Ok(pos)
}

/// Decodes big-endian UCS-2 (UTF-16BE) bytes back into UTF-8 `FixedStr<160>`.
pub fn decode_ucs2(raw: &[u8]) -> Result<FixedStr<160>, QmiError> {
    if (raw.len() & 1) != 0 {
        return Err(QmiError::InvalidSmsPdu);
    }
    let mut units = [0u16; 70];
    let count = raw.len() / 2;
    if count > units.len() {
        return Err(QmiError::CapacityExceeded);
    }
    for i in 0..count {
        units[i] = u16::from_be_bytes([raw[i * 2], raw[i * 2 + 1]]);
    }
    let mut out = FixedStr::new();
    for decoded in core::char::decode_utf16(units[..count].iter().copied()) {
        let ch = decoded.map_err(|_| QmiError::InvalidSmsPdu)?;
        out.push_char(ch)?;
    }
    Ok(out)
}

/// Encodes a phone number (`"+525512345678"` or `"5512345678"`) into 3GPP semi-octet BCD address:
/// `[digit_count, TOA (0x91/0x81), swapped_bcd_bytes...]`.
pub fn encode_bcd_address(number: &str, out: &mut [u8]) -> Result<usize, QmiError> {
    let (international, digits_str) = match number.strip_prefix('+') {
        Some(rest) => (true, rest),
        None => (false, number),
    };
    let mut digits = [0u8; 24];
    let mut dlen = 0usize;
    for b in digits_str.bytes() {
        if dlen >= digits.len() {
            return Err(QmiError::CapacityExceeded);
        }
        let nib = match b {
            b'0'..=b'9' => b - b'0',
            b'*' => 0x0A,
            b'#' => 0x0B,
            _ => return Err(QmiError::InvalidSmsPdu),
        };
        digits[dlen] = nib;
        dlen += 1;
    }
    let bcd_len = dlen.div_ceil(2);
    if out.len() < 2 + bcd_len {
        return Err(QmiError::BufferTooSmall);
    }
    out[0] = dlen as u8;
    out[1] = if international { 0x91 } else { 0x81 };
    for i in 0..bcd_len {
        let lo = digits[i * 2];
        let hi = if i * 2 + 1 < dlen {
            digits[i * 2 + 1]
        } else {
            0x0F
        };
        out[2 + i] = (hi << 4) | lo;
    }
    Ok(2 + bcd_len)
}

/// Decodes a 3GPP semi-octet BCD address, returning `(number, bytes_consumed)`.
pub fn decode_bcd_address(buf: &[u8]) -> Result<(FixedStr<24>, usize), QmiError> {
    if buf.len() < 2 {
        return Err(QmiError::InvalidSmsPdu);
    }
    let dlen = buf[0] as usize;
    let toa = buf[1];
    let bcd_len = dlen.div_ceil(2);
    if buf.len() < 2 + bcd_len {
        return Err(QmiError::InvalidSmsPdu);
    }
    let mut out = FixedStr::new();
    if (toa & 0x70) == 0x10 {
        out.push_char('+')?;
    }
    let mut emitted = 0usize;
    for &b in &buf[2..2 + bcd_len] {
        for nib in [b & 0x0F, (b >> 4) & 0x0F] {
            if emitted >= dlen || nib == 0x0F {
                break;
            }
            let ch = match nib {
                0..=9 => (b'0' + nib) as char,
                0x0A => '*',
                0x0B => '#',
                _ => return Err(QmiError::InvalidSmsPdu),
            };
            out.push_char(ch)?;
            emitted += 1;
        }
    }
    Ok((out, 2 + bcd_len))
}

#[inline]
pub(super) const fn encode_swapped_bcd_u8(val: u8) -> u8 {
    let tens = (val / 10) & 0x0F;
    let ones = (val % 10) & 0x0F;
    (ones << 4) | tens
}

#[inline]
pub(super) const fn decode_swapped_bcd_u8(b: u8) -> u8 {
    (b & 0x0F) * 10 + ((b >> 4) & 0x0F)
}

