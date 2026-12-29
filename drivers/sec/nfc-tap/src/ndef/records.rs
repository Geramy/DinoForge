//! Core NFC Forum NDEF record framing plus Well-Known URI (`"U"`) and Text (`"T"`) codecs.

use kernel_hal::HalError;

/// NDEF Record Header Flags.
pub const NDEF_FLAG_MB: u8 = 1 << 7; // Message Begin
pub const NDEF_FLAG_ME: u8 = 1 << 6; // Message End
pub const NDEF_FLAG_CF: u8 = 1 << 5; // Chunk Flag
pub const NDEF_FLAG_SR: u8 = 1 << 4; // Short Record (1-byte payload length)
pub const NDEF_FLAG_IL: u8 = 1 << 3; // ID Length field present

/// NDEF Type Name Format (TNF) values.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NdefTnf {
    Empty = 0x00,
    WellKnown = 0x01,
    MediaType = 0x02,
    AbsoluteUri = 0x03,
    External = 0x04,
    Unknown = 0x05,
    Unchanged = 0x06,
}

impl NdefTnf {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v & 0x07 {
            0x00 => Some(Self::Empty),
            0x01 => Some(Self::WellKnown),
            0x02 => Some(Self::MediaType),
            0x03 => Some(Self::AbsoluteUri),
            0x04 => Some(Self::External),
            0x05 => Some(Self::Unknown),
            0x06 => Some(Self::Unchanged),
            _ => None,
        }
    }
}

/// Standard NFC Forum URI Identifier Codes (abbreviated subset covering web/tel/mailto).
const URI_PREFIXES: &[(u8, &str)] = &[
    (0x01, "http://www."),
    (0x02, "https://www."),
    (0x03, "http://"),
    (0x04, "https://"),
    (0x05, "tel:"),
    (0x06, "mailto:"),
];

/// Zero-copy view over a decoded single NDEF record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdefRecordView<'a> {
    pub tnf: NdefTnf,
    pub mb: bool,
    pub me: bool,
    pub record_type: &'a [u8],
    pub id: &'a [u8],
    pub payload: &'a [u8],
    pub total_bytes: usize,
}

/// Encodes a single NDEF short record into `out`, returning written byte length.
pub fn encode_ndef_record(
    tnf: NdefTnf,
    mb: bool,
    me: bool,
    record_type: &[u8],
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, HalError> {
    if record_type.len() > 255 || payload.len() > 255 {
        return Err(HalError::InvalidAlignment);
    }
    let total = 3 + record_type.len() + payload.len();
    if out.len() < total {
        return Err(HalError::Exhausted);
    }
    let mut flags = NDEF_FLAG_SR | (tnf as u8);
    if mb {
        flags |= NDEF_FLAG_MB;
    }
    if me {
        flags |= NDEF_FLAG_ME;
    }
    out[0] = flags;
    out[1] = record_type.len() as u8;
    out[2] = payload.len() as u8;
    let mut pos = 3;
    out[pos..pos + record_type.len()].copy_from_slice(record_type);
    pos += record_type.len();
    out[pos..pos + payload.len()].copy_from_slice(payload);
    Ok(total)
}

/// Decodes the first NDEF record in `buf`.
pub fn decode_ndef_record(buf: &[u8]) -> Result<NdefRecordView<'_>, HalError> {
    if buf.len() < 3 {
        return Err(HalError::InvalidAlignment);
    }
    let flags = buf[0];
    let tnf = NdefTnf::from_u8(flags & 0x07).ok_or(HalError::Unsupported)?;
    let mb = (flags & NDEF_FLAG_MB) != 0;
    let me = (flags & NDEF_FLAG_ME) != 0;
    let sr = (flags & NDEF_FLAG_SR) != 0;
    let il = (flags & NDEF_FLAG_IL) != 0;

    let type_len = buf[1] as usize;
    let mut pos = 2usize;

    let payload_len = if sr {
        let len = buf[pos] as usize;
        pos += 1;
        len
    } else {
        if buf.len() < pos + 4 {
            return Err(HalError::InvalidAlignment);
        }
        let len = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        len
    };

    let id_len = if il {
        if buf.len() <= pos {
            return Err(HalError::InvalidAlignment);
        }
        let len = buf[pos] as usize;
        pos += 1;
        len
    } else {
        0
    };

    let total = pos + type_len + id_len + payload_len;
    if buf.len() < total {
        return Err(HalError::InvalidAlignment);
    }
    let record_type = &buf[pos..pos + type_len];
    pos += type_len;
    let id = &buf[pos..pos + id_len];
    pos += id_len;
    let payload = &buf[pos..pos + payload_len];

    Ok(NdefRecordView {
        tnf,
        mb,
        me,
        record_type,
        id,
        payload,
        total_bytes: total,
    })
}

/// Encodes an NFC Forum Well-Known URI NDEF message (`RTD "U"`) with prefix compression.
pub fn encode_ndef_uri(uri: &str, out: &mut [u8]) -> Result<usize, HalError> {
    let mut code = 0x00u8;
    let mut rest = uri;
    for &(prefix_code, prefix) in URI_PREFIXES {
        if let Some(stripped) = uri.strip_prefix(prefix) {
            code = prefix_code;
            rest = stripped;
            break;
        }
    }
    let mut payload = [0u8; 255];
    let plen = 1 + rest.len();
    if plen > payload.len() {
        return Err(HalError::Exhausted);
    }
    payload[0] = code;
    payload[1..plen].copy_from_slice(rest.as_bytes());
    encode_ndef_record(NdefTnf::WellKnown, true, true, b"U", &payload[..plen], out)
}

/// Decodes a Well-Known URI NDEF record into `uri_out`, returning the decoded URI string slice.
pub fn decode_ndef_uri<'a>(ndef: &[u8], uri_out: &'a mut [u8]) -> Result<&'a str, HalError> {
    let rec = decode_ndef_record(ndef)?;
    if rec.tnf != NdefTnf::WellKnown || rec.record_type != b"U" || rec.payload.is_empty() {
        return Err(HalError::Unsupported);
    }
    let code = rec.payload[0];
    let body = &rec.payload[1..];
    let prefix = URI_PREFIXES
        .iter()
        .find(|&&(c, _)| c == code)
        .map_or("", |&(_, s)| s);
    let total = prefix.len() + body.len();
    if uri_out.len() < total {
        return Err(HalError::Exhausted);
    }
    uri_out[..prefix.len()].copy_from_slice(prefix.as_bytes());
    uri_out[prefix.len()..total].copy_from_slice(body);
    core::str::from_utf8(&uri_out[..total]).map_err(|_| HalError::Unsupported)
}

/// Encodes an NFC Forum Well-Known Text NDEF message (`RTD "T"`, UTF-8).
pub fn encode_ndef_text(lang: &str, text: &str, out: &mut [u8]) -> Result<usize, HalError> {
    let lbytes = lang.as_bytes();
    let tbytes = text.as_bytes();
    if lbytes.is_empty() || lbytes.len() > 63 {
        return Err(HalError::InvalidAlignment);
    }
    let plen = 1 + lbytes.len() + tbytes.len();
    if plen > 255 {
        return Err(HalError::Exhausted);
    }
    let mut payload = [0u8; 255];
    payload[0] = lbytes.len() as u8; // bit 7 = 0 (UTF-8), bits 5..0 = lang length
    payload[1..1 + lbytes.len()].copy_from_slice(lbytes);
    payload[1 + lbytes.len()..plen].copy_from_slice(tbytes);
    encode_ndef_record(NdefTnf::WellKnown, true, true, b"T", &payload[..plen], out)
}

/// Decodes a Well-Known Text NDEF record into `(lang_str, text_str)` borrowing directly from `ndef`.
pub fn decode_ndef_text(ndef: &[u8]) -> Result<(&str, &str), HalError> {
    let rec = decode_ndef_record(ndef)?;
    if rec.tnf != NdefTnf::WellKnown || rec.record_type != b"T" || rec.payload.is_empty() {
        return Err(HalError::Unsupported);
    }
    let lang_len = (rec.payload[0] & 0x3F) as usize;
    if rec.payload.len() < 1 + lang_len {
        return Err(HalError::InvalidAlignment);
    }
    let lang =
        core::str::from_utf8(&rec.payload[1..1 + lang_len]).map_err(|_| HalError::Unsupported)?;
    let text = core::str::from_utf8(&rec.payload[1 + lang_len..]).map_err(|_| HalError::Unsupported)?;
    Ok((lang, text))
}
