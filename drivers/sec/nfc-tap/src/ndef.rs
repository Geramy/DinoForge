//! NFC Forum NDEF Tag Read/Write Helpers & Bluetooth / Wi-Fi OOB Tap-to-Pair Handoff Builder.
//!
//! Pure `#![no_std]` zero-heap NDEF codecs supporting:
//! - Well-Known URI records (`RTD "U"`, with standard NFC Forum prefix compression)
//! - Well-Known Text records (`RTD "T"`, UTF-8 + ISO-639 language code)
//! - Bluetooth LE / BR-EDR OOB Pairing Handoff (`application/vnd.bluetooth.ep.oob`)
//! - Wi-Fi Simple Configuration (WSC) OOB Handoff (`application/vnd.wfa.wsc`)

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

/// MIME media types for NFC Forum Bluetooth & Wi-Fi OOB tap-to-pair handoff.
pub const MIME_BLUETOOTH_OOB: &[u8] = b"application/vnd.bluetooth.ep.oob";
pub const MIME_WIFI_WSC_OOB: &[u8] = b"application/vnd.wfa.wsc";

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
    let lang = core::str::from_utf8(&rec.payload[1..1 + lang_len]).map_err(|_| HalError::Unsupported)?;
    let text = core::str::from_utf8(&rec.payload[1 + lang_len..]).map_err(|_| HalError::Unsupported)?;
    Ok((lang, text))
}

/// Bluetooth OOB tap-to-pair handoff record descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BluetoothOobInfo {
    pub bd_addr: [u8; 6],
    pub name: [u8; 32],
    pub name_len: u8,
    pub class_of_device: [u8; 3],
}

impl BluetoothOobInfo {
    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }
}

/// Builds a Bluetooth Out-of-Band (OOB) tap-to-pair NDEF Media-Type record
/// (`application/vnd.bluetooth.ep.oob`).
pub fn build_bluetooth_oob_handoff(
    bd_addr: [u8; 6],
    device_name: &str,
    class_of_device: [u8; 3],
    out: &mut [u8],
) -> Result<usize, HalError> {
    let name_bytes = device_name.as_bytes();
    let nlen = name_bytes.len().min(32);
    // OOB payload: 2B total_len LE + 6B BD_ADDR (LSB first) + EIR Complete Local Name (0x09) + EIR CoD (0x0D)
    let eir_name_len = 2 + nlen;
    let eir_cod_len = 2 + 3;
    let oob_len = 2 + 6 + eir_name_len + eir_cod_len;
    if oob_len > 255 {
        return Err(HalError::Exhausted);
    }
    let mut payload = [0u8; 255];
    let len_le = (oob_len as u16).to_le_bytes();
    payload[0] = len_le[0];
    payload[1] = len_le[1];
    // Bluetooth OOB transmits BD_ADDR in reverse byte order (LSB first)
    for i in 0..6 {
        payload[2 + i] = bd_addr[5 - i];
    }
    let mut p = 8usize;
    payload[p] = (1 + nlen) as u8;
    payload[p + 1] = 0x09; // EIR Complete Local Name
    payload[p + 2..p + 2 + nlen].copy_from_slice(&name_bytes[..nlen]);
    p += eir_name_len;

    payload[p] = 4;
    payload[p + 1] = 0x0D; // EIR Class of Device
    payload[p + 2..p + 5].copy_from_slice(&class_of_device);
    p += eir_cod_len;

    encode_ndef_record(
        NdefTnf::MediaType,
        true,
        true,
        MIME_BLUETOOTH_OOB,
        &payload[..p],
        out,
    )
}

/// Parses a Bluetooth OOB NDEF record (`application/vnd.bluetooth.ep.oob`).
pub fn parse_bluetooth_oob_handoff(ndef: &[u8]) -> Result<BluetoothOobInfo, HalError> {
    let rec = decode_ndef_record(ndef)?;
    if rec.tnf != NdefTnf::MediaType || rec.record_type != MIME_BLUETOOTH_OOB || rec.payload.len() < 8 {
        return Err(HalError::Unsupported);
    }
    let mut bd_addr = [0u8; 6];
    for i in 0..6 {
        bd_addr[5 - i] = rec.payload[2 + i];
    }
    let mut info = BluetoothOobInfo {
        bd_addr,
        name: [0u8; 32],
        name_len: 0,
        class_of_device: [0u8; 3],
    };

    let mut pos = 8usize;
    while pos < rec.payload.len() {
        let field_len = rec.payload[pos] as usize;
        pos += 1;
        if field_len == 0 || pos + field_len > rec.payload.len() {
            break;
        }
        let ad_type = rec.payload[pos];
        let val = &rec.payload[pos + 1..pos + field_len];
        match ad_type {
            0x08 | 0x09 => {
                let n = val.len().min(32);
                info.name[..n].copy_from_slice(&val[..n]);
                info.name_len = n as u8;
            }
            0x0D if val.len() >= 3 => {
                info.class_of_device.copy_from_slice(&val[..3]);
            }
            _ => {}
        }
        pos += field_len;
    }
    Ok(info)
}

/// Wi-Fi WSC OOB credential descriptor for NFC tap-to-join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiWscOobInfo {
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    pub passphrase: [u8; 64],
    pub passphrase_len: u8,
    pub auth_type: u16,
    pub enc_type: u16,
    pub mac_addr: [u8; 6],
}

impl WifiWscOobInfo {
    pub fn ssid_str(&self) -> &str {
        core::str::from_utf8(&self.ssid[..self.ssid_len as usize]).unwrap_or("")
    }

    pub fn passphrase_str(&self) -> &str {
        core::str::from_utf8(&self.passphrase[..self.passphrase_len as usize]).unwrap_or("")
    }
}

/// WSC Authentication & Encryption constants (Wi-Fi Alliance WSC 2.0).
pub const WSC_AUTH_WPA2_PSK: u16 = 0x0020;
pub const WSC_ENC_AES: u16 = 0x0008;

const WSC_ATTR_CREDENTIAL: u16 = 0x100E;
const WSC_ATTR_AUTH_TYPE: u16 = 0x1003;
const WSC_ATTR_ENC_TYPE: u16 = 0x100F;
const WSC_ATTR_MAC_ADDR: u16 = 0x1020;
const WSC_ATTR_NETWORK_KEY: u16 = 0x1027;
const WSC_ATTR_SSID: u16 = 0x1045;

/// Builds a Wi-Fi Simple Configuration (WSC) OOB tap-to-join NDEF Media-Type record
/// (`application/vnd.wfa.wsc`).
pub fn build_wifi_oob_handoff(
    ssid: &str,
    passphrase: &str,
    mac_addr: [u8; 6],
    out: &mut [u8],
) -> Result<usize, HalError> {
    let sbytes = ssid.as_bytes();
    let pbytes = passphrase.as_bytes();
    if sbytes.is_empty() || sbytes.len() > 32 || pbytes.len() > 64 {
        return Err(HalError::InvalidAlignment);
    }

    let mut cred = [0u8; 160];
    let mut cpos = 0usize;
    cpos = write_wsc_tlv(&mut cred, cpos, WSC_ATTR_SSID, sbytes)?;
    cpos = write_wsc_tlv(&mut cred, cpos, WSC_ATTR_AUTH_TYPE, &WSC_AUTH_WPA2_PSK.to_be_bytes())?;
    cpos = write_wsc_tlv(&mut cred, cpos, WSC_ATTR_ENC_TYPE, &WSC_ENC_AES.to_be_bytes())?;
    cpos = write_wsc_tlv(&mut cred, cpos, WSC_ATTR_NETWORK_KEY, pbytes)?;
    cpos = write_wsc_tlv(&mut cred, cpos, WSC_ATTR_MAC_ADDR, &mac_addr)?;

    let mut payload = [0u8; 180];
    let plen = write_wsc_tlv(&mut payload, 0, WSC_ATTR_CREDENTIAL, &cred[..cpos])?;
    encode_ndef_record(
        NdefTnf::MediaType,
        true,
        true,
        MIME_WIFI_WSC_OOB,
        &payload[..plen],
        out,
    )
}

/// Parses a Wi-Fi WSC OOB NDEF record (`application/vnd.wfa.wsc`).
pub fn parse_wifi_oob_handoff(ndef: &[u8]) -> Result<WifiWscOobInfo, HalError> {
    let rec = decode_ndef_record(ndef)?;
    if rec.tnf != NdefTnf::MediaType || rec.record_type != MIME_WIFI_WSC_OOB || rec.payload.len() < 4 {
        return Err(HalError::Unsupported);
    }
    let outer_tag = u16::from_be_bytes([rec.payload[0], rec.payload[1]]);
    let outer_len = u16::from_be_bytes([rec.payload[2], rec.payload[3]]) as usize;
    if outer_tag != WSC_ATTR_CREDENTIAL || rec.payload.len() < 4 + outer_len {
        return Err(HalError::InvalidAlignment);
    }
    let body = &rec.payload[4..4 + outer_len];
    let mut info = WifiWscOobInfo {
        ssid: [0u8; 32],
        ssid_len: 0,
        passphrase: [0u8; 64],
        passphrase_len: 0,
        auth_type: 0,
        enc_type: 0,
        mac_addr: [0u8; 6],
    };

    let mut pos = 0usize;
    while pos + 4 <= body.len() {
        let tag = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + len > body.len() {
            return Err(HalError::InvalidAlignment);
        }
        let val = &body[pos..pos + len];
        match tag {
            WSC_ATTR_SSID => {
                let n = val.len().min(32);
                info.ssid[..n].copy_from_slice(&val[..n]);
                info.ssid_len = n as u8;
            }
            WSC_ATTR_NETWORK_KEY => {
                let n = val.len().min(64);
                info.passphrase[..n].copy_from_slice(&val[..n]);
                info.passphrase_len = n as u8;
            }
            WSC_ATTR_AUTH_TYPE if val.len() == 2 => {
                info.auth_type = u16::from_be_bytes([val[0], val[1]]);
            }
            WSC_ATTR_ENC_TYPE if val.len() == 2 => {
                info.enc_type = u16::from_be_bytes([val[0], val[1]]);
            }
            WSC_ATTR_MAC_ADDR if val.len() == 6 => {
                info.mac_addr.copy_from_slice(val);
            }
            _ => {}
        }
        pos += len;
    }
    Ok(info)
}

fn write_wsc_tlv(buf: &mut [u8], pos: usize, tag: u16, val: &[u8]) -> Result<usize, HalError> {
    let needed = 4 + val.len();
    if pos + needed > buf.len() {
        return Err(HalError::Exhausted);
    }
    let t = tag.to_be_bytes();
    let l = (val.len() as u16).to_be_bytes();
    buf[pos] = t[0];
    buf[pos + 1] = t[1];
    buf[pos + 2] = l[0];
    buf[pos + 3] = l[1];
    buf[pos + 4..pos + 4 + val.len()].copy_from_slice(val);
    Ok(pos + needed)
}
