//! Bluetooth LE/BR-EDR OOB pairing and Wi-Fi WSC OOB credential NDEF handoff codecs.

use super::records::{NdefTnf, decode_ndef_record, encode_ndef_record};
use kernel_hal::HalError;

/// MIME media types for NFC Forum Bluetooth & Wi-Fi OOB tap-to-pair handoff.
pub const MIME_BLUETOOTH_OOB: &[u8] = b"application/vnd.bluetooth.ep.oob";
pub const MIME_WIFI_WSC_OOB: &[u8] = b"application/vnd.wfa.wsc";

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
    if rec.tnf != NdefTnf::MediaType || rec.record_type != MIME_BLUETOOTH_OOB || rec.payload.len() < 8
    {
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
    if rec.tnf != NdefTnf::MediaType || rec.record_type != MIME_WIFI_WSC_OOB || rec.payload.len() < 4
    {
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
