//! Qualcomm QMI Voice Calling (`VOICE 0x09`), SMS (`WMS 0x05` + 3GPP TS 23.040/23.038 PDU),
//! and Dual-SIM / eSIM (`UIM 0x0B`) state machines and TLV codecs.
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.

use crate::qmi::{
    FixedStr, QmiError, QmiMsgType, QmiResultCode, TlvWriter, UIM_GET_CARD_STATUS,
    UIM_SWITCH_SLOT, UIM_VERIFY_PIN, VOICE_ALL_CALL_STATUS_IND, VOICE_ANSWER_CALL, VOICE_DIAL_CALL,
    VOICE_END_CALL, VOICE_SEND_DTMF, WMS_EVENT_REPORT_IND, WMS_RAW_SEND, check_result_tlv,
    decode_qmi_message, encode_qmi_message, find_tlv,
};

// ===========================================================================
// 1. UIM (0x0B) — Dual SIM + eSIM Management
// ===========================================================================

/// Dual-SIM + eSIM physical slot selector on Motorola Edge 70 Fusion (`M7635`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimSlot {
    /// Physical Nano-SIM tray (logical/physical slot 1).
    PhysicalSim0 = 1,
    /// Integrated embedded SIM / eSIM (logical/physical slot 2).
    ESim1 = 2,
}

impl SimSlot {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::PhysicalSim0),
            2 => Some(Self::ESim1),
            _ => None,
        }
    }
}

/// SIM / eSIM card state reported by `UIM_GET_CARD_STATUS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimCardState {
    Absent = 0,
    PinRequired = 1,
    PukRequired = 2,
    Ready = 3,
    Error = 4,
}

impl SimCardState {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Absent,
            1 => Self::PinRequired,
            2 => Self::PukRequired,
            3 => Self::Ready,
            _ => Self::Error,
        }
    }
}

/// Per-slot SIM/eSIM metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimSlotStatus {
    pub slot: SimSlot,
    pub is_esim: bool,
    pub active: bool,
    pub card_state: SimCardState,
    pub pin_retries_left: u8,
    pub iccid: FixedStr<22>,
}

impl SimSlotStatus {
    pub const fn empty(slot: SimSlot, is_esim: bool) -> Self {
        Self {
            slot,
            is_esim,
            active: false,
            card_state: SimCardState::Absent,
            pin_retries_left: 3,
            iccid: FixedStr::new(),
        }
    }
}

/// Encodes `UIM_SWITCH_SLOT (0x0047)` to switch active logical slot to Physical SIM or eSIM.
pub fn encode_uim_switch_slot_req(
    txn_id: u16,
    logical_slot: u8,
    physical_slot: SimSlot,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 32];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_u8(0x01, logical_slot)?;
    w.write_u32(0x02, physical_slot.to_u8() as u32)?;
    let n = w.len();
    encode_qmi_message(QmiMsgType::Request, txn_id, UIM_SWITCH_SLOT, &tlv_buf[..n], out)
}

pub fn decode_uim_switch_slot_req(buf: &[u8]) -> Result<(u8, SimSlot), QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != UIM_SWITCH_SLOT {
        return Err(QmiError::InvalidHeader);
    }
    let logical = find_tlv(tlvs, 0x01)?.ok_or(QmiError::MissingTlv(0x01))?;
    let physical = find_tlv(tlvs, 0x02)?.ok_or(QmiError::MissingTlv(0x02))?;
    if logical.is_empty() || physical.len() < 4 {
        return Err(QmiError::TruncatedTlv);
    }
    let phys_u32 = u32::from_le_bytes([physical[0], physical[1], physical[2], physical[3]]);
    let slot = SimSlot::from_u8(phys_u32 as u8).ok_or(QmiError::InvalidHeader)?;
    Ok((logical[0], slot))
}

/// Encodes `UIM_VERIFY_PIN (0x0026)` request (TLV 0x01 Session Info + TLV 0x02 Verify PIN).
pub fn encode_uim_verify_pin_req(
    txn_id: u16,
    slot: SimSlot,
    pin_id: u8,
    pin: &str,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let pin_bytes = pin.as_bytes();
    if pin_bytes.len() > 16 {
        return Err(QmiError::CapacityExceeded);
    }
    let mut tlv_buf = [0u8; 64];
    let mut w = TlvWriter::new(&mut tlv_buf);
    let session_type = match slot {
        SimSlot::PhysicalSim0 => 0x00u8,
        SimSlot::ESim1 => 0x02u8,
    };
    w.write_tlv(0x01, &[session_type, 0x00])?;
    let mut pin_tlv = [0u8; 18];
    pin_tlv[0] = pin_id;
    pin_tlv[1] = pin_bytes.len() as u8;
    pin_tlv[2..2 + pin_bytes.len()].copy_from_slice(pin_bytes);
    w.write_tlv(0x02, &pin_tlv[..2 + pin_bytes.len()])?;
    let n = w.len();
    encode_qmi_message(QmiMsgType::Request, txn_id, UIM_VERIFY_PIN, &tlv_buf[..n], out)
}

pub fn decode_uim_verify_pin_req(buf: &[u8]) -> Result<(SimSlot, u8, FixedStr<16>), QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != UIM_VERIFY_PIN {
        return Err(QmiError::InvalidHeader);
    }
    let sess = find_tlv(tlvs, 0x01)?.ok_or(QmiError::MissingTlv(0x01))?;
    let pin_val = find_tlv(tlvs, 0x02)?.ok_or(QmiError::MissingTlv(0x02))?;
    if sess.is_empty() || pin_val.len() < 2 {
        return Err(QmiError::TruncatedTlv);
    }
    let slot = if sess[0] == 0x02 {
        SimSlot::ESim1
    } else {
        SimSlot::PhysicalSim0
    };
    let pin_id = pin_val[0];
    let plen = pin_val[1] as usize;
    if pin_val.len() < 2 + plen {
        return Err(QmiError::TruncatedTlv);
    }
    Ok((slot, pin_id, FixedStr::from_bytes_lossy(&pin_val[2..2 + plen])))
}

/// Encodes `UIM_GET_CARD_STATUS (0x002F)` response for 2 slots (Physical SIM + eSIM).
pub fn encode_uim_card_status_resp(
    txn_id: u16,
    slots: &[SimSlotStatus; 2],
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 128];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_result(QmiResultCode::OK)?;
    let mut body = [0u8; 96];
    body[0] = 2;
    let mut pos = 1usize;
    for s in slots {
        let iccid = s.iccid.as_bytes();
        body[pos] = s.slot.to_u8();
        body[pos + 1] = s.is_esim as u8;
        body[pos + 2] = s.active as u8;
        body[pos + 3] = s.card_state as u8;
        body[pos + 4] = s.pin_retries_left;
        body[pos + 5] = iccid.len() as u8;
        pos += 6;
        body[pos..pos + iccid.len()].copy_from_slice(iccid);
        pos += iccid.len();
    }
    w.write_tlv(0x10, &body[..pos])?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Response,
        txn_id,
        UIM_GET_CARD_STATUS,
        &tlv_buf[..n],
        out,
    )
}

pub fn decode_uim_card_status_resp(buf: &[u8]) -> Result<[SimSlotStatus; 2], QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != UIM_GET_CARD_STATUS {
        return Err(QmiError::InvalidHeader);
    }
    check_result_tlv(tlvs)?;
    let body = find_tlv(tlvs, 0x10)?.ok_or(QmiError::MissingTlv(0x10))?;
    if body.is_empty() || body[0] < 2 {
        return Err(QmiError::TruncatedTlv);
    }
    let mut out = [
        SimSlotStatus::empty(SimSlot::PhysicalSim0, false),
        SimSlotStatus::empty(SimSlot::ESim1, true),
    ];
    let mut pos = 1usize;
    for item in out.iter_mut() {
        if pos + 6 > body.len() {
            return Err(QmiError::TruncatedTlv);
        }
        let slot = SimSlot::from_u8(body[pos]).ok_or(QmiError::InvalidHeader)?;
        let is_esim = body[pos + 1] != 0;
        let active = body[pos + 2] != 0;
        let card_state = SimCardState::from_u8(body[pos + 3]);
        let pin_retries_left = body[pos + 4];
        let iccid_len = body[pos + 5] as usize;
        pos += 6;
        if pos + iccid_len > body.len() {
            return Err(QmiError::TruncatedTlv);
        }
        *item = SimSlotStatus {
            slot,
            is_esim,
            active,
            card_state,
            pin_retries_left,
            iccid: FixedStr::from_bytes_lossy(&body[pos..pos + iccid_len]),
        };
        pos += iccid_len;
    }
    Ok(out)
}

// ===========================================================================
// 2. WMS (0x05) — SMS Send/Receive + Real 3GPP TS 23.040 / 23.038 PDU Codec
// ===========================================================================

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
const fn encode_swapped_bcd_u8(val: u8) -> u8 {
    let tens = (val / 10) & 0x0F;
    let ones = (val % 10) & 0x0F;
    (ones << 4) | tens
}

#[inline]
const fn decode_swapped_bcd_u8(b: u8) -> u8 {
    (b & 0x0F) * 10 + ((b >> 4) & 0x0F)
}

/// Encodes a real 3GPP TS 23.040 **SMS-SUBMIT** TPDU (with SCA len=0 prefix for QMI WMS).
pub fn encode_sms_submit_pdu(
    dest_number: &str,
    text: &str,
    msg_ref: u8,
    out: &mut [u8],
) -> Result<(usize, SmsEncoding), QmiError> {
    let encoding = select_sms_encoding(text);
    let mut pos = 0usize;
    if out.len() < 8 {
        return Err(QmiError::BufferTooSmall);
    }
    out[pos] = 0x00;
    pos += 1;
    out[pos] = 0x11;
    pos += 1;
    out[pos] = msg_ref;
    pos += 1;
    let addr_len = encode_bcd_address(dest_number, &mut out[pos..])?;
    pos += addr_len;
    if pos + 4 > out.len() {
        return Err(QmiError::BufferTooSmall);
    }
    out[pos] = 0x00;
    out[pos + 1] = match encoding {
        SmsEncoding::Gsm7Bit => 0x00,
        SmsEncoding::Ucs2 => 0x08,
    };
    out[pos + 2] = 0xA7;
    pos += 3;
    match encoding {
        SmsEncoding::Gsm7Bit => {
            let (septets, blen) = pack_gsm7(text, &mut out[pos + 1..])?;
            out[pos] = septets as u8;
            pos += 1 + blen;
        }
        SmsEncoding::Ucs2 => {
            let blen = encode_ucs2(text, &mut out[pos + 1..])?;
            out[pos] = blen as u8;
            pos += 1 + blen;
        }
    }
    Ok((pos, encoding))
}

/// Decodes a 3GPP TS 23.040 **SMS-SUBMIT** PDU into `SmsMessage`.
pub fn decode_sms_submit_pdu(pdu: &[u8]) -> Result<SmsMessage, QmiError> {
    if pdu.len() < 7 {
        return Err(QmiError::InvalidSmsPdu);
    }
    let sca_len = pdu[0] as usize;
    let mut pos = 1 + sca_len;
    if pos + 2 > pdu.len() {
        return Err(QmiError::InvalidSmsPdu);
    }
    let pdu_type = pdu[pos];
    if (pdu_type & 0x03) != 0x01 {
        return Err(QmiError::InvalidSmsPdu);
    }
    let vpf = (pdu_type >> 3) & 0x03;
    let msg_ref = pdu[pos + 1];
    pos += 2;
    let (peer_number, addr_bytes) = decode_bcd_address(&pdu[pos..])?;
    pos += addr_bytes;
    let vp_len = match vpf {
        0 => 0,
        2 => 1,
        1 | 3 => 7,
        _ => 0,
    };
    if pos + 2 + vp_len + 1 > pdu.len() {
        return Err(QmiError::InvalidSmsPdu);
    }
    let _pid = pdu[pos];
    let dcs = pdu[pos + 1];
    pos += 2 + vp_len;
    let udl = pdu[pos] as usize;
    pos += 1;
    let (encoding, text) = match dcs & 0x0C {
        0x00 => (SmsEncoding::Gsm7Bit, unpack_gsm7(&pdu[pos..], udl)?),
        0x08 => {
            if pos + udl > pdu.len() {
                return Err(QmiError::InvalidSmsPdu);
            }
            (SmsEncoding::Ucs2, decode_ucs2(&pdu[pos..pos + udl])?)
        }
        _ => return Err(QmiError::UnsupportedEncoding),
    };
    Ok(SmsMessage {
        peer_number,
        text,
        encoding,
        timestamp: None,
        msg_ref,
    })
}

/// Encodes a real 3GPP TS 23.040 **SMS-DELIVER** TPDU (MT incoming SMS).
pub fn encode_sms_deliver_pdu(
    sender_number: &str,
    text: &str,
    ts: SmsTimestamp,
    out: &mut [u8],
) -> Result<(usize, SmsEncoding), QmiError> {
    let encoding = select_sms_encoding(text);
    let mut pos = 0usize;
    if out.len() < 16 {
        return Err(QmiError::BufferTooSmall);
    }
    out[pos] = 0x00;
    pos += 1;
    out[pos] = 0x04;
    pos += 1;
    let addr_len = encode_bcd_address(sender_number, &mut out[pos..])?;
    pos += addr_len;
    if pos + 10 > out.len() {
        return Err(QmiError::BufferTooSmall);
    }
    out[pos] = 0x00;
    out[pos + 1] = match encoding {
        SmsEncoding::Gsm7Bit => 0x00,
        SmsEncoding::Ucs2 => 0x08,
    };
    out[pos + 2] = encode_swapped_bcd_u8(ts.year);
    out[pos + 3] = encode_swapped_bcd_u8(ts.month);
    out[pos + 4] = encode_swapped_bcd_u8(ts.day);
    out[pos + 5] = encode_swapped_bcd_u8(ts.hour);
    out[pos + 6] = encode_swapped_bcd_u8(ts.minute);
    out[pos + 7] = encode_swapped_bcd_u8(ts.second);
    let tz_abs = ts.tz_quarter_hours.unsigned_abs();
    let tz_bcd = encode_swapped_bcd_u8(tz_abs) | if ts.tz_quarter_hours < 0 { 0x08 } else { 0x00 };
    out[pos + 8] = tz_bcd;
    pos += 9;
    match encoding {
        SmsEncoding::Gsm7Bit => {
            let (septets, blen) = pack_gsm7(text, &mut out[pos + 1..])?;
            out[pos] = septets as u8;
            pos += 1 + blen;
        }
        SmsEncoding::Ucs2 => {
            let blen = encode_ucs2(text, &mut out[pos + 1..])?;
            out[pos] = blen as u8;
            pos += 1 + blen;
        }
    }
    Ok((pos, encoding))
}

/// Decodes a 3GPP TS 23.040 **SMS-DELIVER** TPDU into `SmsMessage`.
pub fn decode_sms_deliver_pdu(pdu: &[u8]) -> Result<SmsMessage, QmiError> {
    if pdu.len() < 12 {
        return Err(QmiError::InvalidSmsPdu);
    }
    let sca_len = pdu[0] as usize;
    let mut pos = 1 + sca_len;
    if pos + 1 > pdu.len() {
        return Err(QmiError::InvalidSmsPdu);
    }
    if (pdu[pos] & 0x03) != 0x00 {
        return Err(QmiError::InvalidSmsPdu);
    }
    pos += 1;
    let (peer_number, addr_bytes) = decode_bcd_address(&pdu[pos..])?;
    pos += addr_bytes;
    if pos + 10 > pdu.len() {
        return Err(QmiError::InvalidSmsPdu);
    }
    let _pid = pdu[pos];
    let dcs = pdu[pos + 1];
    let tz_raw = pdu[pos + 8];
    let tz_neg = (tz_raw & 0x08) != 0;
    let tz_mag = decode_swapped_bcd_u8(tz_raw & !0x08) as i8;
    let ts = SmsTimestamp {
        year: decode_swapped_bcd_u8(pdu[pos + 2]),
        month: decode_swapped_bcd_u8(pdu[pos + 3]),
        day: decode_swapped_bcd_u8(pdu[pos + 4]),
        hour: decode_swapped_bcd_u8(pdu[pos + 5]),
        minute: decode_swapped_bcd_u8(pdu[pos + 6]),
        second: decode_swapped_bcd_u8(pdu[pos + 7]),
        tz_quarter_hours: if tz_neg { -tz_mag } else { tz_mag },
    };
    pos += 9;
    let udl = pdu[pos] as usize;
    pos += 1;
    let (encoding, text) = match dcs & 0x0C {
        0x00 => (SmsEncoding::Gsm7Bit, unpack_gsm7(&pdu[pos..], udl)?),
        0x08 => {
            if pos + udl > pdu.len() {
                return Err(QmiError::InvalidSmsPdu);
            }
            (SmsEncoding::Ucs2, decode_ucs2(&pdu[pos..pos + udl])?)
        }
        _ => return Err(QmiError::UnsupportedEncoding),
    };
    Ok(SmsMessage {
        peer_number,
        text,
        encoding,
        timestamp: Some(ts),
        msg_ref: 0,
    })
}

/// Encodes QMI `WMS_RAW_SEND (0x0020)` request wrapping an SMS-SUBMIT PDU in TLV `0x01`.
pub fn encode_wms_raw_send_req(
    txn_id: u16,
    dest_number: &str,
    text: &str,
    msg_ref: u8,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut pdu = [0u8; 200];
    let (pdu_len, _) = encode_sms_submit_pdu(dest_number, text, msg_ref, &mut pdu)?;
    let mut val = [0u8; 204];
    val[0] = 0x06;
    val[1..3].copy_from_slice(&(pdu_len as u16).to_le_bytes());
    val[3..3 + pdu_len].copy_from_slice(&pdu[..pdu_len]);
    let mut tlv_buf = [0u8; 220];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_tlv(0x01, &val[..3 + pdu_len])?;
    let n = w.len();
    encode_qmi_message(QmiMsgType::Request, txn_id, WMS_RAW_SEND, &tlv_buf[..n], out)
}

/// Decodes QMI `WMS_RAW_SEND (0x0020)` request back into an `SmsMessage`.
pub fn decode_wms_raw_send_req(buf: &[u8]) -> Result<SmsMessage, QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != WMS_RAW_SEND {
        return Err(QmiError::InvalidHeader);
    }
    let val = find_tlv(tlvs, 0x01)?.ok_or(QmiError::MissingTlv(0x01))?;
    if val.len() < 3 || val[0] != 0x06 {
        return Err(QmiError::InvalidSmsPdu);
    }
    let plen = u16::from_le_bytes([val[1], val[2]]) as usize;
    if val.len() < 3 + plen {
        return Err(QmiError::TruncatedTlv);
    }
    decode_sms_submit_pdu(&val[3..3 + plen])
}

/// Encodes QMI `WMS_EVENT_REPORT_IND (0x0001)` delivering an incoming MT SMS (TLV `0x11`).
pub fn encode_wms_event_report_ind(
    txn_id: u16,
    mt_txn_id: u32,
    sender_number: &str,
    text: &str,
    ts: SmsTimestamp,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut pdu = [0u8; 200];
    let (pdu_len, _) = encode_sms_deliver_pdu(sender_number, text, ts, &mut pdu)?;
    let mut val = [0u8; 212];
    val[0] = 0x00;
    val[1..5].copy_from_slice(&mt_txn_id.to_le_bytes());
    val[5] = 0x06;
    val[6..8].copy_from_slice(&(pdu_len as u16).to_le_bytes());
    val[8..8 + pdu_len].copy_from_slice(&pdu[..pdu_len]);
    let mut tlv_buf = [0u8; 230];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_tlv(0x11, &val[..8 + pdu_len])?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Indication,
        txn_id,
        WMS_EVENT_REPORT_IND,
        &tlv_buf[..n],
        out,
    )
}

/// Decodes QMI `WMS_EVENT_REPORT_IND (0x0001)` returning `(mt_txn_id, SmsMessage)`.
pub fn decode_wms_event_report_ind(buf: &[u8]) -> Result<(u32, SmsMessage), QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != WMS_EVENT_REPORT_IND {
        return Err(QmiError::InvalidHeader);
    }
    let val = find_tlv(tlvs, 0x11)?.ok_or(QmiError::MissingTlv(0x11))?;
    if val.len() < 8 || val[5] != 0x06 {
        return Err(QmiError::InvalidSmsPdu);
    }
    let mt_txn_id = u32::from_le_bytes([val[1], val[2], val[3], val[4]]);
    let plen = u16::from_le_bytes([val[6], val[7]]) as usize;
    if val.len() < 8 + plen {
        return Err(QmiError::TruncatedTlv);
    }
    let sms = decode_sms_deliver_pdu(&val[8..8 + plen])?;
    Ok((mt_txn_id, sms))
}

// ===========================================================================
// 3. VOICE (0x09) — Cellular Phone Calling + DTMF + Call State Machine
// ===========================================================================

/// Cellular voice call lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallState {
    Idle = 0,
    Dialing = 1,
    Incoming = 2,
    Active = 3,
    Alerting = 4,
    Holding = 5,
}

impl CallState {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Dialing,
            2 => Self::Incoming,
            3 => Self::Active,
            4 => Self::Alerting,
            5 => Self::Holding,
            _ => Self::Idle,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallDirection {
    MobileOriginated = 1,
    MobileTerminated = 2,
}

impl CallDirection {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            2 => Self::MobileTerminated,
            _ => Self::MobileOriginated,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallType {
    Voice = 0x00,
    Emergency = 0x09,
    VolteVonr = 0x0B,
}

impl CallType {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x09 => Self::Emergency,
            0x0B => Self::VolteVonr,
            _ => Self::Voice,
        }
    }
}

/// Active or ringing cellular voice call entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceCall {
    pub call_id: u8,
    pub state: CallState,
    pub direction: CallDirection,
    pub call_type: CallType,
    pub remote_number: FixedStr<24>,
    pub dtmf_sent: FixedStr<32>,
}

/// Encodes `VOICE_DIAL_CALL (0x0020)` request (TLV 0x01 Calling Number + TLV 0x10 Call Type).
pub fn encode_voice_dial_req(
    txn_id: u16,
    number: &str,
    call_type: CallType,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 64];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_tlv(0x01, number.as_bytes())?;
    w.write_u8(0x10, call_type as u8)?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Request,
        txn_id,
        VOICE_DIAL_CALL,
        &tlv_buf[..n],
        out,
    )
}

pub fn decode_voice_dial_req(buf: &[u8]) -> Result<(FixedStr<24>, CallType), QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != VOICE_DIAL_CALL {
        return Err(QmiError::InvalidHeader);
    }
    let num = find_tlv(tlvs, 0x01)?.ok_or(QmiError::MissingTlv(0x01))?;
    let ctype = find_tlv(tlvs, 0x10)?
        .and_then(|v| v.first().copied())
        .map(CallType::from_u8)
        .unwrap_or(CallType::Voice);
    Ok((FixedStr::from_bytes_lossy(num), ctype))
}

/// Encodes `VOICE_ANSWER_CALL (0x0022)` request (TLV 0x01 Call ID).
pub fn encode_voice_answer_req(
    txn_id: u16,
    call_id: u8,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 16];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_u8(0x01, call_id)?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Request,
        txn_id,
        VOICE_ANSWER_CALL,
        &tlv_buf[..n],
        out,
    )
}

/// Encodes `VOICE_END_CALL (0x0021)` request (TLV 0x01 Call ID).
pub fn encode_voice_end_req(txn_id: u16, call_id: u8, out: &mut [u8]) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 16];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_u8(0x01, call_id)?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Request,
        txn_id,
        VOICE_END_CALL,
        &tlv_buf[..n],
        out,
    )
}

/// Encodes `VOICE_SEND_DTMF (0x0028)` burst request (TLV 0x01: call_id + len + ASCII digits).
pub fn encode_voice_dtmf_req(
    txn_id: u16,
    call_id: u8,
    digits: &str,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let bytes = digits.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(QmiError::CapacityExceeded);
    }
    for &b in bytes {
        if !matches!(b, b'0'..=b'9' | b'*' | b'#' | b'A'..=b'D') {
            return Err(QmiError::InvalidHeader);
        }
    }
    let mut body = [0u8; 34];
    body[0] = call_id;
    body[1] = bytes.len() as u8;
    body[2..2 + bytes.len()].copy_from_slice(bytes);
    let mut tlv_buf = [0u8; 48];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_tlv(0x01, &body[..2 + bytes.len()])?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Request,
        txn_id,
        VOICE_SEND_DTMF,
        &tlv_buf[..n],
        out,
    )
}

pub fn decode_voice_dtmf_req(buf: &[u8]) -> Result<(u8, FixedStr<32>), QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != VOICE_SEND_DTMF {
        return Err(QmiError::InvalidHeader);
    }
    let v = find_tlv(tlvs, 0x01)?.ok_or(QmiError::MissingTlv(0x01))?;
    if v.len() < 2 {
        return Err(QmiError::TruncatedTlv);
    }
    let len = v[1] as usize;
    if v.len() < 2 + len {
        return Err(QmiError::TruncatedTlv);
    }
    Ok((v[0], FixedStr::from_bytes_lossy(&v[2..2 + len])))
}

/// Encodes `VOICE_ALL_CALL_STATUS_IND (0x002E)` indication for a single call update.
pub fn encode_voice_all_call_status_ind(
    txn_id: u16,
    call: &VoiceCall,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 80];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_tlv(
        0x01,
        &[
            1,
            call.call_id,
            call.state as u8,
            call.call_type as u8,
            call.direction as u8,
            0x09,
        ],
    )?;
    let num = call.remote_number.as_bytes();
    let mut rpn = [0u8; 32];
    rpn[0] = 1;
    rpn[1] = call.call_id;
    rpn[2] = 0;
    rpn[3] = num.len() as u8;
    rpn[4..4 + num.len()].copy_from_slice(num);
    w.write_tlv(0x10, &rpn[..4 + num.len()])?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Indication,
        txn_id,
        VOICE_ALL_CALL_STATUS_IND,
        &tlv_buf[..n],
        out,
    )
}

/// Decodes `VOICE_ALL_CALL_STATUS_IND (0x002E)` into a `VoiceCall` snapshot.
pub fn decode_voice_all_call_status_ind(buf: &[u8]) -> Result<VoiceCall, QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != VOICE_ALL_CALL_STATUS_IND {
        return Err(QmiError::InvalidHeader);
    }
    let ci = find_tlv(tlvs, 0x01)?.ok_or(QmiError::MissingTlv(0x01))?;
    if ci.len() < 6 || ci[0] == 0 {
        return Err(QmiError::TruncatedTlv);
    }
    let mut remote_number = FixedStr::new();
    if let Some(rpn) = find_tlv(tlvs, 0x10)?
        && rpn.len() >= 4
        && rpn[0] > 0
    {
        let nlen = rpn[3] as usize;
        if rpn.len() >= 4 + nlen {
            remote_number = FixedStr::from_bytes_lossy(&rpn[4..4 + nlen]);
        }
    }
    Ok(VoiceCall {
        call_id: ci[1],
        state: CallState::from_u8(ci[2]),
        call_type: CallType::from_u8(ci[3]),
        direction: CallDirection::from_u8(ci[4]),
        remote_number,
        dtmf_sent: FixedStr::new(),
    })
}

/// Maximum concurrent voice calls tracked (active + holding + call waiting).
pub const MAX_VOICE_CALLS: usize = 4;

/// Cellular voice call state machine (`Idle`, `Dialing`, `Alerting`, `Incoming`, `Active`, `Holding`).
pub struct VoiceCallManager {
    calls: [Option<VoiceCall>; MAX_VOICE_CALLS],
    next_call_id: u8,
}

impl VoiceCallManager {
    pub const fn new() -> Self {
        Self {
            calls: [None; MAX_VOICE_CALLS],
            next_call_id: 1,
        }
    }

    fn alloc_call_id(&mut self) -> u8 {
        let id = self.next_call_id;
        self.next_call_id = if self.next_call_id >= 7 {
            1
        } else {
            self.next_call_id + 1
        };
        id
    }

    pub fn get_call(&self, call_id: u8) -> Option<&VoiceCall> {
        self.calls
            .iter()
            .flatten()
            .find(|c| c.call_id == call_id)
    }

    fn get_call_mut(&mut self, call_id: u8) -> Option<&mut VoiceCall> {
        self.calls
            .iter_mut()
            .flatten()
            .find(|c| c.call_id == call_id)
    }

    /// Returns the state of `call_id`, or `CallState::Idle` if no such call exists.
    pub fn call_state(&self, call_id: u8) -> CallState {
        self.get_call(call_id)
            .map(|c| c.state)
            .unwrap_or(CallState::Idle)
    }

    /// Places an outgoing MO call (`Idle -> Dialing`).
    pub fn dial(&mut self, number: &str, call_type: CallType) -> Result<u8, QmiError> {
        let id = self.alloc_call_id();
        for slot in self.calls.iter_mut() {
            if slot.is_none() {
                *slot = Some(VoiceCall {
                    call_id: id,
                    state: CallState::Dialing,
                    direction: CallDirection::MobileOriginated,
                    call_type,
                    remote_number: FixedStr::from_str_trunc(number),
                    dtmf_sent: FixedStr::new(),
                });
                return Ok(id);
            }
        }
        Err(QmiError::CapacityExceeded)
    }

    /// Transitions an outgoing call `Dialing -> Alerting` (remote phone ringing).
    pub fn mark_alerting(&mut self, call_id: u8) -> Result<(), QmiError> {
        let call = self
            .get_call_mut(call_id)
            .ok_or(QmiError::InvalidCallState)?;
        if call.state != CallState::Dialing {
            return Err(QmiError::InvalidCallState);
        }
        call.state = CallState::Alerting;
        Ok(())
    }

    /// Registers an incoming MT call (`Idle -> Incoming`).
    pub fn register_incoming(
        &mut self,
        call_id: u8,
        remote_number: &str,
        call_type: CallType,
    ) -> Result<(), QmiError> {
        if let Some(existing) = self.get_call_mut(call_id) {
            existing.state = CallState::Incoming;
            existing.remote_number = FixedStr::from_str_trunc(remote_number);
            return Ok(());
        }
        for slot in self.calls.iter_mut() {
            if slot.is_none() {
                *slot = Some(VoiceCall {
                    call_id,
                    state: CallState::Incoming,
                    direction: CallDirection::MobileTerminated,
                    call_type,
                    remote_number: FixedStr::from_str_trunc(remote_number),
                    dtmf_sent: FixedStr::new(),
                });
                return Ok(());
            }
        }
        Err(QmiError::CapacityExceeded)
    }

    /// Answers an incoming call (`Incoming -> Active`) or connects an alerting MO call (`Alerting -> Active`).
    pub fn answer(&mut self, call_id: u8) -> Result<(), QmiError> {
        let call = self
            .get_call_mut(call_id)
            .ok_or(QmiError::InvalidCallState)?;
        if !matches!(
            call.state,
            CallState::Incoming | CallState::Alerting | CallState::Dialing
        ) {
            return Err(QmiError::InvalidCallState);
        }
        call.state = CallState::Active;
        Ok(())
    }

    /// Places an active call on hold (`Active -> Holding`).
    pub fn hold(&mut self, call_id: u8) -> Result<(), QmiError> {
        let call = self
            .get_call_mut(call_id)
            .ok_or(QmiError::InvalidCallState)?;
        if call.state != CallState::Active {
            return Err(QmiError::InvalidCallState);
        }
        call.state = CallState::Holding;
        Ok(())
    }

    /// Resumes a held call (`Holding -> Active`).
    pub fn resume(&mut self, call_id: u8) -> Result<(), QmiError> {
        let call = self
            .get_call_mut(call_id)
            .ok_or(QmiError::InvalidCallState)?;
        if call.state != CallState::Holding {
            return Err(QmiError::InvalidCallState);
        }
        call.state = CallState::Active;
        Ok(())
    }

    /// Records DTMF digits sent on an `Active` call.
    pub fn send_dtmf(&mut self, call_id: u8, digits: &str) -> Result<(), QmiError> {
        let call = self
            .get_call_mut(call_id)
            .ok_or(QmiError::InvalidCallState)?;
        if call.state != CallState::Active {
            return Err(QmiError::InvalidCallState);
        }
        for ch in digits.chars() {
            if !matches!(ch, '0'..='9' | '*' | '#' | 'A'..='D') {
                return Err(QmiError::InvalidHeader);
            }
            call.dtmf_sent.push_char(ch)?;
        }
        Ok(())
    }

    /// Ends a call (`* -> Idle`) and frees its slot.
    pub fn end_call(&mut self, call_id: u8) -> Result<(), QmiError> {
        for slot in self.calls.iter_mut() {
            if let Some(c) = slot
                && c.call_id == call_id
            {
                *slot = None;
                return Ok(());
            }
        }
        Err(QmiError::InvalidCallState)
    }

    /// Applies an incoming `VOICE_ALL_CALL_STATUS_IND` update from the baseband.
    pub fn apply_status_ind(&mut self, ind: VoiceCall) -> Result<(), QmiError> {
        if ind.state == CallState::Idle {
            let _ = self.end_call(ind.call_id);
            return Ok(());
        }
        if let Some(existing) = self.get_call_mut(ind.call_id) {
            existing.state = ind.state;
            existing.call_type = ind.call_type;
            if !ind.remote_number.is_empty() {
                existing.remote_number = ind.remote_number;
            }
            return Ok(());
        }
        for slot in self.calls.iter_mut() {
            if slot.is_none() {
                *slot = Some(ind);
                return Ok(());
            }
        }
        Err(QmiError::CapacityExceeded)
    }

    /// Returns the number of currently non-idle calls.
    pub fn active_count(&self) -> usize {
        self.calls.iter().flatten().count()
    }
}

impl Default for VoiceCallManager {
    fn default() -> Self {
        Self::new()
    }
}
