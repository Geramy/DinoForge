//! Qualcomm MSM Interface (QMI) QMUX + TLV encoder/decoder and all 6 core cellular services:
//!
//! - `WDS (0x01)`: Packet Data Network (`StartNetworkInterface`, `StopNetworkInterface`, `GetCurrentSettings`)
//! - `DMS (0x02)`: Device Management (Manufacturer, Model, Firmware Revision, IMEI)
//! - `NAS (0x03)`: 5G NR SA/NSA + LTE Network Access (Registration, RSRP/RSRQ, Signal Bars, Operator, RAT)
//! - `WMS (0x05)`: Wireless Messaging Service (SMS `RAW_SEND`, `EVENT_REPORT_IND`, real 3GPP GSM 7-bit & UCS-2 PDU codec)
//! - `VOICE (0x09)`: Cellular Phone Calling (`DIAL_CALL`, `ANSWER_CALL`, `END_CALL`, `SEND_DTMF`, `ALL_CALL_STATUS_IND` state machine)
//! - `UIM (0x0B)`: Dual-SIM + eSIM Slot Switching, Card Status, PIN Verification
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.

use core::fmt;
pub use crate::voice_sms::*;

/// QMI Service IDs (exact Qualcomm QMI specification constants).
pub const QMI_SVC_WDS: u8 = 0x01;
pub const QMI_SVC_DMS: u8 = 0x02;
pub const QMI_SVC_NAS: u8 = 0x03;
pub const QMI_SVC_WMS: u8 = 0x05;
pub const QMI_SVC_VOICE: u8 = 0x09;
pub const QMI_SVC_UIM: u8 = 0x0B;

/// QMUX / QMI framing constants.
pub const QMUX_IF_TYPE: u8 = 0x01;
pub const QMUX_HDR_LEN: usize = 6;
pub const QMI_HDR_LEN: usize = 7;

/// QMI message type flags (`QmiHeader::msg_flags`).
pub const QMI_FLAG_REQUEST: u8 = 0x00;
pub const QMI_FLAG_RESPONSE: u8 = 0x02;
pub const QMI_FLAG_INDICATION: u8 = 0x04;

/// Standard QMI Result Code TLV tag (`0x02`).
pub const TLV_RESULT_CODE: u8 = 0x02;

/// DMS (0x02) Message IDs.
pub const DMS_GET_MANUFACTURER: u16 = 0x0021;
pub const DMS_GET_MODEL_ID: u16 = 0x0022;
pub const DMS_GET_REVISION: u16 = 0x0023;
pub const DMS_GET_IDS: u16 = 0x0025;

/// UIM (0x0B) Message IDs.
pub const UIM_VERIFY_PIN: u16 = 0x0026;
pub const UIM_GET_CARD_STATUS: u16 = 0x002F;
pub const UIM_SWITCH_SLOT: u16 = 0x0047;
pub const UIM_GET_SLOTS_STATUS: u16 = 0x0048;

/// NAS (0x03) Message IDs.
pub const NAS_GET_SIGNAL_STRENGTH: u16 = 0x0020;
pub const NAS_GET_SERVING_SYSTEM: u16 = 0x0024;
pub const NAS_SET_SYSTEM_SELECTION_PREF: u16 = 0x0033;
pub const NAS_GET_SIGNAL_INFO: u16 = 0x004F;
pub const NAS_SIG_INFO_IND: u16 = 0x0051;

/// WDS (0x01) Message IDs.
pub const WDS_START_NETWORK_INTERFACE: u16 = 0x0020;
pub const WDS_STOP_NETWORK_INTERFACE: u16 = 0x0021;
pub const WDS_GET_CURRENT_SETTINGS: u16 = 0x002D;

/// WMS (0x05) Message IDs.
pub const WMS_EVENT_REPORT_IND: u16 = 0x0001;
pub const WMS_RAW_SEND: u16 = 0x0020;

/// VOICE (0x09) Message IDs.
pub const VOICE_DIAL_CALL: u16 = 0x0020;
pub const VOICE_END_CALL: u16 = 0x0021;
pub const VOICE_ANSWER_CALL: u16 = 0x0022;
pub const VOICE_SEND_DTMF: u16 = 0x0028;
pub const VOICE_ALL_CALL_STATUS_IND: u16 = 0x002E;
pub const VOICE_MANAGE_CALLS: u16 = 0x0031;

/// Errors produced by QMI framing, TLV parsing, SMS PDU codec, or Voice state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QmiError {
    BufferTooSmall,
    InvalidHeader,
    TruncatedTlv,
    MissingTlv(u8),
    ModemError(u16),
    InvalidSmsPdu,
    InvalidCallState,
    UnsupportedEncoding,
    CapacityExceeded,
}

/// Fixed-capacity `#![no_std]` UTF-8 string container (zero heap allocation).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FixedStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedStr<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    pub fn from_str_trunc(s: &str) -> Self {
        let mut out = Self::new();
        let bytes = s.as_bytes();
        let mut copy_len = bytes.len().min(N);
        while copy_len > 0 && !s.is_char_boundary(copy_len) {
            copy_len -= 1;
        }
        out.buf[..copy_len].copy_from_slice(&bytes[..copy_len]);
        out.len = copy_len;
        out
    }

    pub fn from_bytes_lossy(raw: &[u8]) -> Self {
        let mut out = Self::new();
        // Trim trailing NUL bytes common in QMI ASCII strings
        let mut end = raw.len();
        while end > 0 && raw[end - 1] == 0 {
            end -= 1;
        }
        let slice = &raw[..end.min(N)];
        if let Ok(s) = core::str::from_utf8(slice) {
            out.buf[..s.len()].copy_from_slice(s.as_bytes());
            out.len = s.len();
        } else {
            let mut i = 0;
            for &b in slice {
                if i >= N {
                    break;
                }
                out.buf[i] = if b.is_ascii() { b } else { b'?' };
                i += 1;
            }
            out.len = i;
        }
        out
    }

    pub fn push_char(&mut self, ch: char) -> Result<(), QmiError> {
        let mut enc = [0u8; 4];
        let s = ch.encode_utf8(&mut enc);
        if self.len + s.len() > N {
            return Err(QmiError::CapacityExceeded);
        }
        self.buf[self.len..self.len + s.len()].copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const N: usize> Default for FixedStr<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for FixedStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strongly typed QMI service identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QmiService {
    Wds,
    Dms,
    Nas,
    Wms,
    Voice,
    Uim,
}

impl QmiService {
    pub const fn id(self) -> u8 {
        match self {
            Self::Wds => QMI_SVC_WDS,
            Self::Dms => QMI_SVC_DMS,
            Self::Nas => QMI_SVC_NAS,
            Self::Wms => QMI_SVC_WMS,
            Self::Voice => QMI_SVC_VOICE,
            Self::Uim => QMI_SVC_UIM,
        }
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            QMI_SVC_WDS => Some(Self::Wds),
            QMI_SVC_DMS => Some(Self::Dms),
            QMI_SVC_NAS => Some(Self::Nas),
            QMI_SVC_WMS => Some(Self::Wms),
            QMI_SVC_VOICE => Some(Self::Voice),
            QMI_SVC_UIM => Some(Self::Uim),
            _ => None,
        }
    }
}

/// QMI message direction/type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QmiMsgType {
    Request,
    Response,
    Indication,
}

impl QmiMsgType {
    pub const fn to_flags(self) -> u8 {
        match self {
            Self::Request => QMI_FLAG_REQUEST,
            Self::Response => QMI_FLAG_RESPONSE,
            Self::Indication => QMI_FLAG_INDICATION,
        }
    }

    pub const fn from_flags(f: u8) -> Result<Self, QmiError> {
        match f & 0x06 {
            QMI_FLAG_REQUEST => Ok(Self::Request),
            QMI_FLAG_RESPONSE => Ok(Self::Response),
            QMI_FLAG_INDICATION => Ok(Self::Indication),
            _ => Err(QmiError::InvalidHeader),
        }
    }
}

/// QMUX transport header (6 bytes, used on QMUX/MHI/USB-QMI links).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmuxHeader {
    pub length: u16,
    pub ctl_flags: u8,
    pub service_id: u8,
    pub client_id: u8,
}

impl QmuxHeader {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, QmiError> {
        if out.len() < QMUX_HDR_LEN {
            return Err(QmiError::BufferTooSmall);
        }
        out[0] = QMUX_IF_TYPE;
        out[1..3].copy_from_slice(&self.length.to_le_bytes());
        out[3] = self.ctl_flags;
        out[4] = self.service_id;
        out[5] = self.client_id;
        Ok(QMUX_HDR_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, QmiError> {
        if buf.len() < QMUX_HDR_LEN || buf[0] != QMUX_IF_TYPE {
            return Err(QmiError::InvalidHeader);
        }
        Ok(Self {
            length: u16::from_le_bytes([buf[1], buf[2]]),
            ctl_flags: buf[3],
            service_id: buf[4],
            client_id: buf[5],
        })
    }
}

/// Standard QMI service message header (7 bytes, little-endian on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiHeader {
    pub msg_type: QmiMsgType,
    pub txn_id: u16,
    pub msg_id: u16,
    pub msg_len: u16,
}

impl QmiHeader {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, QmiError> {
        if out.len() < QMI_HDR_LEN {
            return Err(QmiError::BufferTooSmall);
        }
        out[0] = self.msg_type.to_flags();
        out[1..3].copy_from_slice(&self.txn_id.to_le_bytes());
        out[3..5].copy_from_slice(&self.msg_id.to_le_bytes());
        out[5..7].copy_from_slice(&self.msg_len.to_le_bytes());
        Ok(QMI_HDR_LEN)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, QmiError> {
        if buf.len() < QMI_HDR_LEN {
            return Err(QmiError::BufferTooSmall);
        }
        Ok(Self {
            msg_type: QmiMsgType::from_flags(buf[0])?,
            txn_id: u16::from_le_bytes([buf[1], buf[2]]),
            msg_id: u16::from_le_bytes([buf[3], buf[4]]),
            msg_len: u16::from_le_bytes([buf[5], buf[6]]),
        })
    }
}

/// QMI standard Result Code TLV (`0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiResultCode {
    pub result: u16, // 0 = QMI_RESULT_SUCCESS, 1 = QMI_RESULT_FAILURE
    pub error: u16,  // 0 = QMI_ERR_NONE
}

impl QmiResultCode {
    pub const OK: Self = Self {
        result: 0,
        error: 0,
    };

    pub const fn is_ok(self) -> bool {
        self.result == 0 && self.error == 0
    }

    pub fn decode(val: &[u8]) -> Result<Self, QmiError> {
        if val.len() < 4 {
            return Err(QmiError::TruncatedTlv);
        }
        Ok(Self {
            result: u16::from_le_bytes([val[0], val[1]]),
            error: u16::from_le_bytes([val[2], val[3]]),
        })
    }
}

/// Zero-allocation QMI TLV writer.
pub struct TlvWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> TlvWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn write_tlv(&mut self, tag: u8, val: &[u8]) -> Result<(), QmiError> {
        let need = 3 + val.len();
        if self.pos + need > self.buf.len() || val.len() > u16::MAX as usize {
            return Err(QmiError::BufferTooSmall);
        }
        self.buf[self.pos] = tag;
        self.buf[self.pos + 1..self.pos + 3].copy_from_slice(&(val.len() as u16).to_le_bytes());
        self.buf[self.pos + 3..self.pos + need].copy_from_slice(val);
        self.pos += need;
        Ok(())
    }

    pub fn write_u8(&mut self, tag: u8, v: u8) -> Result<(), QmiError> {
        self.write_tlv(tag, &[v])
    }

    pub fn write_u16(&mut self, tag: u8, v: u16) -> Result<(), QmiError> {
        self.write_tlv(tag, &v.to_le_bytes())
    }

    pub fn write_u32(&mut self, tag: u8, v: u32) -> Result<(), QmiError> {
        self.write_tlv(tag, &v.to_le_bytes())
    }

    pub fn write_result(&mut self, rc: QmiResultCode) -> Result<(), QmiError> {
        let mut raw = [0u8; 4];
        raw[0..2].copy_from_slice(&rc.result.to_le_bytes());
        raw[2..4].copy_from_slice(&rc.error.to_le_bytes());
        self.write_tlv(TLV_RESULT_CODE, &raw)
    }

    pub fn len(&self) -> usize {
        self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.pos == 0
    }
}

/// Decoded zero-copy QMI TLV element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
}

/// Iterator over a QMI TLV byte buffer.
pub struct TlvIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> TlvIter<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = Result<Tlv<'a>, QmiError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.buf.len() {
            return None;
        }
        if self.pos + 3 > self.buf.len() {
            self.pos = self.buf.len();
            return Some(Err(QmiError::TruncatedTlv));
        }
        let tag = self.buf[self.pos];
        let len = u16::from_le_bytes([self.buf[self.pos + 1], self.buf[self.pos + 2]]) as usize;
        self.pos += 3;
        if self.pos + len > self.buf.len() {
            self.pos = self.buf.len();
            return Some(Err(QmiError::TruncatedTlv));
        }
        let value = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Some(Ok(Tlv { tag, value }))
    }
}

/// Finds the first TLV matching `tag` in a QMI TLV payload.
pub fn find_tlv(tlvs: &[u8], tag: u8) -> Result<Option<&[u8]>, QmiError> {
    for item in TlvIter::new(tlvs) {
        let tlv = item?;
        if tlv.tag == tag {
            return Ok(Some(tlv.value));
        }
    }
    Ok(None)
}

/// Verifies TLV `0x02` (Result Code) if present, returning `Err(ModemError)` on modem failure.
pub fn check_result_tlv(tlvs: &[u8]) -> Result<QmiResultCode, QmiError> {
    let val = find_tlv(tlvs, TLV_RESULT_CODE)?.ok_or(QmiError::MissingTlv(TLV_RESULT_CODE))?;
    let rc = QmiResultCode::decode(val)?;
    if !rc.is_ok() {
        return Err(QmiError::ModemError(rc.error));
    }
    Ok(rc)
}

/// Encodes a QRTR-ready QMI service message (`QmiHeader` + TLV payload).
pub fn encode_qmi_message(
    msg_type: QmiMsgType,
    txn_id: u16,
    msg_id: u16,
    tlv_payload: &[u8],
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let total = QMI_HDR_LEN + tlv_payload.len();
    if out.len() < total || tlv_payload.len() > u16::MAX as usize {
        return Err(QmiError::BufferTooSmall);
    }
    let hdr = QmiHeader {
        msg_type,
        txn_id,
        msg_id,
        msg_len: tlv_payload.len() as u16,
    };
    hdr.encode(out)?;
    out[QMI_HDR_LEN..total].copy_from_slice(tlv_payload);
    Ok(total)
}

/// Decodes a QRTR-ready QMI service message, returning `(QmiHeader, tlv_slice)`.
pub fn decode_qmi_message(buf: &[u8]) -> Result<(QmiHeader, &[u8]), QmiError> {
    let hdr = QmiHeader::decode(buf)?;
    let end = QMI_HDR_LEN + hdr.msg_len as usize;
    if buf.len() < end {
        return Err(QmiError::TruncatedTlv);
    }
    Ok((hdr, &buf[QMI_HDR_LEN..end]))
}

/// Encodes a complete QMUX-wrapped QMI frame (`QmuxHeader` + `QmiHeader` + TLVs).
pub fn encode_qmux_message(
    service: QmiService,
    client_id: u8,
    msg_type: QmiMsgType,
    txn_id: u16,
    msg_id: u16,
    tlv_payload: &[u8],
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let qmi_len = QMI_HDR_LEN + tlv_payload.len();
    let total = QMUX_HDR_LEN + qmi_len;
    if out.len() < total {
        return Err(QmiError::BufferTooSmall);
    }
    let qmux = QmuxHeader {
        length: (total - 1) as u16, // QMUX length excludes the 1-byte I/F type
        ctl_flags: if matches!(msg_type, QmiMsgType::Request) {
            0x00
        } else {
            0x80
        },
        service_id: service.id(),
        client_id,
    };
    qmux.encode(out)?;
    encode_qmi_message(msg_type, txn_id, msg_id, tlv_payload, &mut out[QMUX_HDR_LEN..])?;
    Ok(total)
}

/// Decodes a complete QMUX-wrapped QMI frame.
pub fn decode_qmux_message(buf: &[u8]) -> Result<(QmuxHeader, QmiHeader, &[u8]), QmiError> {
    let qmux = QmuxHeader::decode(buf)?;
    let frame_end = (qmux.length as usize) + 1;
    if buf.len() < frame_end || frame_end < QMUX_HDR_LEN + QMI_HDR_LEN {
        return Err(QmiError::InvalidHeader);
    }
    let (hdr, tlvs) = decode_qmi_message(&buf[QMUX_HDR_LEN..frame_end])?;
    Ok((qmux, hdr, tlvs))
}

// ===========================================================================
// 1. DMS (0x02) — Device Management Service
// ===========================================================================

/// Cached device identity returned by `DMS` (`0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmsDeviceInfo {
    pub manufacturer: FixedStr<32>,
    pub model: FixedStr<32>,
    pub firmware_rev: FixedStr<48>,
    pub imei: FixedStr<20>,
}

impl DmsDeviceInfo {
    pub const fn new() -> Self {
        Self {
            manufacturer: FixedStr::new(),
            model: FixedStr::new(),
            firmware_rev: FixedStr::new(),
            imei: FixedStr::new(),
        }
    }
}

impl Default for DmsDeviceInfo {
    fn default() -> Self {
        Self::new()
    }
}

pub fn encode_dms_get_req(txn_id: u16, msg_id: u16, out: &mut [u8]) -> Result<usize, QmiError> {
    encode_qmi_message(QmiMsgType::Request, txn_id, msg_id, &[], out)
}

pub fn encode_dms_string_resp(
    txn_id: u16,
    msg_id: u16,
    tlv_tag: u8,
    text: &str,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 96];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_result(QmiResultCode::OK)?;
    w.write_tlv(tlv_tag, text.as_bytes())?;
    let n = w.len();
    encode_qmi_message(QmiMsgType::Response, txn_id, msg_id, &tlv_buf[..n], out)
}

pub fn decode_dms_string_resp<const N: usize>(
    buf: &[u8],
    expected_msg_id: u16,
    tlv_tag: u8,
) -> Result<FixedStr<N>, QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != expected_msg_id {
        return Err(QmiError::InvalidHeader);
    }
    check_result_tlv(tlvs)?;
    let raw = find_tlv(tlvs, tlv_tag)?.ok_or(QmiError::MissingTlv(tlv_tag))?;
    Ok(FixedStr::from_bytes_lossy(raw))
}

/// Convenience wrappers for DMS Manufacturer (TLV 0x01), Model (0x01), Revision (0x01), IMEI (0x11).
pub fn encode_dms_get_ids_resp(txn_id: u16, imei: &str, out: &mut [u8]) -> Result<usize, QmiError> {
    encode_dms_string_resp(txn_id, DMS_GET_IDS, 0x11, imei, out)
}

pub fn decode_dms_imei_resp(buf: &[u8]) -> Result<FixedStr<20>, QmiError> {
    decode_dms_string_resp(buf, DMS_GET_IDS, 0x11)
}

// ===========================================================================
// 3. NAS (0x03) — 5G NR SA/NSA & LTE Network Access Service
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegState {
    NotRegistered = 0,
    RegisteredHome = 1,
    Searching = 2,
    Denied = 3,
    RegisteredRoaming = 5,
}

impl RegState {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::RegisteredHome,
            2 => Self::Searching,
            3 => Self::Denied,
            5 => Self::RegisteredRoaming,
            _ => Self::NotRegistered,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioAccessTech {
    None = 0,
    Gsm = 4,
    Umts = 5,
    Lte = 8,
    Nr5gNsa = 11,
    Nr5gSa = 12,
}

impl RadioAccessTech {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            4 => Self::Gsm,
            5 => Self::Umts,
            8 => Self::Lte,
            11 => Self::Nr5gNsa,
            12 => Self::Nr5gSa,
            _ => Self::None,
        }
    }
}

/// RAT selection mode preference bitmask for `NAS_SET_SYSTEM_SELECTION_PREF (0x0033)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RatPreference {
    Auto5gLte,
    Nr5gOnly,
    LteOnly,
    LteAndNr5g,
}

impl RatPreference {
    pub const fn mode_pref_mask(self) -> u16 {
        match self {
            Self::Auto5gLte => 0x00FF,
            Self::Nr5gOnly => 0x0040,
            Self::LteOnly => 0x0010,
            Self::LteAndNr5g => 0x0050,
        }
    }

    pub const fn from_mask(m: u16) -> Self {
        match m {
            0x0040 => Self::Nr5gOnly,
            0x0010 => Self::LteOnly,
            0x0050 => Self::LteAndNr5g,
            _ => Self::Auto5gLte,
        }
    }
}

/// 5G NR / LTE RF signal metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalMetrics {
    pub rat: RadioAccessTech,
    pub rssi_dbm: i8,
    pub rsrp_dbm: i16,
    pub rsrq_db: i8,
    pub snr_tenth_db: i16,
}

impl SignalMetrics {
    pub const fn empty() -> Self {
        Self {
            rat: RadioAccessTech::None,
            rssi_dbm: -120,
            rsrp_dbm: -140,
            rsrq_db: -20,
            snr_tenth_db: 0,
        }
    }

    /// Computes standard 0..=4 cellular signal bars from 5G NR / LTE RSRP (dBm).
    pub const fn bars(&self) -> u8 {
        if self.rsrp_dbm >= -85 {
            4
        } else if self.rsrp_dbm >= -95 {
            3
        } else if self.rsrp_dbm >= -105 {
            2
        } else if self.rsrp_dbm >= -115 {
            1
        } else {
            0
        }
    }
}

/// Complete NAS serving network snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NasServingInfo {
    pub reg_state: RegState,
    pub rat: RadioAccessTech,
    pub mcc: u16,
    pub mnc: u16,
    pub operator_name: FixedStr<32>,
    pub signal: SignalMetrics,
}

impl NasServingInfo {
    pub const fn new() -> Self {
        Self {
            reg_state: RegState::NotRegistered,
            rat: RadioAccessTech::None,
            mcc: 0,
            mnc: 0,
            operator_name: FixedStr::new(),
            signal: SignalMetrics::empty(),
        }
    }
}

impl Default for NasServingInfo {
    fn default() -> Self {
        Self::new()
    }
}

/// Encodes `NAS_SET_SYSTEM_SELECTION_PREF (0x0033)` request (TLV 0x11 Mode Preference).
pub fn encode_nas_set_rat_pref_req(
    txn_id: u16,
    pref: RatPreference,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 16];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_u16(0x11, pref.mode_pref_mask())?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Request,
        txn_id,
        NAS_SET_SYSTEM_SELECTION_PREF,
        &tlv_buf[..n],
        out,
    )
}

pub fn decode_nas_set_rat_pref_req(buf: &[u8]) -> Result<RatPreference, QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != NAS_SET_SYSTEM_SELECTION_PREF {
        return Err(QmiError::InvalidHeader);
    }
    let v = find_tlv(tlvs, 0x11)?.ok_or(QmiError::MissingTlv(0x11))?;
    if v.len() < 2 {
        return Err(QmiError::TruncatedTlv);
    }
    Ok(RatPreference::from_mask(u16::from_le_bytes([v[0], v[1]])))
}

/// Encodes `NAS_GET_SERVING_SYSTEM (0x0024)` response (TLV 0x01 Serving System + TLV 0x12 PLMN).
pub fn encode_nas_serving_system_resp(
    txn_id: u16,
    info: &NasServingInfo,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 96];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_result(QmiResultCode::OK)?;
    // TLV 0x01: Serving System (reg_state, cs_attach, ps_attach, selected_net, num_rats, rat)
    w.write_tlv(0x01, &[info.reg_state as u8, 1, 1, 0, 1, info.rat as u8])?;
    // TLV 0x12: Current PLMN (mcc: u16, mnc: u16, desc_len: u8, operator ASCII)
    let op = info.operator_name.as_bytes();
    let mut plmn = [0u8; 40];
    plmn[0..2].copy_from_slice(&info.mcc.to_le_bytes());
    plmn[2..4].copy_from_slice(&info.mnc.to_le_bytes());
    plmn[4] = op.len() as u8;
    plmn[5..5 + op.len()].copy_from_slice(op);
    w.write_tlv(0x12, &plmn[..5 + op.len()])?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Response,
        txn_id,
        NAS_GET_SERVING_SYSTEM,
        &tlv_buf[..n],
        out,
    )
}

pub fn decode_nas_serving_system_resp(buf: &[u8]) -> Result<NasServingInfo, QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != NAS_GET_SERVING_SYSTEM {
        return Err(QmiError::InvalidHeader);
    }
    check_result_tlv(tlvs)?;
    let ss = find_tlv(tlvs, 0x01)?.ok_or(QmiError::MissingTlv(0x01))?;
    if ss.len() < 6 {
        return Err(QmiError::TruncatedTlv);
    }
    let mut info = NasServingInfo::new();
    info.reg_state = RegState::from_u8(ss[0]);
    info.rat = RadioAccessTech::from_u8(ss[5]);
    if let Some(plmn) = find_tlv(tlvs, 0x12)?
        && plmn.len() >= 5
    {
        info.mcc = u16::from_le_bytes([plmn[0], plmn[1]]);
        info.mnc = u16::from_le_bytes([plmn[2], plmn[3]]);
        let olen = plmn[4] as usize;
        if plmn.len() >= 5 + olen {
            info.operator_name = FixedStr::from_bytes_lossy(&plmn[5..5 + olen]);
        }
    }
    Ok(info)
}

/// Encodes `NAS_GET_SIGNAL_INFO (0x004F)` or `NAS_SIG_INFO_IND (0x0051)` with LTE TLV `0x14`
/// or 5G NR TLV `0x17`.
pub fn encode_nas_signal_info(
    msg_type: QmiMsgType,
    txn_id: u16,
    sig: &SignalMetrics,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let msg_id = match msg_type {
        QmiMsgType::Indication => NAS_SIG_INFO_IND,
        _ => NAS_GET_SIGNAL_INFO,
    };
    let mut tlv_buf = [0u8; 48];
    let mut w = TlvWriter::new(&mut tlv_buf);
    if msg_type == QmiMsgType::Response {
        w.write_result(QmiResultCode::OK)?;
    }
    match sig.rat {
        RadioAccessTech::Nr5gSa | RadioAccessTech::Nr5gNsa => {
            // TLV 0x17: 5G NR Signal Info (rsrp: i16, snr: i16, rsrq: i16)
            let mut v = [0u8; 6];
            v[0..2].copy_from_slice(&sig.rsrp_dbm.to_le_bytes());
            v[2..4].copy_from_slice(&sig.snr_tenth_db.to_le_bytes());
            v[4..6].copy_from_slice(&(sig.rsrq_db as i16).to_le_bytes());
            w.write_tlv(0x17, &v)?;
        }
        _ => {
            // TLV 0x14: LTE Signal Info (rssi: i8, rsrq: i8, rsrp: i16, snr: i16)
            let mut v = [0u8; 6];
            v[0] = sig.rssi_dbm as u8;
            v[1] = sig.rsrq_db as u8;
            v[2..4].copy_from_slice(&sig.rsrp_dbm.to_le_bytes());
            v[4..6].copy_from_slice(&sig.snr_tenth_db.to_le_bytes());
            w.write_tlv(0x14, &v)?;
        }
    }
    let n = w.len();
    encode_qmi_message(msg_type, txn_id, msg_id, &tlv_buf[..n], out)
}

pub fn decode_nas_signal_info(buf: &[u8]) -> Result<SignalMetrics, QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != NAS_GET_SIGNAL_INFO
        && hdr.msg_id != NAS_SIG_INFO_IND
        && hdr.msg_id != NAS_GET_SIGNAL_STRENGTH
    {
        return Err(QmiError::InvalidHeader);
    }
    if hdr.msg_type == QmiMsgType::Response {
        check_result_tlv(tlvs)?;
    }
    if let Some(nr) = find_tlv(tlvs, 0x17)? {
        if nr.len() < 6 {
            return Err(QmiError::TruncatedTlv);
        }
        let rsrp = i16::from_le_bytes([nr[0], nr[1]]);
        let snr = i16::from_le_bytes([nr[2], nr[3]]);
        let rsrq = i16::from_le_bytes([nr[4], nr[5]]) as i8;
        return Ok(SignalMetrics {
            rat: RadioAccessTech::Nr5gSa,
            rssi_dbm: (rsrp.clamp(-120, -40) + 15) as i8,
            rsrp_dbm: rsrp,
            rsrq_db: rsrq,
            snr_tenth_db: snr,
        });
    }
    if let Some(lte) = find_tlv(tlvs, 0x14)? {
        if lte.len() < 6 {
            return Err(QmiError::TruncatedTlv);
        }
        return Ok(SignalMetrics {
            rat: RadioAccessTech::Lte,
            rssi_dbm: lte[0] as i8,
            rsrq_db: lte[1] as i8,
            rsrp_dbm: i16::from_le_bytes([lte[2], lte[3]]),
            snr_tenth_db: i16::from_le_bytes([lte[4], lte[5]]),
        });
    }
    Err(QmiError::MissingTlv(0x17))
}

// ===========================================================================
// 4. WDS (0x01) — Wireless Data Service (5G/LTE Packet Data Sessions)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    Ipv4 = 4,
    Ipv6 = 6,
    Ipv4v6 = 8,
}

impl IpFamily {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            4 => Some(Self::Ipv4),
            6 => Some(Self::Ipv6),
            8 => Some(Self::Ipv4v6),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WdsStartNetReq {
    pub apn: FixedStr<64>,
    pub ip_family: IpFamily,
    pub profile_index: u8,
    pub mux_id: u8,
}

/// Active WDS 5G/LTE data session configuration (IPv4/IPv6 + gateway + primary/secondary DNS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WdsDataSession {
    pub packet_data_handle: u32,
    pub mux_id: u8,
    pub apn: FixedStr<64>,
    pub ipv4_addr: Option<[u8; 4]>,
    pub ipv4_gateway: Option<[u8; 4]>,
    pub ipv4_subnet: Option<[u8; 4]>,
    pub dns_v4_primary: Option<[u8; 4]>,
    pub dns_v4_secondary: Option<[u8; 4]>,
    pub ipv6_addr: Option<([u8; 16], u8)>,
    pub ipv6_gateway: Option<([u8; 16], u8)>,
    pub dns_v6_primary: Option<[u8; 16]>,
    pub dns_v6_secondary: Option<[u8; 16]>,
    pub mtu: u16,
}

impl WdsDataSession {
    pub const fn new(handle: u32, mux_id: u8) -> Self {
        Self {
            packet_data_handle: handle,
            mux_id,
            apn: FixedStr::new(),
            ipv4_addr: None,
            ipv4_gateway: None,
            ipv4_subnet: None,
            dns_v4_primary: None,
            dns_v4_secondary: None,
            ipv6_addr: None,
            ipv6_gateway: None,
            dns_v6_primary: None,
            dns_v6_secondary: None,
            mtu: 1500,
        }
    }
}

pub fn encode_wds_start_net_req(
    txn_id: u16,
    req: &WdsStartNetReq,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 128];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_tlv(0x14, req.apn.as_bytes())?;
    w.write_u8(0x19, req.ip_family as u8)?;
    w.write_u8(0x31, req.profile_index)?;
    w.write_u8(0x32, req.mux_id)?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Request,
        txn_id,
        WDS_START_NETWORK_INTERFACE,
        &tlv_buf[..n],
        out,
    )
}

pub fn decode_wds_start_net_req(buf: &[u8]) -> Result<WdsStartNetReq, QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != WDS_START_NETWORK_INTERFACE {
        return Err(QmiError::InvalidHeader);
    }
    let apn_raw = find_tlv(tlvs, 0x14)?.ok_or(QmiError::MissingTlv(0x14))?;
    let fam_raw = find_tlv(tlvs, 0x19)?.ok_or(QmiError::MissingTlv(0x19))?;
    if fam_raw.is_empty() {
        return Err(QmiError::TruncatedTlv);
    }
    let ip_family = IpFamily::from_u8(fam_raw[0]).ok_or(QmiError::InvalidHeader)?;
    let profile_index = find_tlv(tlvs, 0x31)?
        .and_then(|v| v.first().copied())
        .unwrap_or(1);
    let mux_id = find_tlv(tlvs, 0x32)?
        .and_then(|v| v.first().copied())
        .unwrap_or(1);
    Ok(WdsStartNetReq {
        apn: FixedStr::from_bytes_lossy(apn_raw),
        ip_family,
        profile_index,
        mux_id,
    })
}

pub fn encode_wds_start_net_resp(
    txn_id: u16,
    packet_data_handle: u32,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 32];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_result(QmiResultCode::OK)?;
    w.write_u32(0x01, packet_data_handle)?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Response,
        txn_id,
        WDS_START_NETWORK_INTERFACE,
        &tlv_buf[..n],
        out,
    )
}

pub fn decode_wds_start_net_resp(buf: &[u8]) -> Result<u32, QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != WDS_START_NETWORK_INTERFACE {
        return Err(QmiError::InvalidHeader);
    }
    check_result_tlv(tlvs)?;
    let v = find_tlv(tlvs, 0x01)?.ok_or(QmiError::MissingTlv(0x01))?;
    if v.len() < 4 {
        return Err(QmiError::TruncatedTlv);
    }
    Ok(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
}

pub fn encode_wds_stop_net_req(
    txn_id: u16,
    packet_data_handle: u32,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 16];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_u32(0x01, packet_data_handle)?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Request,
        txn_id,
        WDS_STOP_NETWORK_INTERFACE,
        &tlv_buf[..n],
        out,
    )
}

pub fn decode_wds_stop_net_req(buf: &[u8]) -> Result<u32, QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != WDS_STOP_NETWORK_INTERFACE {
        return Err(QmiError::InvalidHeader);
    }
    let v = find_tlv(tlvs, 0x01)?.ok_or(QmiError::MissingTlv(0x01))?;
    if v.len() < 4 {
        return Err(QmiError::TruncatedTlv);
    }
    Ok(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
}

/// Encodes `WDS_GET_CURRENT_SETTINGS (0x002D)` response with IPv4/IPv6 + gateway + DNS + MTU TLVs.
pub fn encode_wds_current_settings_resp(
    txn_id: u16,
    s: &WdsDataSession,
    out: &mut [u8],
) -> Result<usize, QmiError> {
    let mut tlv_buf = [0u8; 256];
    let mut w = TlvWriter::new(&mut tlv_buf);
    w.write_result(QmiResultCode::OK)?;
    if !s.apn.is_empty() {
        w.write_tlv(0x14, s.apn.as_bytes())?;
    }
    if let Some(ip) = s.ipv4_addr {
        w.write_u32(0x1E, u32::from_be_bytes(ip))?;
    }
    if let Some(gw) = s.ipv4_gateway {
        w.write_u32(0x20, u32::from_be_bytes(gw))?;
    }
    if let Some(mask) = s.ipv4_subnet {
        w.write_u32(0x21, u32::from_be_bytes(mask))?;
    }
    if let Some(dns1) = s.dns_v4_primary {
        w.write_u32(0x15, u32::from_be_bytes(dns1))?;
    }
    if let Some(dns2) = s.dns_v4_secondary {
        w.write_u32(0x16, u32::from_be_bytes(dns2))?;
    }
    if let Some((ip6, prefix)) = s.ipv6_addr {
        let mut raw = [0u8; 17];
        raw[..16].copy_from_slice(&ip6);
        raw[16] = prefix;
        w.write_tlv(0x25, &raw)?;
    }
    if let Some((gw6, prefix)) = s.ipv6_gateway {
        let mut raw = [0u8; 17];
        raw[..16].copy_from_slice(&gw6);
        raw[16] = prefix;
        w.write_tlv(0x26, &raw)?;
    }
    if let Some(dns6_1) = s.dns_v6_primary {
        w.write_tlv(0x27, &dns6_1)?;
    }
    if let Some(dns6_2) = s.dns_v6_secondary {
        w.write_tlv(0x28, &dns6_2)?;
    }
    w.write_u32(0x29, s.mtu as u32)?;
    let n = w.len();
    encode_qmi_message(
        QmiMsgType::Response,
        txn_id,
        WDS_GET_CURRENT_SETTINGS,
        &tlv_buf[..n],
        out,
    )
}

pub fn decode_wds_current_settings_resp(
    buf: &[u8],
    handle: u32,
    mux_id: u8,
) -> Result<WdsDataSession, QmiError> {
    let (hdr, tlvs) = decode_qmi_message(buf)?;
    if hdr.msg_id != WDS_GET_CURRENT_SETTINGS {
        return Err(QmiError::InvalidHeader);
    }
    check_result_tlv(tlvs)?;
    let mut s = WdsDataSession::new(handle, mux_id);
    if let Some(v) = find_tlv(tlvs, 0x14)? {
        s.apn = FixedStr::from_bytes_lossy(v);
    }
    if let Some(v) = find_tlv(tlvs, 0x1E)?
        && v.len() >= 4
    {
        s.ipv4_addr = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]).to_be_bytes());
    }
    if let Some(v) = find_tlv(tlvs, 0x20)?
        && v.len() >= 4
    {
        s.ipv4_gateway = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]).to_be_bytes());
    }
    if let Some(v) = find_tlv(tlvs, 0x21)?
        && v.len() >= 4
    {
        s.ipv4_subnet = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]).to_be_bytes());
    }
    if let Some(v) = find_tlv(tlvs, 0x15)?
        && v.len() >= 4
    {
        s.dns_v4_primary = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]).to_be_bytes());
    }
    if let Some(v) = find_tlv(tlvs, 0x16)?
        && v.len() >= 4
    {
        s.dns_v4_secondary = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]).to_be_bytes());
    }
    if let Some(v) = find_tlv(tlvs, 0x25)?
        && v.len() >= 17
    {
        let mut ip6 = [0u8; 16];
        ip6.copy_from_slice(&v[..16]);
        s.ipv6_addr = Some((ip6, v[16]));
    }
    if let Some(v) = find_tlv(tlvs, 0x26)?
        && v.len() >= 17
    {
        let mut gw6 = [0u8; 16];
        gw6.copy_from_slice(&v[..16]);
        s.ipv6_gateway = Some((gw6, v[16]));
    }
    if let Some(v) = find_tlv(tlvs, 0x27)?
        && v.len() >= 16
    {
        let mut d = [0u8; 16];
        d.copy_from_slice(&v[..16]);
        s.dns_v6_primary = Some(d);
    }
    if let Some(v) = find_tlv(tlvs, 0x28)?
        && v.len() >= 16
    {
        let mut d = [0u8; 16];
        d.copy_from_slice(&v[..16]);
        s.dns_v6_secondary = Some(d);
    }
    if let Some(v) = find_tlv(tlvs, 0x29)?
        && v.len() >= 4
    {
        s.mtu = u32::from_le_bytes([v[0], v[1], v[2], v[3]]) as u16;
    }
    Ok(s)
}

