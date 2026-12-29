use core::fmt;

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

