use crate::qmi::{
    FixedStr, QmiError, QmiMsgType, TlvWriter, 
    VOICE_ALL_CALL_STATUS_IND, VOICE_ANSWER_CALL, VOICE_DIAL_CALL,
    VOICE_END_CALL, VOICE_SEND_DTMF, 
    decode_qmi_message, encode_qmi_message, find_tlv,
};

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

