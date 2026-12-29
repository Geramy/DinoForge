use super::gsm7::*;
use crate::qmi::{
    QmiError, QmiMsgType, TlvWriter, 
    
    WMS_EVENT_REPORT_IND, WMS_RAW_SEND, 
    decode_qmi_message, encode_qmi_message, find_tlv,
};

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

