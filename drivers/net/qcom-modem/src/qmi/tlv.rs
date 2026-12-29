use super::core::*;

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

