use crate::qmi::{
    FixedStr, QmiError, QmiMsgType, QmiResultCode, TlvWriter, UIM_GET_CARD_STATUS,
    UIM_SWITCH_SLOT, UIM_VERIFY_PIN, 
    check_result_tlv,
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

