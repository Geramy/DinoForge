use super::core::*;
use super::tlv::*;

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

