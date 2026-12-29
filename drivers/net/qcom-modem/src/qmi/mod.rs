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


mod core;
mod nas;
mod tlv;
pub use self::core::*;
pub use nas::*;
pub use tlv::*;

pub use crate::voice_sms::*;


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

