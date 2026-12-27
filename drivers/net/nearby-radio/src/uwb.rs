//! IEEE 802.15.4z Ultra-Wideband (UWB) FiRa UCI v2.0 Packet Codec.
//!
//! Implements zero-heap UCI v2.0 control/notification packet framing for Qualcomm WCN6450 UWB:
//! - `SESSION_INIT_CMD` (`GID=0x01, OID=0x00`)
//! - `RANGE_START_CMD` (`GID=0x02, OID=0x00`) & `RANGE_STOP_CMD` (`GID=0x02, OID=0x01`)
//! - `RANGE_DATA_NTF` (`MT=3, GID=0x02, OID=0x00`): parses peer short address, TWR status,
//!   **distance in centimeters**, and **AoA azimuth/elevation angle in degrees** (Q9.7 signed fixed-point).

use kernel_hal::HalError;

/// UCI v2.0 Control Packet header size (4 bytes).
pub const UCI_HEADER_LEN: usize = 4;
/// Maximum single-fragment UCI payload size (255 bytes).
pub const UCI_MAX_PAYLOAD_LEN: usize = 255;

/// UCI Message Types (`MT`, bits `[7:5]` of byte 0).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UciMessageType {
    Command = 1,
    Response = 2,
    Notification = 3,
}

impl UciMessageType {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v & 0x07 {
            1 => Some(Self::Command),
            2 => Some(Self::Response),
            3 => Some(Self::Notification),
            _ => None,
        }
    }
}

/// UCI Group Identifiers (GID).
pub const UCI_GID_CORE: u8 = 0x00;
pub const UCI_GID_SESSION_CONFIG: u8 = 0x01;
pub const UCI_GID_RANGE_MGMT: u8 = 0x02;

/// `UCI_GID_SESSION_CONFIG` Opcode Identifiers.
pub const UCI_OID_SESSION_INIT: u8 = 0x00;
pub const UCI_OID_SESSION_DEINIT: u8 = 0x01;

/// `UCI_GID_RANGE_MGMT` Opcode Identifiers.
pub const UCI_OID_RANGE_START: u8 = 0x00;
pub const UCI_OID_RANGE_STOP: u8 = 0x01;
pub const UCI_OID_RANGE_DATA_NTF: u8 = 0x00;

/// UCI Ranging session type (`0x00` = FiRa Ranging Session).
pub const UCI_SESSION_TYPE_RANGING: u8 = 0x00;
/// UCI Ranging measurement type (`0x01` = Two-Way Ranging / DS-TWR).
pub const UCI_MEAS_TYPE_TWR: u8 = 0x01;
/// UCI Status OK.
pub const UCI_STATUS_OK: u8 = 0x00;

/// Decoded single-peer UWB Two-Way Ranging measurement from `RANGE_DATA_NTF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UwbRangeMeasurement {
    pub peer_short_addr: u16,
    pub status: u8,
    pub nlos: u8,
    pub distance_cm: u16,
    /// Angle of Arrival Azimuth in signed degrees (`-180..=180`).
    pub azimuth_deg: i16,
    pub azimuth_fom: u8,
    /// Angle of Arrival Elevation in signed degrees (`-90..=90`).
    pub elevation_deg: i16,
    pub elevation_fom: u8,
}

/// Maximum measurements decoded from a single `RANGE_DATA_NTF`.
pub const MAX_UCI_MEASUREMENTS: usize = 8;

/// Decoded UCI v2.0 `RANGE_DATA_NTF` packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UwbRangeDataNtf {
    pub sequence_number: u32,
    pub session_id: u32,
    pub ranging_interval_ms: u32,
    pub meas_count: u8,
    pub measurements: [UwbRangeMeasurement; MAX_UCI_MEASUREMENTS],
}

impl UwbRangeDataNtf {
    pub fn measurements_slice(&self) -> &[UwbRangeMeasurement] {
        &self.measurements[..self.meas_count as usize]
    }
}

/// Builds a UCI v2.0 `SESSION_INIT_CMD` packet (`MT=1, GID=0x01, OID=0x00`).
pub fn build_uci_session_init_cmd(
    session_id: u32,
    session_type: u8,
    out: &mut [u8],
) -> Result<usize, HalError> {
    let total = UCI_HEADER_LEN + 5;
    if out.len() < total {
        return Err(HalError::Exhausted);
    }
    out[0] = ((UciMessageType::Command as u8) << 5) | (UCI_GID_SESSION_CONFIG & 0x0F);
    out[1] = UCI_OID_SESSION_INIT;
    out[2] = 0x00;
    out[3] = 5;
    out[4..8].copy_from_slice(&session_id.to_le_bytes());
    out[8] = session_type;
    Ok(total)
}

/// Builds a UCI v2.0 `RANGE_START_CMD` packet (`MT=1, GID=0x02, OID=0x00`).
pub fn build_uci_range_start_cmd(session_id: u32, out: &mut [u8]) -> Result<usize, HalError> {
    let total = UCI_HEADER_LEN + 4;
    if out.len() < total {
        return Err(HalError::Exhausted);
    }
    out[0] = ((UciMessageType::Command as u8) << 5) | (UCI_GID_RANGE_MGMT & 0x0F);
    out[1] = UCI_OID_RANGE_START;
    out[2] = 0x00;
    out[3] = 4;
    out[4..8].copy_from_slice(&session_id.to_le_bytes());
    Ok(total)
}

/// Builds a UCI v2.0 `RANGE_STOP_CMD` packet (`MT=1, GID=0x02, OID=0x01`).
pub fn build_uci_range_stop_cmd(session_id: u32, out: &mut [u8]) -> Result<usize, HalError> {
    let total = UCI_HEADER_LEN + 4;
    if out.len() < total {
        return Err(HalError::Exhausted);
    }
    out[0] = ((UciMessageType::Command as u8) << 5) | (UCI_GID_RANGE_MGMT & 0x0F);
    out[1] = UCI_OID_RANGE_STOP;
    out[2] = 0x00;
    out[3] = 4;
    out[4..8].copy_from_slice(&session_id.to_le_bytes());
    Ok(total)
}

/// Converts signed degrees (`-180..=180`) to FiRa UCI Q9.7 fixed-point representation (`deg * 128`).
pub const fn deg_to_q9_7(deg: i16) -> i16 {
    deg.saturating_mul(128)
}

/// Converts FiRa UCI Q9.7 fixed-point angle (`raw / 128`, rounded to nearest integer degree) to degrees.
pub const fn q9_7_to_deg(raw: i16) -> i16 {
    let v = raw as i32;
    if v >= 0 {
        ((v + 64) / 128) as i16
    } else {
        ((v - 64) / 128) as i16
    }
}

/// Encodes a FiRa UCI v2.0 `RANGE_DATA_NTF` packet (`MT=3, GID=0x02, OID=0x00`) with 2-byte short
/// peer MAC addresses, distance in cm, and AoA azimuth/elevation in Q9.7 degrees.
pub fn encode_uci_range_data_ntf(
    seq: u32,
    session_id: u32,
    ranging_interval_ms: u32,
    measurements: &[UwbRangeMeasurement],
    out: &mut [u8],
) -> Result<usize, HalError> {
    if measurements.len() > MAX_UCI_MEASUREMENTS {
        return Err(HalError::InvalidAlignment);
    }
    const NTF_HDR_LEN: usize = 25;
    const MEAS_ENTRY_LEN: usize = 12;

    let payload_len = NTF_HDR_LEN + measurements.len() * MEAS_ENTRY_LEN;
    if payload_len > UCI_MAX_PAYLOAD_LEN {
        return Err(HalError::InvalidAlignment);
    }
    let total = UCI_HEADER_LEN + payload_len;
    if out.len() < total {
        return Err(HalError::Exhausted);
    }

    out[0] = ((UciMessageType::Notification as u8) << 5) | (UCI_GID_RANGE_MGMT & 0x0F);
    out[1] = UCI_OID_RANGE_DATA_NTF;
    out[2] = 0x00;
    out[3] = payload_len as u8;

    let p = &mut out[UCI_HEADER_LEN..total];
    for b in p.iter_mut() {
        *b = 0;
    }
    p[0..4].copy_from_slice(&seq.to_le_bytes());
    p[4..8].copy_from_slice(&session_id.to_le_bytes());
    p[8] = 0;
    p[9..13].copy_from_slice(&ranging_interval_ms.to_le_bytes());
    p[13] = UCI_MEAS_TYPE_TWR;
    p[14] = 0;
    p[15] = 0;
    p[24] = measurements.len() as u8;

    let mut off = NTF_HDR_LEN;
    for m in measurements {
        p[off..off + 2].copy_from_slice(&m.peer_short_addr.to_le_bytes());
        p[off + 2] = m.status;
        p[off + 3] = m.nlos;
        p[off + 4..off + 6].copy_from_slice(&m.distance_cm.to_le_bytes());
        p[off + 6..off + 8].copy_from_slice(&deg_to_q9_7(m.azimuth_deg).to_le_bytes());
        p[off + 8] = m.azimuth_fom;
        p[off + 9..off + 11].copy_from_slice(&deg_to_q9_7(m.elevation_deg).to_le_bytes());
        p[off + 11] = m.elevation_fom;
        off += MEAS_ENTRY_LEN;
    }

    Ok(total)
}

/// Parses a FiRa UCI v2.0 `RANGE_DATA_NTF` packet (`MT=3, GID=0x02, OID=0x00`).
pub fn parse_uci_range_data_ntf(raw: &[u8]) -> Result<UwbRangeDataNtf, HalError> {
    if raw.len() < UCI_HEADER_LEN + 25 {
        return Err(HalError::InvalidAlignment);
    }
    let mt = UciMessageType::from_u8(raw[0] >> 5).ok_or(HalError::Unsupported)?;
    let gid = raw[0] & 0x0F;
    let oid = raw[1] & 0x3F;
    let plen = raw[3] as usize;
    if mt != UciMessageType::Notification
        || gid != UCI_GID_RANGE_MGMT
        || oid != UCI_OID_RANGE_DATA_NTF
    {
        return Err(HalError::Unsupported);
    }
    if raw.len() < UCI_HEADER_LEN + plen || plen < 25 {
        return Err(HalError::InvalidAlignment);
    }
    let p = &raw[UCI_HEADER_LEN..UCI_HEADER_LEN + plen];
    let sequence_number = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
    let session_id = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
    let ranging_interval_ms = u32::from_le_bytes([p[9], p[10], p[11], p[12]]);
    let mac_mode = p[15];
    if mac_mode != 0 {
        return Err(HalError::Unsupported);
    }
    let count = (p[24] as usize).min(MAX_UCI_MEASUREMENTS);

    let mut measurements = [UwbRangeMeasurement {
        peer_short_addr: 0,
        status: 0,
        nlos: 0,
        distance_cm: 0,
        azimuth_deg: 0,
        azimuth_fom: 0,
        elevation_deg: 0,
        elevation_fom: 0,
    }; MAX_UCI_MEASUREMENTS];

    let mut off = 25usize;
    let mut parsed = 0usize;
    for slot in measurements.iter_mut().take(count) {
        if off + 12 > p.len() {
            return Err(HalError::InvalidAlignment);
        }
        let peer_short_addr = u16::from_le_bytes([p[off], p[off + 1]]);
        let status = p[off + 2];
        let nlos = p[off + 3];
        let distance_cm = u16::from_le_bytes([p[off + 4], p[off + 5]]);
        let az_raw = i16::from_le_bytes([p[off + 6], p[off + 7]]);
        let azimuth_fom = p[off + 8];
        let el_raw = i16::from_le_bytes([p[off + 9], p[off + 10]]);
        let elevation_fom = p[off + 11];

        *slot = UwbRangeMeasurement {
            peer_short_addr,
            status,
            nlos,
            distance_cm,
            azimuth_deg: q9_7_to_deg(az_raw),
            azimuth_fom,
            elevation_deg: q9_7_to_deg(el_raw),
            elevation_fom,
        };
        off += 12;
        parsed += 1;
    }

    Ok(UwbRangeDataNtf {
        sequence_number,
        session_id,
        ranging_interval_ms,
        meas_count: parsed as u8,
        measurements,
    })
}
