//! 802.11 Management frame builders & parsers (Probe, Beacon, Auth, Assoc).

use super::types::{
    BssInfo, ChannelWidth, FC0_ASSOC_REQ, FC0_ASSOC_RESP, FC0_AUTH, FC0_BEACON, FC0_PROBE_REQ,
    FC0_PROBE_RESP, SecurityMode, WifiBand,
};

/// Builds an 802.11 Probe Request frame (FC=0x0040) with SSID, Supported Rates, and DS Param IEs.
pub fn build_probe_req(
    sa: [u8; 6],
    ssid: &[u8],
    channel: u8,
    seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    let ssid_len = ssid.len().min(32);
    let total = 24 + (2 + ssid_len) + (2 + 4) + (2 + 1);
    if out.len() < total {
        return None;
    }
    out[..total].fill(0);
    out[0] = FC0_PROBE_REQ;
    out[1] = 0x00;
    out[4..10].copy_from_slice(&[0xFF; 6]);
    out[10..16].copy_from_slice(&sa);
    out[16..22].copy_from_slice(&[0xFF; 6]);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    let mut pos = 24usize;
    out[pos] = 0;
    out[pos + 1] = ssid_len as u8;
    out[pos + 2..pos + 2 + ssid_len].copy_from_slice(&ssid[..ssid_len]);
    pos += 2 + ssid_len;
    out[pos..pos + 6].copy_from_slice(&[1, 4, 0x8C, 0x18, 0x30, 0x6C]);
    pos += 6;
    out[pos..pos + 3].copy_from_slice(&[3, 1, channel]);
    pos += 3;
    Some(pos)
}

/// Builds a Beacon or Probe Response frame (for AP emulation & roundtrip validation).
pub fn build_beacon_or_probe_resp(
    is_beacon: bool,
    bss: &BssInfo,
    da: [u8; 6],
    seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    let ssid_len = (bss.ssid_len as usize).min(32);
    let rsn_len = if bss.security == SecurityMode::Open {
        0
    } else {
        22
    };
    let total = 24 + 12 + (2 + ssid_len) + 3 + rsn_len;
    if out.len() < total {
        return None;
    }
    out[..total].fill(0);
    out[0] = if is_beacon { FC0_BEACON } else { FC0_PROBE_RESP };
    out[4..10].copy_from_slice(&da);
    out[10..16].copy_from_slice(&bss.bssid);
    out[16..22].copy_from_slice(&bss.bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    out[32..34].copy_from_slice(&100u16.to_le_bytes());
    let cap: u16 = 0x0001 | if bss.security != SecurityMode::Open { 0x0010 } else { 0 };
    out[34..36].copy_from_slice(&cap.to_le_bytes());

    let mut pos = 36usize;
    out[pos] = 0;
    out[pos + 1] = ssid_len as u8;
    out[pos + 2..pos + 2 + ssid_len].copy_from_slice(&bss.ssid[..ssid_len]);
    pos += 2 + ssid_len;
    out[pos..pos + 3].copy_from_slice(&[3, 1, bss.channel as u8]);
    pos += 3;
    if bss.security != SecurityMode::Open {
        let (cipher, akm) = match bss.security {
            SecurityMode::Wpa3SaeGcmp256 => (9u8, 8u8),
            _ => (4u8, 2u8),
        };
        let rsn: [u8; 22] = [
            48, 20, 0x01, 0x00, 0x00, 0x0F, 0xAC, cipher, 0x01, 0x00, 0x00, 0x0F, 0xAC, cipher,
            0x01, 0x00, 0x00, 0x0F, 0xAC, akm, 0x00, 0x00,
        ];
        out[pos..pos + 22].copy_from_slice(&rsn);
        pos += 22;
    }
    Some(pos)
}

/// Parses an 802.11 Beacon (`0x80`) or Probe Response (`0x50`) frame into a `BssInfo`.
pub fn parse_beacon_or_probe_resp(frame: &[u8]) -> Option<BssInfo> {
    if frame.len() < 36 || (frame[0] != FC0_BEACON && frame[0] != FC0_PROBE_RESP) {
        return None;
    }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&frame[16..22]);
    let mut ssid = [0u8; 32];
    let mut ssid_len = 0u8;
    let mut channel = 1u16;
    let mut security = SecurityMode::Open;

    let mut pos = 36usize;
    while pos + 2 <= frame.len() {
        let ie_id = frame[pos];
        let ie_len = frame[pos + 1] as usize;
        pos += 2;
        if pos + ie_len > frame.len() {
            break;
        }
        let body = &frame[pos..pos + ie_len];
        match ie_id {
            0 => {
                let n = ie_len.min(32);
                ssid[..n].copy_from_slice(&body[..n]);
                ssid_len = n as u8;
            }
            3 if ie_len >= 1 => {
                channel = body[0] as u16;
            }
            48 if ie_len >= 18 => {
                security = SecurityMode::Wpa2PskCcmp128;
                let mut k = 0usize;
                while k + 4 <= ie_len {
                    if body[k..k + 3] == [0x00, 0x0F, 0xAC] && body[k + 3] == 8 {
                        security = SecurityMode::Wpa3SaeGcmp256;
                        break;
                    }
                    k += 1;
                }
            }
            _ => {}
        }
        pos += ie_len;
    }

    let band = if channel <= 14 {
        WifiBand::Band2_4GHz
    } else if channel >= 36 && channel % 2 == 0 {
        WifiBand::Band5GHz
    } else {
        WifiBand::Band6GHz
    };

    Some(BssInfo {
        bssid,
        ssid,
        ssid_len,
        band,
        channel,
        width: ChannelWidth::Mhz80,
        rssi_dbm: -45,
        security,
    })
}

/// Builds an 802.11 Authentication management frame (FC=0x00B0) for Open System or WPA3-SAE.
#[allow(clippy::too_many_arguments)]
pub fn build_auth_frame(
    bssid: [u8; 6],
    da: [u8; 6],
    sa: [u8; 6],
    auth_alg: u16,
    auth_seq: u16,
    status_code: u16,
    extra: &[u8],
    seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    let total = 30 + extra.len();
    if out.len() < total {
        return None;
    }
    out[..30].fill(0);
    out[0] = FC0_AUTH;
    out[4..10].copy_from_slice(&da);
    out[10..16].copy_from_slice(&sa);
    out[16..22].copy_from_slice(&bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    out[24..26].copy_from_slice(&auth_alg.to_le_bytes());
    out[26..28].copy_from_slice(&auth_seq.to_le_bytes());
    out[28..30].copy_from_slice(&status_code.to_le_bytes());
    if !extra.is_empty() {
        out[30..total].copy_from_slice(extra);
    }
    Some(total)
}

/// Parses an 802.11 Authentication frame header: returns `(auth_alg, auth_seq, status_code, body_slice)`.
pub fn parse_auth_frame(frame: &[u8]) -> Option<(u16, u16, u16, &[u8])> {
    if frame.len() < 30 || frame[0] != FC0_AUTH {
        return None;
    }
    let alg = u16::from_le_bytes([frame[24], frame[25]]);
    let seq = u16::from_le_bytes([frame[26], frame[27]]);
    let status = u16::from_le_bytes([frame[28], frame[29]]);
    Some((alg, seq, status, &frame[30..]))
}

/// Builds an 802.11 Association Request frame (FC=0x0000) with SSID, Rates, and optional RSN IE.
pub fn build_assoc_req(
    bssid: [u8; 6],
    sa: [u8; 6],
    ssid: &[u8],
    security: SecurityMode,
    seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    let ssid_len = ssid.len().min(32);
    let rsn_len = if security == SecurityMode::Open { 0 } else { 22 };
    let total = 24 + 4 + (2 + ssid_len) + 6 + rsn_len;
    if out.len() < total {
        return None;
    }
    out[..total].fill(0);
    out[0] = FC0_ASSOC_REQ;
    out[4..10].copy_from_slice(&bssid);
    out[10..16].copy_from_slice(&sa);
    out[16..22].copy_from_slice(&bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    let cap: u16 = 0x0001 | if security != SecurityMode::Open { 0x0010 } else { 0 };
    out[24..26].copy_from_slice(&cap.to_le_bytes());
    out[26..28].copy_from_slice(&10u16.to_le_bytes());

    let mut pos = 28usize;
    out[pos] = 0;
    out[pos + 1] = ssid_len as u8;
    out[pos + 2..pos + 2 + ssid_len].copy_from_slice(&ssid[..ssid_len]);
    pos += 2 + ssid_len;
    out[pos..pos + 6].copy_from_slice(&[1, 4, 0x8C, 0x18, 0x30, 0x6C]);
    pos += 6;
    if security != SecurityMode::Open {
        let (cipher, akm) = match security {
            SecurityMode::Wpa3SaeGcmp256 => (9u8, 8u8),
            _ => (4u8, 2u8),
        };
        let rsn: [u8; 22] = [
            48, 20, 0x01, 0x00, 0x00, 0x0F, 0xAC, cipher, 0x01, 0x00, 0x00, 0x0F, 0xAC, cipher,
            0x01, 0x00, 0x00, 0x0F, 0xAC, akm, 0x00, 0x00,
        ];
        out[pos..pos + 22].copy_from_slice(&rsn);
        pos += 22;
    }
    Some(pos)
}

/// Builds an 802.11 Association Response frame (FC=0x0010).
pub fn build_assoc_resp(
    bssid: [u8; 6],
    da: [u8; 6],
    status_code: u16,
    aid: u16,
    seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < 30 {
        return None;
    }
    out[..30].fill(0);
    out[0] = FC0_ASSOC_RESP;
    out[4..10].copy_from_slice(&da);
    out[10..16].copy_from_slice(&bssid);
    out[16..22].copy_from_slice(&bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    out[24..26].copy_from_slice(&0x0011u16.to_le_bytes());
    out[26..28].copy_from_slice(&status_code.to_le_bytes());
    out[28..30].copy_from_slice(&(0xC000 | (aid & 0x3FFF)).to_le_bytes());
    Some(30)
}

/// Parses an 802.11 Association Response frame (`FC=0x0010`), returning `(status_code, aid)`.
pub fn parse_assoc_resp(frame: &[u8]) -> Option<(u16, u16)> {
    if frame.len() < 30 || frame[0] != FC0_ASSOC_RESP {
        return None;
    }
    let status = u16::from_le_bytes([frame[26], frame[27]]);
    let aid = u16::from_le_bytes([frame[28], frame[29]]) & 0x3FFF;
    Some((status, aid))
}
