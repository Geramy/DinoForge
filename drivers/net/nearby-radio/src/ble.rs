//! Bluetooth 5.4 Low Energy (BLE) HCI Advertising Report & AD Structure Codec.
//!
//! Decodes live BLE Advertising PDUs and HCI `LE Advertising Report` (`0x3E` / `0x02`) packets:
//! - **Apple Continuity** (`AD Type 0xFF`, Company ID `0x004C`):
//!   - `0x05` AirDrop, `0x07` Proximity Pairing, `0x0C` Handoff, `0x10` Nearby Info
//!   - Classifies `PeerPlatform::AppleIphone`, `AppleMac`, and `AppleIpad`
//! - **Google Fast Pair (`0xFE2C`) & Android Quick Share (`0xFEF3` / `0xFEAA`)** (`AD Type 0x16`):
//!   - Classifies `PeerPlatform::Android`
//! - **DinoForge Peer Mesh (`0xD1F0`)** (`AD Type 0xFF` & `0x16`):
//!   - Classifies `PeerPlatform::DinoForge`
//! - Encodes outbound `build_ble_adv_packet(device_name)` so nearby phones/PCs discover DinoForgeOS!

use kernel_hal::HalError;

/// Maximum BLE Legacy Advertising Data payload length (31 bytes).
pub const BLE_MAX_ADV_LEN: usize = 31;
/// Maximum stored peer display name length.
pub const MAX_PEER_NAME_LEN: usize = 32;

/// Bluetooth Core Specification AD Types.
pub const AD_TYPE_FLAGS: u8 = 0x01;
pub const AD_TYPE_SHORT_LOCAL_NAME: u8 = 0x08;
pub const AD_TYPE_COMPLETE_LOCAL_NAME: u8 = 0x09;
pub const AD_TYPE_TX_POWER_LEVEL: u8 = 0x0A;
pub const AD_TYPE_SERVICE_DATA_16: u8 = 0x16;
pub const AD_TYPE_MANUFACTURER_SPECIFIC: u8 = 0xFF;

/// Bluetooth SIG Company Identifiers (little-endian on wire).
pub const COMPANY_ID_APPLE: u16 = 0x004C;
pub const COMPANY_ID_DINOFORGE: u16 = 0xD1F0;

/// 16-bit BLE Service UUIDs (little-endian on wire).
pub const UUID16_GOOGLE_FAST_PAIR: u16 = 0xFE2C;
pub const UUID16_ANDROID_QUICK_SHARE_ALT: u16 = 0xFEF3;
pub const UUID16_ANDROID_QUICK_SHARE_EDDY: u16 = 0xFEAA;
pub const UUID16_DINOFORGE_MESH: u16 = 0xD1F0;

/// Apple Continuity TLV Message Types inside Manufacturer Data (`0x004C`).
pub const APPLE_CONTINUITY_AIRDROP: u8 = 0x05;
pub const APPLE_CONTINUITY_PROXIMITY_PAIRING: u8 = 0x07;
pub const APPLE_CONTINUITY_HANDOFF: u8 = 0x0C;
pub const APPLE_CONTINUITY_NEARBY_INFO: u8 = 0x10;

/// Bluetooth HCI H4 packet indicators & LE Meta Event codes.
pub const HCI_PKT_CMD: u8 = 0x01;
pub const HCI_PKT_EVT: u8 = 0x04;
pub const HCI_EVT_LE_META: u8 = 0x3E;
pub const HCI_LE_SUBEVT_ADV_REPORT: u8 = 0x02;
pub const HCI_LE_SUBEVT_EXT_ADV_REPORT: u8 = 0x0D;

/// Nearby peer capability flags bitmask.
pub const CAP_AIRDROP: u32 = 1 << 0;
pub const CAP_QUICK_SHARE: u32 = 1 << 1;
pub const CAP_TAP_SHARE: u32 = 1 << 2;
pub const CAP_UWB: u32 = 1 << 3;
pub const CAP_WIFI_AWARE: u32 = 1 << 4;
pub const CAP_HANDOFF: u32 = 1 << 5;
pub const CAP_FAST_PAIR: u32 = 1 << 6;

/// Platform classification inferred from BLE / NAN radio beacons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerPlatform {
    Unknown,
    AppleIphone,
    AppleMac,
    AppleIpad,
    Android,
    DinoForge,
}

/// Decoded metadata extracted from a BLE Advertising Data PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedBleAdv {
    pub platform: PeerPlatform,
    pub capabilities: u32,
    pub name: [u8; MAX_PEER_NAME_LEN],
    pub name_len: u8,
    pub tx_power_dbm: Option<i8>,
    pub uwb_short_addr: u16,
    pub apple_continuity_type: Option<u8>,
    pub service_uuid16: Option<u16>,
}

impl DecodedBleAdv {
    pub const fn empty() -> Self {
        Self {
            platform: PeerPlatform::Unknown,
            capabilities: 0,
            name: [0u8; MAX_PEER_NAME_LEN],
            name_len: 0,
            tx_power_dbm: None,
            uwb_short_addr: 0,
            apple_continuity_type: None,
            service_uuid16: None,
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }

    fn set_name(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(MAX_PEER_NAME_LEN);
        self.name[..n].copy_from_slice(&bytes[..n]);
        self.name_len = n as u8;
    }
}

/// Decoded single BLE Advertising Report entry from an HCI LE Meta Event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleAdvReport {
    pub event_type: u8,
    pub addr_type: u8,
    pub addr: [u8; 6],
    pub rssi_dbm: i8,
    pub decoded: DecodedBleAdv,
}

/// Fixed-size outbound BLE Legacy Advertising PDU (`<= 31` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleAdvPacket {
    pub bytes: [u8; BLE_MAX_ADV_LEN],
    pub len: u8,
}

impl BleAdvPacket {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

/// Parses raw BLE Advertising Data (`AD` length-type-value structures) into [`DecodedBleAdv`].
pub fn parse_ble_ad_structures(ad_data: &[u8]) -> Result<DecodedBleAdv, HalError> {
    let mut out = DecodedBleAdv::empty();
    let mut pos = 0usize;

    while pos < ad_data.len() {
        let field_len = ad_data[pos] as usize;
        pos += 1;
        if field_len == 0 {
            break;
        }
        if pos + field_len > ad_data.len() {
            return Err(HalError::InvalidAlignment);
        }
        let ad_type = ad_data[pos];
        let val = &ad_data[pos + 1..pos + field_len];
        pos += field_len;

        match ad_type {
            AD_TYPE_SHORT_LOCAL_NAME | AD_TYPE_COMPLETE_LOCAL_NAME => {
                out.set_name(val);
            }
            AD_TYPE_TX_POWER_LEVEL if !val.is_empty() => {
                out.tx_power_dbm = Some(val[0] as i8);
            }
            AD_TYPE_MANUFACTURER_SPECIFIC if val.len() >= 2 => {
                let company_id = u16::from_le_bytes([val[0], val[1]]);
                let mfg_payload = &val[2..];
                match company_id {
                    COMPANY_ID_APPLE => decode_apple_continuity(mfg_payload, &mut out),
                    COMPANY_ID_DINOFORGE => decode_dinoforge_mesh(mfg_payload, &mut out),
                    _ => {}
                }
            }
            AD_TYPE_SERVICE_DATA_16 if val.len() >= 2 => {
                let uuid = u16::from_le_bytes([val[0], val[1]]);
                let svc_payload = &val[2..];
                out.service_uuid16 = Some(uuid);
                match uuid {
                    UUID16_GOOGLE_FAST_PAIR => {
                        out.platform = PeerPlatform::Android;
                        out.capabilities |= CAP_FAST_PAIR | CAP_QUICK_SHARE;
                    }
                    UUID16_ANDROID_QUICK_SHARE_ALT | UUID16_ANDROID_QUICK_SHARE_EDDY => {
                        out.platform = PeerPlatform::Android;
                        out.capabilities |= CAP_QUICK_SHARE;
                    }
                    UUID16_DINOFORGE_MESH => {
                        decode_dinoforge_mesh(svc_payload, &mut out);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    // Refine Apple device form-factor if name gives an explicit hint and platform is generic Apple
    if matches!(
        out.platform,
        PeerPlatform::AppleIphone | PeerPlatform::AppleMac | PeerPlatform::AppleIpad
    ) && out.name_len > 0
    {
        let name = out.name_str();
        if contains_ascii_ci(name, "mac") {
            out.platform = PeerPlatform::AppleMac;
        } else if contains_ascii_ci(name, "ipad") {
            out.platform = PeerPlatform::AppleIpad;
        } else if contains_ascii_ci(name, "iphone") {
            out.platform = PeerPlatform::AppleIphone;
        }
    }

    // Provide sensible default display names if remote peer uses RPA without Local Name AD
    if out.name_len == 0 {
        match out.platform {
            PeerPlatform::AppleIphone => out.set_name(b"iPhone"),
            PeerPlatform::AppleMac => out.set_name(b"Mac"),
            PeerPlatform::AppleIpad => out.set_name(b"iPad"),
            PeerPlatform::Android => out.set_name(b"Android Device"),
            PeerPlatform::DinoForge => out.set_name(b"DinoForge Peer"),
            PeerPlatform::Unknown => {}
        }
    }

    Ok(out)
}

fn decode_apple_continuity(payload: &[u8], out: &mut DecodedBleAdv) {
    // Apple Continuity TLV chain: [type, len, data[..len]]*
    let mut pos = 0usize;
    let mut classified = PeerPlatform::AppleIphone;

    while pos + 2 <= payload.len() {
        let msg_type = payload[pos];
        let msg_len = payload[pos + 1] as usize;
        pos += 2;
        if pos + msg_len > payload.len() {
            break;
        }
        let body = &payload[pos..pos + msg_len];
        pos += msg_len;

        out.apple_continuity_type = Some(msg_type);
        match msg_type {
            APPLE_CONTINUITY_AIRDROP => {
                out.capabilities |= CAP_AIRDROP;
            }
            APPLE_CONTINUITY_NEARBY_INFO => {
                out.capabilities |= CAP_AIRDROP | CAP_HANDOFF;
                // Nearby Info byte 0: [7:4]=status/device flags, [3:0]=action code
                // Device hint convention: bit 5 = Mac desktop/laptop, bit 6 = iPad tablet
                if !body.is_empty() {
                    let flags = body[0];
                    let data_flags = if body.len() >= 2 { body[1] } else { 0 };
                    if (flags & 0x20) != 0 || (data_flags & 0x04) != 0 {
                        classified = PeerPlatform::AppleMac;
                    } else if (flags & 0x40) != 0 || (data_flags & 0x08) != 0 {
                        classified = PeerPlatform::AppleIpad;
                    } else {
                        classified = PeerPlatform::AppleIphone;
                    }
                    // UWB / Precision Finding bit in Nearby Info flags
                    if (data_flags & 0x01) != 0 {
                        out.capabilities |= CAP_UWB;
                    }
                }
            }
            APPLE_CONTINUITY_HANDOFF => {
                out.capabilities |= CAP_HANDOFF | CAP_AIRDROP;
                if !body.is_empty() && body[0] == 0x02 {
                    classified = PeerPlatform::AppleMac;
                } else if !body.is_empty() && body[0] == 0x03 {
                    classified = PeerPlatform::AppleIpad;
                }
            }
            APPLE_CONTINUITY_PROXIMITY_PAIRING => {
                out.capabilities |= CAP_HANDOFF;
            }
            _ => {}
        }
    }

    if out.platform == PeerPlatform::Unknown {
        out.platform = classified;
    }
}

fn decode_dinoforge_mesh(payload: &[u8], out: &mut DecodedBleAdv) {
    out.platform = PeerPlatform::DinoForge;
    out.capabilities |= CAP_TAP_SHARE;
    // DinoForge Peer Mesh payload v1:
    //   [0] = version (0x01)
    //   [1..3] = capabilities_lo16 LE (CAP_TAP_SHARE | CAP_UWB | CAP_WIFI_AWARE | ...)
    //   [3..5] = uwb_short_addr LE
    if payload.len() >= 5 && payload[0] == 0x01 {
        let caps16 = u16::from_le_bytes([payload[1], payload[2]]) as u32;
        out.capabilities |= caps16;
        out.uwb_short_addr = u16::from_le_bytes([payload[3], payload[4]]);
    } else if payload.len() >= 2 {
        out.capabilities |= u16::from_le_bytes([payload[0], payload[1]]) as u32;
    }
}

/// Parses a Bluetooth 5.4 HCI `LE Advertising Report` event packet (with or without leading H4 `0x04` byte).
pub fn parse_hci_le_adv_report(raw: &[u8]) -> Result<BleAdvReport, HalError> {
    let evt = if !raw.is_empty() && raw[0] == HCI_PKT_EVT {
        &raw[1..]
    } else {
        raw
    };
    // Event header: [0]=0x3E (LE Meta), [1]=param_len, [2]=subevent (0x02), [3]=num_reports
    if evt.len() < 15 || evt[0] != HCI_EVT_LE_META {
        return Err(HalError::Unsupported);
    }
    let param_len = evt[1] as usize;
    if evt.len() < 2 + param_len {
        return Err(HalError::InvalidAlignment);
    }
    let params = &evt[2..2 + param_len];
    if params.len() < 13 || params[0] != HCI_LE_SUBEVT_ADV_REPORT || params[1] == 0 {
        return Err(HalError::Unsupported);
    }
    let event_type = params[2];
    let addr_type = params[3];
    // BLE HCI BD_ADDR is LSB-first on wire -> normalize to big-endian display order
    let mut addr = [0u8; 6];
    for i in 0..6 {
        addr[5 - i] = params[4 + i];
    }
    let data_len = params[10] as usize;
    if params.len() < 11 + data_len + 1 {
        return Err(HalError::InvalidAlignment);
    }
    let ad_data = &params[11..11 + data_len];
    let rssi_dbm = params[11 + data_len] as i8;
    let decoded = parse_ble_ad_structures(ad_data)?;

    Ok(BleAdvReport {
        event_type,
        addr_type,
        addr,
        rssi_dbm,
        decoded,
    })
}

/// Builds a Bluetooth 5.4 HCI `LE Advertising Report` event packet (including H4 `0x04` prefix)
/// for testing or internal loopback injection.
pub fn encode_hci_le_adv_report(
    addr: [u8; 6],
    rssi_dbm: i8,
    ad_data: &[u8],
    out: &mut [u8],
) -> Result<usize, HalError> {
    if ad_data.len() > BLE_MAX_ADV_LEN {
        return Err(HalError::InvalidAlignment);
    }
    let param_len = 12 + ad_data.len();
    let total = 3 + param_len;
    if out.len() < total {
        return Err(HalError::Exhausted);
    }
    out[0] = HCI_PKT_EVT;
    out[1] = HCI_EVT_LE_META;
    out[2] = param_len as u8;
    out[3] = HCI_LE_SUBEVT_ADV_REPORT;
    out[4] = 1; // num_reports
    out[5] = 0x00; // ADV_IND
    out[6] = 0x01; // Random address
    for i in 0..6 {
        out[7 + i] = addr[5 - i];
    }
    out[13] = ad_data.len() as u8;
    out[14..14 + ad_data.len()].copy_from_slice(ad_data);
    out[14 + ad_data.len()] = rssi_dbm as u8;
    Ok(total)
}

/// Builds a standards-compliant 31-byte BLE Legacy Advertising PDU advertising DinoForgeOS
/// (`DinoForge Peer Mesh 0xD1F0` + `device_name`) so iOS, Android, and DinoForgeOS peers can discover us!
pub fn build_ble_adv_packet(device_name: &str) -> BleAdvPacket {
    build_ble_adv_packet_with_caps(
        device_name,
        CAP_TAP_SHARE | CAP_UWB | CAP_WIFI_AWARE,
        0xD170,
    )
}

/// Configurable variant of [`build_ble_adv_packet`] with explicit capabilities and UWB short address.
pub fn build_ble_adv_packet_with_caps(
    device_name: &str,
    capabilities: u32,
    uwb_short_addr: u16,
) -> BleAdvPacket {
    let mut pkt = BleAdvPacket {
        bytes: [0u8; BLE_MAX_ADV_LEN],
        len: 0,
    };
    let mut pos = 0usize;

    // 1. AD Flags (3 bytes): LE General Discoverable Mode + BR/EDR Not Supported
    pkt.bytes[pos..pos + 3].copy_from_slice(&[0x02, AD_TYPE_FLAGS, 0x06]);
    pos += 3;

    // 2. Manufacturer Specific Data: DinoForge Peer Mesh (0xD1F0) (9 bytes)
    //    [len=8, 0xFF, 0xF0, 0xD1, ver=0x01, caps_lo, caps_hi, uwb_lo, uwb_hi]
    let cid = COMPANY_ID_DINOFORGE.to_le_bytes();
    let caps16 = (capabilities as u16).to_le_bytes();
    let uwb_le = uwb_short_addr.to_le_bytes();
    pkt.bytes[pos..pos + 9].copy_from_slice(&[
        0x08,
        AD_TYPE_MANUFACTURER_SPECIFIC,
        cid[0],
        cid[1],
        0x01,
        caps16[0],
        caps16[1],
        uwb_le[0],
        uwb_le[1],
    ]);
    pos += 9;

    // 3. Local Name (Complete if fits, Shortened if truncated to 31-byte BLE legacy PDU limit)
    let remaining = BLE_MAX_ADV_LEN.saturating_sub(pos);
    let nbytes = device_name.as_bytes();
    if !nbytes.is_empty() && remaining >= 3 {
        let max_name = remaining - 2;
        let take = nbytes.len().min(max_name);
        let ad_type = if take == nbytes.len() {
            AD_TYPE_COMPLETE_LOCAL_NAME
        } else {
            AD_TYPE_SHORT_LOCAL_NAME
        };
        pkt.bytes[pos] = (1 + take) as u8;
        pkt.bytes[pos + 1] = ad_type;
        pkt.bytes[pos + 2..pos + 2 + take].copy_from_slice(&nbytes[..take]);
        pos += 2 + take;
    }

    pkt.len = pos as u8;
    pkt
}

/// Default calibrated BLE TX power at 1 meter (`-59 dBm`).
pub const DEFAULT_BLE_TX_POWER_DBM: i8 = -59;

/// Pure `#![no_std]` integer RSSI-to-distance estimator (in centimeters) used when UWB is unavailable.
///
/// Uses a calibrated indoor log-distance path-loss model (`n = 2.4`):
/// `distance_cm = 100 * 10^((tx_power_dbm - rssi_dbm) / 24.0)`.
/// Clamped cleanly to `15 cm ..= 5000 cm` (50 meters).
pub const fn estimate_distance_cm_from_rssi(rssi_dbm: i8, tx_power_dbm: i8) -> u16 {
    let delta = (tx_power_dbm as i32) - (rssi_dbm as i32);
    if delta == 0 {
        return 100;
    }
    if delta > 0 {
        let steps = if delta > 44 { 44 } else { delta } as u32;
        let mut dist: u64 = 100;
        let mut i = 0;
        while i < steps {
            dist = (dist * 11_007) / 10_000;
            if dist >= 5_000 {
                return 5_000;
            }
            i += 1;
        }
        dist as u16
    } else {
        let steps = if -delta > 24 { 24 } else { -delta } as u32;
        let mut dist: u64 = 100;
        let mut i = 0;
        while i < steps {
            dist = (dist * 10_000) / 11_007;
            if dist <= 15 {
                return 15;
            }
            i += 1;
        }
        dist as u16
    }
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        let mut matched = true;
        for j in 0..n.len() {
            if h[i + j].to_ascii_lowercase() != n[j].to_ascii_lowercase() {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}
