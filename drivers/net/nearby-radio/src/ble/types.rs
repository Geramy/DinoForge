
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

    pub(super) fn set_name(&mut self, bytes: &[u8]) {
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

