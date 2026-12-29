//! 802.11 bands, constants, control knobs, MLME state, CRTP `WifiHw` trait, and `Wifi7RefHw`.

use kernel_hal::HalError;

/// Band bitmask flags for multi-band Wi-Fi descriptors and scan knobs.
pub const BAND_2_4GHZ: u8 = 1 << 0;
pub const BAND_5GHZ: u8 = 1 << 1;
pub const BAND_6GHZ: u8 = 1 << 2;

/// IEEE 802.11 Frame Control subtype bytes (Type 0 = Management, Type 2 = Data).
pub const FC0_ASSOC_REQ: u8 = 0x00;
pub const FC0_ASSOC_RESP: u8 = 0x10;
pub const FC0_PROBE_REQ: u8 = 0x40;
pub const FC0_PROBE_RESP: u8 = 0x50;
pub const FC0_BEACON: u8 = 0x80;
pub const FC0_AUTH: u8 = 0xB0;
pub const FC0_DEAUTH: u8 = 0xC0;
pub const FC0_QOS_DATA: u8 = 0x88;

/// 802.11 Authentication algorithm numbers.
pub const AUTH_ALG_OPEN: u16 = 0;
pub const AUTH_ALG_SAE: u16 = 3;

/// 802.1X EAPOL EtherType.
pub const ETH_TYPE_EAPOL: u16 = 0x888E;

/// EAPOL-Key Key Information flags (IEEE 802.11-2020 §12.7.2).
pub const KEY_INFO_VERSION_HMAC_SHA256: u16 = 0x0002;
pub const KEY_INFO_PAIRWISE: u16 = 1 << 3;
pub const KEY_INFO_INSTALL: u16 = 1 << 6;
pub const KEY_INFO_ACK: u16 = 1 << 7;
pub const KEY_INFO_MIC: u16 = 1 << 8;
pub const KEY_INFO_SECURE: u16 = 1 << 9;
pub const KEY_INFO_ENCRYPTED_KEY_DATA: u16 = 1 << 12;

/// IEEE 802.11 Wi-Fi generations supported across 2015–2026+ hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WifiGen {
    Wifi5Ac,
    Wifi6Ax,
    Wifi6eAx,
    Wifi7Be,
    Wifi8Bn,
}

impl WifiGen {
    pub const fn label(&self) -> &'static str {
        match self {
            WifiGen::Wifi5Ac => "Wi-Fi 5 (802.11ac)",
            WifiGen::Wifi6Ax => "Wi-Fi 6 (802.11ax)",
            WifiGen::Wifi6eAx => "Wi-Fi 6E (802.11ax)",
            WifiGen::Wifi7Be => "Wi-Fi 7 (802.11be)",
            WifiGen::Wifi8Bn => "Wi-Fi 8 (802.11bn UHR)",
        }
    }

    pub const fn supports_mlo(&self) -> bool {
        matches!(self, WifiGen::Wifi7Be | WifiGen::Wifi8Bn)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiBand {
    Band2_4GHz,
    Band5GHz,
    Band6GHz,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelWidth {
    Mhz20,
    Mhz40,
    Mhz80,
    Mhz160,
    Mhz320,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMode {
    Open,
    Wpa2PskCcmp128,
    Wpa3SaeGcmp256,
}

/// Vendor-agnostic control-plane knob commands translated by `drv-wifi-universal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiControlKnob {
    Scan {
        bands_mask: u8,
        active: bool,
    },
    SetChannel {
        band: WifiBand,
        channel: u16,
        width: ChannelWidth,
    },
    Associate {
        bssid: [u8; 6],
        security: SecurityMode,
    },
    InstallKey {
        mode: SecurityMode,
        key: [u8; 32],
    },
    EnableMlo {
        links: u8,
    },
    SetTxPowerDbm(i8),
    SetRegDomain([u8; 2]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlmeState {
    Idle,
    Scanning,
    Authenticating,
    Associating,
    FourWayHandshake,
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BssInfo {
    pub bssid: [u8; 6],
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    pub band: WifiBand,
    pub channel: u16,
    pub width: ChannelWidth,
    pub rssi_dbm: i8,
    pub security: SecurityMode,
}

/// Result summary from `WifiEngine::connect_handshake()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeResult {
    pub aid: u16,
    pub pmk: [u8; 32],
    pub tk: [u8; 32],
    pub sae_used: bool,
    pub eapol_4way_completed: bool,
}

/// CRTP leaf trait implemented by Wi-Fi radio drivers (`drv-wifi-universal`, `Wifi7RefHw`).
pub trait WifiHw: Sized {
    const CHIP_NAME: &'static str;
    const SUPPORTS_WIFI7_MLO: bool;

    fn hw_mac_addr(&self) -> [u8; 6];
    fn hw_set_channel(
        &mut self,
        band: WifiBand,
        channel: u16,
        width: ChannelWidth,
    ) -> Result<(), HalError>;
    fn hw_install_hw_key(&mut self, mode: SecurityMode, key: &[u8; 32]) -> Result<(), HalError>;
    fn hw_tx_80211(&mut self, frame: &[u8]) -> Result<(), HalError>;

    fn hw_apply_knob(&mut self, _knob: WifiControlKnob) -> Result<(), HalError> {
        Ok(())
    }

    fn hw_rx_80211(&mut self, _out: &mut [u8]) -> Option<usize> {
        None
    }
}

/// Reference Wi-Fi 7 (`mt7925` / Strix Halo) radio leaf demonstrating `WifiEngine<H>`.
pub struct Wifi7RefHw {
    mac: [u8; 6],
    band: WifiBand,
    channel: u16,
    hw_crypto_ready: bool,
}

impl Wifi7RefHw {
    pub const fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            band: WifiBand::Band6GHz,
            channel: 37,
            hw_crypto_ready: false,
        }
    }
}

impl WifiHw for Wifi7RefHw {
    const CHIP_NAME: &'static str = "wifi7-be-mlo";
    const SUPPORTS_WIFI7_MLO: bool = true;

    fn hw_mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn hw_set_channel(
        &mut self,
        band: WifiBand,
        channel: u16,
        _width: ChannelWidth,
    ) -> Result<(), HalError> {
        self.band = band;
        self.channel = channel;
        Ok(())
    }

    fn hw_install_hw_key(&mut self, _mode: SecurityMode, _key: &[u8; 32]) -> Result<(), HalError> {
        self.hw_crypto_ready = true;
        Ok(())
    }

    fn hw_tx_80211(&mut self, _frame: &[u8]) -> Result<(), HalError> {
        Ok(())
    }
}
