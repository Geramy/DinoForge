//! Qualcomm WCN6450 Nearby Radio Hardware Leaf, Bounded Peer Table & CRTP `NearbyEngine`.


mod peers;
pub use peers::*;

use crate::ble::{
    BLE_MAX_ADV_LEN, BleAdvPacket, 
    build_ble_adv_packet,
    parse_hci_le_adv_report,
};
use crate::nan::parse_wifi_aware_nan_sdf;
use crate::uwb::{
    UCI_SESSION_TYPE_RANGING, build_uci_range_start_cmd,
    build_uci_session_init_cmd, parse_uci_range_data_ntf,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Silicon-specific CRTP leaf trait for WCN6450 BLE 5.4 HCI + UWB UCI v2.0 + Wi-Fi Aware hardware.
pub trait NearbyRadioHw: DriverMeta {
    fn hw_init_ble_scan(&mut self) -> Result<(), HalError>;
    fn hw_init_uwb(&mut self) -> Result<(), HalError>;
    fn hw_init_wifi_aware(&mut self) -> Result<(), HalError>;
    fn hw_set_ble_adv_data(&mut self, adv: &BleAdvPacket) -> Result<(), HalError>;
    fn hw_send_uci_cmd(&mut self, cmd: &[u8]) -> Result<(), HalError>;
    fn hw_poll_hci_event(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError>;
    fn hw_poll_uci_ntf(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError>;
    fn hw_poll_nan_sdf(&mut self, out: &mut [u8]) -> Result<Option<([u8; 6], usize)>, HalError>;
}

/// Qualcomm WCN6450 register offsets for lightweight MMIO control doorbell.
pub const WCN6450_REG_BLE_CTRL: u64 = 0x0010;
pub const WCN6450_REG_UWB_CTRL: u64 = 0x0020;
pub const WCN6450_REG_NAN_CTRL: u64 = 0x0030;

/// Concrete Qualcomm SM7635 WCN6450 Nearby Radio MMIO Hardware Leaf (zero `dyn`).
#[derive(Debug, Clone, Copy)]
pub struct Wcn6450NearbyHw {
    regs: Option<MmioRegion>,
    pub ble_scanning: bool,
    pub uwb_active: bool,
    pub nan_active: bool,
    pub last_adv: BleAdvPacket,
}

impl DriverMeta for Wcn6450NearbyHw {
    const NAME: &'static str = "wcn6450-nearby-radio";
    const KIND: DriverKind = DriverKind::Network;
}

impl Wcn6450NearbyHw {
    pub const fn new(mmio_virt: Option<u64>) -> Self {
        Self {
            regs: match mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            ble_scanning: false,
            uwb_active: false,
            nan_active: false,
            last_adv: BleAdvPacket {
                bytes: [0u8; BLE_MAX_ADV_LEN],
                len: 0,
            },
        }
    }
}

impl NearbyRadioHw for Wcn6450NearbyHw {
    fn hw_init_ble_scan(&mut self) -> Result<(), HalError> {
        self.ble_scanning = true;
        if let Some(r) = self.regs {
            r.write32(WCN6450_REG_BLE_CTRL, 0x0000_0001);
        }
        Ok(())
    }

    fn hw_init_uwb(&mut self) -> Result<(), HalError> {
        self.uwb_active = true;
        if let Some(r) = self.regs {
            r.write32(WCN6450_REG_UWB_CTRL, 0x0000_0001);
        }
        Ok(())
    }

    fn hw_init_wifi_aware(&mut self) -> Result<(), HalError> {
        self.nan_active = true;
        if let Some(r) = self.regs {
            r.write32(WCN6450_REG_NAN_CTRL, 0x0000_0001);
        }
        Ok(())
    }

    fn hw_set_ble_adv_data(&mut self, adv: &BleAdvPacket) -> Result<(), HalError> {
        self.last_adv = *adv;
        if let Some(r) = self.regs {
            r.write32(WCN6450_REG_BLE_CTRL, 0x0000_0003);
        }
        Ok(())
    }

    fn hw_send_uci_cmd(&mut self, _cmd: &[u8]) -> Result<(), HalError> {
        if !self.uwb_active {
            return Err(HalError::Unsupported);
        }
        Ok(())
    }

    fn hw_poll_hci_event(&mut self, _out: &mut [u8]) -> Result<Option<usize>, HalError> {
        Ok(None)
    }

    fn hw_poll_uci_ntf(&mut self, _out: &mut [u8]) -> Result<Option<usize>, HalError> {
        Ok(None)
    }

    fn hw_poll_nan_sdf(&mut self, _out: &mut [u8]) -> Result<Option<([u8; 6], usize)>, HalError> {
        Ok(None)
    }
}

/// Telemetry returned by a single [`NearbyEngine::poll_radios`] sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NearbyPollStats {
    pub ble_reports: u32,
    pub uwb_updates: u32,
    pub nan_frames: u32,
}

/// CRTP Nearby Radio Discovery & Precision Ranging Engine (`NearbyEngine<H: NearbyRadioHw>`).
pub struct NearbyEngine<H: NearbyRadioHw = Wcn6450NearbyHw> {
    pub hw: H,
    pub peers: NearbyPeerTable,
    pub active_uwb_session_id: Option<u32>,
}

impl<H: NearbyRadioHw> DriverMeta for NearbyEngine<H> {
    const NAME: &'static str = H::NAME;
    const KIND: DriverKind = DriverKind::Network;
}

impl<H: NearbyRadioHw> NearbyEngine<H> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            peers: NearbyPeerTable::new(),
            active_uwb_session_id: None,
        }
    }

    /// Initializes BLE 5.4 scanning, UWB UCI v2.0, Wi-Fi Aware (NAN), and programs our outbound
    /// DinoForgeOS BLE discovery advertisement packet for `device_name`.
    pub fn start_discovery(&mut self, device_name: &str) -> Result<BleAdvPacket, HalError> {
        self.hw.hw_init_ble_scan()?;
        self.hw.hw_init_uwb()?;
        self.hw.hw_init_wifi_aware()?;
        let adv = build_ble_adv_packet(device_name);
        self.hw.hw_set_ble_adv_data(&adv)?;
        Ok(adv)
    }

    /// Starts an IEEE 802.15.4z UWB ranging session by sending UCI v2.0 `SESSION_INIT` + `RANGE_START`.
    pub fn start_uwb_ranging_session(&mut self, session_id: u32) -> Result<(), HalError> {
        let mut cmd = [0u8; 16];
        let n1 = build_uci_session_init_cmd(session_id, UCI_SESSION_TYPE_RANGING, &mut cmd)?;
        self.hw.hw_send_uci_cmd(&cmd[..n1])?;
        let n2 = build_uci_range_start_cmd(session_id, &mut cmd)?;
        self.hw.hw_send_uci_cmd(&cmd[..n2])?;
        self.active_uwb_session_id = Some(session_id);
        Ok(())
    }

    /// Ingests one raw HCI LE Advertising Report packet into `self.peers`.
    pub fn ingest_hci_adv_report(
        &mut self,
        hci_bytes: &[u8],
        now_ms: u64,
    ) -> Result<&NearbyPeer, HalError> {
        let report = parse_hci_le_adv_report(hci_bytes)?;
        Ok(self.peers.upsert_from_ble(&report, now_ms))
    }

    /// Ingests one raw UCI v2.0 `RANGE_DATA_NTF` packet and updates matching peers with distance & azimuth.
    pub fn ingest_uci_range_ntf(&mut self, uci_bytes: &[u8], now_ms: u64) -> Result<usize, HalError> {
        let ntf = parse_uci_range_data_ntf(uci_bytes)?;
        Ok(self.peers.apply_uwb_range_ntf(&ntf, now_ms))
    }

    /// Polls BLE HCI, UWB UCI, and Wi-Fi Aware (NAN) queues from `self.hw` and updates `self.peers`.
    pub fn poll_radios(&mut self, now_ms: u64) -> NearbyPollStats {
        let mut stats = NearbyPollStats::default();
        let mut buf = [0u8; 260];

        while let Ok(Some(n)) = self.hw.hw_poll_hci_event(&mut buf) {
            if self.ingest_hci_adv_report(&buf[..n], now_ms).is_ok() {
                stats.ble_reports += 1;
            }
        }
        while let Ok(Some(n)) = self.hw.hw_poll_uci_ntf(&mut buf) {
            if let Ok(updated) = self.ingest_uci_range_ntf(&buf[..n], now_ms) {
                stats.uwb_updates += updated as u32;
            }
        }
        while let Ok(Some((addr, n))) = self.hw.hw_poll_nan_sdf(&mut buf) {
            if parse_wifi_aware_nan_sdf(&buf[..n]).is_ok() {
                let _ = self.peers.mark_wifi_aware(&addr, now_ms);
                stats.nan_frames += 1;
            }
        }
        stats
    }
}
