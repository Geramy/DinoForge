//! Qualcomm WCN6450 Nearby Radio Hardware Leaf, Bounded Peer Table & CRTP `NearbyEngine`.

use crate::ble::{
    BLE_MAX_ADV_LEN, BleAdvPacket, BleAdvReport, CAP_UWB, CAP_WIFI_AWARE,
    DEFAULT_BLE_TX_POWER_DBM, MAX_PEER_NAME_LEN, PeerPlatform, build_ble_adv_packet,
    estimate_distance_cm_from_rssi, parse_hci_le_adv_report,
};
use crate::nan::parse_wifi_aware_nan_sdf;
use crate::uwb::{
    UCI_SESSION_TYPE_RANGING, UCI_STATUS_OK, UwbRangeDataNtf, build_uci_range_start_cmd,
    build_uci_session_init_cmd, parse_uci_range_data_ntf,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Probed Qualcomm WCN6450 integrated wireless subsystem MMIO base on SM7635.
pub const WCN6450_NEARBY_MMIO_BASE: u64 = 0x1711_0040;
/// QUPv3 BT HCI H4 UART MMIO base on SM7635.
pub const WCN6450_BT_HCI_UART_BASE: u64 = 0x00A9_8000;
/// UWB UCI SPI transport MMIO base on SM7635.
pub const WCN6450_UWB_SPI_BASE: u64 = 0x00A9_C000;

/// Maximum live nearby peers tracked in [`NearbyPeerTable`] (zero heap).
pub const MAX_NEARBY_PEERS: usize = 16;

/// Live nearby device entry stored inside [`NearbyPeerTable`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NearbyPeer {
    pub active: bool,
    pub addr: [u8; 6],
    pub uwb_short_addr: u16,
    pub name: [u8; MAX_PEER_NAME_LEN],
    pub name_len: u8,
    pub platform: PeerPlatform,
    pub rssi_dbm: i8,
    pub distance_cm: u16,
    pub azimuth_deg: i16,
    pub has_uwb_fix: bool,
    pub capabilities: u32,
    pub last_seen_ms: u64,
}

impl core::fmt::Debug for NearbyPeer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NearbyPeer")
            .field("active", &self.active)
            .field("name", &self.name_str())
            .field("platform", &self.platform)
            .field("rssi_dbm", &self.rssi_dbm)
            .field("distance_cm", &self.distance_cm)
            .field("azimuth_deg", &self.azimuth_deg)
            .field("has_uwb_fix", &self.has_uwb_fix)
            .field("capabilities", &self.capabilities)
            .field("last_seen_ms", &self.last_seen_ms)
            .finish()
    }
}

impl NearbyPeer {
    pub const EMPTY: Self = Self {
        active: false,
        addr: [0u8; 6],
        uwb_short_addr: 0,
        name: [0u8; MAX_PEER_NAME_LEN],
        name_len: 0,
        platform: PeerPlatform::Unknown,
        rssi_dbm: -127,
        distance_cm: 0,
        azimuth_deg: 0,
        has_uwb_fix: false,
        capabilities: 0,
        last_seen_ms: 0,
    };

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }

    pub fn set_name(&mut self, name: &str) {
        let bytes = name.as_bytes();
        let n = bytes.len().min(MAX_PEER_NAME_LEN);
        self.name[..n].copy_from_slice(&bytes[..n]);
        self.name_len = n as u8;
    }
}

/// Bounded zero-heap table of up to `MAX_NEARBY_PEERS = 16` live nearby devices.
pub struct NearbyPeerTable {
    peers: [NearbyPeer; MAX_NEARBY_PEERS],
}

impl NearbyPeerTable {
    pub const fn new() -> Self {
        Self {
            peers: [NearbyPeer::EMPTY; MAX_NEARBY_PEERS],
        }
    }

    pub fn count(&self) -> usize {
        self.peers.iter().filter(|p| p.active).count()
    }

    pub fn as_slice(&self) -> &[NearbyPeer; MAX_NEARBY_PEERS] {
        &self.peers
    }

    pub fn find_by_addr(&self, addr: &[u8; 6]) -> Option<&NearbyPeer> {
        self.peers.iter().find(|p| p.active && p.addr == *addr)
    }

    pub fn find_by_uwb_short_addr(&self, short_addr: u16) -> Option<&NearbyPeer> {
        if short_addr == 0 {
            return None;
        }
        self.peers
            .iter()
            .find(|p| p.active && p.uwb_short_addr == short_addr)
    }

    /// Inserts or updates a peer from a decoded BLE Advertising Report.
    /// If the table is full, evicts the stalest peer (smallest `last_seen_ms`).
    pub fn upsert_from_ble(&mut self, report: &BleAdvReport, now_ms: u64) -> &NearbyPeer {
        let tx_pwr = report
            .decoded
            .tx_power_dbm
            .unwrap_or(DEFAULT_BLE_TX_POWER_DBM);
        let est_dist = estimate_distance_cm_from_rssi(report.rssi_dbm, tx_pwr);
        let short_addr = if report.decoded.uwb_short_addr != 0 {
            report.decoded.uwb_short_addr
        } else {
            u16::from_be_bytes([report.addr[4], report.addr[5]])
        };

        if let Some(idx) = self
            .peers
            .iter()
            .position(|p| p.active && p.addr == report.addr)
        {
            let p = &mut self.peers[idx];
            if report.decoded.platform != PeerPlatform::Unknown {
                p.platform = report.decoded.platform;
            }
            if report.decoded.name_len > 0 {
                p.name = report.decoded.name;
                p.name_len = report.decoded.name_len;
            }
            p.rssi_dbm = report.rssi_dbm;
            if !p.has_uwb_fix {
                p.distance_cm = est_dist;
            }
            if report.decoded.uwb_short_addr != 0 {
                p.uwb_short_addr = report.decoded.uwb_short_addr;
            }
            p.capabilities |= report.decoded.capabilities;
            p.last_seen_ms = now_ms;
            return &self.peers[idx];
        }

        let slot_idx = self
            .peers
            .iter()
            .position(|p| !p.active)
            .unwrap_or_else(|| {
                let mut oldest_idx = 0usize;
                let mut oldest_ts = u64::MAX;
                for (i, peer) in self.peers.iter().enumerate() {
                    if peer.last_seen_ms < oldest_ts {
                        oldest_ts = peer.last_seen_ms;
                        oldest_idx = i;
                    }
                }
                oldest_idx
            });

        self.peers[slot_idx] = NearbyPeer {
            active: true,
            addr: report.addr,
            uwb_short_addr: short_addr,
            name: report.decoded.name,
            name_len: report.decoded.name_len,
            platform: report.decoded.platform,
            rssi_dbm: report.rssi_dbm,
            distance_cm: est_dist,
            azimuth_deg: 0,
            has_uwb_fix: false,
            capabilities: report.decoded.capabilities,
            last_seen_ms: now_ms,
        };
        &self.peers[slot_idx]
    }

    /// Applies centimeter-accurate distance + AoA azimuth angle from a UCI v2.0 `RANGE_DATA_NTF`
    /// to any matching peer (by `uwb_short_addr`). Returns the count of updated peers.
    pub fn apply_uwb_range_ntf(&mut self, ntf: &UwbRangeDataNtf, now_ms: u64) -> usize {
        let mut updated = 0usize;
        for m in ntf.measurements_slice() {
            if m.status != UCI_STATUS_OK {
                continue;
            }
            for peer in self.peers.iter_mut() {
                if peer.active && peer.uwb_short_addr == m.peer_short_addr {
                    peer.distance_cm = m.distance_cm;
                    peer.azimuth_deg = m.azimuth_deg;
                    peer.has_uwb_fix = true;
                    peer.capabilities |= CAP_UWB;
                    peer.last_seen_ms = now_ms;
                    updated += 1;
                }
            }
        }
        updated
    }

    /// Tags an existing peer with `CAP_WIFI_AWARE` upon receiving a Wi-Fi Aware (NAN) SDF frame.
    pub fn mark_wifi_aware(&mut self, addr: &[u8; 6], now_ms: u64) -> bool {
        for peer in self.peers.iter_mut() {
            if peer.active && peer.addr == *addr {
                peer.capabilities |= CAP_WIFI_AWARE;
                peer.last_seen_ms = now_ms;
                return true;
            }
        }
        false
    }

    /// Prunes peers that haven't been heard within `max_age_ms` of `now_ms`.
    pub fn prune_stale(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let mut removed = 0usize;
        for peer in self.peers.iter_mut() {
            if peer.active && now_ms.saturating_sub(peer.last_seen_ms) > max_age_ms {
                *peer = NearbyPeer::EMPTY;
                removed += 1;
            }
        }
        removed
    }

    /// Returns the closest active peer by `distance_cm`.
    pub fn nearest_peer(&self) -> Option<&NearbyPeer> {
        self.peers
            .iter()
            .filter(|p| p.active)
            .min_by_key(|p| p.distance_cm)
    }
}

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
