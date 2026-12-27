#![no_std]

//! Bare-metal Qualcomm WCN6450 Nearby Radio Discovery Engine (`drv-nearby-radio`)
//! for Motorola Edge 70 Fusion (`marvel`, Qualcomm `SM7635`).
//!
//! - **Bluetooth 5.4 LE HCI (`ble`)**: Continuity/Fast Pair/Quick Share/DinoForge ADV + RSSI distance
//! - **IEEE 802.15.4z UWB (`uwb` / `uci`)**: FiRa UCI v2.0 ranging & AoA azimuth codec
//! - **Wi-Fi Aware (`nan`)**: NAN Service Discovery Frame (`OUI 50:6F:9A`, type `0x13`) parser
//! - **Hardware & Engine (`device`)**: `NearbyPeerTable`, `Wcn6450NearbyHw`, `NearbyEngine`
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn`, 100% `#![no_std]`.

pub mod ble;
pub mod device;
pub mod nan;
pub mod uwb;

pub use uwb as uci;

pub use ble::{DEFAULT_BLE_TX_POWER_DBM, estimate_distance_cm_from_rssi};
pub use device::{
    MAX_NEARBY_PEERS, NearbyEngine, NearbyPeer, NearbyPeerTable, NearbyPollStats, NearbyRadioHw,
    WCN6450_BT_HCI_UART_BASE, WCN6450_NEARBY_MMIO_BASE, WCN6450_REG_BLE_CTRL, WCN6450_REG_NAN_CTRL,
    WCN6450_REG_UWB_CTRL, WCN6450_UWB_SPI_BASE, Wcn6450NearbyHw,
};
pub use nan::{
    NAN_ACTION_CATEGORY_PUBLIC, NAN_ACTION_VENDOR_SPECIFIC, NAN_ATTR_SERVICE_DESCRIPTOR,
    NAN_OUI_TYPE_SDF, NAN_WFA_OUI, NanServiceDiscovery, parse_wifi_aware_nan_sdf,
};
