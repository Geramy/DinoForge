use drv_nearby_radio::ble::{
    AD_TYPE_COMPLETE_LOCAL_NAME, AD_TYPE_MANUFACTURER_SPECIFIC, AD_TYPE_SERVICE_DATA_16,
    APPLE_CONTINUITY_AIRDROP, APPLE_CONTINUITY_HANDOFF, APPLE_CONTINUITY_NEARBY_INFO,
    APPLE_CONTINUITY_PROXIMITY_PAIRING, BLE_MAX_ADV_LEN, BleAdvPacket, CAP_AIRDROP, CAP_FAST_PAIR,
    CAP_HANDOFF, CAP_QUICK_SHARE, CAP_TAP_SHARE, CAP_UWB, CAP_WIFI_AWARE, PeerPlatform,
    build_ble_adv_packet, encode_hci_le_adv_report, parse_ble_ad_structures,
    parse_hci_le_adv_report,
};
use drv_nearby_radio::uci::{
    UCI_GID_RANGE_MGMT, UCI_GID_SESSION_CONFIG, UCI_OID_RANGE_START, UCI_OID_SESSION_INIT,
    UCI_STATUS_OK, UwbRangeMeasurement, encode_uci_range_data_ntf,
};
use drv_nearby_radio::{
    DEFAULT_BLE_TX_POWER_DBM, MAX_NEARBY_PEERS, NAN_ACTION_CATEGORY_PUBLIC,
    NAN_ACTION_VENDOR_SPECIFIC, NAN_ATTR_SERVICE_DESCRIPTOR, NAN_OUI_TYPE_SDF, NAN_WFA_OUI,
    NearbyEngine, NearbyPeerTable, NearbyRadioHw, estimate_distance_cm_from_rssi,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;
use std::collections::VecDeque;

/// Deterministic mock WCN6450 BLE + UWB + NAN hardware leaf.
struct MockWcn6450Hw {
    hci_rx: VecDeque<Vec<u8>>,
    uci_rx: VecDeque<Vec<u8>>,
    nan_rx: VecDeque<([u8; 6], Vec<u8>)>,
    uci_tx_log: Vec<Vec<u8>>,
    programmed_adv: Option<BleAdvPacket>,
    ble_ready: bool,
    uwb_ready: bool,
    nan_ready: bool,
}

impl MockWcn6450Hw {
    fn new() -> Self {
        Self {
            hci_rx: VecDeque::new(),
            uci_rx: VecDeque::new(),
            nan_rx: VecDeque::new(),
            uci_tx_log: Vec::new(),
            programmed_adv: None,
            ble_ready: false,
            uwb_ready: false,
            nan_ready: false,
        }
    }
}

impl DriverMeta for MockWcn6450Hw {
    const NAME: &'static str = "wcn6450-nearby-radio-mock";
    const KIND: DriverKind = DriverKind::Network;
}

impl NearbyRadioHw for MockWcn6450Hw {
    fn hw_init_ble_scan(&mut self) -> Result<(), HalError> {
        self.ble_ready = true;
        Ok(())
    }
    fn hw_init_uwb(&mut self) -> Result<(), HalError> {
        self.uwb_ready = true;
        Ok(())
    }
    fn hw_init_wifi_aware(&mut self) -> Result<(), HalError> {
        self.nan_ready = true;
        Ok(())
    }
    fn hw_set_ble_adv_data(&mut self, adv: &BleAdvPacket) -> Result<(), HalError> {
        self.programmed_adv = Some(*adv);
        Ok(())
    }
    fn hw_send_uci_cmd(&mut self, cmd: &[u8]) -> Result<(), HalError> {
        self.uci_tx_log.push(cmd.to_vec());
        Ok(())
    }
    fn hw_poll_hci_event(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        let Some(pkt) = self.hci_rx.pop_front() else {
            return Ok(None);
        };
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }
    fn hw_poll_uci_ntf(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        let Some(pkt) = self.uci_rx.pop_front() else {
            return Ok(None);
        };
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }
    fn hw_poll_nan_sdf(&mut self, out: &mut [u8]) -> Result<Option<([u8; 6], usize)>, HalError> {
        let Some((addr, pkt)) = self.nan_rx.pop_front() else {
            return Ok(None);
        };
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some((addr, pkt.len())))
    }
}

#[test]
fn apple_continuity_iphone_mac_ipad_detection() {
    let mut engine = NearbyEngine::new(MockWcn6450Hw::new());
    assert_eq!(NearbyEngine::<MockWcn6450Hw>::KIND, DriverKind::Network);

    // 1. iPhone advertising Apple Continuity (0x004C) Nearby Info (0x10) + AirDrop (0x05)
    let iphone_ad: [u8; 16] = [
        15,
        AD_TYPE_MANUFACTURER_SPECIFIC,
        0x4C,
        0x00, // Apple Inc.
        APPLE_CONTINUITY_NEARBY_INFO,
        0x05,
        0x10,
        0x01, // bit 0 = UWB capable
        0xAA,
        0xBB,
        0xCC,
        APPLE_CONTINUITY_AIRDROP,
        0x02,
        0x00,
        0x01,
        0x00,
    ];
    let iphone_mac = [0x6A, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mut hci = [0u8; 64];
    let n = encode_hci_le_adv_report(iphone_mac, -54, &iphone_ad, &mut hci).unwrap();
    let peer = engine.ingest_hci_adv_report(&hci[..n], 1_000).unwrap();
    assert_eq!(peer.platform, PeerPlatform::AppleIphone);
    assert_eq!(peer.name_str(), "iPhone");
    assert_ne!(peer.capabilities & CAP_AIRDROP, 0);
    assert_ne!(peer.capabilities & CAP_HANDOFF, 0);
    assert_ne!(peer.capabilities & CAP_UWB, 0);
    assert_eq!(peer.rssi_dbm, -54);
    assert!(peer.distance_cm < 100, "closer than 1m at -54 dBm");

    // 2. MacBook advertising Apple Continuity Handoff (0x0C, Mac marker 0x02) + Local Name
    let mac_ad: [u8; 22] = [
        8,
        AD_TYPE_MANUFACTURER_SPECIFIC,
        0x4C,
        0x00,
        APPLE_CONTINUITY_HANDOFF,
        0x03,
        0x02,
        0x12,
        0x34,
        12,
        AD_TYPE_COMPLETE_LOCAL_NAME,
        b'M', b'a', b'c', b'B', b'o', b'o', b'k', b' ', b'P', b'r', b'o',
    ];
    let mac_addr = [0x6A, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
    let n = encode_hci_le_adv_report(mac_addr, -66, &mac_ad, &mut hci).unwrap();
    let mac_peer = engine.ingest_hci_adv_report(&hci[..n], 1_100).unwrap();
    assert_eq!(mac_peer.platform, PeerPlatform::AppleMac);
    assert_eq!(mac_peer.name_str(), "MacBook Pro");

    // 3. iPad advertising Nearby Info with tablet flag (0x40)
    let ipad_ad: [u8; 8] = [
        7,
        AD_TYPE_MANUFACTURER_SPECIFIC,
        0x4C,
        0x00,
        APPLE_CONTINUITY_NEARBY_INFO,
        0x02,
        0x40,
        0x08,
    ];
    let ipad_addr = [0x6A, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
    let n = encode_hci_le_adv_report(ipad_addr, -70, &ipad_ad, &mut hci).unwrap();
    let ipad_peer = engine.ingest_hci_adv_report(&hci[..n], 1_200).unwrap();
    assert_eq!(ipad_peer.platform, PeerPlatform::AppleIpad);
    assert_eq!(ipad_peer.name_str(), "iPad");

    // 4. Apple Proximity Pairing (0x07) beacon
    let prox_ad: [u8; 9] = [
        8,
        AD_TYPE_MANUFACTURER_SPECIFIC,
        0x4C,
        0x00,
        APPLE_CONTINUITY_PROXIMITY_PAIRING,
        0x03,
        0x01,
        0x02,
        0x20,
    ];
    let prox_addr = [0x6A, 0xAA, 0xBB, 0xCC, 0xDD, 0x03];
    let n = encode_hci_le_adv_report(prox_addr, -58, &prox_ad, &mut hci).unwrap();
    let prox_peer = engine.ingest_hci_adv_report(&hci[..n], 1_250).unwrap();
    assert_eq!(prox_peer.platform, PeerPlatform::AppleIphone);
    assert_ne!(prox_peer.capabilities & CAP_HANDOFF, 0);
    assert_eq!(engine.peers.count(), 4);
}

#[test]
fn google_fast_pair_and_android_quick_share_detection() {
    let mut engine = NearbyEngine::new(MockWcn6450Hw::new());
    let mut hci = [0u8; 64];

    // 1. Google Fast Pair (Service Data 0x16, UUID 0xFE2C LE = [0x2C, 0xFE])
    let fast_pair_ad: [u8; 7] = [
        6,
        AD_TYPE_SERVICE_DATA_16,
        0x2C,
        0xFE, // Google Fast Pair
        0x01,
        0xA2,
        0xB3,
    ];
    let pixel_addr = [0x50, 0x10, 0x20, 0x30, 0x40, 0x50];
    let n = encode_hci_le_adv_report(pixel_addr, -59, &fast_pair_ad, &mut hci).unwrap();
    let p = engine.ingest_hci_adv_report(&hci[..n], 2_000).unwrap();
    assert_eq!(p.platform, PeerPlatform::Android);
    assert_ne!(p.capabilities & CAP_FAST_PAIR, 0);
    assert_ne!(p.capabilities & CAP_QUICK_SHARE, 0);
    assert_eq!(p.distance_cm, 100); // calibrated -59 dBm == 100 cm

    // 2. Android Quick Share (Service Data 0x16, UUID 0xFEF3 LE = [0xF3, 0xFE]) + Local Name
    let qs_ad: [u8; 16] = [
        5,
        AD_TYPE_SERVICE_DATA_16,
        0xF3,
        0xFE, // Android Quick Share
        0x00,
        0x11,
        9,
        AD_TYPE_COMPLETE_LOCAL_NAME,
        b'P', b'i', b'x', b'e', b'l', b' ', b'9', b'P',
    ];
    let qs_addr = [0x50, 0x10, 0x20, 0x30, 0x40, 0x51];
    let n = encode_hci_le_adv_report(qs_addr, -65, &qs_ad, &mut hci).unwrap();
    let p2 = engine.ingest_hci_adv_report(&hci[..n], 2_050).unwrap();
    assert_eq!(p2.platform, PeerPlatform::Android);
    assert_eq!(p2.name_str(), "Pixel 9P");
    assert_ne!(p2.capabilities & CAP_QUICK_SHARE, 0);

    // 3. Android Quick Share alternate UUID 0xFEAA (LE = [0xAA, 0xFE])
    let qs_alt_ad: [u8; 6] = [5, AD_TYPE_SERVICE_DATA_16, 0xAA, 0xFE, 0x10, 0x00];
    let qs_alt_addr = [0x50, 0x10, 0x20, 0x30, 0x40, 0x52];
    let n = encode_hci_le_adv_report(qs_alt_addr, -62, &qs_alt_ad, &mut hci).unwrap();
    let p3 = engine.ingest_hci_adv_report(&hci[..n], 2_100).unwrap();
    assert_eq!(p3.platform, PeerPlatform::Android);
    assert_ne!(p3.capabilities & CAP_QUICK_SHARE, 0);
}

#[test]
fn dinoforge_peer_ble_adv_encode_decode_uwb_uci_ranging_and_nan() {
    let mut engine = NearbyEngine::new(MockWcn6450Hw::new());

    // 1. Start discovery and verify outbound BLE ADV packet encoding (`build_ble_adv_packet`)
    let adv = engine.start_discovery("Edge70-Dino").expect("start discovery");
    assert!(adv.len as usize <= BLE_MAX_ADV_LEN);
    assert_eq!(engine.hw.programmed_adv, Some(adv));

    // Feed our OWN encoded BLE advertisement into the parser to verify discoverability!
    let parsed_self = parse_ble_ad_structures(adv.as_slice()).expect("decode DinoForge ADV");
    assert_eq!(parsed_self.platform, PeerPlatform::DinoForge);
    assert_eq!(parsed_self.name_str(), "Edge70-Dino");
    assert_ne!(parsed_self.capabilities & CAP_TAP_SHARE, 0);
    assert_ne!(parsed_self.capabilities & CAP_UWB, 0);
    assert_ne!(parsed_self.capabilities & CAP_WIFI_AWARE, 0);
    assert_eq!(parsed_self.uwb_short_addr, 0xD170);

    // 2. Inject a remote DinoForgeOS peer via HCI + UWB UCI v2.0 ranging + Wi-Fi Aware NAN
    let remote_adv = build_ble_adv_packet("DinoTab-Pro");
    let remote_mac = [0xD1, 0xF0, 0xAA, 0xBB, 0xD1, 0x70];
    let mut hci_pkt = [0u8; 64];
    let hci_len =
        encode_hci_le_adv_report(remote_mac, -72, remote_adv.as_slice(), &mut hci_pkt).unwrap();
    engine.hw.hci_rx.push_back(hci_pkt[..hci_len].to_vec());

    // Start UWB UCI v2.0 ranging session (verifies SESSION_INIT + RANGE_START commands)
    engine.start_uwb_ranging_session(0x2026_0001).unwrap();
    assert_eq!(engine.hw.uci_tx_log.len(), 2);
    assert_eq!(engine.hw.uci_tx_log[0][0] & 0x0F, UCI_GID_SESSION_CONFIG);
    assert_eq!(engine.hw.uci_tx_log[0][1], UCI_OID_SESSION_INIT);
    assert_eq!(engine.hw.uci_tx_log[1][0] & 0x0F, UCI_GID_RANGE_MGMT);
    assert_eq!(engine.hw.uci_tx_log[1][1], UCI_OID_RANGE_START);

    // Enqueue UCI v2.0 RANGE_DATA_NTF with 47 cm distance and -24 deg azimuth
    let meas = [UwbRangeMeasurement {
        peer_short_addr: 0xD170,
        status: UCI_STATUS_OK,
        nlos: 0,
        distance_cm: 47,
        azimuth_deg: -24,
        azimuth_fom: 95,
        elevation_deg: 5,
        elevation_fom: 80,
    }];
    let mut uci_pkt = [0u8; 96];
    let uci_len = encode_uci_range_data_ntf(7, 0x2026_0001, 200, &meas, &mut uci_pkt).unwrap();
    engine.hw.uci_rx.push_back(uci_pkt[..uci_len].to_vec());

    // Enqueue Wi-Fi Aware (NAN) SDF frame for the same peer
    let nan_frame: [u8; 17] = [
        NAN_ACTION_CATEGORY_PUBLIC,
        NAN_ACTION_VENDOR_SPECIFIC,
        NAN_WFA_OUI[0],
        NAN_WFA_OUI[1],
        NAN_WFA_OUI[2],
        NAN_OUI_TYPE_SDF,
        NAN_ATTR_SERVICE_DESCRIPTOR,
        8,
        0, // attr_len = 8 LE
        0xD1,
        0xF0,
        0x01,
        0x02,
        0x03,
        0x04, // service_id
        0x01, // instance_id
        0x00, // requestor_instance_id
    ];
    engine.hw.nan_rx.push_back((remote_mac, nan_frame.to_vec()));

    // Poll all three radios in one sweep
    let stats = engine.poll_radios(5_000);
    assert_eq!(stats.ble_reports, 1);
    assert_eq!(stats.uwb_updates, 1);
    assert_eq!(stats.nan_frames, 1);

    let peer = engine.peers.find_by_addr(&remote_mac).expect("remote DinoForge peer");
    assert_eq!(peer.platform, PeerPlatform::DinoForge);
    assert_eq!(peer.name_str(), "DinoTab-Pro");
    assert!(peer.has_uwb_fix);
    assert_eq!(peer.distance_cm, 47);
    assert_eq!(peer.azimuth_deg, -24);
    assert_ne!(peer.capabilities & CAP_UWB, 0);
    assert_ne!(peer.capabilities & CAP_WIFI_AWARE, 0);
}

#[test]
fn peer_table_bounded_eviction_and_rssi_distance_monotonicity() {
    // Monotonic RSSI -> distance estimation when UWB is unavailable
    let d_near = estimate_distance_cm_from_rssi(-45, DEFAULT_BLE_TX_POWER_DBM);
    let d_1m = estimate_distance_cm_from_rssi(-59, DEFAULT_BLE_TX_POWER_DBM);
    let d_mid = estimate_distance_cm_from_rssi(-71, DEFAULT_BLE_TX_POWER_DBM);
    let d_far = estimate_distance_cm_from_rssi(-85, DEFAULT_BLE_TX_POWER_DBM);
    assert!(d_near < d_1m);
    assert_eq!(d_1m, 100);
    assert!(d_1m < d_mid);
    assert!(d_mid < d_far);

    // Fill all 16 slots and verify 17th peer cleanly evicts the oldest peer
    let mut table = NearbyPeerTable::new();
    let adv = build_ble_adv_packet("Node");
    let mut hci = [0u8; 64];
    for i in 0..17u8 {
        let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0x00, i];
        let n = encode_hci_le_adv_report(mac, -60, adv.as_slice(), &mut hci).unwrap();
        let rpt = parse_hci_le_adv_report(&hci[..n]).unwrap();
        table.upsert_from_ble(&rpt, (i as u64 + 1) * 100);
    }
    assert_eq!(table.count(), MAX_NEARBY_PEERS);
    assert!(table.find_by_addr(&[0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0]).is_none());
    assert!(table.find_by_addr(&[0xAA, 0xBB, 0xCC, 0xDD, 0x00, 16]).is_some());

    // Stale pruning
    let removed = table.prune_stale(10_000, 500);
    assert_eq!(removed, MAX_NEARBY_PEERS);
    assert_eq!(table.count(), 0);
}
