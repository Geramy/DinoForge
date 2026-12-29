//! Integration tests for 802.11 MLME, WPA3-SAE Dragonfly, EAPOL 4-way, and CCMP/GCMP framing.

use kernel_hal::HalError;
use kernel_net::wifi::{
    AUTH_ALG_SAE, BssInfo, ChannelWidth, ETH_TYPE_EAPOL, EapolKeyFrame, FC0_ASSOC_REQ, FC0_AUTH,
    FC0_PROBE_REQ, FC0_QOS_DATA, KEY_INFO_ACK, KEY_INFO_INSTALL, KEY_INFO_MIC, KEY_INFO_PAIRWISE,
    KEY_INFO_SECURE, KEY_INFO_VERSION_HMAC_SHA256, MlmeState, Ptk, SaeHandshake, SaeState,
    SecurityMode, WifiBand, WifiControlKnob, WifiEngine, WifiGen, WifiHw, build_assoc_resp,
    build_auth_frame, build_beacon_or_probe_resp, derive_ptk, hmac_sha256, parse_auth_frame,
    parse_beacon_or_probe_resp, sha256,
};

struct LoopbackWifiHw {
    mac: [u8; 6],
    last_tx: [u8; 256],
    last_tx_len: usize,
    knobs_applied: usize,
}

impl WifiHw for LoopbackWifiHw {
    const CHIP_NAME: &'static str = "loopback-wifi8";
    const SUPPORTS_WIFI7_MLO: bool = true;

    fn hw_mac_addr(&self) -> [u8; 6] {
        self.mac
    }
    fn hw_set_channel(
        &mut self,
        _band: WifiBand,
        _channel: u16,
        _width: ChannelWidth,
    ) -> Result<(), HalError> {
        Ok(())
    }
    fn hw_install_hw_key(&mut self, _mode: SecurityMode, _key: &[u8; 32]) -> Result<(), HalError> {
        Ok(())
    }
    fn hw_tx_80211(&mut self, frame: &[u8]) -> Result<(), HalError> {
        self.last_tx_len = frame.len().min(self.last_tx.len());
        self.last_tx[..self.last_tx_len].copy_from_slice(&frame[..self.last_tx_len]);
        Ok(())
    }
    fn hw_apply_knob(&mut self, _knob: WifiControlKnob) -> Result<(), HalError> {
        self.knobs_applied += 1;
        Ok(())
    }
    fn hw_rx_80211(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.last_tx_len == 0 {
            return None;
        }
        let n = self.last_tx_len.min(out.len());
        out[..n].copy_from_slice(&self.last_tx[..n]);
        Some(n)
    }
}

#[test]
fn wifi_encap_decap_and_knobs() {
    let hw = LoopbackWifiHw {
        mac: [0x02, 0xDF, 0x00, 0x11, 0x22, 0x33],
        last_tx: [0u8; 256],
        last_tx_len: 0,
        knobs_applied: 0,
    };
    let mut eng = WifiEngine::new(hw);
    assert!(WifiGen::Wifi8Bn.supports_mlo());
    assert!(!WifiGen::Wifi6eAx.supports_mlo());

    eng.apply_knob(WifiControlKnob::SetRegDomain(*b"US")).unwrap();
    eng.apply_knob(WifiControlKnob::EnableMlo { links: 3 }).unwrap();

    let bss = BssInfo {
        bssid: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x08],
        ssid: [0u8; 32],
        ssid_len: 0,
        band: WifiBand::Band6GHz,
        channel: 37,
        width: ChannelWidth::Mhz320,
        rssi_dbm: -40,
        security: SecurityMode::Wpa3SaeGcmp256,
    };
    eng.connect(bss, &[0x42; 32]).unwrap();
    assert_eq!(eng.state, MlmeState::Connected);
    assert_eq!(eng.hw.knobs_applied, 3);

    let mut eth = [0u8; 64];
    eth[0..6].copy_from_slice(&[0xFF; 6]);
    eth[6..12].copy_from_slice(&[0x02, 0xDF, 0x00, 0x11, 0x22, 0x33]);
    eth[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    eth[14..18].copy_from_slice(b"DINO");

    let dot11_len = eng.tx_ethernet_frame(&eth).unwrap();
    assert_eq!(dot11_len, 34 + 50);
    assert_eq!(eng.tx_seq(), 1);

    let mut rx_eth = [0u8; 128];
    let rx_len = eng.rx_ethernet_frame(&mut rx_eth).unwrap();
    assert_eq!(rx_len, 64);
    assert_eq!(&rx_eth[0..6], &[0xFF; 6]);
    assert_eq!(&rx_eth[12..14], &0x0806u16.to_be_bytes());
    assert_eq!(&rx_eth[14..18], b"DINO");
    assert_eq!(eng.rx_count(), 1);

    let prot_len = eng.tx_ethernet_frame_protected(&eth).unwrap();
    assert_eq!(prot_len, 26 + 8 + 8 + 50 + 16);
    let rx_prot = eng.rx_ethernet_frame_protected(&mut rx_eth).unwrap();
    assert_eq!(rx_prot, 64);
    assert_eq!(&rx_eth[14..18], b"DINO");
    assert!(eng.rx_ethernet_frame_protected(&mut rx_eth).is_none());
}

#[test]
fn sha256_hmac_pbkdf2_and_sae_dragonfly_key_agreement() {
    assert_eq!(
        sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
            0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10,
            0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
        ]
    );
    assert_eq!(
        hmac_sha256(&[0x0b; 20], b"Hi There"),
        [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf,
            0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9,
            0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
        ]
    );

    let sta_mac = [0x02, 0xDF, 0x11, 0x22, 0x33, 0x44];
    let ap_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let mut sta_sae = SaeHandshake::new(b"SuperSecretWPA3!", sta_mac, ap_mac, [0x11; 32]);
    let mut ap_sae = SaeHandshake::new(b"SuperSecretWPA3!", ap_mac, sta_mac, [0x22; 32]);

    let mut c_sta = [0u8; 66];
    let mut c_ap = [0u8; 66];
    assert_eq!(sta_sae.build_commit(&mut c_sta), Some(66));
    assert_eq!(ap_sae.build_commit(&mut c_ap), Some(66));

    sta_sae.process_peer_commit(&c_ap).unwrap();
    ap_sae.process_peer_commit(&c_sta).unwrap();

    let mut cf_sta = [0u8; 34];
    let mut cf_ap = [0u8; 34];
    assert_eq!(sta_sae.build_confirm(&mut cf_sta), Some(34));
    assert_eq!(ap_sae.build_confirm(&mut cf_ap), Some(34));

    let pmk_sta = sta_sae.verify_peer_confirm(&cf_ap).unwrap();
    let pmk_ap = ap_sae.verify_peer_confirm(&cf_sta).unwrap();
    assert_eq!(pmk_sta, pmk_ap);
    assert_eq!(sta_sae.state, SaeState::Accepted);
    assert_eq!(ap_sae.state, SaeState::Accepted);

    cf_ap[10] ^= 0x01;
    assert_eq!(sta_sae.verify_peer_confirm(&cf_ap), Err(HalError::InvalidAlignment));
}

struct SimulatedWpa3ApHw {
    sta_mac: [u8; 6],
    bss: BssInfo,
    passphrase: &'static [u8],
    ap_sae: Option<SaeHandshake>,
    ap_pmk: [u8; 32],
    ap_ptk: Option<Ptk>,
    anonce: [u8; 32],
    installed_key: [u8; 32],
    rx_queue: [[u8; 512]; 8],
    rx_lens: [usize; 8],
    rx_head: usize,
    rx_tail: usize,
}

impl SimulatedWpa3ApHw {
    fn enqueue_from_ap(&mut self, frame: &[u8]) {
        let slot = self.rx_tail % 8;
        self.rx_queue[slot][..frame.len()].copy_from_slice(frame);
        self.rx_lens[slot] = frame.len();
        self.rx_tail += 1;
    }

    fn enqueue_eapol_from_ap(&mut self, eapol: &EapolKeyFrame) {
        let mut body = [0u8; 200];
        let elen = eapol.encode(&mut body).unwrap();
        let mut dot11 = [0u8; 256];
        dot11[0] = FC0_QOS_DATA;
        dot11[1] = 0x02;
        dot11[4..10].copy_from_slice(&self.sta_mac);
        dot11[10..16].copy_from_slice(&self.bss.bssid);
        dot11[16..22].copy_from_slice(&self.bss.bssid);
        dot11[26..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        dot11[32..34].copy_from_slice(&ETH_TYPE_EAPOL.to_be_bytes());
        dot11[34..34 + elen].copy_from_slice(&body[..elen]);
        self.enqueue_from_ap(&dot11[..34 + elen]);
    }
}

impl WifiHw for SimulatedWpa3ApHw {
    const CHIP_NAME: &'static str = "sim-wpa3-ap";
    const SUPPORTS_WIFI7_MLO: bool = true;

    fn hw_mac_addr(&self) -> [u8; 6] {
        self.sta_mac
    }
    fn hw_set_channel(
        &mut self,
        _band: WifiBand,
        _channel: u16,
        _width: ChannelWidth,
    ) -> Result<(), HalError> {
        Ok(())
    }
    fn hw_install_hw_key(&mut self, _mode: SecurityMode, key: &[u8; 32]) -> Result<(), HalError> {
        self.installed_key = *key;
        Ok(())
    }
    fn hw_tx_80211(&mut self, frame: &[u8]) -> Result<(), HalError> {
        let mut resp = [0u8; 512];
        match frame[0] {
            FC0_PROBE_REQ => {
                let n = build_beacon_or_probe_resp(false, &self.bss, self.sta_mac, 1, &mut resp)
                    .unwrap();
                self.enqueue_from_ap(&resp[..n]);
            }
            FC0_AUTH => {
                let (alg, aseq, _, body) = parse_auth_frame(frame).unwrap();
                if alg == AUTH_ALG_SAE && aseq == 1 {
                    let mut sae = SaeHandshake::new(
                        self.passphrase,
                        self.bss.bssid,
                        self.sta_mac,
                        [0x77; 32],
                    );
                    let mut c = [0u8; 66];
                    sae.build_commit(&mut c).unwrap();
                    sae.process_peer_commit(body).unwrap();
                    let n = build_auth_frame(
                        self.bss.bssid,
                        self.sta_mac,
                        self.bss.bssid,
                        AUTH_ALG_SAE,
                        1,
                        0,
                        &c,
                        2,
                        &mut resp,
                    )
                    .unwrap();
                    self.enqueue_from_ap(&resp[..n]);
                    self.ap_sae = Some(sae);
                } else if alg == AUTH_ALG_SAE && aseq == 2 {
                    let sae = self.ap_sae.as_mut().unwrap();
                    let mut cf = [0u8; 34];
                    sae.build_confirm(&mut cf).unwrap();
                    self.ap_pmk = sae.verify_peer_confirm(body).unwrap();
                    let n = build_auth_frame(
                        self.bss.bssid,
                        self.sta_mac,
                        self.bss.bssid,
                        AUTH_ALG_SAE,
                        2,
                        0,
                        &cf,
                        3,
                        &mut resp,
                    )
                    .unwrap();
                    self.enqueue_from_ap(&resp[..n]);
                }
            }
            FC0_ASSOC_REQ => {
                let n = build_assoc_resp(self.bss.bssid, self.sta_mac, 0, 7, 4, &mut resp).unwrap();
                self.enqueue_from_ap(&resp[..n]);
                let msg1 = EapolKeyFrame::new(
                    KEY_INFO_VERSION_HMAC_SHA256 | KEY_INFO_PAIRWISE | KEY_INFO_ACK,
                    32,
                    1,
                    self.anonce,
                );
                self.enqueue_eapol_from_ap(&msg1);
            }
            FC0_QOS_DATA => {
                let mut eth = [0u8; 256];
                if let Some(el) = WifiEngine::<Self>::decap_80211_to_ethernet(frame, &mut eth)
                    && u16::from_be_bytes([eth[12], eth[13]]) == ETH_TYPE_EAPOL
                    && let Some(eapol) = EapolKeyFrame::parse(&eth[14..el])
                {
                    if (eapol.key_info & KEY_INFO_SECURE) == 0 {
                        let ptk = derive_ptk(
                            &self.ap_pmk,
                            self.bss.bssid,
                            self.sta_mac,
                            &self.anonce,
                            &eapol.nonce,
                        );
                        assert!(eapol.verify_mic(&ptk.kck));
                        self.ap_ptk = Some(ptk);
                        let mut msg3 = EapolKeyFrame::new(
                            KEY_INFO_VERSION_HMAC_SHA256
                                | KEY_INFO_PAIRWISE
                                | KEY_INFO_INSTALL
                                | KEY_INFO_ACK
                                | KEY_INFO_MIC
                                | KEY_INFO_SECURE,
                            32,
                            2,
                            self.anonce,
                        );
                        msg3.sign(&ptk.kck);
                        self.enqueue_eapol_from_ap(&msg3);
                    } else {
                        let ptk = self.ap_ptk.unwrap();
                        assert!(eapol.verify_mic(&ptk.kck));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn hw_rx_80211(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.rx_head == self.rx_tail {
            return None;
        }
        let slot = self.rx_head % 8;
        let n = self.rx_lens[slot].min(out.len());
        out[..n].copy_from_slice(&self.rx_queue[slot][..n]);
        self.rx_head += 1;
        Some(n)
    }
}

#[test]
fn full_wpa3_sae_dragonfly_and_eapol_4way_connect_handshake() {
    let mut ssid = [0u8; 32];
    ssid[..11].copy_from_slice(b"DinoForge7E");
    let bss = BssInfo {
        bssid: [0xDE, 0xAD, 0xBE, 0xEF, 0x07, 0x07],
        ssid,
        ssid_len: 11,
        band: WifiBand::Band6GHz,
        channel: 37,
        width: ChannelWidth::Mhz320,
        rssi_dbm: -35,
        security: SecurityMode::Wpa3SaeGcmp256,
    };

    let mut beacon = [0u8; 256];
    let blen = build_beacon_or_probe_resp(true, &bss, [0xFF; 6], 1, &mut beacon).unwrap();
    let parsed = parse_beacon_or_probe_resp(&beacon[..blen]).unwrap();
    assert_eq!(parsed.bssid, bss.bssid);
    assert_eq!(parsed.ssid_len, 11);
    assert_eq!(parsed.security, SecurityMode::Wpa3SaeGcmp256);

    let ap_hw = SimulatedWpa3ApHw {
        sta_mac: [0x02, 0xDF, 0xAA, 0xBB, 0xCC, 0x01],
        bss,
        passphrase: b"CorrectHorseBatteryStaple",
        ap_sae: None,
        ap_pmk: [0; 32],
        ap_ptk: None,
        anonce: [0x99; 32],
        installed_key: [0; 32],
        rx_queue: [[0; 512]; 8],
        rx_lens: [0; 8],
        rx_head: 0,
        rx_tail: 0,
    };
    let mut eng = WifiEngine::new(ap_hw);
    let res = eng
        .connect_handshake(bss, b"CorrectHorseBatteryStaple", [0x55; 32])
        .expect("Full WPA3-SAE + EAPOL 4-way handshake must succeed");

    assert_eq!(eng.state, MlmeState::Connected);
    assert_eq!(res.aid, 7);
    assert!(res.sae_used);
    assert!(res.eapol_4way_completed);
    assert_eq!(res.pmk, eng.hw.ap_pmk);
    assert_eq!(res.tk, eng.hw.ap_ptk.unwrap().tk);
    assert_eq!(eng.hw.installed_key, res.tk);
}
