use drv_nfc_tap::emv::{
    AID_DINOPAY, AID_MASTERCARD, AID_VISA, CardNetwork, EmvSessionState, EmvTapEngine, PPSE_AID,
    SW_CONDITIONS_NOT_SATISFIED, SW_FILE_NOT_FOUND, SW_OK, build_gpo_apdu, build_select_apdu,
    extract_arqc_from_gpo_response, extract_sw,
};
use drv_nfc_tap::nci::{
    NCI_CONN_STATIC_RF, NCI_GID_CORE, NCI_GID_RF_MGMT, NCI_MAX_PACKET_LEN, NCI_OID_CORE_INIT,
    NCI_OID_CORE_RESET, NCI_OID_RF_DISCOVER, NCI_OID_RF_DISCOVER_MAP, NCI_STATUS_OK,
    NCI_VERSION_2_0, NciMessageType, NciPacket, RfTechMode,
};
use drv_nfc_tap::ndef::{
    WSC_AUTH_WPA2_PSK, WSC_ENC_AES, build_bluetooth_oob_handoff, build_wifi_oob_handoff,
    decode_ndef_text, decode_ndef_uri, encode_ndef_text, encode_ndef_uri,
    parse_bluetooth_oob_handoff, parse_wifi_oob_handoff,
};
use drv_nfc_tap::{
    GENI_I2C_IRQ_CMD_DONE, GENI_I2C_SCL_COUNTERS, GENI_I2C_SLAVE_SHIFT, GENI_M_CMD0,
    GENI_M_IRQ_STATUS, I2cBus, NXP_NFCC_MFG_ID, NXP_SN220_I2C_ADDR, NfcController, NfcHw, NfcState,
    NxpSn220Hw, QupGeniI2cMaster,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::sec_crtp::{SecurityCapabilities, SecurityEngine, SecurityHw};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;
use std::collections::VecDeque;

/// Deterministic mock NXP SN220 NFCC over QUPv3 GENI I2C MMIO registers.
struct MockSn220I2cBus {
    mmio_mem: Vec<u32>,
    rx_queue: VecDeque<Vec<u8>>,
    tx_log: Vec<Vec<u8>>,
    pending_read: Vec<u8>,
    read_offset: usize,
    last_discover_modes: Vec<u8>,
}

impl MockSn220I2cBus {
    fn new() -> Self {
        Self {
            mmio_mem: vec![0u32; 0x400],
            rx_queue: VecDeque::new(),
            tx_log: Vec::new(),
            pending_read: Vec::new(),
            read_offset: 0,
            last_discover_modes: Vec::new(),
        }
    }

    fn push_nci_response(&mut self, pkt: &NciPacket) {
        let mut buf = [0u8; NCI_MAX_PACKET_LEN];
        let n = pkt.encode(&mut buf).expect("encode mock nci");
        self.rx_queue.push_back(buf[..n].to_vec());
    }

    fn regs(&self) -> MmioRegion {
        MmioRegion::new(self.mmio_mem.as_ptr() as u64)
    }
}

impl I2cBus for MockSn220I2cBus {
    fn init_i2c(&mut self, fast_mode_plus: bool) -> Result<(), HalError> {
        let mut master = QupGeniI2cMaster::new(Some(self.mmio_mem.as_mut_ptr() as u64));
        master.init_i2c(fast_mode_plus)
    }

    fn i2c_write(&mut self, addr7: u8, data: &[u8]) -> Result<(), HalError> {
        assert_eq!(addr7, NXP_SN220_I2C_ADDR);
        let base = self.mmio_mem.as_mut_ptr() as u64;
        let r = MmioRegion::new(base);
        r.write32(GENI_M_IRQ_STATUS, GENI_I2C_IRQ_CMD_DONE);
        let mut master = QupGeniI2cMaster::new(Some(base));
        master.i2c_write(addr7, data)?;
        self.tx_log.push(data.to_vec());

        // Simulate NXP SN220 NCI v2.0 command responses
        if let Ok(pkt) = NciPacket::decode(data) {
            if pkt.msg_type == NciMessageType::Command {
                match (pkt.gid_or_conn, pkt.oid) {
                    (NCI_GID_CORE, NCI_OID_CORE_RESET) => {
                        let rsp = NciPacket::control(
                            NciMessageType::Response,
                            NCI_GID_CORE,
                            NCI_OID_CORE_RESET,
                            &[NCI_STATUS_OK],
                        )
                        .unwrap();
                        let ntf = NciPacket::control(
                            NciMessageType::Notification,
                            NCI_GID_CORE,
                            NCI_OID_CORE_RESET,
                            &[0x02, 0x00, NCI_VERSION_2_0, NXP_NFCC_MFG_ID, 0x04, 0x22, 0x01, 0x10],
                        )
                        .unwrap();
                        self.push_nci_response(&rsp);
                        self.push_nci_response(&ntf);
                    }
                    (NCI_GID_CORE, NCI_OID_CORE_INIT) => {
                        // Status=OK, Features=0x0007_031F, MaxConns=4, Routing=512, Ctrl=255, Data=255
                        let mut payload = [0u8; 16];
                        payload[0] = NCI_STATUS_OK;
                        payload[1..5].copy_from_slice(&0x0007_031Fu32.to_le_bytes());
                        payload[5] = 4;
                        payload[6..8].copy_from_slice(&512u16.to_le_bytes());
                        payload[8] = 255;
                        payload[9] = 255;
                        let rsp = NciPacket::control(
                            NciMessageType::Response,
                            NCI_GID_CORE,
                            NCI_OID_CORE_INIT,
                            &payload,
                        )
                        .unwrap();
                        self.push_nci_response(&rsp);
                    }
                    (NCI_GID_RF_MGMT, NCI_OID_RF_DISCOVER_MAP) => {
                        let rsp = NciPacket::control(
                            NciMessageType::Response,
                            NCI_GID_RF_MGMT,
                            NCI_OID_RF_DISCOVER_MAP,
                            &[NCI_STATUS_OK],
                        )
                        .unwrap();
                        self.push_nci_response(&rsp);
                    }
                    (NCI_GID_RF_MGMT, NCI_OID_RF_DISCOVER) => {
                        let p = pkt.payload_slice();
                        self.last_discover_modes.clear();
                        if !p.is_empty() {
                            let count = p[0] as usize;
                            for i in 0..count {
                                if 1 + i * 2 < p.len() {
                                    self.last_discover_modes.push(p[1 + i * 2]);
                                }
                            }
                        }
                        let rsp = NciPacket::control(
                            NciMessageType::Response,
                            NCI_GID_RF_MGMT,
                            NCI_OID_RF_DISCOVER,
                            &[NCI_STATUS_OK],
                        )
                        .unwrap();
                        self.push_nci_response(&rsp);
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn i2c_read(&mut self, addr7: u8, out: &mut [u8]) -> Result<(), HalError> {
        assert_eq!(addr7, NXP_SN220_I2C_ADDR);
        if self.read_offset >= self.pending_read.len() {
            self.pending_read = self.rx_queue.pop_front().ok_or(HalError::Exhausted)?;
            self.read_offset = 0;
        }
        let avail = self.pending_read.len() - self.read_offset;
        if avail < out.len() {
            return Err(HalError::InvalidAlignment);
        }
        out.copy_from_slice(&self.pending_read[self.read_offset..self.read_offset + out.len()]);
        self.read_offset += out.len();
        Ok(())
    }
}

struct DummyVaultHw;
impl DriverMeta for DummyVaultHw {
    const NAME: &'static str = "dummy-vault";
    const KIND: DriverKind = DriverKind::Security;
}
impl SecurityHw for DummyVaultHw {
    fn hw_capabilities(&self) -> SecurityCapabilities {
        SecurityCapabilities {
            vendor: "Qualcomm",
            chip_name: "SM7635-ESE",
            hw_tpm2: false,
            amd_sev_snp: false,
            apple_sep_pac: false,
            measured_boot: true,
            hw_rng: true,
        }
    }
    fn hw_random_32(&mut self) -> [u8; 32] {
        [0x3C; 32]
    }
    fn hw_derive_huk(&mut self) -> [u8; 32] {
        [0x7E; 32]
    }
    fn hw_extend_pcr(&mut self, _pcr_index: u8, _digest: &[u8; 32]) -> Result<(), HalError> {
        Ok(())
    }
    fn hw_sign_quote(&mut self, pcr_root: &[u8; 32], _nonce: &[u8; 16]) -> [u8; 32] {
        *pcr_root
    }
}

#[test]
fn nci_v2_init_rf_discover_nfca_b_f_v_and_data_transport() {
    let bus = MockSn220I2cBus::new();
    let hw = NxpSn220Hw::with_bus(bus, NXP_SN220_I2C_ADDR, true);
    let mut ctrl = NfcController::new(hw);

    assert_eq!(NfcController::<NxpSn220Hw<MockSn220I2cBus>>::NAME, "nxp-sn220-nfc");
    assert_eq!(NfcController::<NxpSn220Hw<MockSn220I2cBus>>::KIND, DriverKind::Security);
    assert!(ctrl.hw.hw_ese_present());

    let info = ctrl.init_and_start_discovery().expect("NCI v2.0 init");
    assert_eq!(ctrl.state, NfcState::Discovering);
    assert_eq!(info.nci_version, NCI_VERSION_2_0);
    assert_eq!(info.manufacturer_id, NXP_NFCC_MFG_ID);
    assert_eq!(info.max_routing_table_size, 512);
    assert_eq!(ctrl.tx_packets, 4); // CORE_RESET, CORE_INIT, RF_DISCOVER_MAP, RF_DISCOVER
    assert_eq!(ctrl.rx_packets, 5); // RESET_RSP, RESET_NTF, INIT_RSP, MAP_RSP, DISCOVER_RSP

    // Verify all 4 NFC poll technologies (A/B/F/V) plus A/B Listen modes were requested
    assert!(ctrl.hw.i2c.last_discover_modes.contains(&(RfTechMode::NfcAPassivePoll as u8)));
    assert!(ctrl.hw.i2c.last_discover_modes.contains(&(RfTechMode::NfcBPassivePoll as u8)));
    assert!(ctrl.hw.i2c.last_discover_modes.contains(&(RfTechMode::NfcFPassivePoll as u8)));
    assert!(ctrl.hw.i2c.last_discover_modes.contains(&(RfTechMode::NfcVPassivePoll as u8)));
    assert!(ctrl.hw.i2c.last_discover_modes.contains(&(RfTechMode::NfcAPassiveListen as u8)));

    // Verify QUPv3 GENI I2C MMIO registers were programmed with NXP SN220 addr 0x28
    let regs = ctrl.hw.i2c.regs();
    assert_eq!(regs.read32(GENI_I2C_SCL_COUNTERS), 0x0010_1A28);
    assert_eq!(
        (regs.read32(GENI_M_CMD0) >> GENI_I2C_SLAVE_SHIFT) & 0x7F,
        NXP_SN220_I2C_ADDR as u32
    );

    // Verify NCI DATA packet TX/RX framing
    let sample_apdu = [0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10, 0x00];
    ctrl.send_data(NCI_CONN_STATIC_RF, &sample_apdu).expect("send NCI DATA");
    let last_wire = ctrl.hw.i2c.tx_log.last().unwrap();
    let decoded = NciPacket::decode(last_wire).unwrap();
    assert_eq!(decoded.msg_type, NciMessageType::Data);
    assert_eq!(decoded.gid_or_conn, NCI_CONN_STATIC_RF);
    assert_eq!(decoded.payload_slice(), &sample_apdu);

    // Enqueue an incoming DATA response and receive it
    let rx_sim = NciPacket::data(NCI_CONN_STATIC_RF, &[0x90, 0x00]).unwrap();
    ctrl.hw.i2c.push_nci_response(&rx_sim);
    let got = ctrl.recv_data().expect("recv NCI DATA");
    assert_eq!(got.payload_slice(), &[0x90, 0x00]);
}

#[test]
fn emv_armed_tap_to_pay_full_apdu_flow_ppse_aid_gpo_arqc_9000() {
    let bus = MockSn220I2cBus::new();
    let mut ctrl = NfcController::new(NxpSn220Hw::with_bus(bus, NXP_SN220_I2C_ADDR, true));

    // Provision 3 payment cards: Visa, Mastercard, DinoPay
    ctrl.emv
        .provision_card(0, "Dino Visa Infinite", *b"4242", AID_VISA, true)
        .unwrap();
    ctrl.emv
        .provision_card(1, "Dino World Elite", *b"8819", AID_MASTERCARD, true)
        .unwrap();
    ctrl.emv
        .provision_card(2, "DinoPay Vault", *b"7070", AID_DINOPAY, false)
        .unwrap();
    assert_eq!(ctrl.emv.card_count(), 3);
    assert_eq!(ctrl.emv.card(0).unwrap().network, CardNetwork::Visa);
    assert_eq!(ctrl.emv.card(1).unwrap().network, CardNetwork::Mastercard);
    assert_eq!(ctrl.emv.card(2).unwrap().network, CardNetwork::DinoPay);

    // Unlock SecurityEngine Class-A Vault and arm Visa + DinoPay cards!
    let mut sec = SecurityEngine::new(DummyVaultHw);
    sec.unlock_user(1000, b"biometric-sealed-passphrase").unwrap();
    ctrl.emv
        .arm_card_from_security_engine(&sec, 1000, 0, 1_000, 60_000)
        .expect("arm Visa from unlocked Class-A Vault");
    ctrl.emv
        .arm_card_from_security_engine(&sec, 1000, 2, 1_000, 60_000)
        .expect("arm DinoPay from unlocked Class-A Vault");

    let mut cmd = [0u8; 64];
    let mut rsp = [0u8; 255];

    // 1. SELECT PPSE ("2PAY.SYS.DDF01")
    let n = build_select_apdu(PPSE_AID, &mut cmd).unwrap();
    let rlen = ctrl.emv.process_apdu(&cmd[..n], 2_000, &mut rsp);
    assert_eq!(extract_sw(&rsp[..rlen]), Some(SW_OK));
    assert_eq!(ctrl.emv.state(), EmvSessionState::PpseSelected);
    assert_eq!(rsp[0], 0x6F); // FCI template
    // PPSE directory must advertise Visa, Mastercard, and DinoPay AIDs
    assert!(rsp[..rlen].windows(AID_VISA.len()).any(|w| w == AID_VISA));
    assert!(rsp[..rlen].windows(AID_MASTERCARD.len()).any(|w| w == AID_MASTERCARD));
    assert!(rsp[..rlen].windows(AID_DINOPAY.len()).any(|w| w == AID_DINOPAY));

    // 2. SELECT Visa AID
    let n = build_select_apdu(AID_VISA, &mut cmd).unwrap();
    let rlen = ctrl.emv.process_apdu(&cmd[..n], 2_050, &mut rsp);
    assert_eq!(extract_sw(&rsp[..rlen]), Some(SW_OK));
    assert_eq!(ctrl.emv.state(), EmvSessionState::AidSelected(0));
    assert!(rsp[..rlen].windows(b"Dino Visa Infinite".len()).any(|w| w == b"Dino Visa Infinite"));

    // 3. GET PROCESSING OPTIONS (GPO) with realistic 14-byte PDOL (TTQ + Amount + Unpredictable Number)
    let pdol_data: [u8; 14] = [
        0x36, 0x00, 0x00, 0x00, // TTQ
        0x00, 0x00, 0x00, 0x00, 0x15, 0x99, // $15.99
        0xDE, 0xAD, 0xBE, 0xEF, // Unpredictable Number
    ];
    let n = build_gpo_apdu(&pdol_data, &mut cmd).unwrap();
    let rx_nci = NciPacket::data(NCI_CONN_STATIC_RF, &cmd[..n]).unwrap();
    let tx_nci = ctrl
        .handle_rf_tap_apdu_over_nci(&rx_nci, 2_100)
        .expect("GPO over NCI DATA");
    let gpo_rsp = tx_nci.payload_slice();
    assert_eq!(extract_sw(gpo_rsp), Some(SW_OK));
    let arqc1 = extract_arqc_from_gpo_response(gpo_rsp).expect("8-byte ARQC in Tag 9F26");
    assert_ne!(arqc1, [0u8; 8]);
    assert_eq!(ctrl.emv.card(0).unwrap().atc, 1);

    // Verify deterministic FBE-keyed ARQC reproducibility on a fresh engine with identical Vault key
    let mut verify_emv = EmvTapEngine::new();
    verify_emv
        .provision_card(0, "Dino Visa Infinite", *b"4242", AID_VISA, true)
        .unwrap();
    verify_emv
        .arm_card_from_security_engine(&sec, 1000, 0, 1_000, 60_000)
        .unwrap();
    let n_sel = build_select_apdu(AID_VISA, &mut cmd).unwrap();
    let _ = verify_emv.process_apdu(&cmd[..n_sel], 2_050, &mut rsp);
    let n_gpo = build_gpo_apdu(&pdol_data, &mut cmd).unwrap();
    let vrlen = verify_emv.process_apdu(&cmd[..n_gpo], 2_100, &mut rsp);
    let arqc_repro = extract_arqc_from_gpo_response(&rsp[..vrlen]).unwrap();
    assert_eq!(arqc1, arqc_repro, "ARQC must be deterministic for same FBE key + ATC + PDOL");

    // Second tap increments ATC -> produces distinct ARQC cryptogram
    let n_sel = build_select_apdu(AID_VISA, &mut cmd).unwrap();
    let _ = ctrl.emv.process_apdu(&cmd[..n_sel], 3_000, &mut rsp);
    let n_gpo = build_gpo_apdu(&pdol_data, &mut cmd).unwrap();
    let rlen2 = ctrl.emv.process_apdu(&cmd[..n_gpo], 3_050, &mut rsp);
    assert_eq!(extract_sw(&rsp[..rlen2]), Some(SW_OK));
    let arqc2 = extract_arqc_from_gpo_response(&rsp[..rlen2]).unwrap();
    assert_eq!(ctrl.emv.card(0).unwrap().atc, 2);
    assert_ne!(arqc1, arqc2, "ATC increment must yield fresh ARQC");

    // Also verify DinoPay AID full flow
    let n_sel = build_select_apdu(AID_DINOPAY, &mut cmd).unwrap();
    let rlen = ctrl.emv.process_apdu(&cmd[..n_sel], 4_000, &mut rsp);
    assert_eq!(extract_sw(&rsp[..rlen]), Some(SW_OK));
    let n_gpo = build_gpo_apdu(&pdol_data, &mut cmd).unwrap();
    let rlen = ctrl.emv.process_apdu(&cmd[..n_gpo], 4_050, &mut rsp);
    assert_eq!(extract_sw(&rsp[..rlen]), Some(SW_OK));
    assert!(extract_arqc_from_gpo_response(&rsp[..rlen]).is_some());
}

#[test]
fn emv_disarmed_locked_and_expired_cards_return_sw_6985() {
    let mut emv = EmvTapEngine::new();
    emv.provision_card(0, "Dino Mastercard", *b"9901", AID_MASTERCARD, true)
        .unwrap();

    let mut cmd = [0u8; 64];
    let mut rsp = [0u8; 255];

    // Unknown AID -> SW=6A82
    let n = build_select_apdu(&[0xA0, 0x00, 0x00, 0x00, 0x99, 0x99], &mut cmd).unwrap();
    let rlen = emv.process_apdu(&cmd[..n], 1_000, &mut rsp);
    assert_eq!(extract_sw(&rsp[..rlen]), Some(SW_FILE_NOT_FOUND));

    // 1. Disarmed card: SELECT AID succeeds, but GPO MUST return SW=6985!
    let n = build_select_apdu(AID_MASTERCARD, &mut cmd).unwrap();
    let rlen = emv.process_apdu(&cmd[..n], 1_000, &mut rsp);
    assert_eq!(extract_sw(&rsp[..rlen]), Some(SW_OK));

    let pdol = [0x11u8; 14];
    let n = build_gpo_apdu(&pdol, &mut cmd).unwrap();
    let rlen = emv.process_apdu(&cmd[..n], 1_050, &mut rsp);
    assert_eq!(rlen, 2);
    assert_eq!(extract_sw(&rsp[..rlen]), Some(SW_CONDITIONS_NOT_SATISFIED));
    assert_eq!(emv.card(0).unwrap().atc, 0, "disarmed GPO must not advance ATC");

    // 2. Locked SecurityEngine Vault must refuse to arm the card
    let mut sec = SecurityEngine::new(DummyVaultHw);
    sec.unlock_user(1000, b"secret").unwrap();
    sec.lock_user_vault(1000);
    assert_eq!(
        emv.arm_card_from_security_engine(&sec, 1000, 0, 2_000, 30_000),
        Err(HalError::Unsupported)
    );

    // 3. Arm with 5-second TTL, verify expiration after 5000ms returns SW=6985
    emv.arm_card_with_fbe_key(0, &[0xAB; 32], 10_000, 5_000)
        .unwrap();
    let n = build_select_apdu(AID_MASTERCARD, &mut cmd).unwrap();
    let _ = emv.process_apdu(&cmd[..n], 16_000, &mut rsp);
    let n = build_gpo_apdu(&pdol, &mut cmd).unwrap();
    let rlen = emv.process_apdu(&cmd[..n], 16_000, &mut rsp);
    assert_eq!(extract_sw(&rsp[..rlen]), Some(SW_CONDITIONS_NOT_SATISFIED));

    // 4. Explicit disarm_all() immediately returns SW=6985 even inside prior TTL
    emv.arm_card_with_fbe_key(0, &[0xAB; 32], 20_000, 60_000)
        .unwrap();
    emv.disarm_all();
    let n = build_select_apdu(AID_MASTERCARD, &mut cmd).unwrap();
    let _ = emv.process_apdu(&cmd[..n], 21_000, &mut rsp);
    let n = build_gpo_apdu(&pdol, &mut cmd).unwrap();
    let rlen = emv.process_apdu(&cmd[..n], 21_000, &mut rsp);
    assert_eq!(extract_sw(&rsp[..rlen]), Some(SW_CONDITIONS_NOT_SATISFIED));
}

#[test]
fn ndef_uri_text_and_bluetooth_wifi_oob_tap_handoff_roundtrips() {
    let mut ndef = [0u8; 255];
    let mut uri_buf = [0u8; 128];

    // 1. NDEF URI with https:// prefix compression
    let n = encode_ndef_uri("https://dinoforge.os/tap", &mut ndef).unwrap();
    assert_eq!(ndef[4], 0x04); // 0x04 = "https://"
    let uri = decode_ndef_uri(&ndef[..n], &mut uri_buf).unwrap();
    assert_eq!(uri, "https://dinoforge.os/tap");

    // 2. NDEF Text record
    let n = encode_ndef_text("en", "DinoForgeOS Edge 70 Fusion", &mut ndef).unwrap();
    let (lang, text) = decode_ndef_text(&ndef[..n]).unwrap();
    assert_eq!(lang, "en");
    assert_eq!(text, "DinoForgeOS Edge 70 Fusion");

    // 3. Bluetooth OOB Tap-to-Pair Handoff record
    let bt_mac = [0xD1, 0xF0, 0x70, 0x55, 0xAA, 0x11];
    let cod = [0x0C, 0x02, 0x5A]; // Smartphone CoD
    let n = build_bluetooth_oob_handoff(bt_mac, "Edge70-Dino", cod, &mut ndef).unwrap();
    let bt = parse_bluetooth_oob_handoff(&ndef[..n]).unwrap();
    assert_eq!(bt.bd_addr, bt_mac);
    assert_eq!(bt.name_str(), "Edge70-Dino");
    assert_eq!(bt.class_of_device, cod);

    // 4. Wi-Fi WSC OOB Tap-to-Join Handoff record
    let wifi_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let n = build_wifi_oob_handoff("DinoMesh-6E", "correct-horse-battery", wifi_mac, &mut ndef)
        .unwrap();
    let wifi = parse_wifi_oob_handoff(&ndef[..n]).unwrap();
    assert_eq!(wifi.ssid_str(), "DinoMesh-6E");
    assert_eq!(wifi.passphrase_str(), "correct-horse-battery");
    assert_eq!(wifi.auth_type, WSC_AUTH_WPA2_PSK);
    assert_eq!(wifi.enc_type, WSC_ENC_AES);
    assert_eq!(wifi.mac_addr, wifi_mac);
}
