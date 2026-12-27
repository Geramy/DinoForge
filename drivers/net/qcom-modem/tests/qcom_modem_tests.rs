use drv_qcom_modem::ipa::{
    CELLULAR_GW_MAC, GSI_CH_RX_DATA, GSI_CH_TX_DATA, GSI_TRE_DONE, GSI_TRE_EOT, GsiTre,
    IPA_BUF_SIZE, IPA_REG_ENABLED_PIPES, IPA_REG_IRQ_STTS_EE0, IPA_RING_LEN, QMAP_HDR_LEN,
    QMAP_V5_HDR_LEN, QmapHeader, gsi_ch_cntxt_2, gsi_ch_doorbell,
};
use drv_qcom_modem::qmi::{
    DMS_GET_IDS, DMS_GET_MANUFACTURER, DMS_GET_MODEL_ID, DMS_GET_REVISION, FixedStr, IpFamily,
    NasServingInfo, QMI_SVC_DMS, QMI_SVC_NAS, QMI_SVC_UIM, QMI_SVC_VOICE, QMI_SVC_WDS, QMI_SVC_WMS,
    QmiError, QmiMsgType, QmiService, RadioAccessTech, RatPreference, RegState, SignalMetrics,
    WdsDataSession, WdsStartNetReq, decode_dms_imei_resp, decode_dms_string_resp,
    decode_nas_serving_system_resp, decode_nas_set_rat_pref_req, decode_nas_signal_info,
    decode_qmux_message, decode_wds_current_settings_resp, decode_wds_start_net_req,
    decode_wds_start_net_resp, decode_wds_stop_net_req, encode_dms_get_ids_resp,
    encode_dms_string_resp, encode_nas_serving_system_resp, encode_nas_set_rat_pref_req,
    encode_nas_signal_info, encode_qmux_message, encode_wds_current_settings_resp,
    encode_wds_start_net_req, encode_wds_start_net_resp, encode_wds_stop_net_req,
};
use drv_qcom_modem::qrtr::{
    CTRL_CMD_NEW_LOOKUP, CTRL_CMD_NEW_SERVER, QRTR_HDR_V1_LEN, QRTR_NODE_APSS, QRTR_NODE_MODEM,
    QrtrCtrlPacket, QrtrPacketType, QrtrServiceTable, decode_ctrl_packet, decode_data_packet,
    encode_ctrl_packet, encode_data_packet,
};
use drv_qcom_modem::voice_sms::{
    CallDirection, CallState, CallType, SimCardState, SimSlot, SimSlotStatus, SmsEncoding,
    SmsTimestamp, VoiceCall, VoiceCallManager, decode_sms_deliver_pdu, decode_sms_submit_pdu,
    decode_uim_card_status_resp, decode_uim_switch_slot_req, decode_uim_verify_pin_req,
    decode_voice_all_call_status_ind, decode_voice_dial_req, decode_voice_dtmf_req,
    decode_wms_event_report_ind, decode_wms_raw_send_req, encode_sms_deliver_pdu,
    encode_sms_submit_pdu, encode_uim_card_status_resp, encode_uim_switch_slot_req,
    encode_uim_verify_pin_req, encode_voice_all_call_status_ind, encode_voice_answer_req,
    encode_voice_dial_req, encode_voice_dtmf_req, encode_voice_end_req,
    encode_wms_event_report_ind, encode_wms_raw_send_req,
};
use drv_qcom_modem::{
    MODEM_IRQ_DATA_RX, MODEM_IRQ_INCOMING_CALL, MODEM_IRQ_INCOMING_SMS, MODEM_IRQ_SIGNAL_CHANGED,
    ModemIrqEvent, QcomModem, classify_irq_bits,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{FrameAllocator, PhysAddr};
use kernel_net::eth_arp::{ArpPacket, ETH_TYPE_ARP, ETH_TYPE_IPV4, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_UDP, Ipv4Header, internet_checksum};
use kernel_net::nic::NetDevice;

#[test]
fn qrtr_v1_service_discovery_and_data_framing_roundtrip() {
    let mut table = QrtrServiceTable::new();
    let mut buf = [0u8; 128];

    let n = QrtrServiceTable::build_lookup_frame(
        QRTR_NODE_APSS,
        0x4001,
        QMI_SVC_NAS as u32,
        0,
        &mut buf,
    )
    .unwrap();
    let (hdr, ctrl) = decode_ctrl_packet(&buf[..n]).unwrap();
    assert_eq!(hdr.version, 1);
    assert_eq!(hdr.pkt_type, QrtrPacketType::NewLookup);
    assert_eq!(ctrl.cmd, CTRL_CMD_NEW_LOOKUP);
    assert_eq!(ctrl.service, QMI_SVC_NAS as u32);

    let services = [
        (QMI_SVC_WDS, 0x2001),
        (QMI_SVC_DMS, 0x2002),
        (QMI_SVC_NAS, 0x2003),
        (QMI_SVC_WMS, 0x2005),
        (QMI_SVC_VOICE, 0x2009),
        (QMI_SVC_UIM, 0x200B),
    ];
    for (svc, port) in services {
        let ann = QrtrCtrlPacket::new_server(svc as u32, 1, QRTR_NODE_MODEM, port);
        let m = encode_ctrl_packet(QRTR_NODE_MODEM, QRTR_NODE_APSS, &ann, &mut buf).unwrap();
        let parsed = table.handle_ctrl_frame(&buf[..m]).unwrap();
        assert_eq!(parsed.cmd, CTRL_CMD_NEW_SERVER);
    }
    assert_eq!(table.count(), 6);
    let voice_ep = table.lookup(QMI_SVC_VOICE as u32).unwrap();
    assert_eq!(voice_ep.node, QRTR_NODE_MODEM);
    assert_eq!(voice_ep.port, 0x2009);

    let payload = [0x00u8, 0x01, 0x00, 0x24, 0x00, 0x00, 0x00];
    let wire_len = encode_data_packet(
        QRTR_NODE_APSS,
        0x4001,
        voice_ep.node,
        voice_ep.port,
        true,
        &payload,
        &mut buf,
    )
    .unwrap();
    assert_eq!(wire_len, QRTR_HDR_V1_LEN + 8);
    let (dhdr, decoded_payload) = decode_data_packet(&buf[..wire_len]).unwrap();
    assert_eq!(dhdr.confirm_rx, 1);
    assert_eq!(dhdr.size, 7);
    assert_eq!(decoded_payload, &payload);

    let del = QrtrCtrlPacket::del_server(QMI_SVC_WMS as u32, 1, QRTR_NODE_MODEM, 0x2005);
    let dm = encode_ctrl_packet(QRTR_NODE_MODEM, QRTR_NODE_APSS, &del, &mut buf).unwrap();
    table.handle_ctrl_frame(&buf[..dm]).unwrap();
    assert_eq!(table.count(), 5);
    assert!(table.lookup(QMI_SVC_WMS as u32).is_none());
}

#[test]
fn qmi_qmux_and_tlv_roundtrips_across_all_six_services() {
    let mut buf = [0u8; 256];

    let mut qmux_buf = [0u8; 128];
    let qn = encode_qmux_message(
        QmiService::Dms,
        0x07,
        QmiMsgType::Request,
        42,
        DMS_GET_IDS,
        &[],
        &mut qmux_buf,
    )
    .unwrap();
    let (qmux, qhdr, qtlvs) = decode_qmux_message(&qmux_buf[..qn]).unwrap();
    assert_eq!(qmux.service_id, QMI_SVC_DMS);
    assert_eq!(qmux.client_id, 0x07);
    assert_eq!(qhdr.txn_id, 42);
    assert_eq!(qhdr.msg_id, DMS_GET_IDS);
    assert!(qtlvs.is_empty());

    let n = encode_dms_string_resp(1, DMS_GET_MANUFACTURER, 0x01, "QUALCOMM", &mut buf).unwrap();
    let mfg: FixedStr<32> = decode_dms_string_resp(&buf[..n], DMS_GET_MANUFACTURER, 0x01).unwrap();
    assert_eq!(mfg.as_str(), "QUALCOMM");

    let n = encode_dms_string_resp(2, DMS_GET_MODEL_ID, 0x01, "SM7635-marvel", &mut buf).unwrap();
    let model: FixedStr<32> = decode_dms_string_resp(&buf[..n], DMS_GET_MODEL_ID, 0x01).unwrap();
    assert_eq!(model.as_str(), "SM7635-marvel");

    let n = encode_dms_string_resp(3, DMS_GET_REVISION, 0x01, "M7635-REL-2026.1", &mut buf).unwrap();
    let rev: FixedStr<48> = decode_dms_string_resp(&buf[..n], DMS_GET_REVISION, 0x01).unwrap();
    assert_eq!(rev.as_str(), "M7635-REL-2026.1");

    let n = encode_dms_get_ids_resp(4, "354912880123456", &mut buf).unwrap();
    let imei = decode_dms_imei_resp(&buf[..n]).unwrap();
    assert_eq!(imei.as_str(), "354912880123456");

    let n = encode_uim_switch_slot_req(5, 1, SimSlot::ESim1, &mut buf).unwrap();
    let (logical, phys) = decode_uim_switch_slot_req(&buf[..n]).unwrap();
    assert_eq!(logical, 1);
    assert_eq!(phys, SimSlot::ESim1);

    let n = encode_uim_verify_pin_req(6, SimSlot::ESim1, 1, "1234", &mut buf).unwrap();
    let (slot, pin_id, pin) = decode_uim_verify_pin_req(&buf[..n]).unwrap();
    assert_eq!(slot, SimSlot::ESim1);
    assert_eq!(pin_id, 1);
    assert_eq!(pin.as_str(), "1234");

    let slots = [
        SimSlotStatus {
            slot: SimSlot::PhysicalSim0,
            is_esim: false,
            active: false,
            card_state: SimCardState::PinRequired,
            pin_retries_left: 3,
            iccid: FixedStr::from_str_trunc("89520201112223334445"),
        },
        SimSlotStatus {
            slot: SimSlot::ESim1,
            is_esim: true,
            active: true,
            card_state: SimCardState::Ready,
            pin_retries_left: 3,
            iccid: FixedStr::from_str_trunc("89520909998887776661"),
        },
    ];
    let n = encode_uim_card_status_resp(7, &slots, &mut buf).unwrap();
    let decoded_slots = decode_uim_card_status_resp(&buf[..n]).unwrap();
    assert_eq!(decoded_slots, slots);
    assert!(decoded_slots[1].is_esim);
    assert_eq!(decoded_slots[1].card_state, SimCardState::Ready);

    let n = encode_nas_set_rat_pref_req(8, RatPreference::LteAndNr5g, &mut buf).unwrap();
    assert_eq!(
        decode_nas_set_rat_pref_req(&buf[..n]).unwrap(),
        RatPreference::LteAndNr5g
    );

    let serving = NasServingInfo {
        reg_state: RegState::RegisteredHome,
        rat: RadioAccessTech::Nr5gSa,
        mcc: 334,
        mnc: 20,
        operator_name: FixedStr::from_str_trunc("Telcel"),
        signal: SignalMetrics {
            rat: RadioAccessTech::Nr5gSa,
            rssi_dbm: -68,
            rsrp_dbm: -83,
            rsrq_db: -9,
            snr_tenth_db: 215,
        },
    };
    assert_eq!(serving.signal.bars(), 4);
    assert_eq!(
        SignalMetrics {
            rsrp_dbm: -92,
            ..serving.signal
        }
        .bars(),
        3
    );
    assert_eq!(
        SignalMetrics {
            rsrp_dbm: -104,
            ..serving.signal
        }
        .bars(),
        2
    );
    assert_eq!(
        SignalMetrics {
            rsrp_dbm: -112,
            ..serving.signal
        }
        .bars(),
        1
    );
    assert_eq!(
        SignalMetrics {
            rsrp_dbm: -125,
            ..serving.signal
        }
        .bars(),
        0
    );

    let n = encode_nas_serving_system_resp(9, &serving, &mut buf).unwrap();
    let dec_ss = decode_nas_serving_system_resp(&buf[..n]).unwrap();
    assert_eq!(dec_ss.reg_state, RegState::RegisteredHome);
    assert_eq!(dec_ss.rat, RadioAccessTech::Nr5gSa);
    assert_eq!(dec_ss.mcc, 334);
    assert_eq!(dec_ss.mnc, 20);
    assert_eq!(dec_ss.operator_name.as_str(), "Telcel");

    let n = encode_nas_signal_info(QmiMsgType::Response, 10, &serving.signal, &mut buf).unwrap();
    let dec_sig = decode_nas_signal_info(&buf[..n]).unwrap();
    assert_eq!(dec_sig.rsrp_dbm, -83);
    assert_eq!(dec_sig.rsrq_db, -9);
    assert_eq!(dec_sig.bars(), 4);

    let start_req = WdsStartNetReq {
        apn: FixedStr::from_str_trunc("internet.itelcel.com"),
        ip_family: IpFamily::Ipv4v6,
        profile_index: 1,
        mux_id: 1,
    };
    let n = encode_wds_start_net_req(11, &start_req, &mut buf).unwrap();
    assert_eq!(decode_wds_start_net_req(&buf[..n]).unwrap(), start_req);

    let n = encode_wds_start_net_resp(11, 0x8765_4321, &mut buf).unwrap();
    assert_eq!(decode_wds_start_net_resp(&buf[..n]).unwrap(), 0x8765_4321);

    let mut sess = WdsDataSession::new(0x8765_4321, 1);
    sess.apn = start_req.apn;
    sess.ipv4_addr = Some([10, 88, 12, 42]);
    sess.ipv4_gateway = Some([10, 88, 12, 1]);
    sess.ipv4_subnet = Some([255, 255, 255, 0]);
    sess.dns_v4_primary = Some([1, 1, 1, 1]);
    sess.dns_v4_secondary = Some([8, 8, 8, 8]);
    sess.ipv6_addr = Some(([0x28, 0x06, 0x10, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42], 64));
    sess.ipv6_gateway = Some(([0x28, 0x06, 0x10, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01], 64));
    sess.dns_v6_primary = Some([0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]);
    sess.dns_v6_secondary = Some([0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0x01]);
    sess.mtu = 1420;

    let n = encode_wds_current_settings_resp(12, &sess, &mut buf).unwrap();
    let dec_sess = decode_wds_current_settings_resp(&buf[..n], 0x8765_4321, 1).unwrap();
    assert_eq!(dec_sess, sess);

    let n = encode_wds_stop_net_req(13, 0x8765_4321, &mut buf).unwrap();
    assert_eq!(decode_wds_stop_net_req(&buf[..n]).unwrap(), 0x8765_4321);

    let n = encode_wms_raw_send_req(14, "+525512345678", "Hello DinoForgeOS 5G!", 7, &mut buf)
        .unwrap();
    let sent_sms = decode_wms_raw_send_req(&buf[..n]).unwrap();
    assert_eq!(sent_sms.peer_number.as_str(), "+525512345678");
    assert_eq!(sent_sms.text.as_str(), "Hello DinoForgeOS 5G!");
    assert_eq!(sent_sms.encoding, SmsEncoding::Gsm7Bit);

    let n = encode_voice_dial_req(15, "+525598765432", CallType::VolteVonr, &mut buf).unwrap();
    let (dialed_num, ctype) = decode_voice_dial_req(&buf[..n]).unwrap();
    assert_eq!(dialed_num.as_str(), "+525598765432");
    assert_eq!(ctype, CallType::VolteVonr);

    let n = encode_voice_dtmf_req(16, 1, "1234*#", &mut buf).unwrap();
    let (cid, dtmf) = decode_voice_dtmf_req(&buf[..n]).unwrap();
    assert_eq!(cid, 1);
    assert_eq!(dtmf.as_str(), "1234*#");
}

#[test]
fn sms_pdu_codec_gsm7_and_ucs2_submit_and_deliver_roundtrips() {
    let mut pdu = [0u8; 256];

    let gsm7_samples = [
        "1234567",
        "12345678",
        "DinoForge@5G $100_OK!",
        "¿Hola? ¡5G NR SA activo en SM7635!",
    ];
    for (idx, msg) in gsm7_samples.iter().enumerate() {
        let (len, enc) = encode_sms_submit_pdu("+525511223344", msg, idx as u8, &mut pdu).unwrap();
        assert_eq!(enc, SmsEncoding::Gsm7Bit);
        let decoded = decode_sms_submit_pdu(&pdu[..len]).unwrap();
        assert_eq!(decoded.peer_number.as_str(), "+525511223344");
        assert_eq!(decoded.text.as_str(), *msg);
        assert_eq!(decoded.encoding, SmsEncoding::Gsm7Bit);
        assert_eq!(decoded.msg_ref, idx as u8);
    }

    let ts = SmsTimestamp {
        year: 26,
        month: 12,
        day: 27,
        hour: 14,
        minute: 35,
        second: 52,
        tz_quarter_hours: -24,
    };
    let ucs2_msg = "Señal 5G excelente en México! 🦖";
    let (len, enc) = encode_sms_deliver_pdu("+525544332211", ucs2_msg, ts, &mut pdu).unwrap();
    assert_eq!(enc, SmsEncoding::Ucs2);
    let decoded = decode_sms_deliver_pdu(&pdu[..len]).unwrap();
    assert_eq!(decoded.peer_number.as_str(), "+525544332211");
    assert_eq!(decoded.text.as_str(), ucs2_msg);
    assert_eq!(decoded.encoding, SmsEncoding::Ucs2);
    assert_eq!(decoded.timestamp, Some(ts));

    let mut qmi_buf = [0u8; 256];
    let qn = encode_wms_event_report_ind(99, 0xCAFE_0001, "5512349999", ucs2_msg, ts, &mut qmi_buf)
        .unwrap();
    let (mt_txn, mt_sms) = decode_wms_event_report_ind(&qmi_buf[..qn]).unwrap();
    assert_eq!(mt_txn, 0xCAFE_0001);
    assert_eq!(mt_sms.peer_number.as_str(), "5512349999");
    assert_eq!(mt_sms.text.as_str(), ucs2_msg);
}

#[test]
fn voice_call_full_lifecycle_dial_ring_answer_dtmf_hold_hangup() {
    let mut mgr = VoiceCallManager::new();
    let mut wire = [0u8; 128];

    let call_id = mgr.dial("+525587654321", CallType::VolteVonr).unwrap();
    assert_eq!(mgr.call_state(call_id), CallState::Dialing);
    let _ = encode_voice_dial_req(1, "+525587654321", CallType::VolteVonr, &mut wire).unwrap();

    mgr.mark_alerting(call_id).unwrap();
    assert_eq!(mgr.call_state(call_id), CallState::Alerting);

    mgr.answer(call_id).unwrap();
    assert_eq!(mgr.call_state(call_id), CallState::Active);

    mgr.send_dtmf(call_id, "42*#").unwrap();
    assert_eq!(mgr.get_call(call_id).unwrap().dtmf_sent.as_str(), "42*#");

    mgr.hold(call_id).unwrap();
    assert_eq!(mgr.call_state(call_id), CallState::Holding);
    assert_eq!(mgr.send_dtmf(call_id, "9"), Err(QmiError::InvalidCallState));
    mgr.resume(call_id).unwrap();
    assert_eq!(mgr.call_state(call_id), CallState::Active);

    let _ = encode_voice_end_req(2, call_id, &mut wire).unwrap();
    mgr.end_call(call_id).unwrap();
    assert_eq!(mgr.call_state(call_id), CallState::Idle);
    assert_eq!(mgr.active_count(), 0);

    let mut modem = QcomModem::new_detached([0x02, 0x76, 0x35, 0x00, 0x00, 0x01]);
    modem.register_default_m7635_endpoints();

    let incoming_call = VoiceCall {
        call_id: 3,
        state: CallState::Incoming,
        direction: CallDirection::MobileTerminated,
        call_type: CallType::VolteVonr,
        remote_number: FixedStr::from_str_trunc("+525500112233"),
        dtmf_sent: FixedStr::new(),
    };
    let qn = encode_voice_all_call_status_ind(20, &incoming_call, &mut wire).unwrap();
    let decoded_ind = decode_voice_all_call_status_ind(&wire[..qn]).unwrap();
    assert_eq!(decoded_ind, incoming_call);

    let mut qrtr_pkt = [0u8; 256];
    let voice_ep = modem.services.lookup(QMI_SVC_VOICE as u32).unwrap();
    let kn = encode_data_packet(
        voice_ep.node,
        voice_ep.port,
        QRTR_NODE_APSS,
        0x4009,
        false,
        &wire[..qn],
        &mut qrtr_pkt,
    )
    .unwrap();

    let evt = modem
        .handle_incoming_qrtr_frame(&qrtr_pkt[..kn])
        .expect("incoming call must fire ModemIrqEvent::IncomingCall");
    assert_eq!(evt, ModemIrqEvent::IncomingCall { call_id: 3 });
    assert_eq!(modem.voice.call_state(3), CallState::Incoming);

    let _ = encode_voice_answer_req(21, 3, &mut wire).unwrap();
    modem.voice.answer(3).unwrap();
    assert_eq!(modem.voice.call_state(3), CallState::Active);
    modem.voice.send_dtmf(3, "1#").unwrap();
    modem.voice.end_call(3).unwrap();
    assert_eq!(modem.voice.call_state(3), CallState::Idle);
}

#[repr(align(4096))]
struct AlignedPage([u8; 4096]);

struct TestFrameAlloc {
    pages: [AlignedPage; 40],
    next: usize,
}

impl TestFrameAlloc {
    const fn new() -> Self {
        Self {
            pages: [const { AlignedPage([0; 4096]) }; 40],
            next: 0,
        }
    }
}

impl FrameAllocator for TestFrameAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if self.next >= self.pages.len() {
            return None;
        }
        let addr = self.pages[self.next].0.as_mut_ptr() as u64;
        self.next += 1;
        Some(PhysAddr::new(addr))
    }

    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if self.next + count > self.pages.len() {
            return None;
        }
        let addr = self.pages[self.next].0.as_mut_ptr() as u64;
        self.next += count;
        Some(PhysAddr::new(addr))
    }

    fn dealloc_frame(&mut self, _frame: PhysAddr) {}
}

#[repr(align(4096))]
struct FakeIpaMmio([u8; 0x6000]);

#[test]
fn ipa_qmap_v5_tx_rx_dma_netdevice_roundtrip_and_irq_classifier() {
    let mut mmio = FakeIpaMmio([0u8; 0x6000]);
    let mmio_virt = mmio.0.as_mut_ptr() as u64;
    let mut alloc = TestFrameAlloc::new();
    let mac = [0x02, 0x76, 0x35, 0xAA, 0xBB, 0x01];

    let mut modem = QcomModem::bind_mmio(mmio_virt, 0, &mut alloc, mac).unwrap();
    modem.register_default_m7635_endpoints();
    let regs = MmioRegion::new(mmio_virt);

    assert_eq!(regs.read32(IPA_REG_ENABLED_PIPES), 0x0000_0003);
    let (tx_ring_phys, rx_ring_phys) = modem.ipa.ring_phys_addrs();
    assert_eq!(regs.read32(gsi_ch_cntxt_2(GSI_CH_TX_DATA)), tx_ring_phys as u32);
    assert_eq!(regs.read32(gsi_ch_cntxt_2(GSI_CH_RX_DATA)), rx_ring_phys as u32);
    assert_eq!(
        regs.read32(gsi_ch_doorbell(GSI_CH_RX_DATA)),
        (IPA_RING_LEN - 1) as u32
    );

    let mut eth_tx = [0u8; 14 + 20 + 8 + 12];
    EthHeader::write(CELLULAR_GW_MAC, mac, ETH_TYPE_IPV4, &mut eth_tx[..14]).unwrap();
    let ip = &mut eth_tx[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(40u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = IP_PROTO_UDP;
    ip[12..16].copy_from_slice(&[10, 88, 12, 42]);
    ip[16..20].copy_from_slice(&[1, 1, 1, 1]);
    ip[20..22].copy_from_slice(&53000u16.to_be_bytes());
    ip[22..24].copy_from_slice(&53u16.to_be_bytes());
    ip[24..26].copy_from_slice(&20u16.to_be_bytes());
    ip[28..40].copy_from_slice(b"DINOFORGE5G!");

    modem.tx_frame(&eth_tx).unwrap();
    assert_eq!(modem.ipa.tx_tail(), 1);
    assert_eq!(regs.read32(gsi_ch_doorbell(GSI_CH_TX_DATA)), 1);
    assert_eq!(modem.ipa.csum_offload_stats().0, 1);

    let tx_tre = unsafe { *(tx_ring_phys as *const GsiTre) };
    let wire_len = (tx_tre.len_flags & 0xFFFF) as usize;
    assert_eq!(wire_len, QMAP_V5_HDR_LEN + 40);
    let mut qmap_wire = [0u8; IPA_BUF_SIZE];
    unsafe {
        core::ptr::copy_nonoverlapping(tx_tre.buf_phys as *const u8, qmap_wire.as_mut_ptr(), wire_len);
    }
    let (qhdr, hlen) = QmapHeader::decode(&qmap_wire[..wire_len]).unwrap();
    assert_eq!(hlen, QMAP_V5_HDR_LEN);
    assert_eq!(qhdr.mux_id, 1);
    assert!(qhdr.next_hdr);
    assert!(qhdr.v5_csum.unwrap().csum_valid_or_enable);
    let offloaded_ip = &qmap_wire[hlen..hlen + 40];
    assert_eq!(internet_checksum(&offloaded_ip[..20]), 0);
    assert!(Ipv4Header::parse(offloaded_ip).is_some());

    let rx_tre_ptr = rx_ring_phys as *mut GsiTre;
    unsafe {
        let rx_buf = (*rx_tre_ptr).buf_phys as *mut u8;
        core::ptr::copy_nonoverlapping(qmap_wire.as_ptr(), rx_buf, wire_len);
        (*rx_tre_ptr).len_flags = GSI_TRE_DONE | GSI_TRE_EOT | (wire_len as u32);
    }

    let mut rx_eth = [0u8; 256];
    let got = modem.rx_poll(&mut rx_eth).unwrap().expect("RX frame must arrive");
    assert_eq!(got, 14 + 40);
    let eth_parsed = EthHeader::parse(&rx_eth[..got]).unwrap();
    assert_eq!(eth_parsed.dst, mac);
    assert_eq!(eth_parsed.src, CELLULAR_GW_MAC);
    assert_eq!(eth_parsed.ethertype, ETH_TYPE_IPV4);
    assert_eq!(&rx_eth[14 + 28..14 + 40], b"DINOFORGE5G!");
    assert_eq!(modem.ipa.csum_offload_stats().1, 1);

    let qv1 = QmapHeader::new_v1_data(2, 60, 0);
    let mut qv1_raw = [0u8; 8];
    assert_eq!(qv1.encode(&mut qv1_raw), Some(QMAP_HDR_LEN));
    let (qv1_dec, qv1_len) = QmapHeader::decode(&qv1_raw).unwrap();
    assert_eq!(qv1_len, QMAP_HDR_LEN);
    assert_eq!(qv1_dec, qv1);

    let mut arp_req_frame = [0u8; 42];
    EthHeader::write([0xFF; 6], mac, ETH_TYPE_ARP, &mut arp_req_frame[..14]).unwrap();
    ArpPacket {
        op: 1,
        sender_mac: mac,
        sender_ip: [10, 88, 12, 42],
        target_mac: [0; 6],
        target_ip: [10, 88, 12, 1],
    }
    .encode(&mut arp_req_frame[14..42])
    .unwrap();
    modem.tx_frame(&arp_req_frame).unwrap();
    let arp_len = modem.rx_poll(&mut rx_eth).unwrap().unwrap();
    assert_eq!(arp_len, 42);
    let arp_rep = ArpPacket::decode(&rx_eth[14..42]).unwrap();
    assert_eq!(arp_rep.op, 2);
    assert_eq!(arp_rep.sender_mac, CELLULAR_GW_MAC);

    regs.write32(IPA_REG_IRQ_STTS_EE0, MODEM_IRQ_DATA_RX);
    assert_eq!(
        modem.poll_irq_event(),
        Some(ModemIrqEvent::DataRxReady {
            mux_id: 1,
            pending_packets: 1
        })
    );
    assert_eq!(
        classify_irq_bits(MODEM_IRQ_INCOMING_CALL, 1, 0, 5, 0, -85, 4),
        Some(ModemIrqEvent::IncomingCall { call_id: 5 })
    );
    assert_eq!(
        classify_irq_bits(MODEM_IRQ_INCOMING_SMS, 1, 0, 0, 77, -85, 4),
        Some(ModemIrqEvent::IncomingSms { txn_id: 77 })
    );
    assert_eq!(
        classify_irq_bits(MODEM_IRQ_SIGNAL_CHANGED, 1, 0, 0, 0, -91, 3),
        Some(ModemIrqEvent::SignalChanged {
            rsrp_dbm: -91,
            bars: 3
        })
    );

    let mut qmi_buf = [0u8; 256];
    let mut qrtr_buf = [0u8; 320];
    let ts = SmsTimestamp {
        year: 26,
        month: 12,
        day: 27,
        hour: 10,
        minute: 15,
        second: 0,
        tz_quarter_hours: -24,
    };
    let sn = encode_wms_event_report_ind(30, 0x1122, "+525599887766", "5G Ready!", ts, &mut qmi_buf)
        .unwrap();
    let wms_ep = modem.services.lookup(QMI_SVC_WMS as u32).unwrap();
    let kn = encode_data_packet(
        wms_ep.node,
        wms_ep.port,
        QRTR_NODE_APSS,
        0x4005,
        false,
        &qmi_buf[..sn],
        &mut qrtr_buf,
    )
    .unwrap();
    assert_eq!(
        modem.handle_incoming_qrtr_frame(&qrtr_buf[..kn]),
        Some(ModemIrqEvent::IncomingSms { txn_id: 0x1122 })
    );
    assert_eq!(modem.last_received_sms.unwrap().text.as_str(), "5G Ready!");

    let sig = SignalMetrics {
        rat: RadioAccessTech::Nr5gSa,
        rssi_dbm: -75,
        rsrp_dbm: -88,
        rsrq_db: -10,
        snr_tenth_db: 180,
    };
    let nn = encode_nas_signal_info(QmiMsgType::Indication, 31, &sig, &mut qmi_buf).unwrap();
    let nas_ep = modem.services.lookup(QMI_SVC_NAS as u32).unwrap();
    let kn = encode_data_packet(
        nas_ep.node,
        nas_ep.port,
        QRTR_NODE_APSS,
        0x4003,
        false,
        &qmi_buf[..nn],
        &mut qrtr_buf,
    )
    .unwrap();
    assert_eq!(
        modem.handle_incoming_qrtr_frame(&qrtr_buf[..kn]),
        Some(ModemIrqEvent::SignalChanged {
            rsrp_dbm: -88,
            bars: 3
        })
    );
    assert_eq!(modem.network.signal.rsrp_dbm, -88);
}
