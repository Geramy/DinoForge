use core::sync::atomic::{AtomicU64, Ordering};
use drv_qcom_camss::cci::{
    CCI_I2C_M0_Q0_EXEC_WORD_CNT, CCI_I2C_M0_READ_DATA, CCI_I2C_M0_SCL_CTL, CCI_I2C_M1_READ_DATA,
    CCI_I2C_M1_SCL_CTL, CCI_IRQ_CLEAR_0, CCI_IRQ_M0_NACK_ERR, CCI_IRQ_M0_Q0_REPORT,
    CCI_IRQ_M0_Q1_REPORT, CCI_IRQ_M0_RD_DONE, CCI_IRQ_M1_Q0_REPORT, CCI_IRQ_M1_RD_DONE,
    CCI_IRQ_RST_DONE_ACK, CCI_IRQ_STATUS_0, CCI_QUEUE_START, CCI_RESET_CMD, CCI_RESET_CMD_RMSK,
    CciClockFreq, CciController, CciMaster,
};
use drv_qcom_camss::csiphy::{
    CPAS_AHB_ARB_CTRL, CPAS_AHB_ARB_ENABLE, CPAS_AXI_VOTE_BW_LO, CPAS_CAMNOC_QOSGEN_MAINCTL_LOW,
    CPAS_QOS_REALTIME_DUAL_FUSION, CSID_RDI_IRQ_EOF, CSID_RDI0_CFG0, CSID_RDI0_CTRL,
    CSID_RDI0_IRQ_CLEAR, CSID_RDI0_IRQ_STATUS, CSID_RDI0_TS_CURR0_SOF, CSID_RDI0_TS_PREV0_EOF,
    CSID_TOP_IRQ_RST_DONE, CSID_TOP_IRQ_STATUS, CSIPHY_CMN_CTRL5_LANE_MASK, CSIPHY_CMN_CTRL6_MODE,
    CSIPHY_LN_CFG3_SETTLE, CSIPHY_LN_CFG5_SKEW_CAL, CSIPHY_MODE_CPHY_3PH_ENABLE,
    CSIPHY_MODE_DPHY_ENABLE, CSIPHY_SKEW_CAL_ENABLE, CompletedFrame, CsiPhy, CsiPhyConfig,
    CsiPhyIndex, MipiPhyMode, RawPixelFormat, TFE_BUS_WR_IRQ_STATUS, TFE_BUS_WR_IRQ_WM0_EOF,
    TFE_BUS_WR_WM0_CFG, TFE_BUS_WR_WM0_IMAGE_CFG_2, TFE_BUS_WR_WM0_PING_ADDR,
    TFE_BUS_WR_WM0_PONG_ADDR, TFE_WM0_CFG_ENABLE_PING_PONG, TfeCsid, TfeCsidConfig, TfeCsidIndex,
};
use drv_qcom_camss::isp::{
    AwbGains, BayerPattern, IspConfig, PipCorner, SRGB_GAMMA_LUT_10BIT,
    demosaic_raw10_to_rgba_scaled, estimate_grey_world_awb_raw10, pack_raw10_row, pack_raw12_row,
    unpack_raw10_pixel, unpack_raw12_pixel,
};
use drv_qcom_camss::sensors::{
    CameraId, DualBackMode, FRONT_SELFIE_32MP_DESC, FlashLedId, FlashMode, MARVEL_SENSORS, OisMode,
    REAR_ULTRAWIDE_13MP_DESC, SONY_LYT710_DESC, SensorModeId,
};
use drv_qcom_camss::{CameraEngine, CameraEngineState, CamssMmioMap, QcomCamssHw};
use kernel_hal::HalError;

/// Heap-backed simulated MMIO register banks for all 10 SM7635 Spectra CamSS blocks.
struct MockCamssHwBanks {
    cpas: Box<[u32; 1024]>,
    cci0: Box<[u32; 1024]>,
    cci1: Box<[u32; 1024]>,
    tfe_csid: [Box<[u32; 1024]>; 3],
    csiphy: [Box<[u32; 1024]>; 4],
}

impl MockCamssHwBanks {
    fn new_ready() -> Self {
        let mut banks = Self {
            cpas: Box::new([0u32; 1024]),
            cci0: Box::new([0u32; 1024]),
            cci1: Box::new([0u32; 1024]),
            tfe_csid: [
                Box::new([0u32; 1024]),
                Box::new([0u32; 1024]),
                Box::new([0u32; 1024]),
            ],
            csiphy: [
                Box::new([0u32; 1024]),
                Box::new([0u32; 1024]),
                Box::new([0u32; 1024]),
                Box::new([0u32; 1024]),
            ],
        };
        let cci_ready = CCI_IRQ_RST_DONE_ACK
            | CCI_IRQ_M0_Q0_REPORT
            | CCI_IRQ_M0_Q1_REPORT
            | CCI_IRQ_M1_Q0_REPORT
            | CCI_IRQ_M0_RD_DONE
            | CCI_IRQ_M1_RD_DONE;
        banks.cci0[(CCI_IRQ_STATUS_0 / 4) as usize] = cci_ready;
        banks.cci1[(CCI_IRQ_STATUS_0 / 4) as usize] = cci_ready;

        // Pre-load Sony LYT-710 (0x0710), Ultrawide (0x1385), Front 32MP (0x3250) chip IDs (BE in FIFO)
        banks.cci0[(CCI_I2C_M0_READ_DATA / 4) as usize] = 0x0000_1007;
        banks.cci0[(CCI_I2C_M1_READ_DATA / 4) as usize] = 0x0000_8513;
        banks.cci1[(CCI_I2C_M0_READ_DATA / 4) as usize] = 0x0000_5032;

        for csid in banks.tfe_csid.iter_mut() {
            csid[(CSID_TOP_IRQ_STATUS / 4) as usize] = CSID_TOP_IRQ_RST_DONE;
        }
        banks
    }

    fn mmio_map(&mut self) -> CamssMmioMap {
        CamssMmioMap {
            cpas: self.cpas.as_mut_ptr() as u64,
            cci0: self.cci0.as_mut_ptr() as u64,
            cci1: self.cci1.as_mut_ptr() as u64,
            tfe_csid: [
                self.tfe_csid[0].as_mut_ptr() as u64,
                self.tfe_csid[1].as_mut_ptr() as u64,
                self.tfe_csid[2].as_mut_ptr() as u64,
            ],
            csiphy: [
                self.csiphy[0].as_mut_ptr() as u64,
                self.csiphy[1].as_mut_ptr() as u64,
                self.csiphy[2].as_mut_ptr() as u64,
                self.csiphy[3].as_mut_ptr() as u64,
            ],
        }
    }
}

#[test]
fn verify_marvel_sm7635_probed_mmio_bases_and_sensors() {
    let map = CamssMmioMap::marvel_phys();
    assert_eq!(map.cpas, 0x0AC1_3000);
    assert_eq!(map.cci0, 0x0AC1_5000);
    assert_eq!(map.cci1, 0x0AC1_6000);
    assert_eq!(map.tfe_csid, [0x0AC6_2000, 0x0AC7_1000, 0x0AC8_0000]);
    assert_eq!(
        map.csiphy,
        [0x0ACE_4000, 0x0ACE_6000, 0x0ACE_8000, 0x0ACE_A000]
    );

    let hhdm = CamssMmioMap::marvel_with_offset(0xFFFF_8000_0000_0000);
    assert_eq!(hhdm.cpas, 0xFFFF_8000_0AC1_3000);
    assert_eq!(hhdm.csiphy[3], 0xFFFF_8000_0ACE_A000);

    assert_eq!(MARVEL_SENSORS.len(), 3);
    assert_eq!(SONY_LYT710_DESC.flash_led.dt_name(), "camera-flash0");
    assert_eq!(REAR_ULTRAWIDE_13MP_DESC.flash_led.dt_name(), "camera-flash2");
    assert_eq!(FRONT_SELFIE_32MP_DESC.flash_led.dt_name(), "camera-flash3");
}

#[test]
fn cci_i2c_reset_clocks_reg16_transactions_and_nack_detection() {
    let mut regs = Box::new([0u32; 1024]);
    regs[(CCI_IRQ_STATUS_0 / 4) as usize] =
        CCI_IRQ_RST_DONE_ACK | CCI_IRQ_M0_Q0_REPORT | CCI_IRQ_M0_RD_DONE | CCI_IRQ_M1_Q0_REPORT;
    regs[(CCI_I2C_M0_READ_DATA / 4) as usize] = 0x0000_1007;

    let mut cci = CciController::new(regs.as_mut_ptr() as u64, 0);
    cci.init(CciClockFreq::Fast400kHz).unwrap();
    assert!(cci.is_initialized());
    assert_eq!(regs[(CCI_RESET_CMD / 4) as usize], CCI_RESET_CMD_RMSK);
    assert_eq!(cci.master_freq(CciMaster::Master0), CciClockFreq::Fast400kHz);
    let p400 = CciClockFreq::Fast400kHz.params();
    assert_eq!(
        regs[(CCI_I2C_M0_SCL_CTL / 4) as usize],
        ((p400.hw_tlow as u32) << 16) | (p400.hw_thigh as u32)
    );

    cci.configure_clock(CciMaster::Master1, CciClockFreq::FastPlus1MHz);
    let p1m = CciClockFreq::FastPlus1MHz.params();
    assert_eq!(
        regs[(CCI_I2C_M1_SCL_CTL / 4) as usize],
        ((p1m.hw_tlow as u32) << 16) | (p1m.hw_thigh as u32)
    );

    cci.write_reg16_u8(CciMaster::Master0, 0x1A, 0x0100, 0x01)
        .unwrap();
    assert_eq!(regs[(CCI_QUEUE_START / 4) as usize], 1);
    assert!(regs[(CCI_I2C_M0_Q0_EXEC_WORD_CNT / 4) as usize] >= 2);
    assert_eq!(regs[(CCI_IRQ_CLEAR_0 / 4) as usize], CCI_IRQ_M0_Q0_REPORT);

    let chip_id = cci.read_reg16_u16(CciMaster::Master0, 0x1A, 0x0016).unwrap();
    assert_eq!(chip_id, 0x0710);

    regs[(CCI_IRQ_STATUS_0 / 4) as usize] = CCI_IRQ_M0_NACK_ERR;
    assert_eq!(
        cci.write_reg16_u8(CciMaster::Master0, 0x1A, 0x0100, 0x01),
        Err(HalError::Unsupported)
    );
}

static EOF_HOOK_CALLS: AtomicU64 = AtomicU64::new(0);
static EOF_HOOK_LAST_ADDR: AtomicU64 = AtomicU64::new(0);

fn test_eof_hook(_csid: TfeCsidIndex, frame: &CompletedFrame) {
    EOF_HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
    EOF_HOOK_LAST_ADDR.store(frame.phys_addr, Ordering::Relaxed);
}

#[test]
fn csiphy_dphy_cphy_calibration_and_tfe_csid_ping_pong_eof() {
    let mut phy_regs = Box::new([0u32; 1024]);
    let mut phy = CsiPhy::new(phy_regs.as_mut_ptr() as u64, CsiPhyIndex::Phy0);

    let settle_dphy = phy
        .calibrate_and_enable(&CsiPhyConfig::dphy_4lane(2500))
        .unwrap();
    assert!((20..=30).contains(&settle_dphy));
    assert_eq!(phy_regs[(CSIPHY_CMN_CTRL5_LANE_MASK / 4) as usize], 0x1F);
    assert_eq!(
        phy_regs[(CSIPHY_CMN_CTRL6_MODE / 4) as usize],
        CSIPHY_MODE_DPHY_ENABLE
    );
    assert_eq!(
        phy_regs[(CSIPHY_LN_CFG3_SETTLE / 4) as usize],
        settle_dphy as u32
    );
    assert_eq!(
        phy_regs[(CSIPHY_LN_CFG5_SKEW_CAL / 4) as usize],
        CSIPHY_SKEW_CAL_ENABLE
    );

    let settle_cphy = phy
        .calibrate_and_enable(&CsiPhyConfig::cphy_3phase(2000))
        .unwrap();
    assert!((18..=28).contains(&settle_cphy));
    assert_eq!(phy_regs[(CSIPHY_CMN_CTRL5_LANE_MASK / 4) as usize], 0x07);
    assert_eq!(
        phy_regs[(CSIPHY_CMN_CTRL6_MODE / 4) as usize],
        CSIPHY_MODE_CPHY_3PH_ENABLE
    );

    let mut csid_regs = Box::new([0u32; 1024]);
    csid_regs[(CSID_TOP_IRQ_STATUS / 4) as usize] = CSID_TOP_IRQ_RST_DONE;
    let mut csid = TfeCsid::new(csid_regs.as_mut_ptr() as u64, TfeCsidIndex::Csid0);
    csid.reset().unwrap();
    csid.set_eof_hook(Some(test_eof_hook));

    let ring = [0x8000_0000u64, 0x8100_0000, 0x8200_0000, 0x8300_0000];
    let cfg = TfeCsidConfig {
        phy_idx: CsiPhyIndex::Phy0,
        phy_mode: MipiPhyMode::DPhy4Lane,
        num_lanes: 4,
        virtual_channel: 0,
        width: 4096,
        height: 3072,
        format: RawPixelFormat::Raw10MipiPacked,
    };
    csid.configure(&cfg, &ring).unwrap();
    assert_eq!((csid_regs[(CSID_RDI0_CFG0 / 4) as usize] >> 16) & 0x3F, 0x2B);
    assert_eq!(
        csid_regs[(TFE_BUS_WR_WM0_IMAGE_CFG_2 / 4) as usize],
        RawPixelFormat::Raw10MipiPacked.dma_stride_bytes(4096)
    );
    assert_eq!(
        csid_regs[(TFE_BUS_WR_WM0_PING_ADDR / 4) as usize],
        0x8000_0000
    );
    assert_eq!(
        csid_regs[(TFE_BUS_WR_WM0_PONG_ADDR / 4) as usize],
        0x8100_0000
    );

    csid.start_stream().unwrap();
    assert_eq!(
        csid_regs[(TFE_BUS_WR_WM0_CFG / 4) as usize],
        TFE_WM0_CFG_ENABLE_PING_PONG
    );
    assert_eq!(csid_regs[(CSID_RDI0_CTRL / 4) as usize], 0x3);

    EOF_HOOK_CALLS.store(0, Ordering::Relaxed);
    csid_regs[(CSID_RDI0_IRQ_STATUS / 4) as usize] = CSID_RDI_IRQ_EOF;
    csid_regs[(TFE_BUS_WR_IRQ_STATUS / 4) as usize] = TFE_BUS_WR_IRQ_WM0_EOF;
    csid_regs[(CSID_RDI0_TS_CURR0_SOF / 4) as usize] = 192_000;
    csid_regs[(CSID_RDI0_TS_PREV0_EOF / 4) as usize] = 384_000;

    let f1 = csid.handle_eof_irq(0).unwrap();
    let f2 = csid.handle_eof_irq(0).unwrap();
    let f3 = csid.handle_eof_irq(0).unwrap();
    assert_eq!(f1.phys_addr, 0x8000_0000);
    assert_eq!(f2.phys_addr, 0x8100_0000);
    assert_eq!(f3.phys_addr, 0x8200_0000);
    assert_eq!(f1.sof_timestamp_ns, 10_000_000);
    assert_eq!(f1.eof_timestamp_ns, 20_000_000);
    assert_eq!(csid_regs[(CSID_RDI0_IRQ_CLEAR / 4) as usize], CSID_RDI_IRQ_EOF);
    assert_eq!(EOF_HOOK_CALLS.load(Ordering::Relaxed), 3);
    assert_eq!(EOF_HOOK_LAST_ADDR.load(Ordering::Relaxed), 0x8200_0000);
}

#[test]
fn triple_camera_single_capture_flash_ois_and_vcm_af() {
    let mut banks = MockCamssHwBanks::new_ready();
    let map = banks.mmio_map();
    let mut engine = CameraEngine::new(QcomCamssHw::new(map));
    engine.init().unwrap();
    assert_eq!(engine.state(), CameraEngineState::Idle);
    assert_eq!(
        banks.cpas[(CPAS_AHB_ARB_CTRL / 4) as usize],
        CPAS_AHB_ARB_ENABLE
    );

    assert_eq!(engine.probe_camera(CameraId::RearMain).unwrap(), 0x0710);
    assert_eq!(engine.probe_camera(CameraId::RearUltrawide).unwrap(), 0x1385);
    assert_eq!(engine.probe_camera(CameraId::FrontSelfie).unwrap(), 0x3250);

    let ring = [0x9000_0000u64, 0x9200_0000, 0x9400_0000];

    let m50 = engine
        .start_single_camera(CameraId::RearMain, SensorModeId::Full, &ring)
        .unwrap();
    assert_eq!((m50.width, m50.height), (8192, 6144));
    assert_eq!(m50.format, RawPixelFormat::Raw12MipiPacked);
    assert_eq!(
        engine.state(),
        CameraEngineState::SingleStreaming(CameraId::RearMain)
    );
    let exp = engine
        .set_exposure_gain(CameraId::RearMain, 10_000, 400)
        .unwrap();
    assert!(exp.coarse_integ_lines > 0 && exp.analog_gain_reg > 0);
    engine.set_focus(CameraId::RearMain, 512).unwrap();
    engine
        .set_ois(CameraId::RearMain, OisMode::Still, 0, 0)
        .unwrap();
    let fl0 = engine
        .set_flash(FlashLedId::Flash0RearMain, FlashMode::FlashStrobe, 1200)
        .unwrap();
    assert_eq!(fl0.current_ma, 1200);
    engine.stop_active().unwrap();

    let uw = engine
        .start_single_camera(CameraId::RearUltrawide, SensorModeId::Macro, &ring)
        .unwrap();
    assert_eq!((uw.width, uw.height), (4160, 3120));
    engine.set_focus(CameraId::RearUltrawide, 900).unwrap();
    assert_eq!(
        engine.set_ois(CameraId::RearUltrawide, OisMode::Still, 0, 0),
        Err(HalError::Unsupported)
    );
    engine.hw.flash.set_dual_tone_warm_ratio(65).unwrap();
    let fl2 = engine
        .set_flash(FlashLedId::Flash2RearDualToneMacro, FlashMode::Torch, 400)
        .unwrap();
    assert_eq!(fl2.current_ma, 400);
    assert_eq!(fl2.warm_ratio_pct, 65);
    engine.stop_active().unwrap();

    let fr = engine
        .start_single_camera(CameraId::FrontSelfie, SensorModeId::Full, &ring)
        .unwrap();
    assert_eq!((fr.width, fr.height), (6560, 4920));
    assert_eq!(
        engine.set_focus(CameraId::FrontSelfie, 256),
        Err(HalError::Unsupported)
    );
    let fl3 = engine
        .set_flash(FlashLedId::Flash3FrontScreen, FlashMode::Torch, 250)
        .unwrap();
    assert_eq!(fl3.current_ma, 250);
    engine.stop_active().unwrap();
    assert_eq!(engine.state(), CameraEngineState::Idle);
}

#[test]
fn synchronized_dual_back_camera_fusion_zoom_pip_and_stereo_depth() {
    let mut banks = MockCamssHwBanks::new_ready();
    let map = banks.mmio_map();
    let mut engine = CameraEngine::new(QcomCamssHw::new(map));
    engine.init().unwrap();

    let main_ring = [0xA000_0000u64, 0xA100_0000, 0xA200_0000];
    let uw_ring = [0xB000_0000u64, 0xB100_0000, 0xB200_0000];

    let (m_main, m_uw) = engine
        .start_dual_back(
            SensorModeId::Preview1080p,
            SensorModeId::Preview1080p,
            DualBackMode::SeamlessZoomHandoff { zoom_x100: 100 },
            &main_ring,
            &uw_ring,
        )
        .unwrap();
    assert_eq!((m_main.width, m_main.height), (1920, 1080));
    assert_eq!((m_uw.width, m_uw.height), (1920, 1080));
    assert_eq!(engine.state(), CameraEngineState::DualBackStreaming);
    assert!(engine.hw.csiphy[0].is_enabled());
    assert!(engine.hw.csiphy[1].is_enabled());
    assert!(engine.hw.tfe_csid[0].is_streaming());
    assert!(engine.hw.tfe_csid[1].is_streaming());
    assert_eq!(
        banks.cpas[(CPAS_CAMNOC_QOSGEN_MAINCTL_LOW / 4) as usize],
        CPAS_QOS_REALTIME_DUAL_FUSION
    );
    assert!(banks.cpas[(CPAS_AXI_VOTE_BW_LO / 4) as usize] > 0);

    let (e_main, e_uw) = engine.hw.sync_dual_back_exposure(8_000, 200).unwrap();
    assert!(e_uw.analog_gain_reg > e_main.analog_gain_reg);

    assert_eq!(engine.set_dual_zoom_ratio(50), 0);
    assert_eq!(engine.set_dual_zoom_ratio(100), 128);
    assert_eq!(engine.set_dual_zoom_ratio(200), 256);

    banks.tfe_csid[0][(CSID_RDI0_IRQ_STATUS / 4) as usize] = CSID_RDI_IRQ_EOF;
    banks.tfe_csid[1][(CSID_RDI0_IRQ_STATUS / 4) as usize] = CSID_RDI_IRQ_EOF;
    banks.tfe_csid[0][(CSID_RDI0_TS_CURR0_SOF / 4) as usize] = 192_000;
    banks.tfe_csid[1][(CSID_RDI0_TS_CURR0_SOF / 4) as usize] = 201_600;

    let _ = engine.on_eof_irq(TfeCsidIndex::Csid0, 0).unwrap();
    assert_eq!(engine.synced_pairs_captured(), 0);
    let _ = engine.on_eof_irq(TfeCsidIndex::Csid1, 0).unwrap();
    assert_eq!(engine.synced_pairs_captured(), 1);
    let pair = engine.last_synced_pair().unwrap();
    assert_eq!(pair.timestamp_skew_ns, 500_000);
    assert_eq!(pair.main.phys_addr, 0xA000_0000);
    assert_eq!(pair.ultrawide.phys_addr, 0xB000_0000);

    banks.tfe_csid[0][(CSID_RDI0_TS_CURR0_SOF / 4) as usize] = 192_000;
    banks.tfe_csid[1][(CSID_RDI0_TS_CURR0_SOF / 4) as usize] = 384_000;
    let _ = engine.on_eof_irq(TfeCsidIndex::Csid0, 0).unwrap();
    let _ = engine.on_eof_irq(TfeCsidIndex::Csid1, 0).unwrap();
    assert_eq!(engine.synced_pairs_captured(), 1);
    assert_eq!(engine.hw.dual_session.dropped_skew_pairs(), 1);

    let mut primary = vec![0x20u8; 32 * 24 * 4];
    let pip = vec![0xCCu8; 8 * 6 * 4];
    engine
        .render_dual_pip(&mut primary, 32, 24, 32, &pip, 8, 6, PipCorner::TopRight, 2)
        .unwrap();
    let border_off = (2 * 32 + 22) * 4;
    assert_eq!(
        &primary[border_off..border_off + 4],
        &[0xFF, 0xFF, 0xFF, 0xFF]
    );
    let inner_off = (3 * 32 + 23) * 4;
    assert_eq!(
        &primary[inner_off..inner_off + 4],
        &[0xCC, 0xCC, 0xCC, 0xCC]
    );

    let (sw, sh) = (24usize, 12usize);
    let mut left = vec![0u8; sw * sh * 4];
    let mut right = vec![0u8; sw * sh * 4];
    for y in 0..sh {
        for x in 0..sw {
            let l_val = if (10..15).contains(&x) { 240u8 } else { 20u8 };
            let r_val = if (7..12).contains(&x) { 240u8 } else { 20u8 };
            let o = (y * sw + x) * 4;
            left[o..o + 4].copy_from_slice(&[l_val, l_val, l_val, 0xFF]);
            right[o..o + 4].copy_from_slice(&[r_val, r_val, r_val, 0xFF]);
        }
    }
    let mut disp = vec![0u8; sw * sh];
    engine
        .compute_dual_stereo_depth(&left, &right, sw, sh, 6, &mut disp)
        .unwrap();
    assert_eq!(disp[6 * sw + 10], 3);

    engine.stop_active().unwrap();
    assert!(!engine.hw.dual_session.is_active());
}

#[test]
fn isp_raw10_raw12_pack_awb_gamma_demosaic_and_downscale() {
    assert_eq!(SRGB_GAMMA_LUT_10BIT[0], 0);
    assert_eq!(SRGB_GAMMA_LUT_10BIT[1023], 255);
    for i in 1..1024 {
        assert!(SRGB_GAMMA_LUT_10BIT[i] >= SRGB_GAMMA_LUT_10BIT[i - 1]);
    }
    let mid = SRGB_GAMMA_LUT_10BIT[219];
    assert!((125..=129).contains(&mid), "mid sRGB was {mid}");

    let row10 = [0u16, 1, 511, 1023, 333, 666, 999, 42];
    let mut packed10 = [0u8; 16];
    let n10 = pack_raw10_row(&row10, &mut packed10).unwrap();
    assert_eq!(n10, 10);
    for (x, &expected) in row10.iter().enumerate() {
        assert_eq!(unpack_raw10_pixel(&packed10, 16, x, 0), expected);
    }

    let row12 = [0u16, 15, 2048, 4095, 1234, 3456];
    let mut packed12 = [0u8; 16];
    let n12 = pack_raw12_row(&row12, &mut packed12).unwrap();
    assert_eq!(n12, 9);
    for (x, &expected) in row12.iter().enumerate() {
        assert_eq!(unpack_raw12_pixel(&packed12, 16, x, 0), expected);
    }

    let (src_w, src_h) = (16usize, 16usize);
    let stride = RawPixelFormat::Raw10MipiPacked.dma_stride_bytes(src_w as u16) as usize;
    let mut raw10 = vec![0u8; stride * src_h];
    let mut row_px = [0u16; 16];
    for y in 0..src_h {
        for x in 0..src_w {
            row_px[x] = match (y & 1, x & 1) {
                (0, 0) => 664,
                (0, 1) | (1, 0) => 364,
                _ => 214,
            };
        }
        pack_raw10_row(&row_px, &mut raw10[y * stride..(y + 1) * stride]).unwrap();
    }

    let awb = estimate_grey_world_awb_raw10(&raw10, src_w, src_h, stride, BayerPattern::Rggb, 64);
    assert!((128..=132).contains(&awb.r_q8), "r_q8={}", awb.r_q8);
    assert_eq!(awb.g_q8, 256);
    assert!((508..=516).contains(&awb.b_q8), "b_q8={}", awb.b_q8);

    let (dst_w, dst_h) = (8usize, 8usize);
    let mut rgba = vec![0u8; dst_w * dst_h * 4];
    let cfg = IspConfig::default_rggb();
    let applied_wb = demosaic_raw10_to_rgba_scaled(
        &raw10, src_w, src_h, stride, &mut rgba, dst_w, dst_h, dst_w, &cfg,
    )
    .unwrap();
    assert_eq!(applied_wb, awb);

    let center = (4 * dst_w + 4) * 4;
    let (r, g, b, a) = (
        rgba[center],
        rgba[center + 1],
        rgba[center + 2],
        rgba[center + 3],
    );
    assert_eq!(a, 0xFF);
    assert!(
        r.abs_diff(g) <= 2 && b.abs_diff(g) <= 2,
        "rgba=({r},{g},{b},{a})"
    );
    assert!(g > 130 && g < 165, "sRGB gamma mid-grey g={g}");

    let stride12 = RawPixelFormat::Raw12MipiPacked.dma_stride_bytes(src_w as u16) as usize;
    let mut raw12 = vec![0u8; stride12 * src_h];
    let mut row12_px = [0u16; 16];
    for y in 0..src_h {
        for x in 0..src_w {
            row12_px[x] = 2200;
        }
        pack_raw12_row(&row12_px, &mut raw12[y * stride12..(y + 1) * stride12]).unwrap();
    }
    let mut banks = MockCamssHwBanks::new_ready();
    let map = banks.mmio_map();
    let mut engine = CameraEngine::new(QcomCamssHw::new(map));
    let mut rgba12 = vec![0u8; dst_w * dst_h * 4];
    let wb12 = engine
        .render_raw12_preview(&raw12, src_w, src_h, stride12, &mut rgba12, dst_w, dst_h, dst_w)
        .unwrap();
    assert_eq!(wb12, AwbGains::UNITY);
    assert_eq!(rgba12[center + 3], 0xFF);
    assert!(rgba12[center] > 180);
}
