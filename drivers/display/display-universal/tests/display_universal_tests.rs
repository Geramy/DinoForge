use drv_display_universal::{
    AMD_DCN35_STRIX_HALO, APPLE_DCP_RTKIT_ENDPOINT, APPLE_M5_MAX_DCP, DCP_CMD_SET_BRIGHTNESS,
    DCP_CMD_SET_DPMS, DCP_CMD_SET_MODE, DCP_CMD_SET_VRR, DCP_CMD_SWAP_SUBMIT,
    DISP_REG_BRIGHTNESS_NITS, DISP_REG_DPMS_STATE, DISP_REG_PIPE_FB_HI, DISP_REG_PIPE_FB_LO,
    DISP_REG_PIPE_FLIP_DB, DISP_REG_PIPE_FMT_CTL, DISP_REG_PIPE_SIZE, DISP_REG_PIPE_STRIDE,
    DISP_REG_PIPE_STRIDE_B, DISP_REG_PIPE_VRR_HZ, MOTO_EDGE70_FUSION_MDSS, QCOM_MDSS_MMIO_BASE,
    SAMSUNG_S25_ULTRA_MDSS, UEFI_GOP_GENERIC, UniversalDisplayDevice, UniversalDisplayHw,
    lookup_by_name, lookup_by_transport, open_display_by_name, open_display_device, registry,
};
use kernel_driver_kit::display_crtp::{
    DISPLAY_BRIGHTNESS_MAX, DisplayTransport, DpmsState, PixelFormat,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

#[test]
fn registry_and_descriptors_cover_all_five_display_targets() {
    assert_eq!(UniversalDisplayHw::NAME, "display-universal");
    assert_eq!(UniversalDisplayHw::KIND, DriverKind::Display);
    assert_eq!(registry().len(), 5);

    assert_eq!(lookup_by_name("amd-dcn35-strix-halo"), Some(&AMD_DCN35_STRIX_HALO));
    assert_eq!(lookup_by_name("apple-m5-max-dcp"), Some(&APPLE_M5_MAX_DCP));
    assert_eq!(lookup_by_name("samsung-s25-ultra-mdss"), Some(&SAMSUNG_S25_ULTRA_MDSS));
    assert_eq!(lookup_by_name("moto-edge70-fusion-mdss"), Some(&MOTO_EDGE70_FUSION_MDSS));
    assert_eq!(lookup_by_name("uefi-gop-generic"), Some(&UEFI_GOP_GENERIC));
    assert_eq!(lookup_by_name("unknown-display"), None);

    assert_eq!(lookup_by_transport(DisplayTransport::AmdDcn), Some(&AMD_DCN35_STRIX_HALO));
    assert_eq!(lookup_by_transport(DisplayTransport::AppleDcpRtkit), Some(&APPLE_M5_MAX_DCP));
    assert_eq!(lookup_by_transport(DisplayTransport::QcomMdssDsi), Some(&SAMSUNG_S25_ULTRA_MDSS));
    assert_eq!(lookup_by_transport(DisplayTransport::UefiGop), Some(&UEFI_GOP_GENERIC));

    assert_eq!(AMD_DCN35_STRIX_HALO.max_pipes, 4);
    assert_eq!(AMD_DCN35_STRIX_HALO.max_width, 7680);
    assert_eq!(AMD_DCN35_STRIX_HALO.max_height, 4320);
    assert_eq!(AMD_DCN35_STRIX_HALO.max_refresh_hz, 240);
    assert_eq!(AMD_DCN35_STRIX_HALO.firmware_path, "firmware/amdgpu/dcn_3_5_dmcub.bin");

    assert_eq!(APPLE_M5_MAX_DCP.firmware_path, "firmware/apple/dcp_m5_max.bin");
    assert_eq!(SAMSUNG_S25_ULTRA_MDSS.mmio_base, QCOM_MDSS_MMIO_BASE);
    assert_eq!(MOTO_EDGE70_FUSION_MDSS.mmio_base, QCOM_MDSS_MMIO_BASE);
}

#[test]
fn amd_dcn35_8k_freesync_hdr10_multi_pipe_mmio() {
    let mut mock_mmio = [0u32; 256];
    let base = mock_mmio.as_mut_ptr() as u64;

    let mut dev: UniversalDisplayDevice = open_display_device(&AMD_DCN35_STRIX_HALO, Some(base));
    assert!(dev.hw.is_mmio_attached());

    // Select 4K@240Hz HDR10 on pipe 2
    let mode = dev.select_mode_index(2, 0, PixelFormat::Xbgr2101010).unwrap();
    assert_eq!((mode.width, mode.height, mode.refresh_hz), (3840, 2160, 240));
    assert!(dev.is_vrr_enabled());
    assert!(dev.is_hdr_enabled());

    let p2_base = (2 * DISP_REG_PIPE_STRIDE / 4) as usize;
    assert_eq!(mock_mmio[p2_base + (DISP_REG_PIPE_SIZE / 4) as usize], (3840 << 16) | 2160);
    assert_ne!(mock_mmio[p2_base + (DISP_REG_PIPE_FMT_CTL / 4) as usize] & (1 << 16), 0);
    assert_eq!(mock_mmio[p2_base + (DISP_REG_PIPE_VRR_HZ / 4) as usize], 240);

    // FreeSync VRR clamped within 48..=240 Hz
    assert_eq!(dev.set_vrr_refresh(144).unwrap(), 144);
    assert_eq!(mock_mmio[p2_base + (DISP_REG_PIPE_VRR_HZ / 4) as usize], 144);
    assert_eq!(dev.set_vrr_refresh(30).unwrap(), 48);

    // Atomic page flip on pipe 2
    let fb = PhysAddr::new(0x0000_0001_2000_0040);
    let stride = 3840 * 4;
    let vb = dev.page_flip(fb, stride).unwrap();
    assert_eq!(vb, 1);
    assert_eq!(mock_mmio[p2_base + (DISP_REG_PIPE_FB_LO / 4) as usize], 0x2000_0040);
    assert_eq!(mock_mmio[p2_base + (DISP_REG_PIPE_FB_HI / 4) as usize], 0x0000_0001);
    assert_eq!(mock_mmio[p2_base + (DISP_REG_PIPE_STRIDE_B / 4) as usize], stride);
    assert_eq!(mock_mmio[p2_base + (DISP_REG_PIPE_FLIP_DB / 4) as usize], 1);

    // 8K mode on pipe 3 succeeds, pipe 4 rejected (max_pipes == 4)
    let mode8k = dev.select_mode_index(3, 1, PixelFormat::Xbgr2101010).unwrap();
    assert_eq!((mode8k.width, mode8k.height), (7680, 4320));
    assert_eq!(
        dev.select_mode_index(4, 0, PixelFormat::Xrgb8888),
        Err(HalError::InvalidAlignment)
    );
}

#[test]
fn apple_m5_max_dcp_rtkit_promotion_and_1600_nit_xdr() {
    let mut dev = open_display_by_name("apple-m5-max-dcp", None).unwrap();
    assert!(dev.hw.rtkit_mailbox().is_some());

    // Internal Liquid Retina XDR 3456x2234@120Hz ProMotion 24-120 Hz HDR10
    let mode = dev.select_mode_index(0, 0, PixelFormat::Xbgr2101010).unwrap();
    assert_eq!((mode.width, mode.height, mode.min_vrr_hz, mode.max_vrr_hz), (3456, 2234, 24, 120));
    assert!(dev.is_vrr_enabled());
    assert!(dev.is_hdr_enabled());

    assert_eq!(dev.set_vrr_refresh(24).unwrap(), 24);
    dev.page_flip(PhysAddr::new(0x0000_0008_4000_0000), 3456 * 4).unwrap();
    assert_eq!(dev.set_brightness_level(DISPLAY_BRIGHTNESS_MAX).unwrap(), 1600);
    dev.set_dpms(DpmsState::Standby).unwrap();

    // Verify all 5 DCP RTKit frames were transmitted on endpoint 0x25
    let hist = dev.hw.rtkit_mailbox().unwrap().tx_history();
    assert_eq!(hist.len(), 5);
    for msg in hist {
        assert_eq!(msg.endpoint(), APPLE_DCP_RTKIT_ENDPOINT);
    }
    assert_eq!(hist[0].msg_type(), DCP_CMD_SET_MODE);
    assert_eq!(hist[1].msg_type(), DCP_CMD_SET_VRR);
    assert_eq!(hist[2].msg_type(), DCP_CMD_SWAP_SUBMIT);
    assert_eq!(hist[3].msg_type(), DCP_CMD_SET_BRIGHTNESS);
    assert_eq!(hist[4].msg_type(), DCP_CMD_SET_DPMS);

    // Page flips rejected while DPMS != On
    assert_eq!(
        dev.page_flip(PhysAddr::new(0x0000_0008_4000_0000), 3456 * 4),
        Err(HalError::Unsupported)
    );
}

#[test]
fn samsung_s25_ultra_ltpo_1_to_120hz_and_2600_nits() {
    let mut mock_mmio = [0u32; 256];
    let base = mock_mmio.as_mut_ptr() as u64;

    let mut s25 = open_display_device(&SAMSUNG_S25_ULTRA_MDSS, Some(base));
    let mode = s25.select_mode_index(0, 0, PixelFormat::Xbgr2101010).unwrap();
    assert_eq!((mode.width, mode.height), (1440, 3120));

    // LTPO drops smoothly down to 1 Hz for static AOD / reading
    assert_eq!(s25.set_vrr_refresh(1).unwrap(), 1);
    assert_eq!(mock_mmio[(DISP_REG_PIPE_VRR_HZ / 4) as usize], 1);

    // Peak 2600 nits HDR brightness
    assert_eq!(s25.set_brightness_level(DISPLAY_BRIGHTNESS_MAX).unwrap(), 2600);
    assert_eq!(mock_mmio[(DISP_REG_BRIGHTNESS_NITS / 4) as usize], 2600);

    // DPMS off
    s25.set_dpms(DpmsState::Off).unwrap();
    assert_eq!(mock_mmio[(DISP_REG_DPMS_STATE / 4) as usize], 3);
}

#[test]
fn moto_edge70_fusion_144hz_and_uefi_gop_fallback_limits() {
    // Motorola Edge 70 Fusion 1272x2772 @ 144 Hz pOLED
    let mut moto = open_display_device(&MOTO_EDGE70_FUSION_MDSS, None);
    let mode = moto.select_mode_index(0, 0, PixelFormat::Xbgr2101010).unwrap();
    assert_eq!((mode.width, mode.height, mode.refresh_hz), (1272, 2772, 144));
    assert_eq!(moto.set_vrr_refresh(144).unwrap(), 144);
    assert_eq!(moto.set_vrr_refresh(90).unwrap(), 90);
    assert_eq!(moto.page_flip(PhysAddr::new(0x9000_0000), 1272 * 4).unwrap(), 1);

    // Generic UEFI GOP fallback: Xrgb8888 works, HDR10 & VRR cleanly rejected
    let mut gop = open_display_device(&UEFI_GOP_GENERIC, None);
    assert_eq!(
        gop.select_mode_index(0, 0, PixelFormat::Xbgr2101010),
        Err(HalError::Unsupported)
    );
    let gop_mode = gop.select_mode_index(0, 0, PixelFormat::Xrgb8888).unwrap();
    assert_eq!((gop_mode.width, gop_mode.height, gop_mode.refresh_hz), (1920, 1080, 60));
    assert!(!gop.is_vrr_enabled());
    assert!(!gop.is_hdr_enabled());
    assert_eq!(gop.set_vrr_refresh(60), Err(HalError::Unsupported));

    // Unaligned framebuffer address rejected
    assert_eq!(
        gop.page_flip(PhysAddr::new(0x8000_0010), 1920 * 4),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(gop.page_flip(PhysAddr::new(0x8000_0000), 1920 * 4).unwrap(), 1);
}

// ============================================================================
// Real-Silicon Leaf Device Tests (AmdDcn35, AppleDcp, QcomMdss, UefiGop)
// ============================================================================

#[test]
fn real_silicon_amd_dcn35_otg_vrr_hubp_and_dmcub_mmio() {
    use drv_display_universal::{
        AmdDcn35Device, AmdDcn35Hw, DCN35_PIPE_STRIDE, DMUB_GPINT_CMD_DP21_UHBR20,
        DMUB_GPINT_CMD_SET_BACKLIGHT, DMUB_GPINT_CMD_SET_DPMS, DMUB_GPINT_DATAIN1,
        DMUB_GPINT_DATAOUT, HUBP_DCSURF_FLIP_CONTROL, HUBP_DCSURF_PRIMARY_SURFACE_ADDRESS_HI,
        HUBP_DCSURF_PRIMARY_SURFACE_ADDRESS_LO, HUBP_DCSURF_SURFACE_CONFIG,
        HUBP_DCSURF_SURFACE_PITCH, HUBP_SURFACE_FLIP_VSYNC, OTG_CONTROL,
        OTG_DOUBLE_BUFFER_CONTROL, OTG_H_TOTAL, OTG_MASTER_EN, OTG_V_TOTAL, OTG_V_TOTAL_MAX,
        OTG_V_TOTAL_MIN,
    };

    // 16 KiB MMIO window covering HUBP0..3, OTG0..3, and DMUB GPINT (0x34C0..0x34C4)
    let mut mock_mmio = vec![0u32; 0x4000 / 4];
    mock_mmio[(DMUB_GPINT_DATAOUT / 4) as usize] = 0xCAFE_0001;
    let base = mock_mmio.as_mut_ptr() as u64;

    let mut dev: AmdDcn35Device = AmdDcn35Hw::new_device(Some(base));
    assert_eq!(AmdDcn35Hw::NAME, "amd-dcn35");
    assert_eq!(AmdDcn35Hw::KIND, DriverKind::Display);
    assert!(dev.hw.is_mmio_attached());
    assert_eq!(dev.descriptor().mmio_base, base);

    // Program 4K@240Hz HDR10 FreeSync VRR (48..240 Hz) on pipe 1
    let mode = dev
        .select_mode_index(1, 0, PixelFormat::Xbgr2101010)
        .expect("select 4K240 HDR10");
    assert_eq!((mode.width, mode.height, mode.refresh_hz), (3840, 2160, 240));
    assert!(dev.is_vrr_enabled());
    assert!(dev.is_hdr_enabled());

    let p1 = DCN35_PIPE_STRIDE;
    let h_tot = AmdDcn35Hw::compute_h_total(3840);
    let v_tot = AmdDcn35Hw::compute_v_total(2160);
    assert_eq!(mock_mmio[((p1 + OTG_CONTROL) / 4) as usize], OTG_MASTER_EN);
    assert_eq!(mock_mmio[((p1 + OTG_H_TOTAL) / 4) as usize], h_tot - 1);
    assert_eq!(mock_mmio[((p1 + OTG_V_TOTAL) / 4) as usize], v_tot - 1);
    assert_eq!(mock_mmio[((p1 + OTG_V_TOTAL_MIN) / 4) as usize], v_tot - 1);
    // At 48 Hz min VRR, v_total_max = v_tot * 240 / 48 = v_tot * 5
    assert_eq!(
        mock_mmio[((p1 + OTG_V_TOTAL_MAX) / 4) as usize],
        v_tot * 5 - 1
    );
    // Double-buffer lock released after programming
    assert_eq!(
        mock_mmio[((p1 + OTG_DOUBLE_BUFFER_CONTROL) / 4) as usize],
        0
    );
    // HUBP surface config carries 10bpc HDR10 bit + format 0x0A
    let surf_cfg = mock_mmio[((p1 + HUBP_DCSURF_SURFACE_CONFIG) / 4) as usize];
    assert_eq!(surf_cfg & 0xFF, 0x0A);
    assert_ne!(surf_cfg & (1 << 12), 0);

    // Dynamic FreeSync VRR switch to 120 Hz -> v_total_max doubles nominal v_tot
    assert_eq!(dev.set_vrr_refresh(120).unwrap(), 120);
    assert_eq!(
        mock_mmio[((p1 + OTG_V_TOTAL_MIN) / 4) as usize],
        v_tot - 1
    );
    assert_eq!(
        mock_mmio[((p1 + OTG_V_TOTAL_MAX) / 4) as usize],
        v_tot * 2 - 1
    );
    assert_eq!(dev.hw.pipe_vrr_vtotal_bounds(1), Some((v_tot, v_tot * 2)));

    // HUBP atomic page flip
    let fb = PhysAddr::new(0x0000_0003_8000_0080);
    let stride = 3840 * 4;
    assert_eq!(dev.page_flip(fb, stride).unwrap(), 1);
    assert_eq!(
        mock_mmio[((p1 + HUBP_DCSURF_SURFACE_PITCH) / 4) as usize],
        3840 - 1
    );
    assert_eq!(
        mock_mmio[((p1 + HUBP_DCSURF_PRIMARY_SURFACE_ADDRESS_LO) / 4) as usize],
        0x8000_0080
    );
    assert_eq!(
        mock_mmio[((p1 + HUBP_DCSURF_PRIMARY_SURFACE_ADDRESS_HI) / 4) as usize],
        0x0000_0003
    );
    assert_eq!(
        mock_mmio[((p1 + HUBP_DCSURF_FLIP_CONTROL) / 4) as usize],
        HUBP_SURFACE_FLIP_VSYNC
    );

    // DMCUB GPINT mailbox for backlight, DP 2.1 UHBR20, and DPMS
    assert_eq!(dev.set_brightness_nits(600).unwrap(), 600);
    assert_eq!(
        mock_mmio[(DMUB_GPINT_DATAIN1 / 4) as usize],
        ((DMUB_GPINT_CMD_SET_BACKLIGHT as u32) << 24) | 600
    );
    assert_eq!(dev.hw.last_dmcub_resp(), 0xCAFE_0001);

    let dp_resp = dev.hw.send_dmcub_gpint(DMUB_GPINT_CMD_DP21_UHBR20, 0x0020);
    assert_eq!(dp_resp, 0xCAFE_0001);
    assert_eq!(
        mock_mmio[(DMUB_GPINT_DATAIN1 / 4) as usize],
        ((DMUB_GPINT_CMD_DP21_UHBR20 as u32) << 24) | 0x0020
    );

    dev.set_dpms(DpmsState::Off).unwrap();
    assert_eq!(mock_mmio[(OTG_CONTROL / 4) as usize], 0);
    assert_eq!(
        mock_mmio[(DMUB_GPINT_DATAIN1 / 4) as usize],
        ((DMUB_GPINT_CMD_SET_DPMS as u32) << 24) | 3
    );
}

#[test]
fn real_silicon_apple_dcp_rtkit_iomfb_promotion_and_1600_nit_hdr() {
    use drv_display_universal::{AppleDcpDevice, AppleDcpHw, DCP_RTKIT_EP, DcpCommand};
    use kernel_driver_kit::rtkit_crtp::{A2I_SEND0, A2I_SEND1, CTRL_EMPTY, I2A_CONTROL};

    // 1. Detached mode with RTKit boot handshake + all 5 IOMFB commands
    let mut dev: AppleDcpDevice = AppleDcpHw::new_device(None);
    assert_eq!(AppleDcpHw::NAME, "apple-dcp");
    assert_eq!(AppleDcpHw::KIND, DriverKind::Display);
    assert!(!dev.hw.is_mmio_attached());
    assert_eq!(dev.hw.boot_rtkit(64).unwrap(), 12);

    let mode = dev
        .select_mode_index(0, 0, PixelFormat::Xbgr2101010)
        .unwrap();
    assert_eq!((mode.width, mode.height), (3456, 2234));
    assert_eq!(dev.set_vrr_refresh(24).unwrap(), 24);
    dev.page_flip(PhysAddr::new(0x0000_0004_1200_0000), 3456 * 4)
        .unwrap();
    assert_eq!(
        dev.set_brightness_level(DISPLAY_BRIGHTNESS_MAX).unwrap(),
        1600
    );
    dev.set_dpms(DpmsState::Standby).unwrap();

    // Verify all 5 DCP IOMFB commands were transmitted on DCP_RTKIT_EP (0x25)
    let hist = dev.hw.mailbox.tx_history();
    let dcp_msgs: Vec<_> = hist
        .iter()
        .copied()
        .filter(|m| m.endpoint() == DCP_RTKIT_EP)
        .collect();
    assert_eq!(dcp_msgs.len(), 5);
    assert_eq!(DcpCommand::from_opcode(dcp_msgs[0].msg_type()), Some(DcpCommand::SetMode));
    assert_eq!(
        DcpCommand::from_opcode(dcp_msgs[1].msg_type()),
        Some(DcpCommand::SetVrrRefresh)
    );
    assert_eq!(
        DcpCommand::from_opcode(dcp_msgs[2].msg_type()),
        Some(DcpCommand::SwapSubmit)
    );
    assert_eq!(
        DcpCommand::from_opcode(dcp_msgs[3].msg_type()),
        Some(DcpCommand::SetBacklightNits)
    );
    // 1600 nits sets the XDR HDR boost bit (bit 16) + 1600
    assert_eq!(dcp_msgs[3].msg0 & 0x1_FFFF, (1 << 16) | 1600);
    assert_eq!(
        DcpCommand::from_opcode(dcp_msgs[4].msg_type()),
        Some(DcpCommand::SetPowerState)
    );

    // 2. Live MMIO ASC mailbox verification
    let mut mbox_mmio = vec![0u32; 0x900 / 4];
    mbox_mmio[(I2A_CONTROL / 4) as usize] = CTRL_EMPTY;
    let mbox_base = mbox_mmio.as_mut_ptr() as u64;
    let mut live: AppleDcpDevice = AppleDcpHw::new_device(Some(mbox_base));
    assert!(live.hw.is_mmio_attached());
    live.set_brightness_nits(1200).unwrap();
    assert_eq!(mbox_mmio[(A2I_SEND1 / 4) as usize], DCP_RTKIT_EP as u32);
    let sent_msg0 = (mbox_mmio[(A2I_SEND0 / 4) as usize] as u64)
        | ((mbox_mmio[((A2I_SEND0 + 4) / 4) as usize] as u64) << 32);
    assert_eq!(
        ((sent_msg0 >> 52) & 0xFF) as u8,
        DcpCommand::SetBacklightNits.opcode()
    );
    assert_eq!(sent_msg0 & 0xFFFF, 1200);
}

#[test]
fn real_silicon_qcom_mdss_mdp_sspp_and_dsi_wrdisbv_ltpo() {
    use drv_display_universal::{
        DSI_CMD_DMA_CTRL, DSI_CMD_DMA_TRIGGER, DSI_CMD_DMA_TX_BUF, DSI_CTRL, DSI_CTRL_ENABLE,
        MDP_CTL_0_FLUSH, MDP_CTL_0_TOP, MDP_FLUSH_ALL, MDP_HW_VERSION, MIPI_DCS_LTPO_REFRESH_RATE,
        MIPI_DCS_WRDISBV, MIPI_DSI_LONG_WRITE, QcomMdssDevice, QcomMdssHw, QcomPanelProfile,
        SSPP_OUT_SIZE, SSPP_SRC_FORMAT, SSPP_SRC_SIZE, SSPP_SRC_YSTRIDE0, SSPP_SRC0_ADDR,
        encode_mipi_dcs_wrdisbv_12bit,
    };

    // Separate MDP MMIO (20 KiB covering 0x0000..0x4034) and DSI Host MMIO (256 B covering 0x0004..0x0048)
    let mut mdp_mmio = vec![0u32; 0x5000 / 4];
    let mut dsi_mmio = vec![0u32; 0x100 / 4];
    mdp_mmio[(MDP_HW_VERSION / 4) as usize] = 0x0A00_0001; // DPU 10.0 SM8750

    let mdp_base = mdp_mmio.as_mut_ptr() as u64;
    let dsi_base = dsi_mmio.as_mut_ptr() as u64;

    // 1. Samsung S25 Ultra LTPO 1-120 Hz + 2600 nits MIPI DCS 0x51 WRDISBV
    let mut s25: QcomMdssDevice =
        QcomMdssHw::new_device(QcomPanelProfile::SamsungS25UltraLtpo, Some(mdp_base), Some(dsi_base));
    assert_eq!(QcomMdssHw::NAME, "qcom-mdss");
    assert!(s25.hw.is_mmio_attached());

    s25.select_mode_index(0, 0, PixelFormat::Xbgr2101010).unwrap();
    assert_eq!(s25.hw.hw_version(), 0x0A00_0001);
    assert_eq!(
        mdp_mmio[(SSPP_SRC_SIZE / 4) as usize],
        (3120 << 16) | 1440
    );
    assert_eq!(
        mdp_mmio[(SSPP_OUT_SIZE / 4) as usize],
        (3120 << 16) | 1440
    );
    assert_ne!(mdp_mmio[(SSPP_SRC_FORMAT / 4) as usize], 0);
    assert_ne!(mdp_mmio[(MDP_CTL_0_TOP / 4) as usize], 0);
    assert_eq!(mdp_mmio[(MDP_CTL_0_FLUSH / 4) as usize], MDP_FLUSH_ALL);
    assert_ne!(dsi_mmio[(DSI_CTRL / 4) as usize] & DSI_CTRL_ENABLE, 0);

    // Page flip writes SSPP_SRC0_ADDR + YSTRIDE0 + MDP_CTL_0_FLUSH
    s25.page_flip(PhysAddr::new(0x9000_0040), 1440 * 4).unwrap();
    assert_eq!(mdp_mmio[(SSPP_SRC0_ADDR / 4) as usize], 0x9000_0040);
    assert_eq!(mdp_mmio[(SSPP_SRC_YSTRIDE0 / 4) as usize], 1440 * 4);
    assert_eq!(mdp_mmio[(MDP_CTL_0_FLUSH / 4) as usize], MDP_FLUSH_ALL);

    // LTPO drop to 1 Hz -> MIPI DCS LTPO TE packet (te_div = 120)
    assert_eq!(s25.set_vrr_refresh(1).unwrap(), 1);
    let te_pkt = dsi_mmio[(DSI_CMD_DMA_TX_BUF / 4) as usize];
    assert_eq!((te_pkt & 0xFF) as u8, MIPI_DCS_LTPO_REFRESH_RATE);
    assert_eq!(((te_pkt >> 8) & 0xFF) as u8, 1);
    assert_eq!(((te_pkt >> 16) & 0xFF) as u8, 120);
    assert_ne!(dsi_mmio[(DSI_CMD_DMA_CTRL / 4) as usize] & DSI_CMD_DMA_TRIGGER, 0);

    // Peak 2600 nits -> real MIPI DCS 0x51 WRDISBV 12-bit brightness = 4095 (0x0FFF)
    assert_eq!(s25.set_brightness_level(DISPLAY_BRIGHTNESS_MAX).unwrap(), 2600);
    let wrdisbv = dsi_mmio[(DSI_CMD_DMA_TX_BUF / 4) as usize];
    assert_eq!(wrdisbv, encode_mipi_dcs_wrdisbv_12bit(4095));
    assert_eq!((wrdisbv & 0xFF) as u8, MIPI_DCS_WRDISBV);
    assert_eq!(((wrdisbv >> 8) & 0xFF) as u8, 0x0F);
    assert_eq!(((wrdisbv >> 16) & 0xFF) as u8, 0xFF);
    assert_eq!(((wrdisbv >> 24) & 0xFF) as u8, MIPI_DSI_LONG_WRITE);

    // 2. Motorola Edge 70 Fusion 144 Hz pOLED
    let mut moto: QcomMdssDevice =
        QcomMdssHw::new_device(QcomPanelProfile::MotoEdge70FusionPoled, None, None);
    let moto_mode = moto
        .select_mode_index(0, 0, PixelFormat::Xbgr2101010)
        .unwrap();
    assert_eq!((moto_mode.width, moto_mode.height, moto_mode.refresh_hz), (1272, 2772, 144));
    assert_eq!(moto.set_vrr_refresh(144).unwrap(), 144);
    assert_eq!(moto.set_vrr_refresh(72).unwrap(), 72);
    assert_eq!(((moto.hw.last_te_packet() >> 16) & 0xFF) as u8, 2); // 144 / 72 = 2
}

#[test]
fn real_silicon_uefi_gop_linear_framebuffer_leaf() {
    use drv_display_universal::{UefiGopDisplayDevice, UefiGopDisplayHw};

    let mut fb_buf = vec![0u32; 1280 * 8];
    let fb_base = fb_buf.as_mut_ptr() as u64;
    let fb_bytes = fb_buf.len() * 4;

    let mut gop: UefiGopDisplayDevice = UefiGopDisplayHw::new_device(Some(fb_base), fb_bytes);
    assert_eq!(UefiGopDisplayHw::NAME, "uefi-gop");
    assert_eq!(UefiGopDisplayHw::KIND, DriverKind::Display);
    assert_eq!(gop.descriptor().mmio_base, fb_base);

    // Rejects HDR10 and VRR cleanly
    assert_eq!(
        gop.select_mode_index(0, 1, PixelFormat::Xbgr2101010),
        Err(HalError::Unsupported)
    );
    let mode = gop.select_mode_index(0, 1, PixelFormat::Xrgb8888).unwrap();
    assert_eq!((mode.width, mode.height), (1280, 720));
    assert_eq!(gop.set_vrr_refresh(60), Err(HalError::Unsupported));

    // Write pixel directly into linear GOP framebuffer
    gop.hw.write_pixel_xrgb(10, 2, 0x00FF_5500).unwrap();
    assert_eq!(fb_buf[2 * 1280 + 10], 0x00FF_5500);

    // Page flip updates active scanout base and flip counter
    assert_eq!(
        gop.page_flip(PhysAddr::new(0x0000_0000_C000_0000), 1280 * 4)
            .unwrap(),
        1
    );
    assert_eq!(gop.hw.flip_count(), 1);
    assert_eq!(gop.hw.active_fb(), PhysAddr::new(0xC000_0000));
    gop.set_dpms(DpmsState::Off).unwrap();
    assert_eq!(gop.hw.dpms(), DpmsState::Off);
}

#[test]
fn real_silicon_tegra_dc_handheld_720p_dsi_and_docked_1080p_hdmi_mmio() {
    use drv_display_universal::{
        DC_CMD_DISPLAY_COMMAND, DC_CMD_DISPLAY_CTRL_MODE_C_DISPLAY, DC_CMD_DISPLAY_CTRL_MODE_STOP,
        DC_CMD_STATE_CONTROL, DC_COLOR_DEPTH_X8R8G8B8, DC_DISP_DISP_ACTIVE, DC_PWM_BACKLIGHT_DUTY,
        DC_WIN_COLOR_DEPTH, DC_WIN_LINE_STRIDE, DC_WIN_SIZE, DC_WIN_WIN_OPTIONS,
        DC_WINBUF_START_ADDR, GENERAL_ACT_REQ, GENERAL_UPDATE, TEGRA_DC_BACKLIGHT_MAX_DUTY,
        TegraDcDevice, TegraDcHw, TegraDcOutput, WIN_A_ACT_REQ, WIN_A_UPDATE, WIN_ENABLE,
        open_tegra_dc,
    };

    // 12 KiB mock MMIO window covering DC_CMD (0x00C8) through DC_WINBUF_START_ADDR (0x2000).
    let mut mock_mmio = vec![0u32; 0x3000 / 4];
    let base = mock_mmio.as_mut_ptr() as u64;

    let mut dc: TegraDcDevice = open_tegra_dc(Some(base));
    assert_eq!(TegraDcHw::NAME, "tegra-dc");
    assert_eq!(TegraDcHw::KIND, DriverKind::Display);
    assert!(dc.hw.is_mmio_attached());
    assert!(!dc.hw.is_docked());
    assert_eq!(dc.hw.active_output(), TegraDcOutput::HandheldDsi);

    // 1. Handheld 1280x720 @ 60 Hz on pipe 0 (DC0 MIPI-DSI)
    let mode_720p = dc.select_mode_index(0, 0, PixelFormat::Xrgb8888).unwrap();
    assert_eq!((mode_720p.width, mode_720p.height, mode_720p.refresh_hz), (1280, 720, 60));
    assert_eq!(mock_mmio[(DC_DISP_DISP_ACTIVE / 4) as usize], (720 << 16) | 1280);
    assert_eq!(mock_mmio[(DC_WIN_SIZE / 4) as usize], (720 << 16) | 1280);
    assert_eq!(mock_mmio[(DC_WIN_COLOR_DEPTH / 4) as usize], DC_COLOR_DEPTH_X8R8G8B8);
    assert_eq!(mock_mmio[(DC_WIN_LINE_STRIDE / 4) as usize], 1280 * 4);
    assert_eq!(mock_mmio[(DC_WIN_WIN_OPTIONS / 4) as usize], WIN_ENABLE);
    assert_eq!(
        mock_mmio[(DC_CMD_DISPLAY_COMMAND / 4) as usize],
        DC_CMD_DISPLAY_CTRL_MODE_C_DISPLAY
    );
    assert_eq!(
        mock_mmio[(DC_CMD_STATE_CONTROL / 4) as usize],
        GENERAL_UPDATE | WIN_A_UPDATE | GENERAL_ACT_REQ | WIN_A_ACT_REQ
    );

    // 2. Backlight PWM control on Switch handheld LCD/OLED
    assert_eq!(dc.set_brightness_level(DISPLAY_BRIGHTNESS_MAX).unwrap(), 400);
    assert_eq!(
        mock_mmio[(DC_PWM_BACKLIGHT_DUTY / 4) as usize],
        TEGRA_DC_BACKLIGHT_MAX_DUTY
    );

    // 3. Atomic page flip updates DC_WINBUF_START_ADDR + WIN_A_UPDATE | WIN_A_ACT_REQ
    assert_eq!(
        dc.page_flip(PhysAddr::new(0x8800_0040), 1280 * 4).unwrap(),
        1
    );
    assert_eq!(mock_mmio[(DC_WINBUF_START_ADDR / 4) as usize], 0x8800_0040);
    assert_eq!(
        mock_mmio[(DC_CMD_STATE_CONTROL / 4) as usize],
        WIN_A_UPDATE | WIN_A_ACT_REQ
    );

    // 4. Dock transition blanks internal panel backlight and switches to DC1 SOR HDMI 1080p
    dc.hw.set_docked(true);
    assert!(dc.hw.is_docked());
    assert_eq!(dc.hw.active_output(), TegraDcOutput::DockedSorHdmi);
    assert_eq!(mock_mmio[(DC_PWM_BACKLIGHT_DUTY / 4) as usize], 0);

    let mode_1080p = dc.select_mode_index(1, 1, PixelFormat::Xrgb8888).unwrap();
    assert_eq!((mode_1080p.width, mode_1080p.height, mode_1080p.refresh_hz), (1920, 1080, 60));
    assert_eq!(mock_mmio[(DC_DISP_DISP_ACTIVE / 4) as usize], (1080 << 16) | 1920);
    assert_eq!(mock_mmio[(DC_WIN_LINE_STRIDE / 4) as usize], 1920 * 4);

    // Undocking restores saved handheld backlight PWM duty
    dc.hw.set_docked(false);
    assert!(!dc.hw.is_docked());
    assert_eq!(
        mock_mmio[(DC_PWM_BACKLIGHT_DUTY / 4) as usize],
        TEGRA_DC_BACKLIGHT_MAX_DUTY
    );

    // 5. DPMS Off disables Window A and stops display scanout
    dc.set_dpms(DpmsState::Off).unwrap();
    assert_eq!(mock_mmio[(DC_WIN_WIN_OPTIONS / 4) as usize], 0);
    assert_eq!(
        mock_mmio[(DC_CMD_DISPLAY_COMMAND / 4) as usize],
        DC_CMD_DISPLAY_CTRL_MODE_STOP
    );
    assert!(!dc.hw.is_window_enabled());
}
