use drv_camera_universal::*;
use kernel_driver_kit::DriverMeta;
use kernel_driver_kit::camera_crtp::{
    CameraAwbGains, CameraFacing, CameraSessionState, CameraTransport, apply_awb_srgb_pixel,
};
use kernel_hal::{HalError, PhysAddr};
use std::vec;

#[test]
fn registry_covers_all_four_camera_subsystems_and_exact_sensors() {
    assert_eq!(registry().len(), 4);
    assert_eq!(UniversalCameraHw::NAME, "camera-universal");

    let amd = lookup_by_name("amd-strix-halo-uvc").expect("AMD UVC");
    assert_eq!(amd.transport, CameraTransport::UsbUvc);
    assert_eq!(amd.sensors.len(), 2);
    assert!(!amd.supports_dual_sync);
    assert_eq!(amd.sensors[0].max_width, 3840);
    assert_eq!(amd.sensors[0].max_height, 2160);
    assert_eq!(amd.sensors[1].name, "uvc15-ir-windows-hello");

    let apple = lookup_by_name("apple-m5-max-isp").expect("Apple M5 Max ISP");
    assert_eq!(apple.transport, CameraTransport::AppleIspRtkit);
    assert_eq!(apple.firmware_path, "firmware/apple/isp_m5_max.bin");
    assert_eq!(apple.sensors.len(), 2);
    assert_eq!(apple.sensors[0].megapixels, 12);
    assert!(apple.supports_dual_sync);
    assert_eq!(
        lookup_by_transport(CameraTransport::AppleIspRtkit),
        Some(apple)
    );

    let s25 = lookup_by_name("samsung-s25-ultra-camss").expect("Samsung S25 Ultra CamSS");
    assert_eq!(s25.transport, CameraTransport::QcomSpectraCamss);
    assert_eq!(s25.mmio_base, 0x0AC1_3000);
    assert!(s25.supports_dual_sync);
    assert_eq!(s25.sensors.len(), 5);
    // 1. Back Main: 200 MP ISOCELL HP2 (OIS + PDAF, 16320x12240, 4K120)
    assert_eq!(s25.sensors[0].facing, CameraFacing::BackMain);
    assert_eq!(s25.sensors[0].megapixels, 200);
    assert_eq!(s25.sensors[0].max_width, 16320);
    assert_eq!(s25.sensors[0].max_height, 12240);
    assert_eq!(s25.sensors[0].max_fps, 120);
    assert!(s25.sensors[0].has_ois && s25.sensors[0].has_af);
    // 2. Back Periscope 5x: 50 MP IMX854 (8160x6120, OIS + PDAF)
    assert_eq!(s25.sensors[1].facing, CameraFacing::BackPeriscope5x);
    assert_eq!(s25.sensors[1].megapixels, 50);
    assert_eq!(s25.sensors[1].max_width, 8160);
    assert_eq!(s25.sensors[1].max_height, 6120);
    assert!(s25.sensors[1].has_ois && s25.sensors[1].has_af);
    // 3. Back Tele 3x: 10 MP IMX754 (3648x2736, OIS + PDAF)
    assert_eq!(s25.sensors[2].facing, CameraFacing::BackTele3x);
    assert_eq!(s25.sensors[2].megapixels, 10);
    assert_eq!(s25.sensors[2].max_width, 3648);
    assert_eq!(s25.sensors[2].max_height, 2736);
    assert!(s25.sensors[2].has_ois && s25.sensors[2].has_af);
    // 4. Back Ultrawide: 50 MP JN3 (8160x6120, Dual-Pixel AF)
    assert_eq!(s25.sensors[3].facing, CameraFacing::BackUltrawide);
    assert_eq!(s25.sensors[3].megapixels, 50);
    assert_eq!(s25.sensors[3].max_width, 8160);
    assert_eq!(s25.sensors[3].max_height, 6120);
    assert!(!s25.sensors[3].has_ois && s25.sensors[3].has_af);
    // 5. Front Selfie: 12 MP S5K3LU (4000x3000, Dual-Pixel AF)
    assert_eq!(s25.sensors[4].facing, CameraFacing::Front);
    assert_eq!(s25.sensors[4].megapixels, 12);
    assert_eq!(s25.sensors[4].max_width, 4000);
    assert_eq!(s25.sensors[4].max_height, 3000);
    assert!(!s25.sensors[4].has_ois && s25.sensors[4].has_af);

    let moto = lookup_by_name("moto-edge70-fusion-camss").expect("Moto Edge 70 Fusion CamSS");
    assert_eq!(moto.sensors.len(), 3);
    assert_eq!(moto.sensors[0].megapixels, 50);
    assert_eq!(moto.sensors[1].megapixels, 13);
    assert_eq!(moto.sensors[2].megapixels, 32);
    assert_eq!(lookup_by_name("nonexistent-cam"), None);
}

#[test]
fn samsung_s25_ultra_live_mmio_stream_controls_and_dual_back_sync() {
    let mut mmio = vec![0u32; 0x100].into_boxed_slice();
    let mmio_va = mmio.as_mut_ptr() as u64;
    let mmio_size = mmio.len() * 4;

    let mut cam = new_camera_engine(&SAMSUNG_S25_ULTRA_CAMSS, mmio_va, mmio_size);
    assert!(cam.hw.is_live_mmio());

    let main_idx = cam
        .find_sensor_by_facing(CameraFacing::BackMain)
        .expect("BackMain HP2");
    let periscope_idx = cam
        .find_sensor_by_facing(CameraFacing::BackPeriscope5x)
        .expect("BackPeriscope5x IMX854");
    assert_eq!(main_idx, 0);
    assert_eq!(periscope_idx, 1);

    let opened = cam.open(main_idx).expect("open HP2 200MP");
    assert_eq!(opened.megapixels, 200);
    assert_eq!(cam.state(), CameraSessionState::Open);
    assert!(cam.controls().ois_enabled);

    // Configure 4K120 stream + exposure/ISO + AWB + AF/OIS controls.
    cam.start_stream(3840, 2160, 120).expect("start 4K120 stream");
    assert_eq!(cam.state(), CameraSessionState::Streaming);
    assert_eq!(cam.stream_geometry(), (3840, 2160, 120));

    cam.set_exposure_iso(8_333, 800).expect("set exposure/ISO");
    assert_eq!(mmio[(CAMSS_REG_EXPOSURE_US / 4) as usize], 8_333);
    assert_eq!(mmio[(CAMSS_REG_ISO_GAIN / 4) as usize], 800);

    let warm_awb = CameraAwbGains {
        r_q8: 320,
        g_q8: 256,
        b_q8: 224,
    };
    cam.set_awb(warm_awb).expect("set AWB");
    cam.set_af_ois(720, true).expect("set PDAF + OIS");
    assert_eq!(
        mmio[(CAMSS_REG_AF_OIS_CTRL / 4) as usize],
        (1u32 << 16) | 720
    );

    // Enable Dual-Back sync (BackMain 200MP + BackPeriscope5x 50MP).
    cam.start_dual_sync(main_idx, periscope_idx)
        .expect("start dual-back sync");
    assert!(cam.dual_sync().active);
    assert_eq!(cam.hw.dual_sync_hw_state(), (true, 0, 1));
    assert_eq!(
        mmio[(CAMSS_REG_DUAL_SYNC_CTRL / 4) as usize],
        (1u32 << 31) | 1
    );

    // Enqueue 64B-aligned DMA frame buffers and complete frames.
    cam.enqueue_frame_buffer(PhysAddr::new(0xA000_0000))
        .expect("enqueue frame 0");
    cam.enqueue_frame_buffer(PhysAddr::new(0xA080_0000))
        .expect("enqueue frame 1");
    assert_eq!(cam.queued_buffers(), 2);
    assert_eq!(cam.complete_frame(), Some(PhysAddr::new(0xA000_0000)));
    assert_eq!(cam.frames_captured(), 1);
    assert_eq!(cam.dual_sync().synced_frames, 1);

    // Closing cleanly stops dual-sync and streaming.
    cam.close().expect("close camera");
    assert_eq!(cam.state(), CameraSessionState::Closed);
    assert!(!cam.dual_sync().active);
    assert!(cam.hw.mmio_writes() > 0);
}

#[test]
fn apple_m5_max_isp_rtkit_center_stage_desk_view_and_amd_uvc() {
    // Apple M5 Max RTKit ISP: Center Stage (0) + Desk View (1) dual-sync over RTKit mailbox.
    let mut apple = new_detached_camera_engine(&APPLE_M5_MAX_ISP);
    apple.open(0).expect("open Center Stage");
    apple
        .start_stream(1920, 1080, 60)
        .expect("start 1080p60 Center Stage");
    apple
        .set_exposure_iso(16_666, 400)
        .expect("apply RTKit ISP controls");
    apple
        .start_dual_sync(0, 1)
        .expect("Center Stage + Desk View dual sync");
    apple
        .enqueue_frame_buffer(PhysAddr::new(0xB000_0000))
        .expect("enqueue Apple ISP buffer");
    assert!(apple.hw.rtkit_cmds_sent() >= 5);
    assert!(apple.hw.rtkit_mailbox.tx_count() >= 5);
    apple.close().expect("close Apple ISP");

    // AMD Strix Halo UVC 1.5 webcam + IR sensor (dual sync unsupported).
    let mut amd = new_detached_camera_engine(&AMD_STRIX_HALO_UVC);
    amd.open(0).expect("open UVC RGB webcam");
    amd.start_stream(3840, 2160, 30).expect("start 4K30 UVC");
    assert_eq!(amd.start_dual_sync(0, 1), Err(HalError::Unsupported));
    amd.set_af_ois(512, true).expect("UVC AF (OIS clamped off)");
    assert!(!amd.controls().ois_enabled);
    assert!(amd.hw.uvc_ctrl_transfers() >= 4);
    amd.close().expect("close UVC webcam");
}

#[test]
fn isp_frame_processing_wires_apply_awb_srgb_pixel_accurately() {
    let mut moto = new_detached_camera_engine(&MOTO_EDGE70_FUSION_CAMSS);
    moto.open(0).expect("open LYT-710");
    let gains = CameraAwbGains {
        r_q8: 384, // 1.5x red
        g_q8: 256, // 1.0x green
        b_q8: 192, // 0.75x blue
    };
    moto.set_awb(gains).expect("set AWB");

    let src_pixels: [[u16; 3]; 4] = [
        [0, 0, 0],          // black
        [512, 512, 512],    // mid-grey tinted by AWB
        [1023, 1023, 1023], // full white (R clamped, B reduced)
        [256, 512, 768],    // arbitrary color
    ];
    let mut dst_rgba = [0u8; 16];
    let converted =
        process_engine_rgb10_frame(&moto, &src_pixels, &mut dst_rgba).expect("ISP frame convert");
    assert_eq!(converted, 4);

    for (i, &[r, g, b]) in src_pixels.iter().enumerate() {
        let expected = apply_awb_srgb_pixel(r, g, b, gains);
        assert_eq!(&dst_rgba[i * 4..i * 4 + 4], &expected);
        assert_eq!(dst_rgba[i * 4 + 3], 0xFF);
    }

    // Mid-grey with R=1.5x, G=1.0x, B=0.75x must satisfy R > G > B in sRGB output.
    assert!(dst_rgba[4] > dst_rgba[5]);
    assert!(dst_rgba[5] > dst_rgba[6]);

    // Undersized output buffer returns InvalidAlignment.
    let mut too_small = [0u8; 8];
    assert_eq!(
        process_rgb10_frame_to_rgba(&src_pixels, &mut too_small, gains),
        Err(HalError::InvalidAlignment)
    );
}

// ============================================================================
// Real-Silicon Leaf Device Tests (UsbUvc, AppleIsp, QcomSpectra)
// ============================================================================

#[test]
fn real_silicon_usb_uvc15_probe_commit_and_ct_pu_controls() {
    assert_eq!(core::mem::size_of::<UvcProbeCommit>(), 34);
    assert_eq!(UsbUvcCameraHw::NAME, "usb-uvc");

    // Verify 34-byte UvcProbeCommit wire serialization roundtrip
    let probe = UvcProbeCommit::for_stream(3840, 2160, 60);
    let raw = probe.to_bytes();
    let decoded = UvcProbeCommit::from_bytes(&raw);
    assert_eq!(decoded, probe);
    let frame_interval = { decoded.dw_frame_interval };
    let max_frame_sz = { decoded.dw_max_video_frame_size };
    assert_eq!(u32::from_le(frame_interval), 10_000_000 / 60);
    assert_eq!(u32::from_le(max_frame_sz), 3840 * 2160 * 2);

    let mut uvc: UsbUvcCameraDevice = UsbUvcCameraHw::new_device(None);
    uvc.open(0).expect("open UVC 4K RGB webcam");
    uvc.start_stream(1920, 1080, 30)
        .expect("start UVC 1080p30");
    uvc.set_exposure_iso(10_000, 200)
        .expect("set CT_AE_MODE + CT_EXPOSURE_TIME_ABS");
    uvc.set_awb(CameraAwbGains {
        r_q8: 320,
        g_q8: 256,
        b_q8: 200,
    })
    .expect("set PU_WB_TEMP_CONTROL");
    uvc.enqueue_frame_buffer(PhysAddr::new(0x6000_0000))
        .expect("enqueue ISO buffer");

    // Verify exact UVC 1.5 control setup packets emitted:
    // 0: GET_CUR(VS_PROBE) on open
    // 1: SET_CUR(VS_PROBE), 2: GET_CUR(VS_PROBE), 3: SET_CUR(VS_COMMIT) on start_stream
    // 4..6: SET_CUR(CT_AE_MODE), SET_CUR(CT_EXPOSURE_TIME_ABS), SET_CUR(PU_WB_TEMP) on set_exposure_iso
    let log = uvc.hw.control_log();
    assert!(log.len() >= 7);
    assert_eq!(log[0].b_request, UVC_GET_CUR);
    assert_eq!(log[0].w_value, (VS_PROBE_CONTROL as u16) << 8);
    assert_eq!(log[1].b_request, UVC_SET_CUR);
    assert_eq!(log[1].w_value, (VS_PROBE_CONTROL as u16) << 8);
    assert_eq!(log[1].w_length, 34);
    assert_eq!(log[2].b_request, UVC_GET_CUR);
    assert_eq!(log[3].b_request, UVC_SET_CUR);
    assert_eq!(log[3].w_value, (VS_COMMIT_CONTROL as u16) << 8);
    assert_eq!(log[3].w_length, 34);
    assert_eq!(log[4].w_value, (CT_AE_MODE_CONTROL as u16) << 8);
    assert_eq!(log[5].w_value, (CT_EXPOSURE_TIME_ABS as u16) << 8);
    assert_eq!(log[6].w_value, (PU_WB_TEMP_CONTROL as u16) << 8);
    assert_eq!(uvc.hw.last_exposure_100us(), 100); // 10_000 us / 100
    assert_eq!(uvc.hw.iso_queued(), 1);
    assert_eq!(uvc.start_dual_sync(0, 1), Err(HalError::Unsupported));
    uvc.close().expect("close UVC");
}

#[test]
fn real_silicon_apple_isp_rtkit_cisp_and_dart_iova_surfaces() {
    use kernel_driver_kit::rtkit_crtp::{A2I_SEND0, A2I_SEND1, CTRL_EMPTY, I2A_CONTROL};

    let mut isp: AppleIspCameraDevice = AppleIspCameraHw::new_device(None);
    assert_eq!(AppleIspCameraHw::NAME, "apple-isp");
    assert_eq!(isp.hw.boot_rtkit(64).unwrap(), 12);

    isp.open(0).expect("open Center Stage");
    isp.start_stream(1920, 1080, 60).expect("start stream");
    isp.set_exposure_iso(8_333, 400).expect("set exposure");
    isp.enqueue_frame_buffer(PhysAddr::new(0xB000_0000))
        .expect("enqueue surface 0");
    isp.enqueue_frame_buffer(PhysAddr::new(0xB040_0000))
        .expect("enqueue surface 1");
    isp.stop_stream().expect("stop stream");

    // Verify DART IOVA surface allocation (16 KiB aligned)
    assert_eq!(isp.hw.dart_surface_count(), 2);
    let last = isp.hw.last_dart_surface().expect("last DART mapping");
    assert_eq!(last.phys_addr, PhysAddr::new(0xB040_0000));
    assert_eq!(last.dart_iova & (APPLE_DART_PAGE_SIZE - 1), 0);
    assert!(last.dart_iova >= APPLE_ISP_DART_IOVA_BASE);

    // Verify all CISP RTKit opcodes transmitted on ISP_RTKIT_EP (0x20)
    let cisp_msgs: std::vec::Vec<_> = isp
        .hw
        .mailbox
        .tx_history()
        .iter()
        .copied()
        .filter(|m| m.endpoint() == ISP_RTKIT_EP)
        .collect();
    assert_eq!(cisp_msgs.len(), 6);
    assert_eq!(cisp_msgs[0].msg_type(), CISP_CMD_START);
    assert_eq!(cisp_msgs[1].msg_type(), CISP_CMD_START);
    assert_eq!(cisp_msgs[2].msg_type(), CISP_CMD_SET_EXPOSURE);
    assert_eq!(cisp_msgs[3].msg_type(), CISP_CMD_ENQUEUE_SURFACE);
    assert_eq!(cisp_msgs[4].msg_type(), CISP_CMD_ENQUEUE_SURFACE);
    assert_eq!(cisp_msgs[4].msg0 & 0x0000_0FFF_FFFF_FFFF, last.dart_iova);
    assert_eq!(cisp_msgs[5].msg_type(), CISP_CMD_STOP);

    // Live ASC mailbox MMIO check
    let mut mbox_mmio = vec![0u32; 0x900 / 4];
    mbox_mmio[(I2A_CONTROL / 4) as usize] = CTRL_EMPTY;
    let mut live: AppleIspCameraDevice =
        AppleIspCameraHw::new_device(Some(mbox_mmio.as_mut_ptr() as u64));
    assert!(live.hw.is_mmio_attached());
    live.open(0).unwrap();
    assert_eq!(mbox_mmio[(A2I_SEND1 / 4) as usize], ISP_RTKIT_EP as u32);
    let msg0 = (mbox_mmio[(A2I_SEND0 / 4) as usize] as u64)
        | ((mbox_mmio[((A2I_SEND0 + 4) / 4) as usize] as u64) << 32);
    assert_eq!(((msg0 >> 52) & 0xFF) as u8, CISP_CMD_START);
}

#[test]
fn real_silicon_qcom_spectra_camss_cpas_cci_csid_s25_and_moto() {
    // 320 KiB CamSS MMIO buffer covering CPAS (0x0000), CCI (0x2000..0x2134), and CSID/RDI0 (0x4F010..0x4F20C)
    let mut camss = vec![0u32; 0x50000 / 4].into_boxed_slice();
    camss[(CPAS_HW_VERSION / 4) as usize] = 0x0680_0001; // Spectra 680 SM8750
    let base = camss.as_mut_ptr() as u64;

    // 1. Samsung S25 Ultra (SM-S938W) 5-sensor layout
    let mut s25: QcomSpectraCameraDevice =
        QcomSpectraCameraHw::new_device(SpectraPlatformLayout::SamsungS25Ultra, Some(base));
    assert_eq!(QcomSpectraCameraHw::NAME, "qcom-spectra");
    assert!(s25.hw.is_mmio_attached());
    assert_eq!(s25.descriptor().sensors.len(), 5);
    assert_eq!(s25.descriptor().sensors[0].megapixels, 200); // HP2
    assert_eq!(s25.descriptor().sensors[1].megapixels, 50);  // 5x Periscope
    assert_eq!(s25.descriptor().sensors[2].megapixels, 10);  // 3x Tele
    assert_eq!(s25.descriptor().sensors[3].megapixels, 50);  // UW
    assert_eq!(s25.descriptor().sensors[4].megapixels, 12);  // Front

    s25.open(0).expect("open HP2 200MP");
    assert!(s25.hw.is_cpas_initialized());
    assert_eq!(s25.hw.hw_version(), 0x0680_0001);
    assert_eq!(
        camss[(CPAS_AHB_ARB_CTRL / 4) as usize],
        CPAS_AHB_ARB_ENABLE
    );
    assert_eq!(camss[(CCI_RESET_CMD / 4) as usize], CCI_RESET_ALL_MASK);
    assert_eq!(
        camss[(CCI_I2C_M0_SCL_CTL / 4) as usize],
        CCI_SCL_1MHZ_TIMING
    );
    assert_ne!(camss[(CCI_I2C_M0_Q0_EXEC / 4) as usize], 0);

    // Stream + DMA frame buffer + dual-back sync
    s25.start_stream(3840, 2160, 120).expect("start 4K120");
    assert_eq!(camss[(CSID_RST_STROBES / 4) as usize], CSID_RST_SW_STROBE);
    assert_ne!(camss[(CSID_RDI0_CTRL / 4) as usize] & CSID_RDI0_ENABLE, 0);

    s25.enqueue_frame_buffer(PhysAddr::new(0xA400_0000))
        .expect("enqueue RDI0 frame");
    assert_eq!(camss[(CSID_RDI0_BASE_ADDR / 4) as usize], 0xA400_0000);

    s25.start_dual_sync(0, 1).expect("dual-back sync");
    assert_ne!(
        camss[(CPAS_AHB_ARB_CTRL / 4) as usize] & CPAS_AHB_DUAL_SYNC_PRIO,
        0
    );
    assert_ne!(
        camss[(CSID_RDI0_CTRL / 4) as usize] & CSID_RDI0_DUAL_SYNC_EN,
        0
    );

    assert_eq!(s25.complete_frame(), Some(PhysAddr::new(0xA400_0000)));
    assert_eq!(s25.dual_sync().synced_frames, 1);
    s25.close().expect("close S25 Spectra");

    // 2. Motorola Edge 70 Fusion 3-sensor layout (detached)
    let mut moto: QcomSpectraCameraDevice =
        QcomSpectraCameraHw::new_device(SpectraPlatformLayout::MotoEdge70Fusion, None);
    assert_eq!(moto.descriptor().sensors.len(), 3);
    assert_eq!(moto.descriptor().sensors[0].megapixels, 50);
    assert_eq!(moto.descriptor().sensors[1].megapixels, 13);
    assert_eq!(moto.descriptor().sensors[2].megapixels, 32);
    moto.open(0).expect("open LYT-710");
    moto.start_stream(4096, 3072, 60).expect("start stream");
    moto.enqueue_frame_buffer(PhysAddr::new(0xB100_0000)).unwrap();
    assert_eq!(moto.complete_frame(), Some(PhysAddr::new(0xB100_0000)));
    moto.close().expect("close Moto Spectra");
}
