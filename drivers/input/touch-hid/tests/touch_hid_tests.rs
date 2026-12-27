use drv_touch_hid::*;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

#[test]
fn goodix_gt9xx_packet_decoding_and_tap_swipe_gestures() {
    let mut pts = [0u8; 8];
    pts[0] = 1; // tracking_id
    pts[1..3].copy_from_slice(&540u16.to_le_bytes());
    pts[3..5].copy_from_slice(&1200u16.to_le_bytes());
    pts[5..7].copy_from_slice(&40u16.to_le_bytes());
    let f_down = GoodixGt9xxHw::decode_packet(0x81, &pts).unwrap();
    assert_eq!(f_down.count, 1);
    assert_eq!(f_down.points[0].x, 540);
    assert_eq!(f_down.points[0].y, 1200);

    let mut eng = new_goodix_engine(None, 1080, 2400);
    let (ev1, g1) = eng.process_frame(&f_down);
    assert_eq!(ev1.unwrap().kind, INPUT_KIND_TOUCH_DOWN);
    assert_eq!(g1, TouchGesture::None);

    let f_up = GoodixGt9xxHw::decode_packet(0x80, &[]).unwrap();
    let (ev2, g2) = eng.process_frame(&f_up);
    assert_eq!(ev2.unwrap().kind, INPUT_KIND_TOUCH_UP);
    assert!(matches!(g2, TouchGesture::Tap { .. }));

    // Swipe up gesture (y: 2000 -> 1400)
    pts[3..5].copy_from_slice(&2000u16.to_le_bytes());
    let s0 = GoodixGt9xxHw::decode_packet(0x81, &pts).unwrap();
    pts[3..5].copy_from_slice(&1400u16.to_le_bytes());
    let s1 = GoodixGt9xxHw::decode_packet(0x81, &pts).unwrap();
    let _ = eng.process_frame(&s0);
    let (_, g_drag) = eng.process_frame(&s1);
    assert!(matches!(g_drag, TouchGesture::DragMove { .. }));
    let (_, g_swipe) = eng.process_frame(&f_up);
    assert!(matches!(g_swipe, TouchGesture::SwipeUp { dy, .. } if dy >= 500));
}

#[test]
fn focaltech_and_i2c_hid_2finger_pinch_to_zoom() {
    let mut raw = [0u8; 1 + 12];
    raw[0] = 2;
    raw[1] = (200 >> 8) as u8;
    raw[2] = (200 & 0xFF) as u8;
    raw[3] = (0 << 4) | ((1000 >> 8) as u8);
    raw[4] = (1000 & 0xFF) as u8;
    raw[5] = 64;
    raw[7] = (400 >> 8) as u8;
    raw[8] = (400 & 0xFF) as u8;
    raw[9] = (1 << 4) | ((1000 >> 8) as u8);
    raw[10] = (1000 & 0xFF) as u8;
    raw[11] = 64;

    let f0 = FocalTechFt5xHw::decode_packet(&raw).unwrap();
    assert_eq!(f0.count, 2);

    raw[7] = (600 >> 8) as u8;
    raw[8] = (600 & 0xFF) as u8;
    let f1 = FocalTechFt5xHw::decode_packet(&raw).unwrap();

    let mut eng = new_focaltech_engine(None, 1080, 2340);
    let _ = eng.process_frame(&f0);
    let (ev, g) = eng.process_frame(&f1);
    assert_eq!(ev.unwrap().kind, INPUT_KIND_TOUCH_PINCH);
    assert!(matches!(g, TouchGesture::PinchZoom { delta_px, .. } if delta_px > 150));

    let mut hid = [0u8; 10];
    hid[3] = 1;
    hid[4] = 0b0000_0011;
    hid[5..7].copy_from_slice(&16384u16.to_le_bytes());
    hid[7..9].copy_from_slice(&16384u16.to_le_bytes());
    hid[9] = 90;
    let hf = I2cHidTouchHw::decode_report(&hid).unwrap();
    assert_eq!(hf.count, 1);
    assert_eq!(hf.points[0].tracking_id, 1);
}

#[test]
fn ten_finger_slot_tracker_tracks_independent_ids_and_releases_individual_fingers() {
    let mut eng = new_goodix_engine(None, 1080, 2400);
    let mut f10 = TouchFrame::empty();
    f10.count = 10;
    for i in 0..10u8 {
        f10.points[i as usize] = TouchPoint {
            tracking_id: 10 + i,
            active: true,
            x: (i as u16) * 100,
            y: (i as u16) * 200,
            pressure: 50 + i,
        };
    }
    let _ = eng.process_frame(&f10);
    assert_eq!(eng.active_fingers(), 10);
    let s4 = eng.finger_slot(14).expect("tracking_id 14 must exist");
    assert_eq!(s4.pressure, 54);

    // Move finger 14 and lift finger 12 (leaving 9 active fingers)
    let mut f9 = TouchFrame::empty();
    for i in 0..10u8 {
        if i == 2 {
            continue; // lift tracking_id 12
        }
        let mut pt = f10.points[i as usize];
        if i == 4 {
            pt.x = 700;
            pt.y = 1800;
        }
        f9.points[f9.count] = pt;
        f9.count += 1;
    }
    let _ = eng.process_frame(&f9);
    assert_eq!(eng.active_fingers(), 9);
    assert!(eng.finger_slot(12).is_none());
    let s4_moved = eng.finger_slot(14).unwrap();
    // Original start coordinates preserved while last coordinates updated
    assert_eq!(s4_moved.start_x, s4.start_x);
    assert_ne!(s4_moved.last_x, s4_moved.start_x);
}

#[test]
fn deg90_and_deg270_rotation_preserves_full_landscape_aspect_ratio() {
    // Portrait sensor (1080 x 2400) rotated into Landscape screen (2400 x 1080)
    let eng90 = TouchEngine::new(GoodixGt9xxHw::new(None), 2400, 1080, PanelRotation::Deg90);
    // Raw (0, 0) -> top-right (2399, 0)
    assert_eq!(eng90.map_coords(0, 0), (2399, 0));
    // Raw (1080, 2400) -> bottom-left (0, 1079)
    assert_eq!(eng90.map_coords(1080, 2400), (0, 1079));
    // Raw (540, 1200) -> exact center (~1199, 539)
    let (cx, cy) = eng90.map_coords(540, 1200);
    assert!((1198..=1201).contains(&cx));
    assert!((538..=541).contains(&cy));

    let eng270 = TouchEngine::new(GoodixGt9xxHw::new(None), 2400, 1080, PanelRotation::Deg270);
    // Raw (0, 0) -> bottom-left (0, 1079)
    assert_eq!(eng270.map_coords(0, 0), (0, 1079));
    // Raw (1080, 2400) -> top-right (2399, 0)
    assert_eq!(eng270.map_coords(1080, 2400), (2399, 0));
}

#[test]
fn designware_init_tx_abrt_and_multi_controller_i2c_paths() {
    let mut regs_mem = vec![0u8; 0x1000];
    let base = regs_mem.as_mut_ptr() as u64;
    let regs = MmioRegion::new(base);

    let bus = MmioI2cBus::with_kind(Some(base), I2cControllerKind::DesignWare);
    bus.init_designware(0x5D, 60, 130).expect("init_designware");
    assert_eq!(regs.read32(DW_IC_CON), DW_CON_MASTER_FAST_RESTART);
    assert_eq!(regs.read32(DW_IC_FS_SCL_HCNT), 60);
    assert_eq!(regs.read32(DW_IC_FS_SCL_LCNT), 130);
    assert_eq!(regs.read32(DW_IC_TAR), 0x5D);
    assert_eq!(regs.read32(DW_IC_ENABLE), 1);

    // Simulate TX_ABRT -> transfer must fail cleanly with HalError::Unsupported
    regs.write32(DW_IC_RAW_INTR_STAT, DW_INTR_TX_ABRT);
    let mut out = [0u8; 2];
    assert_eq!(bus.read_reg8(0x5D, 0x02, &mut out), Err(HalError::Unsupported));

    // Clear abort, set TFNF + RFNE -> read succeeds and reads DATA_CMD
    regs.write32(DW_IC_RAW_INTR_STAT, 0);
    regs.write32(DW_IC_STATUS, DW_STATUS_TFNF | DW_STATUS_RFNE);
    bus.read_reg8(0x5D, 0x02, &mut out).expect("dw read_reg8");

    // Qualcomm GENI QUPv3 write path
    let mut geni_mem = vec![0u8; 0x1000];
    let gbase = geni_mem.as_mut_ptr() as u64;
    let gregs = MmioRegion::new(gbase);
    gregs.write32(GENI_M_IRQ_STATUS, GENI_M_IRQ_CMD_DONE);
    let qbus = MmioI2cBus::with_kind(Some(gbase), I2cControllerKind::QualcommGeniQup);
    qbus.write(0x38, &[0x02, 0x00]).expect("geni write");
    assert_eq!(gregs.read32(GENI_I2C_TX_TRANS_LEN), 2);
    assert_eq!(gregs.read32(GENI_M_CMD0), GENI_OP_I2C_WRITE | (0x38 << 9));

    // Apple I2C path: NACK in SMSTA rejects cleanly
    let mut apple_mem = vec![0u8; 0x100];
    let abase = apple_mem.as_mut_ptr() as u64;
    let aregs = MmioRegion::new(abase);
    let abus = MmioI2cBus::with_kind(Some(abase), I2cControllerKind::AppleI2c);
    abus.write(0x2C, &[0x01]).expect("apple write");
    aregs.write32(APPLE_I2C_SMSTA, APPLE_SMSTA_MTN);
    assert_eq!(abus.write(0x2C, &[0x01]), Err(HalError::Unsupported));
}

#[test]
fn i2c_hid_30byte_descriptor_validation_and_reset_command_encoding() {
    let mut raw = [0u8; 30];
    raw[0..2].copy_from_slice(&30u16.to_le_bytes()); // wHIDDescLength
    raw[2..4].copy_from_slice(&0x0100u16.to_le_bytes()); // bcdVersion 1.00
    raw[4..6].copy_from_slice(&256u16.to_le_bytes()); // wReportDescLength
    raw[6..8].copy_from_slice(&0x0002u16.to_le_bytes()); // wReportDescRegister
    raw[8..10].copy_from_slice(&0x0003u16.to_le_bytes()); // wInputRegister
    raw[10..12].copy_from_slice(&64u16.to_le_bytes()); // wMaxInputLength
    raw[16..18].copy_from_slice(&0x0005u16.to_le_bytes()); // wCommandRegister
    raw[18..20].copy_from_slice(&0x0006u16.to_le_bytes()); // wDataRegister
    raw[20..22].copy_from_slice(&0x04F3u16.to_le_bytes()); // wVendorID (Elan)
    raw[22..24].copy_from_slice(&0x2A12u16.to_le_bytes()); // wProductID

    let desc = I2cHidTouchHw::parse_hid_descriptor(&raw).expect("valid 30B descriptor");
    let in_reg = desc.w_input_register;
    let cmd_reg = desc.w_command_register;
    let vid = desc.w_vendor_id;
    assert_eq!(in_reg, 0x0003);
    assert_eq!(cmd_reg, 0x0005);
    assert_eq!(vid, 0x04F3);

    // Wrong descriptor length must be rejected
    raw[0..2].copy_from_slice(&28u16.to_le_bytes());
    assert_eq!(
        I2cHidTouchHw::parse_hid_descriptor(&raw),
        Err(HalError::Unsupported)
    );

    // Verify RESET and SET_POWER command wire encoding
    assert_eq!(
        I2cHidTouchHw::build_command_packet(0x0005, I2C_HID_OP_SET_POWER, I2C_HID_POWER_ON),
        [0x05, 0x00, 0x00, 0x08]
    );
    assert_eq!(
        I2cHidTouchHw::build_command_packet(0x0005, I2C_HID_OP_RESET, 0),
        [0x05, 0x00, 0x00, 0x01]
    );
}
