use drv_touch_hid::*;
use kernel_driver_kit::hid_crtp::{
    HidEngine, HidKind, HidRotation, HidTransport, MOD_CTRL, MOD_SHIFT,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

#[test]
fn apple_m5_spi_hid_crc16_keyboard_and_force_touch_trackpad_in_hid_engine() {
    assert_eq!(AppleSpiHidHw::NAME, "apple-m5-spi-hid");
    assert_eq!(AppleSpiHidHw::KIND, DriverKind::Input);

    // Back with a live 4 KiB mock Apple SPI MMIO window to verify register init + power toggle
    let mut spi_mmio = vec![0u8; 0x1000];
    let spi_base = spi_mmio.as_mut_ptr() as u64;
    let regs = MmioRegion::new(spi_base);

    let hw = AppleSpiHidHw::new(Some(spi_base));
    let mut eng = HidEngine::new(hw);

    let desc = eng.descriptor();
    assert_eq!(desc.name, "apple-m5-spi-hid");
    assert_eq!(desc.vendor, "Apple");
    assert_eq!(desc.transport, HidTransport::AppleSpiHid);
    assert_eq!(desc.kind, HidKind::ComboKeyboardTrackpad);
    assert_eq!(desc.max_x, APPLE_SPI_TRACKPAD_MAX_X);
    assert_eq!(desc.max_y, APPLE_SPI_TRACKPAD_MAX_Y);
    assert!(desc.supports_pressure);
    assert_eq!(desc.max_pressure, APPLE_SPI_FORCE_TOUCH_MAX);

    eng.init().expect("init Apple SPI HID");
    assert!(eng.is_initialized());
    assert_eq!(regs.read32(APPLE_SPI_CFG), APPLE_SPI_CFG_MASTER_8BIT);
    assert_eq!(regs.read32(APPLE_SPI_CTRL), APPLE_SPI_CTRL_RUN);

    // 1. Corrupted CRC-16 SPI packet must be rejected cleanly
    let kb_payload = [0x03u8, 0x00, 0x04, 0x16, 0x00, 0x00, 0x00, 0x00]; // L-Ctrl + L-Shift + 'a' + 's'
    let mut wire = [0u8; 64];
    let n = encode_apple_spi_packet(
        APPLE_SPI_PKT_TYPE_READ,
        APPLE_SPI_DEV_KEYBOARD,
        &kb_payload,
        &mut wire,
    )
    .expect("encode kb packet");
    wire[n - 1] ^= 0xFF; // corrupt CRC
    assert_eq!(eng.hw.feed_spi_packet(&wire[..n]), Err(HalError::Unsupported));
    assert_eq!(eng.hw.crc_errors(), 1);

    // 2. Valid keyboard packet -> press events for 0x04 ('a') and 0x16 ('s') with CTRL|SHIFT
    wire[n - 1] ^= 0xFF; // restore CRC
    assert_eq!(
        eng.hw.feed_spi_packet(&wire[..n]).expect("valid kb packet"),
        APPLE_SPI_DEV_KEYBOARD
    );
    assert_eq!(eng.poll_keys().expect("poll keys"), 2);
    let k0 = eng.pop_key().expect("key 0");
    assert_eq!(k0.scancode, 0x04);
    assert!(k0.pressed);
    assert_eq!(k0.modifiers, MOD_CTRL | MOD_SHIFT);
    let k1 = eng.pop_key().expect("key 1");
    assert_eq!(k1.scancode, 0x16);
    assert!(k1.pressed);

    // Release 's' while keeping 'a' held
    let kb_release = [0x01u8, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];
    let n_rel = encode_apple_spi_packet(
        APPLE_SPI_PKT_TYPE_READ,
        APPLE_SPI_DEV_KEYBOARD,
        &kb_release,
        &mut wire,
    )
    .expect("encode release");
    eng.hw.feed_spi_packet(&wire[..n_rel]).expect("feed release");
    assert_eq!(eng.poll_keys().expect("poll release"), 1);
    let kr = eng.pop_key().expect("released key");
    assert_eq!(kr.scancode, 0x16);
    assert!(!kr.pressed);
    assert_eq!(kr.modifiers, MOD_CTRL);

    // 3. Force Touch multi-touch trackpad packet (2 fingers + Force Click stage 2 @ 3100)
    let mut tp_payload = [0u8; 4 + 2 * 8];
    tp_payload[0] = 0x01; // primary button
    tp_payload[1..3].copy_from_slice(&3100u16.to_le_bytes()); // Force Click pressure
    tp_payload[3] = 2; // 2 contacts
    // Contact 0: id=1, active=1, (4000, 2500), pressure=1800 (clamped up to global force 3100)
    tp_payload[4] = 1;
    tp_payload[5] = 1;
    tp_payload[6..8].copy_from_slice(&4000u16.to_le_bytes());
    tp_payload[8..10].copy_from_slice(&2500u16.to_le_bytes());
    tp_payload[10..12].copy_from_slice(&1800u16.to_le_bytes());
    // Contact 1: id=2, active=1, (12000, 7500), pressure=3500
    tp_payload[12] = 2;
    tp_payload[13] = 1;
    tp_payload[14..16].copy_from_slice(&12000u16.to_le_bytes());
    tp_payload[16..18].copy_from_slice(&7500u16.to_le_bytes());
    tp_payload[18..20].copy_from_slice(&3500u16.to_le_bytes());

    let n_tp = encode_apple_spi_packet(
        APPLE_SPI_PKT_TYPE_READ,
        APPLE_SPI_DEV_TRACKPAD,
        &tp_payload,
        &mut wire,
    )
    .expect("encode trackpad");
    assert_eq!(
        eng.hw.feed_spi_packet(&wire[..n_tp]).expect("feed trackpad"),
        APPLE_SPI_DEV_TRACKPAD
    );
    assert_eq!(eng.hw.force_touch_pressure(), 3100);
    assert_eq!(eng.hw.click_stage(), 2); // Deep Force Click!

    let active = eng.poll_contacts().expect("poll trackpad contacts");
    assert_eq!(active, 2);
    let c0 = eng.contacts()[0].expect("contact 0");
    assert_eq!(c0.id, 1);
    assert_eq!((c0.x, c0.y), (4000, 2500));
    assert_eq!(c0.pressure, 3100);
    let c1 = eng.contacts()[1].expect("contact 1");
    assert_eq!(c1.id, 2);
    assert_eq!((c1.x, c1.y), (12000, 7500));
    assert_eq!(c1.pressure, 3500);

    // Suspend power disables SPI run bit & suppresses polls
    eng.set_power(false).expect("suspend");
    assert!(!eng.is_awake());
    assert_eq!(regs.read32(APPLE_SPI_CTRL), 0);
    assert_eq!(eng.poll_contacts().expect("poll asleep"), 0);
}

#[test]
fn wacom_spen_s25_ultra_hover_pressure_tilt_dock_and_rotation_in_hid_engine() {
    assert_eq!(WacomSpenHw::NAME, "wacom-spen-s25u");
    assert_eq!(WacomSpenHw::KIND, DriverKind::Input);

    let hw = WacomSpenHw::new(None);
    let mut eng = HidEngine::new(hw);

    let desc = eng.descriptor();
    assert_eq!(desc.name, "wacom-spen-s25u");
    assert_eq!(desc.vendor, "Wacom");
    assert_eq!(desc.transport, HidTransport::WacomEmrI2c);
    assert_eq!(desc.kind, HidKind::Stylus);
    assert_eq!(desc.addr_or_cs, WACOM_SPEN_I2C_ADDR as u16); // 0x56
    assert_eq!(desc.max_x, 1440);
    assert_eq!(desc.max_y, 3120);
    assert!(desc.supports_pressure);
    assert_eq!(desc.max_pressure, 4095);

    eng.init().expect("init Wacom S-Pen");
    assert!(eng.is_initialized());
    assert_eq!(eng.hw.dock_state(), SpenDockState::Undocked);

    // 1. Air hover with side button pressed at center (raw 7200, 15600 -> pixel 720, 1560)
    let hover_pkt = encode_wacom_emr_report(
        WACOM_FLAG_IN_RANGE | WACOM_FLAG_SIDE_BUTTON,
        7200,
        15600,
        500, // ignored while hovering (tip_down == false)
        -15,
        22,
        false,
    );
    eng.hw.feed_raw_report(hover_pkt).expect("feed hover");
    let s_hover = eng
        .poll_stylus()
        .expect("poll hover")
        .expect("stylus hover sample");
    assert!(s_hover.hover);
    assert!(!s_hover.tip_down);
    assert!(s_hover.button_pressed);
    assert_eq!(s_hover.pressure, 0);
    assert_eq!((s_hover.x, s_hover.y), (720, 1560));
    assert_eq!((s_hover.tilt_x, s_hover.tilt_y), (-15, 22));

    // 2. Tip down with full 4096-level pressure (4095) at bottom-right corner (14400, 31200)
    let draw_pkt = encode_wacom_emr_report(
        WACOM_FLAG_IN_RANGE | WACOM_FLAG_TIP,
        14400,
        31200,
        4095,
        30,
        -45,
        false,
    );
    eng.hw.feed_raw_report(draw_pkt).expect("feed draw");
    let s_draw = eng
        .poll_stylus()
        .expect("poll draw")
        .expect("stylus draw sample");
    assert!(s_draw.tip_down);
    assert!(!s_draw.hover);
    assert!(!s_draw.button_pressed);
    assert_eq!(s_draw.pressure, 4095);
    assert_eq!((s_draw.x, s_draw.y), (1440, 3120));
    assert_eq!(eng.normalize_pressure(s_draw.pressure), 65535);
    assert_eq!(eng.stylus_pending(), 2);
    assert_eq!(eng.pop_stylus(), Some(s_hover));
    assert_eq!(eng.pop_stylus(), Some(s_draw));

    // 3. Docked / inserted Hall-sensor state suppresses spurious pen samples
    let docked_pkt = encode_wacom_emr_report(WACOM_FLAG_IN_RANGE, 1000, 1000, 0, 0, 0, true);
    eng.hw.feed_raw_report(docked_pkt).expect("feed docked");
    assert_eq!(eng.poll_stylus().expect("poll docked"), None);
    assert!(eng.hw.is_docked());
    assert_eq!(eng.hw.dock_state(), SpenDockState::Docked);

    // 4. Landscape 90-degree rotation via shared HidEngine::set_rotation
    eng.set_rotation(HidRotation::Deg90);
    let rot_pkt = encode_wacom_emr_report(WACOM_FLAG_TIP | WACOM_FLAG_IN_RANGE, 0, 0, 2048, 0, 0, false);
    eng.hw.feed_raw_report(rot_pkt).expect("feed rotated");
    let s_rot = eng
        .poll_stylus()
        .expect("poll rotated")
        .expect("rotated sample");
    assert_eq!(eng.hw.dock_state(), SpenDockState::Undocked);
    assert_eq!((s_rot.x, s_rot.y), (3120, 0));
    assert_eq!(s_rot.pressure, 2048);
}

#[test]
fn wacom_spen_live_geni_i2c_mmio_wake_and_sleep() {
    let mut geni_mem = vec![0u8; 0x1000];
    let gbase = geni_mem.as_mut_ptr() as u64;
    let gregs = MmioRegion::new(gbase);
    gregs.write32(GENI_M_IRQ_STATUS, GENI_M_IRQ_CMD_DONE);

    let hw = WacomSpenHw::with_controller(Some(gbase), I2cControllerKind::QualcommGeniQup);
    let mut eng = HidEngine::new(hw);
    eng.init().expect("GENI I2C wake write");
    // Verify GENI I2C write targeted Wacom 7-bit address 0x56
    assert_eq!(
        gregs.read32(GENI_M_CMD0),
        GENI_OP_I2C_WRITE | ((WACOM_SPEN_I2C_ADDR as u32) << 9)
    );
    assert_eq!(gregs.read32(GENI_I2C_TX_TRANS_LEN), 2);

    gregs.write32(GENI_M_IRQ_STATUS, GENI_M_IRQ_CMD_DONE);
    eng.set_power(false).expect("GENI I2C sleep write");
    assert!(!eng.is_awake());
}

#[test]
fn nintendo_switch_joycon_rail_uart_handshake_rumble_sticks_imu_and_hid_mapping() {
    assert_eq!(JoyConRailHw::NAME, "nintendo-switch-joycon-rail");
    assert_eq!(JoyConRailHw::KIND, DriverKind::Input);
    assert_eq!(TEGRA_UART_B_LEFT_RAIL_BASE, 0x7000_6040);
    assert_eq!(TEGRA_UART_C_RIGHT_RAIL_BASE, 0x7000_6200);
    assert_eq!(JOYCON_RAIL_MAGIC, [0x19, 0x01, 0x03]);

    // Verify 12-bit analog stick pack/unpack round-trip
    let packed = encode_stick_12bit(0x0ABC, 0x0567);
    assert_eq!(decode_stick_12bit(packed), (0x0ABC, 0x0567));

    // Mock 16550 UART MMIO windows for Left (UART-B) and Right (UART-C) Joy-Con rails
    let mut left_uart = vec![0u8; 0x40];
    let mut right_uart = vec![0u8; 0x40];
    let lbase = left_uart.as_mut_ptr() as u64;
    let rbase = right_uart.as_mut_ptr() as u64;
    let lregs = MmioRegion::new(lbase);
    let rregs = MmioRegion::new(rbase);
    lregs.write8(UART_REG_LSR, UART_LSR_THRE);
    rregs.write8(UART_REG_LSR, UART_LSR_THRE);

    let mut jc: JoyConRailDevice = open_joycon_rail(Some(lbase), Some(rbase));
    jc.init().expect("init Joy-Con rails");
    assert_eq!(jc.hw.baud_rate(JoyConSide::Left), JOYCON_BAUD_INIT);
    assert_eq!(jc.hw.baud_rate(JoyConSide::Right), JOYCON_BAUD_INIT);
    assert_eq!(lregs.read8(UART_REG_LCR), UART_LCR_8N1);
    assert_eq!(rregs.read8(UART_REG_LCR), UART_LCR_8N1);

    // 1. Handshake (0x01) switches rail UART from 1 Mbps -> 3 Mbps and attaches both rails
    jc.hw
        .handshake_rail(JoyConSide::Left)
        .expect("Left handshake");
    jc.hw
        .handshake_rail(JoyConSide::Right)
        .expect("Right handshake");
    assert!(jc.hw.is_attached(JoyConSide::Left));
    assert!(jc.hw.is_attached(JoyConSide::Right));
    assert_eq!(jc.hw.baud_rate(JoyConSide::Left), JOYCON_BAUD_HIGH);
    assert_eq!(jc.hw.baud_rate(JoyConSide::Right), JOYCON_BAUD_HIGH);

    // 2. HD Rumble LRA payload (0x10)
    let rumble = [0x90, 0x01, 0x40, 0x72, 0x90, 0x01, 0x40, 0x72];
    jc.hw
        .send_hd_rumble(JoyConSide::Right, rumble)
        .expect("HD rumble TX");
    assert_eq!(jc.hw.last_rumble_payload(JoyConSide::Right), rumble);

    // 3. Corrupted CRC-8 packet is cleanly rejected
    let buttons = JoyConButtons(JoyConButtons::A | JoyConButtons::ZR | JoyConButtons::HOME);
    let lstick = JoyConStick { x: 3200, y: 2800 }; // right & up -> cursor moves +X, -Y
    let rstick = JoyConStick { x: 1024, y: 3072 };
    let imu = JoyConImuSample {
        accel: [120, -45, 4096],
        gyro: [15, -30, 60],
    };
    let report = build_joycon_input_report_payload(buttons, lstick, rstick, imu);
    let mut wire = [0u8; 64];
    let n = encode_joycon_rail_packet(JOYCON_REPORT_FULL_INPUT, &report, &mut wire)
        .expect("encode 0x30");
    wire[n - 1] ^= 0xFF; // corrupt CRC-8
    assert_eq!(
        jc.hw.feed_rail_packet(JoyConSide::Left, &wire[..n]),
        Err(HalError::Unsupported)
    );
    assert_eq!(jc.hw.crc_errors(), 1);

    // 4. Valid 0x30 full input report updates buttons, sticks, IMU, HidKeyEvent queue, and cursor
    wire[n - 1] ^= 0xFF; // restore CRC-8
    assert_eq!(
        jc.hw
            .feed_rail_packet(JoyConSide::Left, &wire[..n])
            .expect("feed valid 0x30"),
        JOYCON_REPORT_FULL_INPUT
    );
    assert_eq!(jc.hw.buttons(), buttons);
    assert_eq!(jc.hw.left_stick(), lstick);
    assert_eq!(jc.hw.right_stick(), rstick);
    assert_eq!(jc.hw.imu(), imu);

    // 3 newly pressed buttons -> 3 HidKeyEvents (A=0x28, ZR=0x2C, HOME=0x4A)
    assert_eq!(jc.poll_keys().expect("poll Joy-Con keys"), 3);
    let k0 = jc.pop_key().unwrap();
    let k1 = jc.pop_key().unwrap();
    let k2 = jc.pop_key().unwrap();
    assert!(k0.pressed && k1.pressed && k2.pressed);
    assert_eq!([k0.scancode, k1.scancode, k2.scancode], [0x28, 0x2C, 0x4A]);

    // Analog stick deflection moved cursor (+X, -Y) from (640, 360) and reports as contact 0
    let (cx, cy) = jc.hw.cursor_pos();
    assert!(cx > 640);
    assert!(cy < 360);
    assert_eq!(jc.poll_contacts().expect("poll analog cursor"), 1);
    let ptr = jc.contacts()[0].expect("cursor contact");
    assert_eq!((ptr.x, ptr.y), (cx, cy));

    // Releasing HOME emits a release HidKeyEvent
    let buttons_rel = JoyConButtons(JoyConButtons::A | JoyConButtons::ZR);
    let report_rel = build_joycon_input_report_payload(
        buttons_rel,
        JoyConStick::default(),
        JoyConStick::default(),
        imu,
    );
    let n2 = encode_joycon_rail_packet(JOYCON_REPORT_FULL_INPUT, &report_rel, &mut wire).unwrap();
    jc.hw.feed_rail_packet(JoyConSide::Left, &wire[..n2]).unwrap();
    assert_eq!(jc.poll_keys().unwrap(), 1);
    let kr = jc.pop_key().unwrap();
    assert_eq!(kr.scancode, 0x4A);
    assert!(!kr.pressed);
}
