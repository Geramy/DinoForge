//! Deterministic host tests for Nintendo Switch 1 physical input drivers:
//! - Tegra210 I2C Normal & Packet Mode transactions
//! - STMicroelectronics FingerTip S (`FTS4`, `0x49`) touch decoding & `TouchEngine` gestures
//! - Switch 1 console buttons (`Vol+` GPIO_X6, `Vol-` GPIO_X7, `Power` MAX77620)
//! - Switch 1 Joy-Con Rail wired handshake & `0x30` HID -> `InputEventAbi` translation

use drv_touch_hid::*;

#[test]
fn stm_fts4_decodes_enter_motion_leave_and_edge_compensation() {
    let mut engine = new_stm_fts4_engine(None, TegraTouchAuxMmio::default(), 1280, 720);

    // Center touch: raw_x = 640 (0x280), raw_y = 360 (0x168), low z (not palm)
    let raw_enter = [
        (0u8 << 4) | FTS4_EV_MULTI_TOUCH_ENTER,
        (640u16 >> 4) as u8,
        (360u16 >> 4) as u8,
        (((640u16 & 0x0F) as u8) << 4) | ((360u16 & 0x0F) as u8),
        0x20,
        0x00,
        0x10,
        0x00,
    ];
    let dec = StmFts4TouchHw::decode_event(&raw_enter);
    let frame_down = engine.hw.apply_event(dec).expect("enter produces frame");
    assert_eq!(frame_down.count, 1);
    let (ev_down, _) = engine.process_frame(&frame_down);
    let ev_down = ev_down.expect("TouchDown event");
    assert_eq!(ev_down.kind, INPUT_KIND_TOUCH_DOWN);
    assert!((600..=680).contains(&ev_down.a));
    assert!((320..=400).contains(&ev_down.b));

    // Edge clamp check (raw 0 -> 0, raw 1279 -> 1279)
    assert_eq!(StmFts4TouchHw::compensate_coords(0, 0), (0, 0));
    assert_eq!(StmFts4TouchHw::compensate_coords(1279, 719), (1279, 719));

    // Palm rejection: huge z (> 500) lifts contact instead of registering click
    let raw_palm = [
        (0u8 << 4) | FTS4_EV_MULTI_TOUCH_MOTION,
        (640u16 >> 4) as u8,
        (360u16 >> 4) as u8,
        0x00,
        0xFF,
        0x0F,
        0x10,
        0x00,
    ];
    match StmFts4TouchHw::decode_event(&raw_palm) {
        Fts4DecodedEvent::Contact { palm, .. } => assert!(palm),
        other => panic!("expected palm contact, got {:?}", other),
    }

    // Leave event -> TouchUp + Tap gesture
    let raw_leave = [FTS4_EV_MULTI_TOUCH_LEAVE, 0, 0, 0, 0, 0, 0, 0];
    let frame_up = engine
        .hw
        .apply_event(StmFts4TouchHw::decode_event(&raw_leave))
        .expect("leave produces empty frame");
    assert_eq!(frame_up.count, 0);
    let (ev_up, gesture) = engine.process_frame(&frame_up);
    assert_eq!(ev_up.expect("TouchUp").kind, INPUT_KIND_TOUCH_UP);
    assert!(matches!(gesture, TouchGesture::Tap { .. }));
}

#[test]
fn switch1_console_buttons_emit_edge_triggered_hw_button_events() {
    let mut btns = SwitchConsoleButtonsHw::new(None, None, None);
    assert!(btns.poll_event().is_none());

    // Press Vol+ and Power simultaneously
    btns.sample_states(true, false, true);
    let e1 = btns.poll_event().expect("VolUp press");
    assert_eq!(e1.kind, INPUT_KIND_HW_BUTTON);
    assert_eq!(e1.a, HW_BTN_VOL_UP);
    assert_eq!(e1.b, HW_BTN_ACTION_PRESS);

    let e2 = btns.poll_event().expect("Power press");
    assert_eq!(e2.kind, INPUT_KIND_HW_BUTTON);
    assert_eq!(e2.a, HW_BTN_POWER);
    assert_eq!(e2.b, HW_BTN_ACTION_PRESS);

    // Release Power, press Vol-
    btns.sample_states(true, true, false);
    let e3 = btns.poll_event().expect("VolDown press");
    assert_eq!(e3.a, HW_BTN_VOL_DOWN);
    assert_eq!(e3.b, HW_BTN_ACTION_PRESS);

    let e4 = btns.poll_event().expect("Power release");
    assert_eq!(e4.a, HW_BTN_POWER);
    assert_eq!(e4.b, HW_BTN_ACTION_RELEASE);
}

#[test]
fn switch1_joycon_wired_handshake_and_hid_report_translation() {
    let mut jc = SwitchJoyConRailHw::new(None, None, TegraRailAuxMmio::default(), 1280, 720);
    assert!(!jc.right_connected());

    // Walk Right Joy-Con wired init replies
    let mut pkt = [0u8; 32];
    pkt[0..3].copy_from_slice(&[0x19, 0x81, 0x03]);
    pkt[5] = 0xA5; // Handshake reply
    jc.process_wired_reply(false, &pkt[..12], 1000);

    pkt[5] = 0x94; // Init reply
    pkt[6] = 0x01; // GET_INFO
    pkt[9] = 0x00;
    pkt[12] = 0x02; // Right Joy-Con type
    jc.process_wired_reply(false, &pkt[..19], 2000);

    pkt[6] = 0x20; // SET_BRATE 3M
    jc.process_wired_reply(false, &pkt[..12], 3000);

    pkt[6] = 0x11; // HID_DISC
    pkt[9] = 0x0F;
    jc.process_wired_reply(false, &pkt[..12], 4000);

    pkt[6] = 0x10; // HID_CONN
    pkt[9] = 0x00;
    jc.process_wired_reply(false, &pkt[..12], 5000);

    pkt[6] = 0x12; // SET_HIDRATE
    jc.process_wired_reply(false, &pkt[..12], 6000);
    assert!(jc.right_connected());

    // Send Right Joy-Con 0x30 HID input report with A button pressed (bit 3 in byte 3)
    let mut hid_r = [0u8; 24];
    hid_r[0..3].copy_from_slice(&[0x19, 0x81, 0x03]);
    hid_r[5] = 0x92; // JC_WIRED_HID
    hid_r[12] = 0x30; // JC_HID_INPUT_RPT
    hid_r[15] = 1 << 3; // A button
    jc.process_wired_reply(false, &hid_r, 7000);

    let click_ev = jc.poll_input_event().expect("A button -> left mouse down");
    assert_eq!(click_ev.kind, 5);
    assert_eq!(click_ev.a, 1);
    assert_eq!(click_ev.b, 1);

    // Left Joy-Con D-pad Right pressed (bit 18 -> byte 5 bit 2) moves cursor right
    let mut hid_l = [0u8; 24];
    hid_l[0..3].copy_from_slice(&[0x19, 0x81, 0x03]);
    hid_l[5] = 0x92;
    hid_l[12] = 0x30;
    hid_l[17] = 1 << 2; // BTN_RIGHT (bit 18)
    // Neutral left stick (2048, 2048)
    hid_l[18] = 0x00;
    hid_l[19] = 0x08;
    hid_l[20] = 0x80;
    jc.process_wired_reply(true, &hid_l, 8000);

    let move_ev = jc.poll_input_event().expect("D-pad right -> MouseMove");
    assert_eq!(move_ev.kind, 4);
    assert!(move_ev.a > 640);
}
