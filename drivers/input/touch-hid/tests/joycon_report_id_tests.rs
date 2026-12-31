//! Regression tests for standard and Hori wired Joy-Con report IDs.

use drv_touch_hid::{SwitchJoyConRailHw, TegraRailAuxMmio};

fn packet(command: u8, report_id: u8) -> [u8; 24] {
    let mut packet = [0u8; 24];
    packet[..3].copy_from_slice(&[0x19, 0x81, 0x03]);
    packet[5] = command;
    packet[12] = report_id;
    // The left stick is centered on X and fully deflected on Y.
    packet[19] = 0xF8;
    packet[20] = 0xFF;
    packet
}

#[test]
fn standard_hid_unsupported_id_does_not_move_cursor() {
    let mut joycon = SwitchJoyConRailHw::new(None, None, TegraRailAuxMmio::default(), 1280, 720);
    joycon.process_wired_reply(true, &packet(0x92, 0x00), 1000);
    assert!(joycon.poll_input_event(1000).is_none());
}

#[test]
fn standard_hid_input_id_still_moves_cursor() {
    let mut joycon = SwitchJoyConRailHw::new(None, None, TegraRailAuxMmio::default(), 1280, 720);
    joycon.process_wired_reply(true, &packet(0x92, 0x30), 1000);
    let event = joycon
        .poll_input_event(1000)
        .expect("standard HID movement");
    assert_eq!(event.kind, 4);
    assert!(event.b < 360);
}

#[test]
fn hori_report_id_zero_keeps_existing_layout() {
    let mut joycon = SwitchJoyConRailHw::new(None, None, TegraRailAuxMmio::default(), 1280, 720);
    joycon.process_wired_reply(true, &packet(0x9A, 0x00), 1000);
    assert_eq!(
        joycon.poll_input_event(1000).map(|event| event.kind),
        Some(4)
    );
}
