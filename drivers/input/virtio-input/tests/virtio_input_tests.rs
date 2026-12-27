use core::mem::size_of;
use drv_virtio_input::*;
use kernel_driver_kit::pci_crtp::PciDriverHw;
use kernel_driver_kit::{DriverKind, DriverMeta};

#[test]
fn virtio_input_event_is_exactly_8_bytes() {
    assert_eq!(size_of::<VirtioInputEvent>(), 8);
    assert_eq!(VirtioInputHw::NAME, "virtio-input");
    assert_eq!(VirtioInputHw::KIND, DriverKind::Input);
    assert_eq!(VirtioInputHw::VENDOR_ID, 0x1AF4);
    assert_eq!(VirtioInputHw::DEVICE_IDS, &[0x1052]);
}

#[test]
fn evdev_key_decoding_covers_alpha_digits_punctuation_and_shift() {
    assert_eq!(evdev_key_to_ascii(30, false), Some(b'a'));
    assert_eq!(evdev_key_to_ascii(30, true), Some(b'A'));
    assert_eq!(evdev_key_to_ascii(44, false), Some(b'z'));
    assert_eq!(evdev_key_to_ascii(44, true), Some(b'Z'));
    assert_eq!(evdev_key_to_ascii(2, false), Some(b'1'));
    assert_eq!(evdev_key_to_ascii(11, false), Some(b'0'));
    assert_eq!(evdev_key_to_ascii(12, false), Some(b'-'));
    assert_eq!(evdev_key_to_ascii(12, true), Some(b'_'));
    assert_eq!(evdev_key_to_ascii(13, false), Some(b'='));
    assert_eq!(evdev_key_to_ascii(39, true), Some(b':'));
    assert_eq!(evdev_key_to_ascii(52, false), Some(b'.'));
    assert_eq!(evdev_key_to_ascii(53, false), Some(b'/'));
    assert_eq!(evdev_key_to_ascii(KEY_SPACE, false), Some(b' '));
    assert_eq!(evdev_key_to_ascii(KEY_ENTER, false), Some(b'\n'));
    assert_eq!(evdev_key_to_ascii(KEY_BACKSPACE, false), Some(0x08));

    // PS/2 Set-1 make vs break code
    assert_eq!(ps2_set1_to_ascii(30, false), Some(b'a'));
    assert_eq!(ps2_set1_to_ascii(30 | 0x80, false), None);

    // decode_event handles press vs release, Enter, Backspace, and mouse buttons
    assert_eq!(
        VirtioInputHw::decode_event(
            VirtioInputEvent {
                ev_type: EV_KEY,
                code: 30,
                value: 1,
            },
            1280,
            720,
            true,
        ),
        Some(DecodedInputEvent::KeyChar(b'A'))
    );
    assert_eq!(
        VirtioInputHw::decode_event(
            VirtioInputEvent {
                ev_type: EV_KEY,
                code: 30,
                value: 0,
            },
            1280,
            720,
            true,
        ),
        None
    );
    assert_eq!(
        VirtioInputHw::decode_event(
            VirtioInputEvent {
                ev_type: EV_KEY,
                code: KEY_ENTER,
                value: 1,
            },
            1280,
            720,
            false,
        ),
        Some(DecodedInputEvent::KeyEnter)
    );
    assert_eq!(
        VirtioInputHw::decode_event(
            VirtioInputEvent {
                ev_type: EV_KEY,
                code: KEY_BACKSPACE,
                value: 1,
            },
            1280,
            720,
            false,
        ),
        Some(DecodedInputEvent::KeyBackspace)
    );
    assert_eq!(
        VirtioInputHw::decode_event(
            VirtioInputEvent {
                ev_type: EV_KEY,
                code: BTN_LEFT,
                value: 1,
            },
            1280,
            720,
            false,
        ),
        Some(DecodedInputEvent::MouseButton {
            left: true,
            pressed: true,
        })
    );
}

#[test]
fn ev_abs_tablet_coordinate_scaling_maps_0_to_32767_onto_screen() {
    assert_eq!(scale_abs_coord(0, 1280), 0);
    assert_eq!(scale_abs_coord(16384, 1280), 640);
    assert_eq!(scale_abs_coord(32767, 1280), 1279);
    assert_eq!(scale_abs_coord(0, 720), 0);
    assert_eq!(scale_abs_coord(16384, 720), 360);
    assert_eq!(scale_abs_coord(32767, 720), 719);
    // Out-of-range inputs clamp cleanly
    assert_eq!(scale_abs_coord(-50, 1280), 0);
    assert_eq!(scale_abs_coord(50_000, 1280), 1279);
    assert_eq!(scale_abs_coord(16384, 0), 0);

    assert_eq!(
        VirtioInputHw::decode_event(
            VirtioInputEvent {
                ev_type: EV_ABS,
                code: ABS_X,
                value: 16384,
            },
            1280,
            720,
            false,
        ),
        Some(DecodedInputEvent::MouseMoveAbs { x: 640, y: 0 })
    );
    assert_eq!(
        VirtioInputHw::decode_event(
            VirtioInputEvent {
                ev_type: EV_ABS,
                code: ABS_Y,
                value: 32767,
            },
            1280,
            720,
            false,
        ),
        Some(DecodedInputEvent::MouseMoveAbs { x: 0, y: 719 })
    );
}
