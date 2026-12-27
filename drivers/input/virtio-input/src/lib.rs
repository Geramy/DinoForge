#![no_std]

//! Modern VirtIO 1.0+ PCI MMIO Input driver (`virtio-input`, PCI `0x1AF4:0x1052`)
//! implementing the CRTP `DriverMeta` + `PciDriverHw` pattern, plus arch-agnostic
//! Linux `EV_KEY` / PS/2 Set-1 scancode and `EV_ABS` tablet coordinate decoding.

pub mod device;
pub mod evdev;

pub use device::VirtioInputHw;
pub use evdev::{
    ABS_MAX, ABS_X, ABS_Y, BTN_LEFT, BTN_RIGHT, DecodedInputEvent, EV_ABS, EV_KEY, EV_REL, EV_SYN,
    KEY_BACKSPACE, KEY_ENTER, KEY_ESC, KEY_LEFTSHIFT, KEY_RIGHTSHIFT, KEY_SPACE, KEY_TAB, REL_X,
    REL_Y, VirtioInputEvent, evdev_key_to_ascii, is_shift_key, ps2_set1_to_ascii, scale_abs_coord,
};
