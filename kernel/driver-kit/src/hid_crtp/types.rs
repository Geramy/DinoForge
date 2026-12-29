/// Keyboard modifier bitmask constants for `HidKeyEvent::modifiers`.
pub const MOD_CTRL: u8 = 1 << 0;
pub const MOD_SHIFT: u8 = 1 << 1;
pub const MOD_ALT: u8 = 1 << 2;
pub const MOD_SUPER: u8 = 1 << 3;

/// Hardware HID bus / transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidTransport {
    I2cHid,
    UsbHid,
    AppleSpiHid,
    WacomEmrI2c,
}

/// Functional HID device category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidKind {
    Touchscreen,
    Trackpad,
    Keyboard,
    Stylus,
    ComboKeyboardTrackpad,
}

/// Panel / digitizer coordinate rotation in clockwise degrees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidRotation {
    Deg0,
    Deg90,
    Deg180,
    Deg270,
}

/// Static hardware descriptor supplied by an input/HID leaf driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidChipDescriptor {
    pub name: &'static str,
    pub vendor: &'static str,
    pub transport: HidTransport,
    pub kind: HidKind,
    pub bus_base: u64,
    pub addr_or_cs: u16,
    pub max_contacts: u8,
    pub max_x: u16,
    pub max_y: u16,
    pub supports_pressure: bool,
    pub max_pressure: u16,
    pub firmware_path: &'static str,
}

/// Multi-touch contact point reported by a touchscreen or trackpad.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TouchContact {
    pub id: u8,
    pub x: u16,
    pub y: u16,
    pub pressure: u16,
    pub active: bool,
}

/// Pen / stylus digitizer sample (Wacom EMR S Pen, USI, Apple Pencil).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StylusSample {
    pub x: u16,
    pub y: u16,
    pub pressure: u16,
    pub tilt_x: i8,
    pub tilt_y: i8,
    pub hover: bool,
    pub button_pressed: bool,
    pub tip_down: bool,
}

/// Keyboard press / release event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HidKeyEvent {
    pub scancode: u16,
    pub pressed: bool,
    pub modifiers: u8,
}

/// Normalized full-scale 16-bit surface coordinates (`0..=65535`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NormalizedPoint {
    pub x_q16: u16,
    pub y_q16: u16,
}

/// Rotates `(raw_x, raw_y)` within `[0..=max_x] x [0..=max_y]` according to `rotation`.
#[inline]
pub const fn rotate_coords(
    raw_x: u16,
    raw_y: u16,
    max_x: u16,
    max_y: u16,
    rotation: HidRotation,
) -> (u16, u16) {
    let x = if raw_x > max_x { max_x } else { raw_x };
    let y = if raw_y > max_y { max_y } else { raw_y };
    match rotation {
        HidRotation::Deg0 => (x, y),
        HidRotation::Deg90 => (max_y.saturating_sub(y), x),
        HidRotation::Deg180 => (max_x.saturating_sub(x), max_y.saturating_sub(y)),
        HidRotation::Deg270 => (y, max_x.saturating_sub(x)),
    }
}

/// Normalizes `(x, y)` against `(span_x, span_y)` into `0..=65535`.
#[inline]
pub const fn normalize_to_q16(x: u16, y: u16, span_x: u16, span_y: u16) -> NormalizedPoint {
    let x_q16 = if span_x == 0 {
        0
    } else {
        let clamped = if x > span_x { span_x } else { x };
        (((clamped as u32) * 65535 + (span_x as u32 / 2)) / (span_x as u32)) as u16
    };
    let y_q16 = if span_y == 0 {
        0
    } else {
        let clamped = if y > span_y { span_y } else { y };
        (((clamped as u32) * 65535 + (span_y as u32 / 2)) / (span_y as u32)) as u16
    };
    NormalizedPoint { x_q16, y_q16 }
}
