//! Joy-Con rail UART protocol constants, CRC-8, stick/report codecs, and HID descriptor.

use kernel_driver_kit::hid_crtp::{HidChipDescriptor, HidKind, HidTransport};
use kernel_hal::HalError;

/// Tegra210 Joy-Con rail 16550 UART physical MMIO base addresses.
pub const TEGRA_UART_B_RIGHT_RAIL_BASE: u64 = 0x7000_6040;
pub const TEGRA_UART_C_LEFT_RAIL_BASE: u64 = 0x7000_6200;

/// Tegra210 16550 UART register offsets (32-bit stride).
pub const UART_REG_THR: u64 = 0x00;
pub const UART_REG_RBR: u64 = 0x00;
pub const UART_REG_DLL: u64 = 0x00;
pub const UART_REG_DLH: u64 = 0x04;
pub const UART_REG_FCR: u64 = 0x08;
pub const UART_REG_LCR: u64 = 0x0C;
pub const UART_REG_LSR: u64 = 0x14;

/// 16550 UART Line Control / Line Status register bits.
pub const UART_LCR_8N1: u8 = 0x03;
pub const UART_LCR_DLAB: u8 = 0x80;
pub const UART_FCR_ENABLE_CLEAR: u8 = 0x07;
pub const UART_LSR_DR: u8 = 1 << 0;
pub const UART_LSR_THRE: u8 = 1 << 5;

/// Joy-Con rail UART baud rates (`1 Mbps` initial handshake -> `3 Mbps` full input/IMU rate).
pub const JOYCON_BAUD_INIT: u32 = 1_000_000;
pub const JOYCON_BAUD_HIGH: u32 = 3_000_000;

/// Joy-Con rail UART packet header magic bytes (`Host -> Joy-Con` and `Joy-Con -> Host`).
pub const JOYCON_RAIL_MAGIC: [u8; 3] = [0x19, 0x01, 0x03];
pub const JOYCON_RAIL_REPLY_MAGIC: [u8; 3] = [0x19, 0x81, 0x03];

/// Joy-Con rail protocol command / report IDs.
pub const JOYCON_SUBCMD_HANDSHAKE: u8 = 0x01;
pub const JOYCON_SUBCMD_HD_RUMBLE: u8 = 0x10;
pub const JOYCON_REPORT_FULL_INPUT: u8 = 0x30;

/// Nintendo Switch 1 handheld screen bounds used for analog-stick cursor mapping.
pub const JOYCON_CURSOR_MAX_X: u16 = 1280;
pub const JOYCON_CURSOR_MAX_Y: u16 = 720;
pub const JOYCON_STICK_CENTER: u16 = 2048;
pub const JOYCON_STICK_DEADZONE: i32 = 180;

pub(super) const JOYCON_KEY_QUEUE_CAP: usize = 32;

/// Joy-Con rail side identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoyConSide {
    Left,
    Right,
}

/// Complete Nintendo Switch Joy-Con digital button bitmask.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JoyConButtons(pub u32);

impl JoyConButtons {
    pub const A: u32 = 1 << 0;
    pub const B: u32 = 1 << 1;
    pub const X: u32 = 1 << 2;
    pub const Y: u32 = 1 << 3;
    pub const UP: u32 = 1 << 4;
    pub const DOWN: u32 = 1 << 5;
    pub const LEFT: u32 = 1 << 6;
    pub const RIGHT: u32 = 1 << 7;
    pub const L: u32 = 1 << 8;
    pub const R: u32 = 1 << 9;
    pub const ZL: u32 = 1 << 10;
    pub const ZR: u32 = 1 << 11;
    pub const PLUS: u32 = 1 << 12;
    pub const MINUS: u32 = 1 << 13;
    pub const HOME: u32 = 1 << 14;
    pub const CAPTURE: u32 = 1 << 15;
    pub const SL: u32 = 1 << 16;
    pub const SR: u32 = 1 << 17;
    pub const L_STICK: u32 = 1 << 18;
    pub const R_STICK: u32 = 1 << 19;

    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn contains(self, mask: u32) -> bool {
        (self.0 & mask) == mask
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub fn insert(&mut self, mask: u32) {
        self.0 |= mask;
    }

    #[inline]
    pub fn remove(&mut self, mask: u32) {
        self.0 &= !mask;
    }
}

/// 12-bit Joy-Con analog stick sample (`0..=4095`, nominal center `2048`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoyConStick {
    pub x: u16,
    pub y: u16,
}

impl Default for JoyConStick {
    fn default() -> Self {
        Self {
            x: JOYCON_STICK_CENTER,
            y: JOYCON_STICK_CENTER,
        }
    }
}

/// 6-axis Bosch/ST IMU reading from a Joy-Con `0x30` full input report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JoyConImuSample {
    pub accel: [i16; 3],
    pub gyro: [i16; 3],
}

/// Decoded Joy-Con rail UART packet header (`[MAGIC(3), subcmd, payload_len]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoyConRailHeader {
    pub magic: [u8; 3],
    pub subcmd: u8,
    pub payload_len: u8,
}

/// Computes Joy-Con rail UART CRC-8 (polynomial `0x07`, init `0x00`).
pub const fn joycon_crc8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0x00;
    let mut i = 0usize;
    while i < data.len() {
        crc ^= data[i];
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    crc
}

/// Packs a 12-bit `(x, y)` analog stick coordinate (`0..=4095`) into the 3-byte Joy-Con wire format.
#[inline]
pub const fn encode_stick_12bit(x: u16, y: u16) -> [u8; 3] {
    let cx = if x > 4095 { 4095 } else { x };
    let cy = if y > 4095 { 4095 } else { y };
    [
        (cx & 0xFF) as u8,
        (((cx >> 8) & 0x0F) as u8) | (((cy & 0x0F) as u8) << 4),
        ((cy >> 4) & 0xFF) as u8,
    ]
}

/// Decodes a 3-byte Joy-Con packed 12-bit analog stick sample into `(x, y)` in `0..=4095`.
#[inline]
pub const fn decode_stick_12bit(bytes: [u8; 3]) -> (u16, u16) {
    let x = (bytes[0] as u16) | (((bytes[1] & 0x0F) as u16) << 8);
    let y = ((bytes[1] >> 4) as u16) | ((bytes[2] as u16) << 4);
    (x, y)
}

/// Encodes a Joy-Con rail UART frame: `[MAGIC(3), subcmd, payload_len, payload..., crc8]`.
pub fn encode_joycon_rail_packet(
    subcmd: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, HalError> {
    if payload.len() > u8::MAX as usize {
        return Err(HalError::InvalidAlignment);
    }
    let total = 5 + payload.len() + 1;
    if out.len() < total {
        return Err(HalError::InvalidAlignment);
    }
    out[0..3].copy_from_slice(&JOYCON_RAIL_MAGIC);
    out[3] = subcmd;
    out[4] = payload.len() as u8;
    out[5..5 + payload.len()].copy_from_slice(payload);
    out[5 + payload.len()] = joycon_crc8(&out[..5 + payload.len()]);
    Ok(total)
}

/// Validates magic bytes, length, and CRC-8 of a Joy-Con rail UART frame, returning `(header, payload)`.
pub fn decode_joycon_rail_packet(raw: &[u8]) -> Result<(JoyConRailHeader, &[u8]), HalError> {
    if raw.len() < 6 {
        return Err(HalError::InvalidAlignment);
    }
    let magic = [raw[0], raw[1], raw[2]];
    if magic != JOYCON_RAIL_MAGIC && magic != JOYCON_RAIL_REPLY_MAGIC {
        return Err(HalError::Unsupported);
    }
    let subcmd = raw[3];
    let payload_len = raw[4] as usize;
    let total = 5 + payload_len + 1;
    if raw.len() < total {
        return Err(HalError::InvalidAlignment);
    }
    let expected_crc = joycon_crc8(&raw[..5 + payload_len]);
    if raw[5 + payload_len] != expected_crc {
        return Err(HalError::Unsupported);
    }
    Ok((
        JoyConRailHeader {
            magic,
            subcmd,
            payload_len: raw[4],
        },
        &raw[5..5 + payload_len],
    ))
}

/// Builds a 22-byte standard Joy-Con `0x30` full input report payload:
/// - `[0..4]`: `JoyConButtons` LE u32
/// - `[4..7]`: Left 12-bit analog stick `(lx, ly)`
/// - `[7..10]`: Right 12-bit analog stick `(rx, ry)`
/// - `[10..16]`: 3-axis accelerometer (`[i16; 3]` LE)
/// - `[16..22]`: 3-axis gyroscope (`[i16; 3]` LE)
pub fn build_joycon_input_report_payload(
    buttons: JoyConButtons,
    left_stick: JoyConStick,
    right_stick: JoyConStick,
    imu: JoyConImuSample,
) -> [u8; 22] {
    let mut p = [0u8; 22];
    p[0..4].copy_from_slice(&buttons.bits().to_le_bytes());
    p[4..7].copy_from_slice(&encode_stick_12bit(left_stick.x, left_stick.y));
    p[7..10].copy_from_slice(&encode_stick_12bit(right_stick.x, right_stick.y));
    p[10..12].copy_from_slice(&imu.accel[0].to_le_bytes());
    p[12..14].copy_from_slice(&imu.accel[1].to_le_bytes());
    p[14..16].copy_from_slice(&imu.accel[2].to_le_bytes());
    p[16..18].copy_from_slice(&imu.gyro[0].to_le_bytes());
    p[18..20].copy_from_slice(&imu.gyro[1].to_le_bytes());
    p[20..22].copy_from_slice(&imu.gyro[2].to_le_bytes());
    p
}

/// Maps Joy-Con button bit positions to standard USB HID keyboard scancodes.
pub(super) const BUTTON_SCANCODE_MAP: [(u32, u16); 20] = [
    (JoyConButtons::A, 0x28),       // Enter
    (JoyConButtons::B, 0x29),       // Escape
    (JoyConButtons::X, 0x1B),       // 'x'
    (JoyConButtons::Y, 0x1C),       // 'y'
    (JoyConButtons::UP, 0x52),      // Up Arrow
    (JoyConButtons::DOWN, 0x51),    // Down Arrow
    (JoyConButtons::LEFT, 0x50),    // Left Arrow
    (JoyConButtons::RIGHT, 0x4F),   // Right Arrow
    (JoyConButtons::L, 0x14),       // 'q'
    (JoyConButtons::R, 0x08),       // 'e'
    (JoyConButtons::ZL, 0x2B),      // Tab
    (JoyConButtons::ZR, 0x2C),      // Space
    (JoyConButtons::PLUS, 0x2E),    // '=' / '+'
    (JoyConButtons::MINUS, 0x2D),   // '-'
    (JoyConButtons::HOME, 0x4A),    // Home
    (JoyConButtons::CAPTURE, 0x46), // PrintScreen
    (JoyConButtons::SL, 0x2F),      // '['
    (JoyConButtons::SR, 0x30),      // ']'
    (JoyConButtons::L_STICK, 0x3A), // F1
    (JoyConButtons::R_STICK, 0x3B), // F2
];

/// Static `HidChipDescriptor` for the Nintendo Switch 1 Joy-Con Rail UART HID controller.
pub const SWITCH_JOYCON_RAIL_DESCRIPTOR: HidChipDescriptor = HidChipDescriptor {
    name: "nintendo-switch-joycon-rail",
    vendor: "Nintendo",
    transport: HidTransport::UsbHid,
    kind: HidKind::ComboKeyboardTrackpad,
    bus_base: TEGRA_UART_B_RIGHT_RAIL_BASE,
    addr_or_cs: 0,
    max_contacts: 2,
    max_x: JOYCON_CURSOR_MAX_X,
    max_y: JOYCON_CURSOR_MAX_Y,
    supports_pressure: false,
    max_pressure: 0,
    firmware_path: "",
};

