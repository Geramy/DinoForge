//! Nintendo Switch 1 Joy-Con Rail UART CRTP Leaf Driver (`JoyConRailHw`, `HidEngine<JoyConRailHw>`).
//!
//! Drives both docked Joy-Con rails on Tegra210 (`HAC-001` / `T210` & Mariko `T210B01`):
//! - **Left Joy-Con Rail**: Tegra `UART-B` @ `0x7000_6040`
//! - **Right Joy-Con Rail**: Tegra `UART-C` @ `0x7000_6200`
//! - Standard Tegra 16550 UART registers (`THR/RBR = 0x00`, `LCR = 0x0C`, `LSR = 0x14`)
//! - Real Joy-Con rail framing (`MAGIC = [0x19, 0x01, 0x03]`, CRC-8, baud rate switch
//!   `1 Mbps -> 3 Mbps`, subcommand `0x01` handshake, `0x10` HD Rumble 8-byte LRA payload,
//!   and `0x30` standard full input report)
//! - Full 20-button `JoyConButtons` bitmask, 12-bit packed Left/Right analog sticks, 6-axis IMU
//!   (`accel: [i16; 3]`, `gyro: [i16; 3]`), attached/detached rail tracking, `HidKeyEvent` button
//!   mapping, and analog-stick cursor movement into `HidEngine<JoyConRailHw>`.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use kernel_driver_kit::hid_crtp::{
    HidChipDescriptor, HidEngine, HidHw, HidKeyEvent, HidKind, HidTransport, TouchContact,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Tegra210 Joy-Con rail 16550 UART physical MMIO base addresses.
pub const TEGRA_UART_B_LEFT_RAIL_BASE: u64 = 0x7000_6040;
pub const TEGRA_UART_C_RIGHT_RAIL_BASE: u64 = 0x7000_6200;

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

const JOYCON_KEY_QUEUE_CAP: usize = 32;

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
const BUTTON_SCANCODE_MAP: [(u32, u16); 20] = [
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
    bus_base: TEGRA_UART_B_LEFT_RAIL_BASE,
    addr_or_cs: 0,
    max_contacts: 2,
    max_x: JOYCON_CURSOR_MAX_X,
    max_y: JOYCON_CURSOR_MAX_Y,
    supports_pressure: false,
    max_pressure: 0,
    firmware_path: "",
};

/// Concrete CRTP Nintendo Switch Joy-Con Rail HID engine.
pub type JoyConRailDevice = HidEngine<JoyConRailHw>;

/// Nintendo Switch 1 Joy-Con Rail UART CRTP leaf (`impl HidHw`).
pub struct JoyConRailHw {
    left_uart: Option<MmioRegion>,
    right_uart: Option<MmioRegion>,
    initialized: bool,
    awake: bool,
    left_attached: bool,
    right_attached: bool,
    left_baud: u32,
    right_baud: u32,
    buttons: JoyConButtons,
    left_stick: JoyConStick,
    right_stick: JoyConStick,
    imu: JoyConImuSample,
    cursor_x: u16,
    cursor_y: u16,
    cursor_active: bool,
    last_rumble_left: [u8; 8],
    last_rumble_right: [u8; 8],
    key_queue: [HidKeyEvent; JOYCON_KEY_QUEUE_CAP],
    key_head: usize,
    key_len: usize,
    packets_rx: u64,
    packets_tx: u64,
    crc_errors: u64,
}

impl DriverMeta for JoyConRailHw {
    const NAME: &'static str = "nintendo-switch-joycon-rail";
    const KIND: DriverKind = DriverKind::Input;
}

impl JoyConRailHw {
    /// Creates a Joy-Con Rail UART leaf bound to optional mapped Left (`UART-B`) and Right
    /// (`UART-C`) 16550 MMIO apertures.
    pub const fn new(left_uart_mmio: Option<u64>, right_uart_mmio: Option<u64>) -> Self {
        Self {
            left_uart: match left_uart_mmio {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            right_uart: match right_uart_mmio {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            initialized: false,
            awake: true,
            left_attached: false,
            right_attached: false,
            left_baud: JOYCON_BAUD_INIT,
            right_baud: JOYCON_BAUD_INIT,
            buttons: JoyConButtons::empty(),
            left_stick: JoyConStick {
                x: JOYCON_STICK_CENTER,
                y: JOYCON_STICK_CENTER,
            },
            right_stick: JoyConStick {
                x: JOYCON_STICK_CENTER,
                y: JOYCON_STICK_CENTER,
            },
            imu: JoyConImuSample {
                accel: [0; 3],
                gyro: [0; 3],
            },
            cursor_x: JOYCON_CURSOR_MAX_X / 2,
            cursor_y: JOYCON_CURSOR_MAX_Y / 2,
            cursor_active: false,
            last_rumble_left: [0; 8],
            last_rumble_right: [0; 8],
            key_queue: [HidKeyEvent {
                scancode: 0,
                pressed: false,
                modifiers: 0,
            }; JOYCON_KEY_QUEUE_CAP],
            key_head: 0,
            key_len: 0,
            packets_rx: 0,
            packets_tx: 0,
            crc_errors: 0,
        }
    }

    pub const fn is_attached(&self, side: JoyConSide) -> bool {
        match side {
            JoyConSide::Left => self.left_attached,
            JoyConSide::Right => self.right_attached,
        }
    }

    pub fn set_rail_attached(&mut self, side: JoyConSide, attached: bool) {
        match side {
            JoyConSide::Left => self.left_attached = attached,
            JoyConSide::Right => self.right_attached = attached,
        }
    }

    pub const fn baud_rate(&self, side: JoyConSide) -> u32 {
        match side {
            JoyConSide::Left => self.left_baud,
            JoyConSide::Right => self.right_baud,
        }
    }

    pub const fn buttons(&self) -> JoyConButtons {
        self.buttons
    }

    pub const fn left_stick(&self) -> JoyConStick {
        self.left_stick
    }

    pub const fn right_stick(&self) -> JoyConStick {
        self.right_stick
    }

    pub const fn imu(&self) -> JoyConImuSample {
        self.imu
    }

    pub const fn cursor_pos(&self) -> (u16, u16) {
        (self.cursor_x, self.cursor_y)
    }

    pub const fn last_rumble_payload(&self, side: JoyConSide) -> [u8; 8] {
        match side {
            JoyConSide::Left => self.last_rumble_left,
            JoyConSide::Right => self.last_rumble_right,
        }
    }

    pub const fn packets_rx(&self) -> u64 {
        self.packets_rx
    }

    pub const fn packets_tx(&self) -> u64 {
        self.packets_tx
    }

    pub const fn crc_errors(&self) -> u64 {
        self.crc_errors
    }

    fn uart_for(&self, side: JoyConSide) -> Option<MmioRegion> {
        match side {
            JoyConSide::Left => self.left_uart,
            JoyConSide::Right => self.right_uart,
        }
    }

    /// Programs the Tegra 16550 UART divisor latch (`DLL`/`DLH`) for `1 Mbps` or `3 Mbps`.
    pub fn set_uart_baud(&mut self, side: JoyConSide, baud: u32) {
        // Tegra210 UART clock 48 MHz: divisor = 48_000_000 / (16 * baud)
        let divisor: u16 = match baud {
            JOYCON_BAUD_HIGH => 1, // 3 Mbps
            _ => 3,                // 1 Mbps
        };
        if let Some(uart) = self.uart_for(side) {
            uart.write8(UART_REG_LCR, UART_LCR_DLAB | UART_LCR_8N1);
            uart.write8(UART_REG_DLL, (divisor & 0xFF) as u8);
            uart.write8(UART_REG_DLH, (divisor >> 8) as u8);
            uart.write8(UART_REG_LCR, UART_LCR_8N1);
            uart.write8(UART_REG_FCR, UART_FCR_ENABLE_CLEAR);
        }
        match side {
            JoyConSide::Left => self.left_baud = baud,
            JoyConSide::Right => self.right_baud = baud,
        }
    }

    /// Transmits a raw framed Joy-Con rail packet byte-by-byte into the side's 16550 `THR`.
    fn uart_tx_bytes(&mut self, side: JoyConSide, bytes: &[u8]) {
        if let Some(uart) = self.uart_for(side) {
            for &b in bytes {
                let _lsr = uart.read8(UART_REG_LSR);
                uart.write8(UART_REG_THR, b);
            }
        }
        self.packets_tx = self.packets_tx.saturating_add(1);
    }

    /// Performs the Joy-Con rail UART handshake (`0x01`) at `1 Mbps`, then switches the rail UART
    /// to `3 Mbps` (`JOYCON_BAUD_HIGH`) and marks the Joy-Con attached.
    pub fn handshake_rail(&mut self, side: JoyConSide) -> Result<usize, HalError> {
        self.set_uart_baud(side, JOYCON_BAUD_INIT);
        let mut frame = [0u8; 16];
        let side_byte = match side {
            JoyConSide::Left => 0x01u8,
            JoyConSide::Right => 0x02u8,
        };
        let n = encode_joycon_rail_packet(JOYCON_SUBCMD_HANDSHAKE, &[side_byte, 0x03], &mut frame)?;
        self.uart_tx_bytes(side, &frame[..n]);
        self.set_uart_baud(side, JOYCON_BAUD_HIGH);
        self.set_rail_attached(side, true);
        Ok(n)
    }

    /// Sends an 8-byte HD Rumble Linear Resonant Actuator (LRA) command (`0x10`) to `side`.
    pub fn send_hd_rumble(
        &mut self,
        side: JoyConSide,
        lra_payload: [u8; 8],
    ) -> Result<usize, HalError> {
        if !self.is_attached(side) {
            return Err(HalError::Unsupported);
        }
        let mut frame = [0u8; 32];
        let n = encode_joycon_rail_packet(JOYCON_SUBCMD_HD_RUMBLE, &lra_payload, &mut frame)?;
        self.uart_tx_bytes(side, &frame[..n]);
        match side {
            JoyConSide::Left => self.last_rumble_left = lra_payload,
            JoyConSide::Right => self.last_rumble_right = lra_payload,
        }
        Ok(n)
    }

    fn push_key(&mut self, ev: HidKeyEvent) {
        if self.key_len == JOYCON_KEY_QUEUE_CAP {
            self.key_head = (self.key_head + 1) % JOYCON_KEY_QUEUE_CAP;
            self.key_len -= 1;
        }
        let tail = (self.key_head + self.key_len) % JOYCON_KEY_QUEUE_CAP;
        self.key_queue[tail] = ev;
        self.key_len += 1;
    }

    /// Feeds a raw CRC-8-framed Joy-Con rail UART packet (`0x01` handshake ack, `0x10` rumble ack,
    /// or `0x30` standard full input report) into the driver.
    pub fn feed_rail_packet(&mut self, side: JoyConSide, raw: &[u8]) -> Result<u8, HalError> {
        let (hdr, payload) = match decode_joycon_rail_packet(raw) {
            Ok(v) => v,
            Err(e) => {
                if e == HalError::Unsupported {
                    self.crc_errors = self.crc_errors.saturating_add(1);
                }
                return Err(e);
            }
        };
        self.packets_rx = self.packets_rx.saturating_add(1);
        self.set_rail_attached(side, true);

        match hdr.subcmd {
            JOYCON_SUBCMD_HANDSHAKE => {
                self.set_uart_baud(side, JOYCON_BAUD_HIGH);
            }
            JOYCON_SUBCMD_HD_RUMBLE => {}
            JOYCON_REPORT_FULL_INPUT => {
                self.decode_full_input_report(payload)?;
            }
            _ => return Err(HalError::Unsupported),
        }
        Ok(hdr.subcmd)
    }

    fn decode_full_input_report(&mut self, payload: &[u8]) -> Result<(), HalError> {
        if payload.len() < 22 {
            return Err(HalError::InvalidAlignment);
        }
        let new_buttons = JoyConButtons(u32::from_le_bytes([
            payload[0], payload[1], payload[2], payload[3],
        ]));
        let (lx, ly) = decode_stick_12bit([payload[4], payload[5], payload[6]]);
        let (rx, ry) = decode_stick_12bit([payload[7], payload[8], payload[9]]);
        let imu = JoyConImuSample {
            accel: [
                i16::from_le_bytes([payload[10], payload[11]]),
                i16::from_le_bytes([payload[12], payload[13]]),
                i16::from_le_bytes([payload[14], payload[15]]),
            ],
            gyro: [
                i16::from_le_bytes([payload[16], payload[17]]),
                i16::from_le_bytes([payload[18], payload[19]]),
                i16::from_le_bytes([payload[20], payload[21]]),
            ],
        };

        // Emit HidKeyEvent press/release transitions for all 20 Joy-Con buttons
        let changed = self.buttons.bits() ^ new_buttons.bits();
        if changed != 0 {
            for &(mask, scancode) in &BUTTON_SCANCODE_MAP {
                if (changed & mask) != 0 {
                    self.push_key(HidKeyEvent {
                        scancode,
                        pressed: new_buttons.contains(mask),
                        modifiers: 0,
                    });
                }
            }
        }

        self.buttons = new_buttons;
        self.left_stick = JoyConStick { x: lx, y: ly };
        self.right_stick = JoyConStick { x: rx, y: ry };
        self.imu = imu;

        // Apply left analog stick deflection (with deadzone) to cursor movement
        let dx = lx as i32 - JOYCON_STICK_CENTER as i32;
        let dy = JOYCON_STICK_CENTER as i32 - ly as i32; // stick up (+Y) moves screen cursor up (-Y)
        let mut moved = false;
        if dx.abs() > JOYCON_STICK_DEADZONE {
            let step_x = dx / 64;
            self.cursor_x = (self.cursor_x as i32 + step_x).clamp(0, JOYCON_CURSOR_MAX_X as i32) as u16;
            moved = true;
        }
        if dy.abs() > JOYCON_STICK_DEADZONE {
            let step_y = dy / 64;
            self.cursor_y = (self.cursor_y as i32 + step_y).clamp(0, JOYCON_CURSOR_MAX_Y as i32) as u16;
            moved = true;
        }
        self.cursor_active = moved || new_buttons.contains(JoyConButtons::A);
        Ok(())
    }
}

impl HidHw for JoyConRailHw {
    fn hw_descriptor(&self) -> HidChipDescriptor {
        SWITCH_JOYCON_RAIL_DESCRIPTOR
    }

    fn hw_init(&mut self) -> Result<(), HalError> {
        self.set_uart_baud(JoyConSide::Left, JOYCON_BAUD_INIT);
        self.set_uart_baud(JoyConSide::Right, JOYCON_BAUD_INIT);
        self.initialized = true;
        Ok(())
    }

    fn hw_poll_contacts(&mut self, out: &mut [TouchContact]) -> Result<usize, HalError> {
        if !self.awake || !self.cursor_active || out.is_empty() {
            return Ok(0);
        }
        out[0] = TouchContact {
            id: 0,
            x: self.cursor_x,
            y: self.cursor_y,
            pressure: 0,
            active: true,
        };
        Ok(1)
    }

    fn hw_poll_key(&mut self) -> Result<Option<HidKeyEvent>, HalError> {
        if !self.awake || self.key_len == 0 {
            return Ok(None);
        }
        let ev = self.key_queue[self.key_head];
        self.key_head = (self.key_head + 1) % JOYCON_KEY_QUEUE_CAP;
        self.key_len -= 1;
        Ok(Some(ev))
    }

    fn hw_set_power(&mut self, awake: bool) -> Result<(), HalError> {
        self.awake = awake;
        Ok(())
    }
}

/// Instantiates a Nintendo Switch 1 Joy-Con Rail UART `HidEngine`.
pub fn open_joycon_rail(
    left_uart_mmio: Option<u64>,
    right_uart_mmio: Option<u64>,
) -> JoyConRailDevice {
    HidEngine::new(JoyConRailHw::new(left_uart_mmio, right_uart_mmio))
}
