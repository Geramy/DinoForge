//! Nintendo Switch 1 Joy-Con Rail UART CRTP Leaf Driver (`JoyConRailHw`, `HidEngine<JoyConRailHw>`).
//!
//! Drives both docked Joy-Con rails on Tegra210 (`HAC-001` / `T210` & Mariko `T210B01`):
//! - **Right Joy-Con Rail**: Tegra `UART-B` @ `0x7000_6040`
//! - **Left Joy-Con Rail**: Tegra `UART-C` @ `0x7000_6200`
//! - Standard Tegra 16550 UART registers (`THR/RBR = 0x00`, `LCR = 0x0C`, `LSR = 0x14`)
//! - Real Joy-Con rail framing (`MAGIC = [0x19, 0x01, 0x03]`, CRC-8, baud rate switch
//!   `1 Mbps -> 3 Mbps`, subcommand `0x01` handshake, `0x10` HD Rumble 8-byte LRA payload,
//!   and `0x30` standard full input report)
//! - Full 20-button `JoyConButtons` bitmask, 12-bit packed Left/Right analog sticks, 6-axis IMU
//!   (`accel: [i16; 3]`, `gyro: [i16; 3]`), attached/detached rail tracking, `HidKeyEvent` button
//!   mapping, and analog-stick cursor movement into `HidEngine<JoyConRailHw>`.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

mod proto;
pub mod tegra_rail;
pub mod tegra_rail_hw;
pub use proto::*;
pub use tegra_rail::*;
pub use tegra_rail_hw::TegraRailAuxMmio;

use kernel_driver_kit::hid_crtp::{
    HidChipDescriptor, HidEngine, HidHw, HidKeyEvent, TouchContact,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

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
    /// Creates a Joy-Con Rail UART leaf bound to optional mapped Left (`UART-C`) and Right
    /// (`UART-B`) 16550 MMIO apertures.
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
