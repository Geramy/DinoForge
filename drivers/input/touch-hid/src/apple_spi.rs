//! Apple Silicon M5 Max SPI HID CRTP Leaf (`AppleSpiHidHw`, `HidEngine<AppleSpiHidHw>`).
//!
//! Drives the MacBook Pro internal keyboard + Force Touch multi-touch trackpad over Apple's
//! SPI HID transport (`apple-spi` controller):
//! - Framed SPI HID packets (`8-byte` header + payload + trailing `CRC-16/CCITT` checksum).
//! - Distinct device IDs for internal keyboard (`APPLE_SPI_DEV_KEYBOARD = 0x01`), Force Touch
//!   multi-touch trackpad (`APPLE_SPI_DEV_TRACKPAD = 0x02`), and controller info (`0xD0`).
//! - 8-byte boot keyboard HID report diffing (modifier bitmask translation + press/release key
//!   events into `HidKeyEvent`).
//! - Force Touch pressure (`0..=4095`, light/deep click stage classification) + up to 10-finger
//!   multi-touch contacts into `kernel_driver_kit::hid_crtp::TouchContact`.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use kernel_driver_kit::hid_crtp::{
    HidChipDescriptor, HidHw, HidKeyEvent, HidKind, HidTransport, MOD_ALT, MOD_CTRL, MOD_SHIFT,
    MOD_SUPER, TouchContact,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Apple Silicon SPI HID MMIO controller base address (M5 Max MacBook Pro SPI3).
pub const APPLE_SPI_MMIO_BASE: u64 = 0x0002_3510_C000;

/// Apple Silicon SPI controller register offsets (`apple-spi`).
pub const APPLE_SPI_CTRL: u64 = 0x00;
pub const APPLE_SPI_CFG: u64 = 0x04;
pub const APPLE_SPI_STATUS: u64 = 0x08;
pub const APPLE_SPI_PIN: u64 = 0x0C;
pub const APPLE_SPI_TXDATA: u64 = 0x10;
pub const APPLE_SPI_RXDATA: u64 = 0x20;
pub const APPLE_SPI_CLKDIV: u64 = 0x30;
pub const APPLE_SPI_RXCNT: u64 = 0x34;
pub const APPLE_SPI_TXCNT: u64 = 0x4C;
pub const APPLE_SPI_FIFOSTAT: u64 = 0x10C;

pub const APPLE_SPI_CTRL_RUN: u32 = 1 << 0;
pub const APPLE_SPI_CTRL_TX_RESET: u32 = 1 << 2;
pub const APPLE_SPI_CTRL_RX_RESET: u32 = 1 << 3;
pub const APPLE_SPI_CFG_MASTER_8BIT: u32 = 0x0000_0020;

/// Apple SPI HID wire packet framing constants.
pub const APPLE_SPI_PKT_TYPE_READ: u8 = 0x20;
pub const APPLE_SPI_PKT_TYPE_WRITE: u8 = 0x40;
pub const APPLE_SPI_DEV_KEYBOARD: u8 = 0x01;
pub const APPLE_SPI_DEV_TRACKPAD: u8 = 0x02;
pub const APPLE_SPI_DEV_INFO: u8 = 0xD0;

pub const APPLE_SPI_HEADER_LEN: usize = 8;
pub const APPLE_SPI_CRC_LEN: usize = 2;
pub const APPLE_SPI_MAX_CONTACTS: usize = 10;

/// MacBook Pro Force Touch trackpad coordinate & force bounds.
pub const APPLE_SPI_TRACKPAD_MAX_X: u16 = 16_000;
pub const APPLE_SPI_TRACKPAD_MAX_Y: u16 = 10_000;
pub const APPLE_SPI_FORCE_TOUCH_MAX: u16 = 4095;
pub const APPLE_SPI_CLICK_STAGE1_THRESH: u16 = 1200;
pub const APPLE_SPI_CLICK_STAGE2_THRESH: u16 = 2800;

const APPLE_SPI_KEY_QUEUE_CAP: usize = 32;

/// Decoded 8-byte Apple SPI HID packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleSpiPacketHeader {
    pub packet_type: u8,
    pub device: u8,
    pub offset: u16,
    pub remaining: u16,
    pub length: u16,
}

/// Computes CRC-16/CCITT (polynomial `0x1021`, initial `0x0000`) over an Apple SPI HID packet
/// header + payload.
pub const fn apple_spi_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    let mut i = 0usize;
    while i < data.len() {
        crc ^= (data[i] as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    crc
}

/// Encodes an Apple SPI HID packet (`8B header + payload + 2B LE CRC-16`) into `out`.
pub fn encode_apple_spi_packet(
    packet_type: u8,
    device: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, HalError> {
    let total = APPLE_SPI_HEADER_LEN + payload.len() + APPLE_SPI_CRC_LEN;
    if out.len() < total || payload.len() > u16::MAX as usize {
        return Err(HalError::InvalidAlignment);
    }
    out[0] = packet_type;
    out[1] = device;
    out[2..4].copy_from_slice(&0u16.to_le_bytes()); // offset
    out[4..6].copy_from_slice(&(payload.len() as u16).to_le_bytes()); // remaining
    out[6..8].copy_from_slice(&(payload.len() as u16).to_le_bytes()); // length
    out[APPLE_SPI_HEADER_LEN..APPLE_SPI_HEADER_LEN + payload.len()].copy_from_slice(payload);
    let crc = apple_spi_crc16(&out[..APPLE_SPI_HEADER_LEN + payload.len()]);
    out[APPLE_SPI_HEADER_LEN + payload.len()..total].copy_from_slice(&crc.to_le_bytes());
    Ok(total)
}

/// Validates framing length & CRC-16 of an incoming Apple SPI HID packet and returns
/// `(header, payload_slice)`.
pub fn decode_apple_spi_packet(raw: &[u8]) -> Result<(AppleSpiPacketHeader, &[u8]), HalError> {
    if raw.len() < APPLE_SPI_HEADER_LEN + APPLE_SPI_CRC_LEN {
        return Err(HalError::InvalidAlignment);
    }
    let header = AppleSpiPacketHeader {
        packet_type: raw[0],
        device: raw[1],
        offset: u16::from_le_bytes([raw[2], raw[3]]),
        remaining: u16::from_le_bytes([raw[4], raw[5]]),
        length: u16::from_le_bytes([raw[6], raw[7]]),
    };
    let payload_len = header.length as usize;
    let expected_total = APPLE_SPI_HEADER_LEN + payload_len + APPLE_SPI_CRC_LEN;
    if raw.len() < expected_total {
        return Err(HalError::InvalidAlignment);
    }
    let body = &raw[..APPLE_SPI_HEADER_LEN + payload_len];
    let rx_crc = u16::from_le_bytes([
        raw[APPLE_SPI_HEADER_LEN + payload_len],
        raw[APPLE_SPI_HEADER_LEN + payload_len + 1],
    ]);
    if apple_spi_crc16(body) != rx_crc {
        return Err(HalError::Unsupported);
    }
    Ok((header, &raw[APPLE_SPI_HEADER_LEN..APPLE_SPI_HEADER_LEN + payload_len]))
}

/// Converts standard USB/SPI HID keyboard modifier byte (`L/R Ctrl, Shift, Alt, GUI`)
/// into `hid_crtp::MOD_*` bitmask.
#[inline]
pub const fn translate_hid_modifiers(hid_mod: u8) -> u8 {
    let mut m = 0u8;
    if (hid_mod & 0x11) != 0 {
        m |= MOD_CTRL;
    }
    if (hid_mod & 0x22) != 0 {
        m |= MOD_SHIFT;
    }
    if (hid_mod & 0x44) != 0 {
        m |= MOD_ALT;
    }
    if (hid_mod & 0x88) != 0 {
        m |= MOD_SUPER;
    }
    m
}

/// Static `HidChipDescriptor` for Apple M5 Max MacBook Pro internal SPI Keyboard + Force Touch
/// Trackpad.
pub const APPLE_M5_SPI_HID_DESCRIPTOR: HidChipDescriptor = HidChipDescriptor {
    name: "apple-m5-spi-hid",
    vendor: "Apple",
    transport: HidTransport::AppleSpiHid,
    kind: HidKind::ComboKeyboardTrackpad,
    bus_base: APPLE_SPI_MMIO_BASE,
    addr_or_cs: 0,
    max_contacts: APPLE_SPI_MAX_CONTACTS as u8,
    max_x: APPLE_SPI_TRACKPAD_MAX_X,
    max_y: APPLE_SPI_TRACKPAD_MAX_Y,
    supports_pressure: true,
    max_pressure: APPLE_SPI_FORCE_TOUCH_MAX,
    firmware_path: "",
};

/// Apple M5 Max SPI HID Hardware Leaf (`HidEngine<AppleSpiHidHw>`).
pub struct AppleSpiHidHw {
    regs: Option<MmioRegion>,
    initialized: bool,
    awake: bool,
    keyboard_backlight_level: u8,
    prev_keys: [u8; 6],
    key_queue: [HidKeyEvent; APPLE_SPI_KEY_QUEUE_CAP],
    key_head: usize,
    key_len: usize,
    trackpad_contacts: [TouchContact; APPLE_SPI_MAX_CONTACTS],
    trackpad_contact_count: usize,
    trackpad_dirty: bool,
    force_pressure: u16,
    button_mask: u8,
    crc_errors: u64,
    packets_rx: u64,
}

impl DriverMeta for AppleSpiHidHw {
    const NAME: &'static str = "apple-m5-spi-hid";
    const KIND: DriverKind = DriverKind::Input;
}

impl AppleSpiHidHw {
    pub const fn new(mmio_virt: Option<u64>) -> Self {
        Self {
            regs: match mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            initialized: false,
            awake: true,
            keyboard_backlight_level: 128,
            prev_keys: [0; 6],
            key_queue: [HidKeyEvent {
                scancode: 0,
                pressed: false,
                modifiers: 0,
            }; APPLE_SPI_KEY_QUEUE_CAP],
            key_head: 0,
            key_len: 0,
            trackpad_contacts: [TouchContact {
                id: 0,
                x: 0,
                y: 0,
                pressure: 0,
                active: false,
            }; APPLE_SPI_MAX_CONTACTS],
            trackpad_contact_count: 0,
            trackpad_dirty: false,
            force_pressure: 0,
            button_mask: 0,
            crc_errors: 0,
            packets_rx: 0,
        }
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn is_awake(&self) -> bool {
        self.awake
    }

    pub const fn force_touch_pressure(&self) -> u16 {
        self.force_pressure
    }

    pub const fn button_mask(&self) -> u8 {
        self.button_mask
    }

    /// Force Touch haptic click stage: `0` = no click, `1` = light click, `2` = Force Click.
    pub const fn click_stage(&self) -> u8 {
        if self.force_pressure >= APPLE_SPI_CLICK_STAGE2_THRESH {
            2
        } else if self.force_pressure >= APPLE_SPI_CLICK_STAGE1_THRESH || self.button_mask != 0 {
            1
        } else {
            0
        }
    }

    pub const fn crc_errors(&self) -> u64 {
        self.crc_errors
    }

    pub const fn packets_rx(&self) -> u64 {
        self.packets_rx
    }

    pub const fn keyboard_backlight_level(&self) -> u8 {
        self.keyboard_backlight_level
    }

    pub fn set_keyboard_backlight(&mut self, level: u8) {
        self.keyboard_backlight_level = level;
    }

    fn push_key(&mut self, ev: HidKeyEvent) {
        if self.key_len == APPLE_SPI_KEY_QUEUE_CAP {
            self.key_head = (self.key_head + 1) % APPLE_SPI_KEY_QUEUE_CAP;
            self.key_len -= 1;
        }
        let tail = (self.key_head + self.key_len) % APPLE_SPI_KEY_QUEUE_CAP;
        self.key_queue[tail] = ev;
        self.key_len += 1;
    }

    /// Processes a raw CRC-16-framed Apple SPI HID packet for keyboard (`0x01`), Force Touch
    /// trackpad (`0x02`), or device info (`0xD0`).
    pub fn feed_spi_packet(&mut self, raw: &[u8]) -> Result<u8, HalError> {
        let (hdr, payload) = match decode_apple_spi_packet(raw) {
            Ok(v) => v,
            Err(e) => {
                if e == HalError::Unsupported {
                    self.crc_errors = self.crc_errors.saturating_add(1);
                }
                return Err(e);
            }
        };
        self.packets_rx = self.packets_rx.saturating_add(1);

        match hdr.device {
            APPLE_SPI_DEV_KEYBOARD => {
                self.decode_keyboard_payload(payload)?;
            }
            APPLE_SPI_DEV_TRACKPAD => {
                self.decode_trackpad_payload(payload)?;
            }
            APPLE_SPI_DEV_INFO => {}
            _ => return Err(HalError::Unsupported),
        }
        Ok(hdr.device)
    }

    /// Decodes an 8-byte HID boot keyboard report `[hid_mod, rsvd, k0..k5]`, emitting both
    /// release events for keys no longer held and press events for newly depressed keys.
    fn decode_keyboard_payload(&mut self, payload: &[u8]) -> Result<(), HalError> {
        if payload.len() < 8 {
            return Err(HalError::InvalidAlignment);
        }
        let mods = translate_hid_modifiers(payload[0]);
        let mut cur = [0u8; 6];
        cur.copy_from_slice(&payload[2..8]);

        let prev = self.prev_keys;
        // Emit releases for previously held keys absent in `cur`
        for &old_key in &prev {
            if old_key != 0 && !cur.contains(&old_key) {
                self.push_key(HidKeyEvent {
                    scancode: old_key as u16,
                    pressed: false,
                    modifiers: mods,
                });
            }
        }
        // Emit presses for newly pressed keys absent in `prev`
        for &new_key in &cur {
            if new_key != 0 && !prev.contains(&new_key) {
                self.push_key(HidKeyEvent {
                    scancode: new_key as u16,
                    pressed: true,
                    modifiers: mods,
                });
            }
        }
        self.prev_keys = cur;
        Ok(())
    }

    /// Decodes a Force Touch multi-touch trackpad payload:
    /// `[button_mask, force_lo, force_hi, contact_count, contacts...]`
    /// where each 8-byte contact is `[id, state, x_lo, x_hi, y_lo, y_hi, pressure_lo, pressure_hi]`.
    fn decode_trackpad_payload(&mut self, payload: &[u8]) -> Result<(), HalError> {
        if payload.len() < 4 {
            return Err(HalError::InvalidAlignment);
        }
        self.button_mask = payload[0];
        self.force_pressure =
            u16::from_le_bytes([payload[1], payload[2]]).min(APPLE_SPI_FORCE_TOUCH_MAX);
        let n = (payload[3] as usize).min(APPLE_SPI_MAX_CONTACTS);

        self.trackpad_contacts = [TouchContact::default(); APPLE_SPI_MAX_CONTACTS];
        let mut active = 0usize;
        for i in 0..n {
            let off = 4 + i * 8;
            if off + 8 > payload.len() {
                break;
            }
            let id = payload[off];
            let state = payload[off + 1];
            let x = u16::from_le_bytes([payload[off + 2], payload[off + 3]]);
            let y = u16::from_le_bytes([payload[off + 4], payload[off + 5]]);
            let raw_p = u16::from_le_bytes([payload[off + 6], payload[off + 7]]);
            let pressure = raw_p.max(self.force_pressure).min(APPLE_SPI_FORCE_TOUCH_MAX);
            if state != 0 {
                self.trackpad_contacts[active] = TouchContact {
                    id,
                    x,
                    y,
                    pressure,
                    active: true,
                };
                active += 1;
            }
        }
        self.trackpad_contact_count = active;
        self.trackpad_dirty = true;
        Ok(())
    }
}

impl HidHw for AppleSpiHidHw {
    fn hw_descriptor(&self) -> HidChipDescriptor {
        APPLE_M5_SPI_HID_DESCRIPTOR
    }

    fn hw_init(&mut self) -> Result<(), HalError> {
        if let Some(regs) = self.regs {
            // Reset TX/RX FIFOs, configure 8-bit master mode and 8 MHz SPI clock divider
            regs.write32(
                APPLE_SPI_CTRL,
                APPLE_SPI_CTRL_TX_RESET | APPLE_SPI_CTRL_RX_RESET,
            );
            regs.write32(APPLE_SPI_CFG, APPLE_SPI_CFG_MASTER_8BIT);
            regs.write32(APPLE_SPI_CLKDIV, 0x0000_000C);
            regs.write32(APPLE_SPI_CTRL, APPLE_SPI_CTRL_RUN);
        }
        self.initialized = true;
        Ok(())
    }

    fn hw_poll_contacts(&mut self, out: &mut [TouchContact]) -> Result<usize, HalError> {
        if !self.awake {
            return Ok(0);
        }
        let n = self.trackpad_contact_count.min(out.len());
        out[..n].copy_from_slice(&self.trackpad_contacts[..n]);
        self.trackpad_dirty = false;
        Ok(n)
    }

    fn hw_poll_key(&mut self) -> Result<Option<HidKeyEvent>, HalError> {
        if !self.awake || self.key_len == 0 {
            return Ok(None);
        }
        let ev = self.key_queue[self.key_head];
        self.key_head = (self.key_head + 1) % APPLE_SPI_KEY_QUEUE_CAP;
        self.key_len -= 1;
        Ok(Some(ev))
    }

    fn hw_set_power(&mut self, awake: bool) -> Result<(), HalError> {
        self.awake = awake;
        if let Some(regs) = self.regs {
            regs.write32(APPLE_SPI_CTRL, if awake { APPLE_SPI_CTRL_RUN } else { 0 });
        }
        Ok(())
    }
}
