//! Apple SPI HID packet framing, CRC-16, modifier map, and device descriptor.

use kernel_driver_kit::hid_crtp::{HidChipDescriptor, HidKind, HidTransport, MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER};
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

pub(super) const APPLE_SPI_KEY_QUEUE_CAP: usize = 32;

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

