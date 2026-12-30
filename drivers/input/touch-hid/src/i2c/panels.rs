//! Goodix GT9xx, FocalTech FT5x, and HID-over-I2C touch controller leaves.

use super::bus::{I2cControllerKind, MmioI2cBus};
use crate::gestures::{MAX_TOUCH_POINTS, TouchFrame, TouchPoint};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// CRTP hardware leaf contract for capacitive touchscreen controllers.
pub trait TouchControllerHw: DriverMeta {
    const I2C_ADDR: u8;
    const MAX_X: u16;
    const MAX_Y: u16;
    const MAX_POINTS: usize;

    fn poll_raw_frame(&mut self) -> Result<Option<TouchFrame>, HalError>;

    /// Time-aware poll using caller-provided monotonic `now_ns` (avoids hardware timer MMIO reads).
    fn poll_raw_frame_at(&mut self, _now_ns: u64) -> Result<Option<TouchFrame>, HalError> {
        self.poll_raw_frame()
    }
}

// -----------------------------------------------------------------------------
// 1. Goodix GT9xx / GT9886 Capacitive Touch Leaf (Pixel / OnePlus / Xiaomi / Samsung)
// -----------------------------------------------------------------------------
pub const GOODIX_REG_STATUS: u16 = 0x814E;
pub const GOODIX_REG_POINTS: u16 = 0x814F;

pub struct GoodixGt9xxHw {
    i2c: MmioI2cBus,
}

impl DriverMeta for GoodixGt9xxHw {
    const NAME: &'static str = "goodix-gt9xx";
    const KIND: DriverKind = DriverKind::Input;
}

impl GoodixGt9xxHw {
    pub const fn new(i2c_mmio_virt: Option<u64>) -> Self {
        Self {
            i2c: MmioI2cBus::new(i2c_mmio_virt),
        }
    }

    pub const fn with_controller(i2c_mmio_virt: Option<u64>, kind: I2cControllerKind) -> Self {
        Self {
            i2c: MmioI2cBus::with_kind(i2c_mmio_virt, kind),
        }
    }

    /// Decodes a raw Goodix GT9xx buffer (`status` byte + `count * 8` point bytes).
    /// Each 8-byte record: `[track_id, x_lo, x_hi, y_lo, y_hi, size_lo, size_hi, reserved]`.
    pub fn decode_packet(status: u8, point_bytes: &[u8]) -> Option<TouchFrame> {
        if (status & 0x80) == 0 {
            return None;
        }
        let n = ((status & 0x0F) as usize).min(MAX_TOUCH_POINTS);
        let mut frame = TouchFrame::empty();
        for i in 0..n {
            let off = i * 8;
            if off + 8 > point_bytes.len() {
                break;
            }
            let id = point_bytes[off];
            let x = u16::from_le_bytes([point_bytes[off + 1], point_bytes[off + 2]]);
            let y = u16::from_le_bytes([point_bytes[off + 3], point_bytes[off + 4]]);
            let sz = u16::from_le_bytes([point_bytes[off + 5], point_bytes[off + 6]]);
            frame.points[i] = TouchPoint {
                tracking_id: id,
                active: true,
                x,
                y,
                pressure: sz.min(255) as u8,
            };
            frame.count += 1;
        }
        Some(frame)
    }
}

impl TouchControllerHw for GoodixGt9xxHw {
    const I2C_ADDR: u8 = 0x5D;
    const MAX_X: u16 = 1080;
    const MAX_Y: u16 = 2400;
    const MAX_POINTS: usize = 10;

    fn poll_raw_frame(&mut self) -> Result<Option<TouchFrame>, HalError> {
        if !self.i2c.is_hw_present() {
            return Ok(None);
        }
        let mut status = [0u8; 1];
        self.i2c
            .read_reg16(Self::I2C_ADDR, GOODIX_REG_STATUS, &mut status)?;
        if (status[0] & 0x80) == 0 {
            return Ok(None);
        }
        let count = ((status[0] & 0x0F) as usize).min(Self::MAX_POINTS);
        let mut pts = [0u8; MAX_TOUCH_POINTS * 8];
        if count > 0 {
            self.i2c
                .read_reg16(Self::I2C_ADDR, GOODIX_REG_POINTS, &mut pts[..count * 8])?;
        }
        let _ = self.i2c.write_reg16(Self::I2C_ADDR, GOODIX_REG_STATUS, 0);
        Ok(Self::decode_packet(status[0], &pts[..count * 8]))
    }
}

// -----------------------------------------------------------------------------
// 2. FocalTech FT5x06 / FT8719 Capacitive Touch Leaf (Qualcomm / MediaTek Phones)
// -----------------------------------------------------------------------------
pub const FOCALTECH_REG_TD_STATUS: u8 = 0x02;

pub struct FocalTechFt5xHw {
    i2c: MmioI2cBus,
}

impl DriverMeta for FocalTechFt5xHw {
    const NAME: &'static str = "focaltech-ft5x";
    const KIND: DriverKind = DriverKind::Input;
}

impl FocalTechFt5xHw {
    pub const fn new(i2c_mmio_virt: Option<u64>) -> Self {
        Self {
            i2c: MmioI2cBus::new(i2c_mmio_virt),
        }
    }

    pub const fn with_controller(i2c_mmio_virt: Option<u64>, kind: I2cControllerKind) -> Self {
        Self {
            i2c: MmioI2cBus::with_kind(i2c_mmio_virt, kind),
        }
    }

    /// Decodes a FocalTech register block starting at `0x02` (`TD_STATUS` + `10 × 6B` points).
    /// Point format: `[event_flag(7:6)|xh(3:0), xl, touch_id(7:4)|yh(3:0), yl, weight, misc]`.
    pub fn decode_packet(buf: &[u8]) -> Option<TouchFrame> {
        if buf.is_empty() {
            return None;
        }
        let n = ((buf[0] & 0x0F) as usize).min(MAX_TOUCH_POINTS);
        let mut frame = TouchFrame::empty();
        for i in 0..n {
            let off = 1 + i * 6;
            if off + 6 > buf.len() {
                break;
            }
            let event_flag = (buf[off] >> 6) & 0x03; // 0=Down, 1=Up, 2=Contact
            if event_flag == 1 {
                continue;
            }
            let x = (((buf[off] & 0x0F) as u16) << 8) | (buf[off + 1] as u16);
            let id = (buf[off + 2] >> 4) & 0x0F;
            let y = (((buf[off + 2] & 0x0F) as u16) << 8) | (buf[off + 3] as u16);
            let pressure = buf[off + 4];
            frame.points[frame.count] = TouchPoint {
                tracking_id: id,
                active: true,
                x,
                y,
                pressure,
            };
            frame.count += 1;
        }
        Some(frame)
    }
}

impl TouchControllerHw for FocalTechFt5xHw {
    const I2C_ADDR: u8 = 0x38;
    const MAX_X: u16 = 1080;
    const MAX_Y: u16 = 2340;
    const MAX_POINTS: usize = 10;

    fn poll_raw_frame(&mut self) -> Result<Option<TouchFrame>, HalError> {
        if !self.i2c.is_hw_present() {
            return Ok(None);
        }
        let mut raw = [0u8; 1 + MAX_TOUCH_POINTS * 6];
        self.i2c
            .read_reg8(Self::I2C_ADDR, FOCALTECH_REG_TD_STATUS, &mut raw)?;
        Ok(Self::decode_packet(&raw))
    }
}

// -----------------------------------------------------------------------------
// 3. Compliant HID-over-I2C v1.0 Multi-Touch Leaf (0x2C)
// -----------------------------------------------------------------------------
pub const I2C_HID_DESC_LENGTH: u16 = 30;
pub const I2C_HID_BCD_VERSION: u16 = 0x0100;
pub const I2C_HID_OP_RESET: u8 = 0x01;
pub const I2C_HID_OP_SET_POWER: u8 = 0x08;
pub const I2C_HID_POWER_ON: u8 = 0x00;

/// Microsoft HID-over-I2C v1.0 30-byte HID Descriptor.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct I2cHidDescriptor {
    pub w_hid_desc_length: u16,
    pub bcd_version: u16,
    pub w_report_desc_length: u16,
    pub w_report_desc_register: u16,
    pub w_input_register: u16,
    pub w_max_input_length: u16,
    pub w_output_register: u16,
    pub w_max_output_length: u16,
    pub w_command_register: u16,
    pub w_data_register: u16,
    pub w_vendor_id: u16,
    pub w_product_id: u16,
    pub w_version_id: u16,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<I2cHidDescriptor>() == 30);

pub struct I2cHidTouchHw {
    i2c: MmioI2cBus,
    hid_desc_reg: u16,
    descriptor: Option<I2cHidDescriptor>,
    initialized: bool,
}

impl DriverMeta for I2cHidTouchHw {
    const NAME: &'static str = "i2c-hid-touch";
    const KIND: DriverKind = DriverKind::Input;
}

impl I2cHidTouchHw {
    pub const fn new(i2c_mmio_virt: Option<u64>) -> Self {
        Self::with_desc_reg(i2c_mmio_virt, I2cControllerKind::DesignWare, 0x0001)
    }

    pub const fn with_desc_reg(
        i2c_mmio_virt: Option<u64>,
        kind: I2cControllerKind,
        hid_desc_reg: u16,
    ) -> Self {
        Self {
            i2c: MmioI2cBus::with_kind(i2c_mmio_virt, kind),
            hid_desc_reg,
            descriptor: None,
            initialized: false,
        }
    }

    pub fn descriptor(&self) -> Option<I2cHidDescriptor> {
        self.descriptor
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Parses and validates a raw 30-byte HID-over-I2C v1.0 descriptor.
    pub fn parse_hid_descriptor(raw: &[u8; 30]) -> Result<I2cHidDescriptor, HalError> {
        let desc = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const I2cHidDescriptor) };
        let len = desc.w_hid_desc_length;
        let ver = desc.bcd_version;
        if len != I2C_HID_DESC_LENGTH || ver != I2C_HID_BCD_VERSION {
            return Err(HalError::Unsupported);
        }
        Ok(desc)
    }

    /// Builds a 4-byte I2C-HID Command Register packet `[cmd_reg_lo, cmd_reg_hi, arg, opcode]`.
    pub const fn build_command_packet(cmd_reg: u16, opcode: u8, arg: u8) -> [u8; 4] {
        let r = cmd_reg.to_le_bytes();
        [r[0], r[1], arg, opcode & 0x0F]
    }

    /// Fetches and validates the 30-byte HID Descriptor from `self.hid_desc_reg`.
    pub fn fetch_hid_descriptor(&mut self) -> Result<I2cHidDescriptor, HalError> {
        let mut raw = [0u8; 30];
        self.i2c
            .read_reg16_le(Self::I2C_ADDR, self.hid_desc_reg, &mut raw)?;
        let desc = Self::parse_hid_descriptor(&raw)?;
        self.descriptor = Some(desc);
        Ok(desc)
    }

    /// Issues I2C-HID `SET_POWER(ON)` + `RESET` command to `w_command_register` and reads the
    /// 2-byte reset completion sentinel from `w_input_register`.
    pub fn reset(&mut self) -> Result<(), HalError> {
        let desc = match self.descriptor {
            Some(d) => d,
            None => self.fetch_hid_descriptor()?,
        };
        let cmd_reg = desc.w_command_register;
        let in_reg = desc.w_input_register;

        // 1. SET_POWER(ON)
        let pwr_pkt = Self::build_command_packet(cmd_reg, I2C_HID_OP_SET_POWER, I2C_HID_POWER_ON);
        self.i2c.write(Self::I2C_ADDR, &pwr_pkt)?;

        // 2. RESET
        let rst_pkt = Self::build_command_packet(cmd_reg, I2C_HID_OP_RESET, 0);
        self.i2c.write(Self::I2C_ADDR, &rst_pkt)?;

        // 3. Read 2-byte reset response sentinel (0x0000 per I2C-HID spec Section 7.2.1)
        let mut sentinel = [0u8; 2];
        self.i2c.read_reg16_le(Self::I2C_ADDR, in_reg, &mut sentinel)?;
        self.initialized = true;
        Ok(())
    }

    /// Decodes a standard I2C-HID multi-touch report: `[len_lo, len_hi, report_id, count, contacts...]`.
    /// Each 6-byte contact: `[tip_switch|id<<1, x_lo, x_hi, y_lo, y_hi, pressure]`.
    pub fn decode_report(rep: &[u8]) -> Option<TouchFrame> {
        if rep.len() < 4 {
            return None;
        }
        let count = (rep[3] as usize).min(MAX_TOUCH_POINTS);
        let mut frame = TouchFrame::empty();
        for i in 0..count {
            let off = 4 + i * 6;
            if off + 6 > rep.len() {
                break;
            }
            let tip = (rep[off] & 1) != 0;
            if !tip {
                continue;
            }
            let id = rep[off] >> 1;
            let x = u16::from_le_bytes([rep[off + 1], rep[off + 2]]);
            let y = u16::from_le_bytes([rep[off + 3], rep[off + 4]]);
            let pressure = rep[off + 5];
            frame.points[frame.count] = TouchPoint {
                tracking_id: id,
                active: true,
                x,
                y,
                pressure,
            };
            frame.count += 1;
        }
        Some(frame)
    }
}

impl TouchControllerHw for I2cHidTouchHw {
    const I2C_ADDR: u8 = 0x2C;
    const MAX_X: u16 = 32767;
    const MAX_Y: u16 = 32767;
    const MAX_POINTS: usize = 10;

    fn poll_raw_frame(&mut self) -> Result<Option<TouchFrame>, HalError> {
        if !self.i2c.is_hw_present() {
            return Ok(None);
        }
        if !self.initialized {
            self.fetch_hid_descriptor()?;
            self.reset()?;
        }
        let in_reg = self.descriptor.map_or(0x0003, |d| d.w_input_register);
        let mut rep = [0u8; 4 + MAX_TOUCH_POINTS * 6];
        self.i2c.read_reg16_le(Self::I2C_ADDR, in_reg, &mut rep)?;
        Ok(Self::decode_report(&rep))
    }
}
