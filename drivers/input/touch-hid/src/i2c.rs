//! Arch-neutral MMIO I2C host controller engine (DesignWare APB, Qualcomm GENI QUPv3,
//! Apple Silicon I2C) and CRTP capacitive touchscreen hardware leaves (`GoodixGt9xxHw`,
//! `FocalTechFt5xHw`, `I2cHidTouchHw`).

use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

use crate::gestures::{MAX_TOUCH_POINTS, TouchFrame, TouchPoint};

/// Silicon I2C host controller register model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I2cControllerKind {
    DesignWare,
    QualcommGeniQup,
    AppleI2c,
}

// --- DesignWare APB I2C Register Map ---
pub const DW_IC_CON: u64 = 0x00;
pub const DW_IC_TAR: u64 = 0x04;
pub const DW_IC_DATA_CMD: u64 = 0x10;
pub const DW_IC_FS_SCL_HCNT: u64 = 0x1C;
pub const DW_IC_FS_SCL_LCNT: u64 = 0x20;
pub const DW_IC_RAW_INTR_STAT: u64 = 0x34;
pub const DW_IC_CLR_TX_ABRT: u64 = 0x54;
pub const DW_IC_ENABLE: u64 = 0x6C;
pub const DW_IC_STATUS: u64 = 0x70;
pub const DW_IC_ENABLE_STATUS: u64 = 0x9C;

pub const DW_CON_MASTER_FAST_RESTART: u32 = (1 << 0) | (0b10 << 1) | (1 << 5) | (1 << 6); // 0x65
pub const DW_CMD_READ: u32 = 1 << 8;
pub const DW_CMD_STOP: u32 = 1 << 9;
pub const DW_CMD_RESTART: u32 = 1 << 10;
pub const DW_STATUS_TFNF: u32 = 1 << 1;
pub const DW_STATUS_RFNE: u32 = 1 << 3;
pub const DW_INTR_TX_ABRT: u32 = 1 << 6;

// --- Qualcomm GENI QUPv3 I2C Register Map ---
pub const GENI_I2C_TX_TRANS_LEN: u64 = 0x26C;
pub const GENI_I2C_RX_TRANS_LEN: u64 = 0x270;
pub const GENI_M_CMD0: u64 = 0x600;
pub const GENI_M_IRQ_STATUS: u64 = 0x610;
pub const GENI_M_IRQ_CLEAR: u64 = 0x618;
pub const GENI_TX_FIFON: u64 = 0x700;
pub const GENI_RX_FIFON: u64 = 0x780;
pub const GENI_RX_FIFO_STATUS: u64 = 0x804;

pub const GENI_OP_I2C_WRITE: u32 = 1 << 27;
pub const GENI_OP_I2C_READ: u32 = 2 << 27;
pub const GENI_M_IRQ_CMD_DONE: u32 = 1 << 0;
pub const GENI_M_IRQ_NACK: u32 = 1 << 10;
pub const GENI_M_IRQ_BUS_ERR: u32 = 1 << 11;

// --- Apple Silicon I2C (PA-Semi) Register Map ---
pub const APPLE_I2C_MTXFIFO: u64 = 0x00;
pub const APPLE_I2C_MRXFIFO: u64 = 0x04;
pub const APPLE_I2C_SMSTA: u64 = 0x14;
pub const APPLE_I2C_CTL: u64 = 0x1C;

pub const APPLE_MTXFIFO_START: u32 = 1 << 8;
pub const APPLE_MTXFIFO_STOP: u32 = 1 << 9;
pub const APPLE_MTXFIFO_READ: u32 = 1 << 10;
pub const APPLE_MRXFIFO_EMPTY: u32 = 1 << 8;
pub const APPLE_SMSTA_MTN: u32 = 1 << 21; // Master Transaction NACK

/// Arch-neutral MMIO I2C controller supporting DesignWare APB I2C, Qualcomm GENI QUPv3,
/// and Apple Silicon I2C register models.
pub struct MmioI2cBus {
    regs: Option<MmioRegion>,
    kind: I2cControllerKind,
}

impl MmioI2cBus {
    pub const fn new(mmio_virt: Option<u64>) -> Self {
        Self::with_kind(mmio_virt, I2cControllerKind::DesignWare)
    }

    pub const fn with_kind(mmio_virt: Option<u64>, kind: I2cControllerKind) -> Self {
        Self {
            regs: match mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            kind,
        }
    }

    pub const fn kind(&self) -> I2cControllerKind {
        self.kind
    }

    pub fn is_hw_present(&self) -> bool {
        self.regs.is_some()
    }

    /// Initializes a DesignWare APB I2C controller for Fast Mode (400 kHz) master operation:
    /// `IC_ENABLE=0` -> `IC_CON` -> `FS_SCL_HCNT`/`FS_SCL_LCNT` -> `IC_TAR` -> `IC_ENABLE=1`.
    pub fn init_designware(
        &self,
        addr_7bit: u8,
        fs_scl_hcnt: u16,
        fs_scl_lcnt: u16,
    ) -> Result<(), HalError> {
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        if self.kind != I2cControllerKind::DesignWare {
            return Err(HalError::Unsupported);
        }
        // 1. Disable controller and wait for IC_ENABLE_STATUS.IC_EN == 0
        r.write32(DW_IC_ENABLE, 0);
        for _ in 0..10_000u32 {
            if (r.read32(DW_IC_ENABLE_STATUS) & 1) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        // 2. Program master fast-mode with RESTART enabled and slave disabled
        r.write32(DW_IC_CON, DW_CON_MASTER_FAST_RESTART);
        // 3. Configure Fast-Mode SCL High/Low counts
        r.write32(DW_IC_FS_SCL_HCNT, fs_scl_hcnt as u32);
        r.write32(DW_IC_FS_SCL_LCNT, fs_scl_lcnt as u32);
        // 4. Program 7-bit target slave address
        r.write32(DW_IC_TAR, (addr_7bit & 0x7F) as u32);
        // 5. Clear any latched TX abort and enable controller
        let _ = r.read32(DW_IC_CLR_TX_ABRT);
        r.write32(DW_IC_ENABLE, 1);
        Ok(())
    }

    /// Performs a combined I2C write-then-repeated-start-read transaction using the active
    /// silicon controller register path.
    pub fn write_read(&self, addr_7bit: u8, tx: &[u8], rx: &mut [u8]) -> Result<(), HalError> {
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        match self.kind {
            I2cControllerKind::DesignWare => Self::dw_write_read(r, addr_7bit, tx, rx),
            I2cControllerKind::QualcommGeniQup => Self::geni_write_read(r, addr_7bit, tx, rx),
            I2cControllerKind::AppleI2c => Self::apple_write_read(r, addr_7bit, tx, rx),
        }
    }

    /// Performs a pure I2C write transaction.
    pub fn write(&self, addr_7bit: u8, tx: &[u8]) -> Result<(), HalError> {
        self.write_read(addr_7bit, tx, &mut [])
    }

    fn dw_check_abort(r: MmioRegion) -> Result<(), HalError> {
        if (r.read32(DW_IC_RAW_INTR_STAT) & DW_INTR_TX_ABRT) != 0 {
            let _ = r.read32(DW_IC_CLR_TX_ABRT);
            return Err(HalError::Unsupported);
        }
        Ok(())
    }

    fn dw_wait_tfnf(r: MmioRegion) -> Result<(), HalError> {
        for _ in 0..10_000u32 {
            Self::dw_check_abort(r)?;
            if (r.read32(DW_IC_STATUS) & DW_STATUS_TFNF) != 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    fn dw_wait_rfne(r: MmioRegion) -> Result<(), HalError> {
        for _ in 0..10_000u32 {
            Self::dw_check_abort(r)?;
            if (r.read32(DW_IC_STATUS) & DW_STATUS_RFNE) != 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    fn dw_write_read(
        r: MmioRegion,
        addr_7bit: u8,
        tx: &[u8],
        rx: &mut [u8],
    ) -> Result<(), HalError> {
        // Safely update target address if it differs from current IC_TAR
        let target = (addr_7bit & 0x7F) as u32;
        if (r.read32(DW_IC_TAR) & 0x7F) != target {
            r.write32(DW_IC_ENABLE, 0);
            r.write32(DW_IC_TAR, target);
            r.write32(DW_IC_ENABLE, 1);
        }
        let _ = r.read32(DW_IC_CLR_TX_ABRT);

        for (i, &b) in tx.iter().enumerate() {
            Self::dw_wait_tfnf(r)?;
            let stop = if rx.is_empty() && i + 1 == tx.len() {
                DW_CMD_STOP
            } else {
                0
            };
            r.write32(DW_IC_DATA_CMD, (b as u32) | stop);
        }

        let rx_len = rx.len();
        for (i, dst) in rx.iter_mut().enumerate() {
            Self::dw_wait_tfnf(r)?;
            let restart = if i == 0 && !tx.is_empty() {
                DW_CMD_RESTART
            } else {
                0
            };
            let stop = if i + 1 == rx_len { DW_CMD_STOP } else { 0 };
            r.write32(DW_IC_DATA_CMD, DW_CMD_READ | restart | stop);
            Self::dw_wait_rfne(r)?;
            *dst = (r.read32(DW_IC_DATA_CMD) & 0xFF) as u8;
        }
        Self::dw_check_abort(r)
    }

    fn geni_write_read(
        r: MmioRegion,
        addr_7bit: u8,
        tx: &[u8],
        rx: &mut [u8],
    ) -> Result<(), HalError> {
        let slave_param = ((addr_7bit as u32) & 0x7F) << 9;
        if !tx.is_empty() {
            let stretch = if !rx.is_empty() { 1u32 << 2 } else { 0 };
            r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
            r.write32(GENI_I2C_TX_TRANS_LEN, tx.len() as u32);
            r.write32(GENI_M_CMD0, GENI_OP_I2C_WRITE | slave_param | stretch);
            for chunk in tx.chunks(4) {
                let mut word = 0u32;
                for (i, &b) in chunk.iter().enumerate() {
                    word |= (b as u32) << (i * 8);
                }
                r.write32(GENI_TX_FIFON, word);
            }
            Self::geni_wait_done(r)?;
        }
        if !rx.is_empty() {
            r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
            r.write32(GENI_I2C_RX_TRANS_LEN, rx.len() as u32);
            r.write32(GENI_M_CMD0, GENI_OP_I2C_READ | slave_param);
            let mut pos = 0usize;
            while pos < rx.len() {
                let mut ready = false;
                for _ in 0..10_000u32 {
                    let irq = r.read32(GENI_M_IRQ_STATUS);
                    if (irq & (GENI_M_IRQ_NACK | GENI_M_IRQ_BUS_ERR)) != 0 {
                        r.write32(GENI_M_IRQ_CLEAR, irq);
                        return Err(HalError::Unsupported);
                    }
                    if (r.read32(GENI_RX_FIFO_STATUS) & 0x1FFF) != 0 {
                        ready = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                if !ready {
                    return Err(HalError::Exhausted);
                }
                let word = r.read32(GENI_RX_FIFON);
                let take = (rx.len() - pos).min(4);
                for i in 0..take {
                    rx[pos + i] = ((word >> (i * 8)) & 0xFF) as u8;
                }
                pos += take;
            }
            Self::geni_wait_done(r)?;
        }
        Ok(())
    }

    fn geni_wait_done(r: MmioRegion) -> Result<(), HalError> {
        for _ in 0..10_000u32 {
            let irq = r.read32(GENI_M_IRQ_STATUS);
            if (irq & (GENI_M_IRQ_NACK | GENI_M_IRQ_BUS_ERR)) != 0 {
                r.write32(GENI_M_IRQ_CLEAR, irq);
                return Err(HalError::Unsupported);
            }
            if (irq & GENI_M_IRQ_CMD_DONE) != 0 {
                r.write32(GENI_M_IRQ_CLEAR, irq);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    fn apple_write_read(
        r: MmioRegion,
        addr_7bit: u8,
        tx: &[u8],
        rx: &mut [u8],
    ) -> Result<(), HalError> {
        // Clear any previously latched status bits (W1C on Apple I2C silicon)
        let prev_sta = r.read32(APPLE_I2C_SMSTA);
        if prev_sta != 0 {
            r.write32(APPLE_I2C_SMSTA, prev_sta);
        }
        if !tx.is_empty() {
            r.write32(
                APPLE_I2C_MTXFIFO,
                APPLE_MTXFIFO_START | (((addr_7bit as u32) & 0x7F) << 1),
            );
            for (i, &b) in tx.iter().enumerate() {
                let stop = if rx.is_empty() && i + 1 == tx.len() {
                    APPLE_MTXFIFO_STOP
                } else {
                    0
                };
                r.write32(APPLE_I2C_MTXFIFO, (b as u32) | stop);
            }
        }
        if !rx.is_empty() {
            if rx.len() > 255 {
                return Err(HalError::InvalidAlignment);
            }
            r.write32(
                APPLE_I2C_MTXFIFO,
                APPLE_MTXFIFO_START | (((addr_7bit as u32) & 0x7F) << 1) | 1,
            );
            r.write32(
                APPLE_I2C_MTXFIFO,
                APPLE_MTXFIFO_READ | APPLE_MTXFIFO_STOP | (rx.len() as u32),
            );
            for dst in rx.iter_mut() {
                let mut got = None;
                for _ in 0..10_000u32 {
                    if (r.read32(APPLE_I2C_SMSTA) & APPLE_SMSTA_MTN) != 0 {
                        return Err(HalError::Unsupported);
                    }
                    let val = r.read32(APPLE_I2C_MRXFIFO);
                    if (val & APPLE_MRXFIFO_EMPTY) == 0 {
                        got = Some((val & 0xFF) as u8);
                        break;
                    }
                    core::hint::spin_loop();
                }
                *dst = got.ok_or(HalError::Exhausted)?;
            }
        }
        if (r.read32(APPLE_I2C_SMSTA) & APPLE_SMSTA_MTN) != 0 {
            return Err(HalError::Unsupported);
        }
        Ok(())
    }

    /// Reads `out.len()` bytes starting at 8-bit register `reg` from `addr_7bit`.
    pub fn read_reg8(&self, addr_7bit: u8, reg: u8, out: &mut [u8]) -> Result<(), HalError> {
        self.write_read(addr_7bit, &[reg], out)
    }

    /// Reads `out.len()` bytes starting at 16-bit big-endian register `reg` (Goodix GT9xx style).
    pub fn read_reg16(&self, addr_7bit: u8, reg: u16, out: &mut [u8]) -> Result<(), HalError> {
        self.write_read(addr_7bit, &[(reg >> 8) as u8, (reg & 0xFF) as u8], out)
    }

    /// Reads `out.len()` bytes starting at 16-bit little-endian register `reg` (I2C-HID style).
    pub fn read_reg16_le(&self, addr_7bit: u8, reg: u16, out: &mut [u8]) -> Result<(), HalError> {
        self.write_read(addr_7bit, &reg.to_le_bytes(), out)
    }

    /// Writes a single byte to a 16-bit big-endian register (used to clear Goodix `0x814E` status).
    pub fn write_reg16(&self, addr_7bit: u8, reg: u16, val: u8) -> Result<(), HalError> {
        self.write(addr_7bit, &[(reg >> 8) as u8, (reg & 0xFF) as u8, val])
    }
}

/// CRTP hardware leaf contract for capacitive touchscreen controllers.
pub trait TouchControllerHw: DriverMeta {
    const I2C_ADDR: u8;
    const MAX_X: u16;
    const MAX_Y: u16;
    const MAX_POINTS: usize;

    fn poll_raw_frame(&mut self) -> Result<Option<TouchFrame>, HalError>;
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
