//! DesignWare / Qualcomm GENI / Apple MMIO I2C bus transport.

use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I2cControllerKind {
    DesignWare,
    QualcommGeniQup,
    AppleI2c,
    Tegra210,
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
            I2cControllerKind::Tegra210 => super::tegra::tegra_write_read(r, addr_7bit, tx, rx),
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

    /// Initializes a Tegra210 I2C master controller (`400 kHz` Fast Mode + bus clear).
    pub fn init_tegra210(&self) -> Result<(), HalError> {
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        if self.kind != I2cControllerKind::Tegra210 {
            return Err(HalError::Unsupported);
        }
        super::tegra::tegra_i2c_init(r);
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

