//! Qualcomm SM7635 QUPv3 GENI I2C Master MMIO controller and static-dispatch `I2cBus` trait.

use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

/// Probed Qualcomm SM7635 QUPv3 GENI I2C physical base connected to NXP SN220 / SN110T NFC + eSE.
pub const SM7635_QUPV3_NFC_I2C_BASE: u64 = 0x00A9_4000;
/// NXP SN220 / SN110T 7-bit I2C slave address.
pub const NXP_SN220_I2C_ADDR: u8 = 0x28;
/// NXP Manufacturer ID reported in NCI v2.0 `CORE_RESET_NTF`.
pub const NXP_NFCC_MFG_ID: u8 = 0x02;

/// Qualcomm QUPv3 GENI I2C Master register offsets.
pub const GENI_SER_M_CLK_CFG: u64 = 0x048;
pub const GENI_I2C_SCL_COUNTERS: u64 = 0x278;
pub const GENI_I2C_TX_TRANS_LEN: u64 = 0x26C;
pub const GENI_I2C_RX_TRANS_LEN: u64 = 0x270;
pub const GENI_M_CMD0: u64 = 0x600;
pub const GENI_M_IRQ_STATUS: u64 = 0x610;
pub const GENI_M_IRQ_ENABLE: u64 = 0x614;
pub const GENI_M_IRQ_CLEAR: u64 = 0x618;
pub const GENI_TX_FIFON: u64 = 0x700;
pub const GENI_RX_FIFON: u64 = 0x780;
pub const GENI_RX_FIFO_STATUS: u64 = 0x804;

/// QUPv3 GENI I2C `M_CMD0` opcodes (bits `[31:27]`) and slave address shift (bits `[15:9]`).
pub const GENI_I2C_OP_WRITE: u32 = 1 << 27;
pub const GENI_I2C_OP_READ: u32 = 2 << 27;
pub const GENI_I2C_SLAVE_SHIFT: u32 = 9;

/// QUPv3 GENI I2C `M_IRQ_STATUS` bits.
pub const GENI_I2C_IRQ_CMD_DONE: u32 = 1 << 0;
pub const GENI_I2C_IRQ_NACK: u32 = 1 << 10;
pub const GENI_I2C_IRQ_BUS_PROTO: u32 = 1 << 11;
pub const GENI_I2C_IRQ_ARB_LOST: u32 = 1 << 12;
pub const GENI_I2C_IRQ_ERRORS: u32 =
    GENI_I2C_IRQ_NACK | GENI_I2C_IRQ_BUS_PROTO | GENI_I2C_IRQ_ARB_LOST;

/// Static-dispatch I2C bus transport trait (zero `dyn`).
pub trait I2cBus: Sized {
    fn init_i2c(&mut self, fast_mode_plus: bool) -> Result<(), HalError>;
    fn i2c_write(&mut self, addr7: u8, data: &[u8]) -> Result<(), HalError>;
    fn i2c_read(&mut self, addr7: u8, out: &mut [u8]) -> Result<(), HalError>;
}

/// Real Qualcomm SM7635 QUPv3 GENI I2C Master MMIO controller (`0x00A9_4000`).
#[derive(Debug, Clone, Copy)]
pub struct QupGeniI2cMaster {
    regs: Option<MmioRegion>,
    tx_count: u64,
    rx_count: u64,
}

impl QupGeniI2cMaster {
    pub const fn new(mmio_virt: Option<u64>) -> Self {
        Self {
            regs: match mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            tx_count: 0,
            rx_count: 0,
        }
    }

    pub const fn tx_count(&self) -> u64 {
        self.tx_count
    }

    pub const fn rx_count(&self) -> u64 {
        self.rx_count
    }

    fn wait_cmd_done(r: MmioRegion) -> Result<(), HalError> {
        for _ in 0..10_000u32 {
            let irq = r.read32(GENI_M_IRQ_STATUS);
            if (irq & GENI_I2C_IRQ_ERRORS) != 0 {
                r.write32(GENI_M_IRQ_CLEAR, irq);
                return Err(HalError::Unsupported);
            }
            if (irq & GENI_I2C_IRQ_CMD_DONE) != 0 {
                r.write32(GENI_M_IRQ_CLEAR, irq);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    fn wait_rx_word(r: MmioRegion) -> Result<u32, HalError> {
        for _ in 0..10_000u32 {
            let irq = r.read32(GENI_M_IRQ_STATUS);
            if (irq & GENI_I2C_IRQ_ERRORS) != 0 {
                r.write32(GENI_M_IRQ_CLEAR, irq);
                return Err(HalError::Unsupported);
            }
            if (r.read32(GENI_RX_FIFO_STATUS) & 0x1FFF) != 0 {
                return Ok(r.read32(GENI_RX_FIFON));
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }
}

impl I2cBus for QupGeniI2cMaster {
    fn init_i2c(&mut self, fast_mode_plus: bool) -> Result<(), HalError> {
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        // 400 kHz Fast Mode (0x0010_1A28) or 1 MHz Fast-Mode Plus (0x0008_0D14)
        let scl_cfg = if fast_mode_plus {
            0x0008_0D14
        } else {
            0x0010_1A28
        };
        r.write32(GENI_SER_M_CLK_CFG, (1 << 4) | 1);
        r.write32(GENI_I2C_SCL_COUNTERS, scl_cfg);
        r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        r.write32(GENI_M_IRQ_ENABLE, GENI_I2C_IRQ_CMD_DONE | GENI_I2C_IRQ_ERRORS);
        Ok(())
    }

    fn i2c_write(&mut self, addr7: u8, data: &[u8]) -> Result<(), HalError> {
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        if data.is_empty() {
            return Ok(());
        }
        r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        r.write32(GENI_I2C_TX_TRANS_LEN, data.len() as u32);
        let cmd = GENI_I2C_OP_WRITE | (((addr7 & 0x7F) as u32) << GENI_I2C_SLAVE_SHIFT);
        r.write32(GENI_M_CMD0, cmd);
        for chunk in data.chunks(4) {
            let mut word = 0u32;
            for (i, &b) in chunk.iter().enumerate() {
                word |= (b as u32) << (i * 8);
            }
            r.write32(GENI_TX_FIFON, word);
        }
        Self::wait_cmd_done(r)?;
        self.tx_count = self.tx_count.saturating_add(1);
        Ok(())
    }

    fn i2c_read(&mut self, addr7: u8, out: &mut [u8]) -> Result<(), HalError> {
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        if out.is_empty() {
            return Ok(());
        }
        r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        r.write32(GENI_I2C_RX_TRANS_LEN, out.len() as u32);
        let cmd = GENI_I2C_OP_READ | (((addr7 & 0x7F) as u32) << GENI_I2C_SLAVE_SHIFT);
        r.write32(GENI_M_CMD0, cmd);
        let mut pos = 0usize;
        while pos < out.len() {
            let word = Self::wait_rx_word(r)?;
            let take = (out.len() - pos).min(4);
            for i in 0..take {
                out[pos + i] = ((word >> (i * 8)) & 0xFF) as u8;
            }
            pos += take;
        }
        Self::wait_cmd_done(r)?;
        self.rx_count = self.rx_count.saturating_add(1);
        Ok(())
    }
}
