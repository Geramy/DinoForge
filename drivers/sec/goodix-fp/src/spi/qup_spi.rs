//! Qualcomm QUPv3 GENI SPI Master MMIO controller and static-dispatch `SpiBus` trait.

use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

/// Qualcomm QUPv3 GENI SPI Master register offsets.
pub const GENI_FW_REVISION_RO: u64 = 0x000;
pub const GENI_SER_M_CLK_CFG: u64 = 0x048;
pub const GENI_CFG_REG0: u64 = 0x100;
pub const GENI_SPI_CPHA: u64 = 0x224;
pub const GENI_SPI_LOOPBACK_CFG: u64 = 0x22C;
pub const GENI_SPI_CPOL: u64 = 0x230;
pub const GENI_SPI_DEMUX_SEL: u64 = 0x24C;
pub const GENI_SPI_TRANS_CFG: u64 = 0x25C;
pub const GENI_SPI_WORD_LEN: u64 = 0x268;
pub const GENI_SPI_TX_TRANS_LEN: u64 = 0x26C;
pub const GENI_SPI_RX_TRANS_LEN: u64 = 0x270;
pub const GENI_M_CMD0: u64 = 0x600;
pub const GENI_M_IRQ_STATUS: u64 = 0x610;
pub const GENI_M_IRQ_ENABLE: u64 = 0x614;
pub const GENI_M_IRQ_CLEAR: u64 = 0x618;
pub const GENI_TX_FIFON: u64 = 0x700;
pub const GENI_RX_FIFON: u64 = 0x780;
pub const GENI_TX_FIFO_STATUS: u64 = 0x800;
pub const GENI_RX_FIFO_STATUS: u64 = 0x804;

/// QUPv3 GENI SPI `M_CMD0` opcodes (bits `[31:27]`).
pub const GENI_SPI_OP_TX_ONLY: u32 = 1 << 27;
pub const GENI_SPI_OP_RX_ONLY: u32 = 2 << 27;
pub const GENI_SPI_OP_TX_RX: u32 = 3 << 27;
pub const GENI_SPI_OP_CS_ASSERT: u32 = 9 << 27;
pub const GENI_SPI_OP_CS_DEASSERT: u32 = 10 << 27;

/// QUPv3 GENI SPI `M_IRQ_STATUS` bits.
pub const GENI_M_IRQ_CMD_DONE: u32 = 1 << 0;
pub const GENI_M_IRQ_CMD_OVERRUN: u32 = 1 << 1;
pub const GENI_M_IRQ_ILLEGAL_CMD: u32 = 1 << 2;
pub const GENI_M_IRQ_CMD_FAILURE: u32 = 1 << 3;
pub const GENI_M_IRQ_RX_FIFO_RD_ERR: u32 = 1 << 24;
pub const GENI_M_IRQ_TX_FIFO_WR_ERR: u32 = 1 << 29;
pub const GENI_M_IRQ_ERRORS: u32 = GENI_M_IRQ_CMD_OVERRUN
    | GENI_M_IRQ_ILLEGAL_CMD
    | GENI_M_IRQ_CMD_FAILURE
    | GENI_M_IRQ_RX_FIFO_RD_ERR
    | GENI_M_IRQ_TX_FIFO_WR_ERR;

/// SPI CPOL/CPHA mode configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpiConfig {
    pub cpol: bool,
    pub cpha: bool,
    pub word_bits: u8,
    pub cs_index: u8,
    pub clk_div: u16,
}

impl SpiConfig {
    pub const GOODIX_DEFAULT: Self = Self {
        cpol: false,
        cpha: false,
        word_bits: 8,
        cs_index: 0,
        clk_div: 4, // ~8-12 MHz SPI clock on QUPv3
    };
}

/// Static-dispatch SPI transport trait so `GoodixOpticalHw<B>` works with real MMIO `QupGeniSpiMaster`
/// in production and deterministic mock transports in unit tests.
pub trait SpiBus: Sized {
    fn is_hw_present(&self) -> bool;
    fn init_bus(&mut self, cfg: SpiConfig) -> Result<(), HalError>;
    fn transfer(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), HalError>;
}

/// Real Qualcomm QUPv3 GENI SPI Master MMIO controller (`0x00A8_0000`).
#[derive(Debug, Clone, Copy)]
pub struct QupGeniSpiMaster {
    regs: Option<MmioRegion>,
    cfg: SpiConfig,
    transfers_completed: u64,
}

impl QupGeniSpiMaster {
    pub const fn new(mmio_virt: Option<u64>) -> Self {
        Self {
            regs: match mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            cfg: SpiConfig::GOODIX_DEFAULT,
            transfers_completed: 0,
        }
    }

    pub const fn transfers_completed(&self) -> u64 {
        self.transfers_completed
    }

    fn wait_cmd_done(r: MmioRegion) -> Result<(), HalError> {
        for _ in 0..10_000u32 {
            let irq = r.read32(GENI_M_IRQ_STATUS);
            if (irq & GENI_M_IRQ_ERRORS) != 0 {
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

    fn wait_rx_fifo_word(r: MmioRegion) -> Result<u32, HalError> {
        for _ in 0..10_000u32 {
            let irq = r.read32(GENI_M_IRQ_STATUS);
            if (irq & GENI_M_IRQ_ERRORS) != 0 {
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

impl SpiBus for QupGeniSpiMaster {
    fn is_hw_present(&self) -> bool {
        self.regs.is_some()
    }

    fn init_bus(&mut self, cfg: SpiConfig) -> Result<(), HalError> {
        self.cfg = cfg;
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        r.write32(GENI_SPI_CPHA, if cfg.cpha { 1 } else { 0 });
        r.write32(GENI_SPI_CPOL, if cfg.cpol { 1 } else { 0 });
        r.write32(GENI_SPI_DEMUX_SEL, (cfg.cs_index & 0x03) as u32);
        // Word length is encoded as `(bits - 4)` in GENI_SPI_WORD_LEN on QUPv3
        let wlen = cfg.word_bits.saturating_sub(4) as u32;
        r.write32(GENI_SPI_WORD_LEN, wlen);
        r.write32(GENI_SPI_TRANS_CFG, 0);
        r.write32(GENI_SPI_LOOPBACK_CFG, 0);
        r.write32(GENI_SER_M_CLK_CFG, ((cfg.clk_div as u32) << 4) | 1);
        r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        r.write32(GENI_M_IRQ_ENABLE, GENI_M_IRQ_CMD_DONE | GENI_M_IRQ_ERRORS);
        Ok(())
    }

    fn transfer(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), HalError> {
        let Some(r) = self.regs else {
            return Err(HalError::Unsupported);
        };
        if tx.is_empty() && rx.is_empty() {
            return Ok(());
        }
        let cs_param = ((self.cfg.cs_index as u32) & 0x03) << 9;

        // TX phase (or full-duplex TX+RX when both slices are non-empty)
        if !tx.is_empty() && rx.is_empty() {
            r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
            r.write32(GENI_SPI_TX_TRANS_LEN, tx.len() as u32);
            r.write32(GENI_M_CMD0, GENI_SPI_OP_TX_ONLY | cs_param);
            for chunk in tx.chunks(4) {
                let mut word = 0u32;
                for (i, &b) in chunk.iter().enumerate() {
                    word |= (b as u32) << (i * 8);
                }
                r.write32(GENI_TX_FIFON, word);
            }
            Self::wait_cmd_done(r)?;
        } else if tx.is_empty() && !rx.is_empty() {
            r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
            r.write32(GENI_SPI_RX_TRANS_LEN, rx.len() as u32);
            r.write32(GENI_M_CMD0, GENI_SPI_OP_RX_ONLY | cs_param);
            let mut pos = 0usize;
            while pos < rx.len() {
                let word = Self::wait_rx_fifo_word(r)?;
                let take = (rx.len() - pos).min(4);
                for i in 0..take {
                    rx[pos + i] = ((word >> (i * 8)) & 0xFF) as u8;
                }
                pos += take;
            }
            Self::wait_cmd_done(r)?;
        } else {
            // Full-duplex TX+RX transaction
            let xfer_len = tx.len().max(rx.len());
            r.write32(GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
            r.write32(GENI_SPI_TX_TRANS_LEN, xfer_len as u32);
            r.write32(GENI_SPI_RX_TRANS_LEN, xfer_len as u32);
            r.write32(GENI_M_CMD0, GENI_SPI_OP_TX_RX | cs_param);
            let mut tx_pos = 0usize;
            while tx_pos < xfer_len {
                let mut word = 0u32;
                for i in 0..4 {
                    if tx_pos + i < tx.len() {
                        word |= (tx[tx_pos + i] as u32) << (i * 8);
                    }
                }
                r.write32(GENI_TX_FIFON, word);
                tx_pos += 4;
            }
            let mut rx_pos = 0usize;
            while rx_pos < rx.len() {
                let word = Self::wait_rx_fifo_word(r)?;
                let take = (rx.len() - rx_pos).min(4);
                for i in 0..take {
                    rx[rx_pos + i] = ((word >> (i * 8)) & 0xFF) as u8;
                }
                rx_pos += take;
            }
            Self::wait_cmd_done(r)?;
        }

        self.transfers_completed = self.transfers_completed.saturating_add(1);
        Ok(())
    }
}
