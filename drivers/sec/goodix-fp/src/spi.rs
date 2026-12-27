//! Qualcomm QUPv3 GENI SPI master, RPMh `ldob13` optical rail regulator, TLMM GPIO
//! reset/IRQ lines, and Goodix optical sensor hardware leaf (`GoodixOpticalHw`).

use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Exact probed Qualcomm SM7635 (`marvel`) peripheral physical bases.
pub const SM7635_QUPV3_GENI_SPI_BASE: u64 = 0x00A8_0000;
pub const SM7635_TLMM_GPIO_BASE: u64 = 0x0F00_0000;
pub const SM7635_RPMH_RSC_BASE: u64 = 0x179C_0000;

/// RPMh regulator descriptor for Goodix optical sensor rail (`ldob13` @ 3000 mV).
pub const RPMH_REGULATOR_LDOB13_NAME: &str = "ldob13";
pub const RPMH_LDOB13_VRM_ADDR: u32 = 0x0003_C000;
pub const RPMH_LDOB13_VOLTAGE_MV: u32 = 3000;
pub const RPMH_TCS_CMD0_MSGID: u64 = 0x0030;
pub const RPMH_TCS_CMD0_ADDR: u64 = 0x0034;
pub const RPMH_TCS_CMD0_DATA: u64 = 0x0038;
pub const RPMH_TCS_TRIGGER: u64 = 0x0014;

/// Qualcomm TLMM GPIO register layout (stride `0x1000` per GPIO pin).
pub const TLMM_GPIO_STRIDE: u64 = 0x1000;
pub const TLMM_GPIO_CFG: u64 = 0x0000;
pub const TLMM_GPIO_IN_OUT: u64 = 0x0004;
pub const TLMM_GPIO_INTR_CFG: u64 = 0x0008;
pub const TLMM_GPIO_INTR_STATUS: u64 = 0x000C;

pub const TLMM_CFG_OE: u32 = 1 << 9;
pub const TLMM_OUT_HIGH: u32 = 1 << 1;
pub const TLMM_IN_BIT: u32 = 1 << 0;
pub const TLMM_INTR_ENABLE: u32 = 1 << 0;
pub const TLMM_INTR_RAW_STATUS_EN: u32 = 1 << 4;

/// Default SM7635 `marvel` GPIO pin indices for Goodix under-display sensor.
pub const GOODIX_DEFAULT_RESET_GPIO: u32 = 64;
pub const GOODIX_DEFAULT_IRQ_GPIO: u32 = 65;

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

/// Goodix optical under-display SPI protocol opcodes & register addresses.
pub const GF_SPI_CMD_WRITE_ADDR: u8 = 0xF0;
pub const GF_SPI_CMD_WRITE_DATA: u8 = 0xF1;
pub const GF_SPI_CMD_READ_DATA: u8 = 0xF2;

pub const GF_REG_CHIP_ID: u16 = 0x0000;
pub const GF_REG_SOFT_RESET: u16 = 0x0008;
pub const GF_REG_MODE_CTRL: u16 = 0x0010;
pub const GF_REG_EXPOSURE_CTRL: u16 = 0x0024;
pub const GF_REG_LED_ILLUM_CTRL: u16 = 0x0028;
pub const GF_REG_IRQ_STATUS: u16 = 0x0030;
pub const GF_REG_IMAGE_FIFO: u16 = 0x0100;

/// Known Goodix under-display optical sensor silicon chip IDs.
pub const GOODIX_CHIP_ID_GF3626: u16 = 0x3626;
pub const GOODIX_CHIP_ID_GF3658: u16 = 0x3658;
pub const GOODIX_CHIP_ID_GF5288: u16 = 0x5288;
pub const GOODIX_CHIP_ID_GF9518: u16 = 0x9518;

pub const GF_MODE_SLEEP: u16 = 0x0000;
pub const GF_MODE_IMAGE_CAPTURE: u16 = 0x0002;
pub const GF_IRQ_FRAME_READY: u16 = 1 << 1;

/// Optical sensor raw frame geometry.
pub const FP_IMG_WIDTH: usize = 32;
pub const FP_IMG_HEIGHT: usize = 32;
pub const FP_IMG_PIXELS: usize = FP_IMG_WIDTH * FP_IMG_HEIGHT;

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

/// RPMh LDO regulator handle for `ldob13` (Goodix 3.0 V optical rail).
#[derive(Debug, Clone, Copy)]
pub struct RpmhLdob13Regulator {
    rsc_regs: Option<MmioRegion>,
    enabled: bool,
    voltage_mv: u32,
}

impl RpmhLdob13Regulator {
    pub const fn new(rsc_mmio_virt: Option<u64>) -> Self {
        Self {
            rsc_regs: match rsc_mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            enabled: false,
            voltage_mv: RPMH_LDOB13_VOLTAGE_MV,
        }
    }

    pub const fn name(&self) -> &'static str {
        RPMH_REGULATOR_LDOB13_NAME
    }

    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub const fn voltage_mv(&self) -> u32 {
        self.voltage_mv
    }

    pub fn set_enabled(&mut self, enable: bool) {
        self.enabled = enable;
        if let Some(r) = self.rsc_regs {
            // Issue VRM voltage + enable vote via RPMh TCS command slot 0
            r.write32(RPMH_TCS_CMD0_MSGID, 0x0001_0108); // write-response, len=8
            r.write32(RPMH_TCS_CMD0_ADDR, RPMH_LDOB13_VRM_ADDR);
            let data = if enable {
                (1u32 << 31) | (self.voltage_mv & 0xFFFF)
            } else {
                0
            };
            r.write32(RPMH_TCS_CMD0_DATA, data);
            r.write32(RPMH_TCS_TRIGGER, 1);
        }
    }
}

/// Qualcomm TLMM GPIO controller wrapper for Goodix Reset and IRQ lines (`0x0F00_0000`).
#[derive(Debug, Clone, Copy)]
pub struct TlmmGoodixGpio {
    base: Option<MmioRegion>,
    reset_pin: u32,
    irq_pin: u32,
    reset_pulses: u32,
}

impl TlmmGoodixGpio {
    pub const fn new(tlmm_mmio_virt: Option<u64>, reset_pin: u32, irq_pin: u32) -> Self {
        Self {
            base: match tlmm_mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            reset_pin,
            irq_pin,
            reset_pulses: 0,
        }
    }

    pub const fn reset_pulses(&self) -> u32 {
        self.reset_pulses
    }

    fn pin_offset(pin: u32, reg: u64) -> u64 {
        (pin as u64) * TLMM_GPIO_STRIDE + reg
    }

    pub fn configure_pins(&self) {
        if let Some(r) = self.base {
            // Reset pin as output, driven high (inactive)
            r.write32(Self::pin_offset(self.reset_pin, TLMM_GPIO_CFG), TLMM_CFG_OE);
            r.write32(Self::pin_offset(self.reset_pin, TLMM_GPIO_IN_OUT), TLMM_OUT_HIGH);
            // IRQ pin as input with rising-edge interrupt enabled
            r.write32(Self::pin_offset(self.irq_pin, TLMM_GPIO_CFG), 0);
            r.write32(
                Self::pin_offset(self.irq_pin, TLMM_GPIO_INTR_CFG),
                TLMM_INTR_ENABLE | TLMM_INTR_RAW_STATUS_EN,
            );
        }
    }

    pub fn pulse_reset(&mut self) {
        if let Some(r) = self.base {
            let io_reg = Self::pin_offset(self.reset_pin, TLMM_GPIO_IN_OUT);
            r.write32(io_reg, 0);
            for _ in 0..32 {
                core::hint::spin_loop();
            }
            r.write32(io_reg, TLMM_OUT_HIGH);
        }
        self.reset_pulses = self.reset_pulses.saturating_add(1);
    }

    pub fn irq_pending(&self) -> bool {
        let Some(r) = self.base else {
            return false;
        };
        (r.read32(Self::pin_offset(self.irq_pin, TLMM_GPIO_INTR_STATUS)) & 1) != 0
    }

    pub fn clear_irq(&self) {
        if let Some(r) = self.base {
            r.write32(Self::pin_offset(self.irq_pin, TLMM_GPIO_INTR_STATUS), 0);
        }
    }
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

/// 16-bit raw optical fingerprint sensor frame (`32 x 32` grayscale pixels).
#[derive(Clone, Copy)]
pub struct RawFpFrame {
    pub pixels: [u16; FP_IMG_PIXELS],
    pub exposure_us: u16,
    pub hbm_brightness: u16,
}

impl RawFpFrame {
    pub const fn blank() -> Self {
        Self {
            pixels: [0u16; FP_IMG_PIXELS],
            exposure_us: 0,
            hbm_brightness: 0,
        }
    }
}

/// Optical exposure & OLED HBM illumination trigger parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExposureConfig {
    pub exposure_us: u16,
    pub hbm_brightness: u16,
    pub led_gain: u8,
}

impl ExposureConfig {
    pub const DEFAULT_OPTICAL: Self = Self {
        exposure_us: 4500,
        hbm_brightness: 4095,
        led_gain: 0x0C,
    };
}

/// Silicon-specific CRTP leaf trait for fingerprint sensor hardware.
pub trait FingerprintHw: DriverMeta {
    fn hw_power_on(&mut self) -> Result<(), HalError>;
    fn hw_power_off(&mut self);
    fn hw_reset(&mut self) -> Result<(), HalError>;
    fn hw_probe_chip_id(&mut self) -> Result<u16, HalError>;
    fn hw_trigger_exposure(&mut self, cfg: ExposureConfig) -> Result<(), HalError>;
    fn hw_capture_raw_frame(&mut self, cfg: ExposureConfig) -> Result<RawFpFrame, HalError>;
    fn hw_chip_id(&self) -> u16;
    fn hw_irq_pending(&self) -> bool;
    fn hw_ack_irq(&mut self);
}

/// Goodix Optical Under-Display Fingerprint Hardware Leaf (`soc:goodix_fingerprint`)
/// parameterized over any static-dispatch `SpiBus` (defaulting to `QupGeniSpiMaster`).
pub struct GoodixOpticalHw<B: SpiBus = QupGeniSpiMaster> {
    pub spi: B,
    pub regulator: RpmhLdob13Regulator,
    pub gpio: TlmmGoodixGpio,
    chip_id: u16,
    last_exposure: ExposureConfig,
}

impl<B: SpiBus> DriverMeta for GoodixOpticalHw<B> {
    const NAME: &'static str = "goodix-fp-sm7635";
    const KIND: DriverKind = DriverKind::Security;
}

impl GoodixOpticalHw<QupGeniSpiMaster> {
    pub const fn new_sm7635(
        qup_spi_mmio: Option<u64>,
        tlmm_gpio_mmio: Option<u64>,
        rpmh_rsc_mmio: Option<u64>,
    ) -> Self {
        Self::with_bus(
            QupGeniSpiMaster::new(qup_spi_mmio),
            RpmhLdob13Regulator::new(rpmh_rsc_mmio),
            TlmmGoodixGpio::new(
                tlmm_gpio_mmio,
                GOODIX_DEFAULT_RESET_GPIO,
                GOODIX_DEFAULT_IRQ_GPIO,
            ),
        )
    }
}

impl<B: SpiBus> GoodixOpticalHw<B> {
    pub const fn with_bus(
        spi: B,
        regulator: RpmhLdob13Regulator,
        gpio: TlmmGoodixGpio,
    ) -> Self {
        Self {
            spi,
            regulator,
            gpio,
            chip_id: 0,
            last_exposure: ExposureConfig::DEFAULT_OPTICAL,
        }
    }

    pub const fn last_exposure(&self) -> ExposureConfig {
        self.last_exposure
    }

    /// Goodix SPI register write: `[0xF0, addr_hi, addr_lo]` followed by `[0xF1, val_hi, val_lo]`.
    pub fn write_reg16(&mut self, reg: u16, val: u16) -> Result<(), HalError> {
        let addr_cmd = [GF_SPI_CMD_WRITE_ADDR, (reg >> 8) as u8, (reg & 0xFF) as u8];
        self.spi.transfer(&addr_cmd, &mut [])?;
        let data_cmd = [GF_SPI_CMD_WRITE_DATA, (val >> 8) as u8, (val & 0xFF) as u8];
        self.spi.transfer(&data_cmd, &mut [])
    }

    /// Goodix SPI register read: `[0xF0, addr_hi, addr_lo]` followed by `[0xF2, 0x00, 0x00, 0x00]`.
    pub fn read_reg16(&mut self, reg: u16) -> Result<u16, HalError> {
        let addr_cmd = [GF_SPI_CMD_WRITE_ADDR, (reg >> 8) as u8, (reg & 0xFF) as u8];
        self.spi.transfer(&addr_cmd, &mut [])?;
        let tx = [GF_SPI_CMD_READ_DATA, 0x00, 0x00, 0x00];
        let mut rx = [0u8; 4];
        self.spi.transfer(&tx, &mut rx)?;
        // Bytes [2..4] carry big-endian 16-bit register response after command+dummy byte
        Ok(u16::from_be_bytes([rx[2], rx[3]]))
    }

    pub const fn is_known_goodix_chip_id(id: u16) -> bool {
        matches!(
            id,
            GOODIX_CHIP_ID_GF3626
                | GOODIX_CHIP_ID_GF3658
                | GOODIX_CHIP_ID_GF5288
                | GOODIX_CHIP_ID_GF9518
        )
    }
}

impl<B: SpiBus> FingerprintHw for GoodixOpticalHw<B> {
    fn hw_power_on(&mut self) -> Result<(), HalError> {
        self.regulator.set_enabled(true);
        self.gpio.configure_pins();
        self.spi.init_bus(SpiConfig::GOODIX_DEFAULT)
    }

    fn hw_power_off(&mut self) {
        let _ = self.write_reg16(GF_REG_MODE_CTRL, GF_MODE_SLEEP);
        self.regulator.set_enabled(false);
    }

    fn hw_reset(&mut self) -> Result<(), HalError> {
        self.gpio.pulse_reset();
        self.write_reg16(GF_REG_SOFT_RESET, 0x0001)
    }

    fn hw_probe_chip_id(&mut self) -> Result<u16, HalError> {
        let id = self.read_reg16(GF_REG_CHIP_ID)?;
        if !Self::is_known_goodix_chip_id(id) {
            return Err(HalError::Unsupported);
        }
        self.chip_id = id;
        Ok(id)
    }

    fn hw_trigger_exposure(&mut self, cfg: ExposureConfig) -> Result<(), HalError> {
        if !self.regulator.is_enabled() {
            self.regulator.set_enabled(true);
        }
        self.last_exposure = cfg;
        let led_val = ((cfg.led_gain as u16) << 12) | (cfg.hbm_brightness & 0x0FFF);
        self.write_reg16(GF_REG_LED_ILLUM_CTRL, led_val)?;
        self.write_reg16(GF_REG_EXPOSURE_CTRL, cfg.exposure_us)?;
        self.write_reg16(GF_REG_MODE_CTRL, GF_MODE_IMAGE_CAPTURE)
    }

    fn hw_capture_raw_frame(&mut self, cfg: ExposureConfig) -> Result<RawFpFrame, HalError> {
        self.hw_trigger_exposure(cfg)?;

        // Point Goodix SPI address register at image FIFO and stream 32 rows (64 bytes/row)
        let addr_cmd = [
            GF_SPI_CMD_WRITE_ADDR,
            (GF_REG_IMAGE_FIFO >> 8) as u8,
            (GF_REG_IMAGE_FIFO & 0xFF) as u8,
        ];
        self.spi.transfer(&addr_cmd, &mut [])?;

        let mut frame = RawFpFrame {
            pixels: [0u16; FP_IMG_PIXELS],
            exposure_us: cfg.exposure_us,
            hbm_brightness: cfg.hbm_brightness,
        };

        let mut row_tx = [0u8; 2 + FP_IMG_WIDTH * 2];
        row_tx[0] = GF_SPI_CMD_READ_DATA;
        let mut row_rx = [0u8; 2 + FP_IMG_WIDTH * 2];

        for row in 0..FP_IMG_HEIGHT {
            self.spi.transfer(&row_tx, &mut row_rx)?;
            for col in 0..FP_IMG_WIDTH {
                let off = 2 + col * 2;
                frame.pixels[row * FP_IMG_WIDTH + col] =
                    u16::from_be_bytes([row_rx[off], row_rx[off + 1]]);
            }
        }
        self.hw_ack_irq();
        Ok(frame)
    }

    fn hw_chip_id(&self) -> u16 {
        self.chip_id
    }

    fn hw_irq_pending(&self) -> bool {
        self.gpio.irq_pending()
    }

    fn hw_ack_irq(&mut self) {
        let _ = self.write_reg16(GF_REG_IRQ_STATUS, GF_IRQ_FRAME_READY);
        self.gpio.clear_irq();
    }
}
