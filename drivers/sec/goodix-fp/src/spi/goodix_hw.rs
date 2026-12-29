//! Goodix optical sensor SPI protocol, register map, frame capture, and `FingerprintHw` leaf.

use super::platform::{
    GOODIX_DEFAULT_IRQ_GPIO, GOODIX_DEFAULT_RESET_GPIO, RpmhLdob13Regulator, TlmmGoodixGpio,
};
use super::qup_spi::{QupGeniSpiMaster, SpiBus, SpiConfig};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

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
