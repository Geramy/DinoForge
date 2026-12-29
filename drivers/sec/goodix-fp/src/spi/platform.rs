//! Qualcomm SM7635 RPMh `ldob13` optical rail regulator and TLMM GPIO wrappers.

use kernel_driver_kit::mmio::MmioRegion;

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
