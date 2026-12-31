//! STMicroelectronics FingerTip S (`FTS4`, `0x49`) wire constants, Tegra210 `I2C3` auxiliary
//! register offsets, and 8-byte FIFO event decoder.

use crate::gestures::TouchPoint;
use kernel_driver_kit::mmio::MmioRegion;

// --- STMicroelectronics FingerTip S (FTS4) Wire Constants ---
pub const FTS4_I2C_ADDR: u8 = 0x49;
pub const FTS4_CHIP_ID_EXPECTED: u16 = 0x3670;

pub const FTS4_CMD_READ_ONE_EVENT: u8 = 0x85;
pub const FTS4_CMD_LATEST_EVENT: u8 = 0x87;
pub const FTS4_CMD_MS_MT_SENSE_ON: u8 = 0x93;
pub const FTS4_CMD_CLEAR_EVENT_STACK: u8 = 0xA1;
pub const FTS4_CMD_HW_REG_RW: u8 = 0xB6;
pub const FTS4_CMD_SWITCH_SENSE_MODE: u8 = 0xC3;
pub const FTS4_FINGER_MODE: u8 = 0x01;

pub const FTS4_HW_REG_CHIP_ID_INFO: u8 = 0x04;
pub const FTS4_HW_REG_EVENT_COUNT: u8 = 0x23;
pub const FTS4_HW_REG_SYS_RESET: u8 = 0x28;

pub const FTS4_EV_NO_EVENT: u8 = 0x00;
pub const FTS4_EV_MULTI_TOUCH_ENTER: u8 = 0x03;
pub const FTS4_EV_MULTI_TOUCH_LEAVE: u8 = 0x04;
pub const FTS4_EV_MULTI_TOUCH_MOTION: u8 = 0x05;
pub const FTS4_EV_CONTROLLER_READY: u8 = 0x10;

pub const FTS4_EDGE_OFFSET: u32 = 15;
pub const FTS4_X_REAL_MAX: u32 = 1264;
pub const FTS4_Y_REAL_MAX: u32 = 704;
pub const FTS4_PALM_Z_LIMIT: u32 = 500;

// --- Tegra210 Switch 1 Auxiliary Register Offsets ---
pub(crate) const CAR_CLK_SOURCE_I2C3: u64 = 0x1B8;
pub(crate) const CAR_RST_DEV_U_SET: u64 = 0x310;
pub(crate) const CAR_RST_DEV_U_CLR: u64 = 0x314;
pub(crate) const CAR_CLK_ENB_U_SET: u64 = 0x330;
pub(crate) const CAR_CLK_ENB_U_CLR: u64 = 0x334;
pub(crate) const CAR_BIT_I2C3: u32 = 1 << 3;

pub(crate) const PINMUX_GEN3_I2C_SCL: u64 = 0x0CC;
pub(crate) const PINMUX_GEN3_I2C_SDA: u64 = 0x0D0;
pub(crate) const PINMUX_CAM_I2C_SCL: u64 = 0x0D4;
pub(crate) const PINMUX_CAM_I2C_SDA: u64 = 0x0D8;
pub(crate) const PINMUX_DAP4_SCLK: u64 = 0x150;
pub(crate) const PINMUX_TOUCH_INT: u64 = 0x220;
pub(crate) const PINMUX_INPUT_ENABLE: u32 = 1 << 6;
pub(crate) const PINMUX_TRISTATE: u32 = 1 << 4;
pub(crate) const PINMUX_PULL_UP: u32 = 2 << 2;
pub(crate) const PINMUX_PULL_DOWN: u32 = 1 << 2;

// GPIO_PORT_J (index 9): bank = 0x200, port = 0x04, pin = 7
pub(crate) const GPIO_J_CNF: u64 = 0x204;
pub(crate) const GPIO_J_OE: u64 = 0x214;
pub(crate) const GPIO_J_OUT: u64 = 0x224;
pub(crate) const GPIO_J7_BIT: u32 = 1 << 7;

// GPIO_PORT_X (index 23): bank = 0x500, port = 0x0C, pin = 1 (active-low TOUCH_INT)
pub const TEGRA_GPIO_X1_TOUCH_INT_BIT: u32 = 1 << 1;
pub(crate) const GPIO_X_CNF: u64 = 0x50C;
pub(crate) const GPIO_X_OE: u64 = 0x51C;
pub(crate) const GPIO_X_IN: u64 = 0x53C;

pub(crate) const MAX77620_I2C_ADDR: u8 = 0x3C;
pub(crate) const MAX77620_REG_FPS_LDO6: u8 = 0x4C;
pub(crate) const MAX77620_FPS_LDO6_NONE: u8 = 0xF8; // FPS_SRC_NONE(3<<6) | PU_PERIOD(7<<3) | PD_PERIOD(0)
pub(crate) const MAX77620_REG_LDO6_CFG: u8 = 0x2F;
pub(crate) const MAX77620_LDO6_2V9_ENABLE: u8 = 0xEA; // 800mV + 42*50mV = 2900mV | EN(0xC0)

pub(crate) const TMRUS_CNTR_1US_OFF: u64 = 0x10;
pub(crate) const POLL_MIN_INTERVAL_NS: u64 = 8_000_000; // 125 Hz active polling cadence
pub(crate) const IDLE_SAFETY_FALLBACK_NS: u64 = 100_000_000; // 100 ms idle safety check
pub(crate) const FTS4_MAX_FIFO_DRAIN: usize = 8; // Max FIFO events drained per poll burst

/// Optional Tegra210 SoC auxiliary MMIO apertures (HHDM-mapped) for Switch 1 touch bringup.
#[derive(Debug, Clone, Copy, Default)]
pub struct TegraTouchAuxMmio {
    pub car_base: Option<u64>,
    pub pinmux_base: Option<u64>,
    pub gpio_base: Option<u64>,
    pub pmic_i2c5_base: Option<u64>,
    pub timer_base: Option<u64>,
}

impl TegraTouchAuxMmio {
    pub const fn switch1_from_hhdm(hhdm: u64) -> Self {
        Self {
            car_base: Some(hhdm + 0x6000_6000),
            pinmux_base: Some(hhdm + 0x7000_3000),
            gpio_base: Some(hhdm + 0x6000_D000),
            pmic_i2c5_base: Some(hhdm + 0x7000_D000),
            timer_base: Some(hhdm + 0x6000_5000),
        }
    }

    pub(crate) fn usleep(&self, us: u32) {
        if let Some(tbase) = self.timer_base {
            let t = MmioRegion::new(tbase);
            let start = t.read32(TMRUS_CNTR_1US_OFF);
            let mut ticked = false;
            let mut spins = 0u32;
            let limit = us.saturating_mul(512).saturating_add(16_384);
            while t.read32(TMRUS_CNTR_1US_OFF).wrapping_sub(start) < us {
                if t.read32(TMRUS_CNTR_1US_OFF) != start {
                    ticked = true;
                }
                spins = spins.wrapping_add(1);
                if (!ticked && spins >= 8_000) || spins >= limit {
                    break;
                }
                core::hint::spin_loop();
            }
        } else {
            for _ in 0..us.min(200) {
                core::hint::spin_loop();
            }
        }
    }

    pub(crate) fn set_reset_pin(&self, high: bool) {
        if let Some(gbase) = self.gpio_base {
            let g = MmioRegion::new(gbase);
            g.write32(GPIO_J_CNF, g.read32(GPIO_J_CNF) | GPIO_J7_BIT);
            let out = g.read32(GPIO_J_OUT);
            g.write32(
                GPIO_J_OUT,
                if high { out | GPIO_J7_BIT } else { out & !GPIO_J7_BIT },
            );
            g.write32(GPIO_J_OE, g.read32(GPIO_J_OE) | GPIO_J7_BIT);
        }
    }

    pub(crate) fn configure_touch_int_input(&self) {
        if let Some(pbase) = self.pinmux_base {
            MmioRegion::new(pbase).write32(
                PINMUX_TOUCH_INT,
                PINMUX_TRISTATE | PINMUX_INPUT_ENABLE | PINMUX_PULL_UP,
            );
        }
        if let Some(gbase) = self.gpio_base {
            let g = MmioRegion::new(gbase);
            // Clear OE first, then set CNF; never read or write OUT on input pins.
            g.write32(GPIO_X_OE, g.read32(GPIO_X_OE) & !TEGRA_GPIO_X1_TOUCH_INT_BIT);
            g.write32(GPIO_X_CNF, g.read32(GPIO_X_CNF) | TEGRA_GPIO_X1_TOUCH_INT_BIT);
        }
    }

    pub(crate) fn touch_int_asserted(&self) -> bool {
        self.gpio_base
            .map(|gb| (MmioRegion::new(gb).read32(GPIO_X_IN) & TEGRA_GPIO_X1_TOUCH_INT_BIT) == 0)
            .unwrap_or(true)
    }

    pub(crate) fn read_gpio_x_in(&self) -> u32 {
        self.gpio_base
            .map(|gb| MmioRegion::new(gb).read32(GPIO_X_IN))
            .unwrap_or(0)
    }
}

/// Decoded single 8-byte STMicro FTS4 FIFO event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fts4DecodedEvent {
    Contact {
        finger_id: u8,
        x: u16,
        y: u16,
        pressure: u8,
        palm: bool,
    },
    Leave {
        finger_id: u8,
    },
    ControllerReady,
    Other(u8),
}

/// Compensates Switch 1 digitizer edge dead-bands (`15..1264` -> `0..1279`, `15..704` -> `0..719`).
pub fn fts4_compensate_coords(raw_x: u16, raw_y: u16) -> (u16, u16) {
    let cx = (raw_x as u32).clamp(FTS4_EDGE_OFFSET, FTS4_X_REAL_MAX) - FTS4_EDGE_OFFSET;
    let cy = (raw_y as u32).clamp(FTS4_EDGE_OFFSET, FTS4_Y_REAL_MAX) - FTS4_EDGE_OFFSET;
    let x = ((cx * 1280) / (FTS4_X_REAL_MAX - FTS4_EDGE_OFFSET)).min(1279) as u16;
    let y = ((cy * 720) / (FTS4_Y_REAL_MAX - FTS4_EDGE_OFFSET)).min(719) as u16;
    (x, y)
}

/// Decodes a single 8-byte STMicro FTS4 event FIFO packet.
pub fn fts4_decode_event(raw: &[u8; 8]) -> Fts4DecodedEvent {
    let ev_id = raw[0] & 0x0F;
    let finger_id = (raw[0] >> 4) & 0x0F;
    match ev_id {
        FTS4_EV_MULTI_TOUCH_ENTER | FTS4_EV_MULTI_TOUCH_MOTION => {
            let raw_x = ((raw[1] as u16) << 4) | (((raw[3] & 0xF0) as u16) >> 4);
            let raw_y = ((raw[2] as u16) << 4) | ((raw[3] & 0x0F) as u16);
            let (x, y) = fts4_compensate_coords(raw_x, raw_y);
            let mut z = ((raw[4] as u32) | ((raw[5] as u32) << 8)) << 6;
            let denom_raw = (raw[6] & 0x3F) as u32;
            let denom = if denom_raw != 1 && denom_raw != 0x3F {
                denom_raw
            } else {
                0x40
            };
            z /= denom + 0x40;
            Fts4DecodedEvent::Contact {
                finger_id,
                x,
                y,
                pressure: z.min(255) as u8,
                palm: z >= FTS4_PALM_Z_LIMIT,
            }
        }
        FTS4_EV_MULTI_TOUCH_LEAVE => Fts4DecodedEvent::Leave { finger_id },
        FTS4_EV_CONTROLLER_READY => Fts4DecodedEvent::ControllerReady,
        other => Fts4DecodedEvent::Other(other),
    }
}

/// Builds a `TouchPoint` from an active FTS4 contact.
#[inline]
pub const fn fts4_contact_point(finger_id: u8, x: u16, y: u16, pressure: u8) -> TouchPoint {
    TouchPoint {
        tracking_id: finger_id,
        active: true,
        x,
        y,
        pressure,
    }
}
