//! Nintendo Switch 1 Physical Console Buttons Driver (`Vol+`, `Vol-`, `Power`).
//!
//! Hardware wiring on Tegra210 (`HAC-001` Erista / Mariko `T210B01`):
//! - **Volume Up:** `GPIO_PORT_X, pin 6` (active-low at `gpio_base + 0x53C`, bit 6)
//! - **Volume Down:** `GPIO_PORT_X, pin 7` (active-low at `gpio_base + 0x53C`, bit 7)
//! - **Power Button:** `MAX77620_REG_ONOFFSTAT (0x15)`, `EN0` (`bit 2`) over `I2C5` (`0x7000_D000`, addr `0x3C`)
//!
//! Emits standard `InputEventAbi` (`kind = INPUT_KIND_HW_BUTTON (10)`):
//! - `a = 1` (Power), `2` (VolUp), `3` (VolDown)
//! - `b = 1` (Press), `2` (Release)
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use crate::i2c::tegra::tegra_i2c_read_reg_normal;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use runtime_abi::syscall::InputEventAbi;

/// Shared `InputEventAbi::kind` for physical console / phone side buttons (matches `qcom-pmic`).
pub const INPUT_KIND_HW_BUTTON: u32 = 10;

pub const HW_BTN_POWER: u32 = 1;
pub const HW_BTN_VOL_UP: u32 = 2;
pub const HW_BTN_VOL_DOWN: u32 = 3;

pub const HW_BTN_ACTION_PRESS: u32 = 1;
pub const HW_BTN_ACTION_RELEASE: u32 = 2;

// Tegra210 GPIO_PORT_X (index 23 -> bank 0x500, port 0x0C)
pub const TEGRA_GPIO_X_CNF: u64 = 0x50C;
pub const TEGRA_GPIO_X_OE: u64 = 0x51C;
pub const TEGRA_GPIO_X_IN: u64 = 0x53C;
pub const TEGRA_GPIO_X6_VOL_UP_BIT: u32 = 1 << 6;
pub const TEGRA_GPIO_X7_VOL_DOWN_BIT: u32 = 1 << 7;

// Maxim MAX77620 PMIC on Tegra I2C5 (`0x7000_D000`, 7-bit addr `0x3C`)
pub const MAX77620_I2C_ADDR: u8 = 0x3C;
pub const MAX77620_REG_ONOFFSTAT: u8 = 0x15;
pub const MAX77620_ONOFFSTAT_EN0: u8 = 1 << 2;

const TMRUS_CNTR_1US_OFF: u64 = 0x10;
const BUTTON_POLL_INTERVAL_US: u32 = 20_000; // 50 Hz debounce/poll cadence
const EVENT_QUEUE_CAP: usize = 8;

/// Live/detached Nintendo Switch 1 console physical button driver (`Vol+`, `Vol-`, `Power`).
pub struct SwitchConsoleButtonsHw {
    gpio: Option<MmioRegion>,
    pmic_i2c5: Option<MmioRegion>,
    timer: Option<MmioRegion>,
    configured: bool,
    last_poll_us: u32,
    vol_up_pressed: bool,
    vol_down_pressed: bool,
    power_pressed: bool,
    queue: [InputEventAbi; EVENT_QUEUE_CAP],
    q_head: usize,
    q_len: usize,
}

impl DriverMeta for SwitchConsoleButtonsHw {
    const NAME: &'static str = "switch1-console-buttons";
    const KIND: DriverKind = DriverKind::Input;
}

impl SwitchConsoleButtonsHw {
    pub const fn new(
        gpio_mmio_virt: Option<u64>,
        pmic_i2c5_mmio_virt: Option<u64>,
        timer_mmio_virt: Option<u64>,
    ) -> Self {
        Self {
            gpio: match gpio_mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            pmic_i2c5: match pmic_i2c5_mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            timer: match timer_mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            configured: false,
            last_poll_us: 0,
            vol_up_pressed: false,
            vol_down_pressed: false,
            power_pressed: false,
            queue: [InputEventAbi {
                kind: 0,
                a: 0,
                b: 0,
                _pad: 0,
            }; EVENT_QUEUE_CAP],
            q_head: 0,
            q_len: 0,
        }
    }

    pub const fn from_hhdm(hhdm: u64) -> Self {
        Self::new(
            Some(hhdm + 0x6000_D000),
            Some(hhdm + 0x7000_D000),
            Some(hhdm + 0x6000_5000),
        )
    }

    fn push_event(&mut self, key: u32, pressed: bool) {
        if self.q_len == EVENT_QUEUE_CAP {
            self.q_head = (self.q_head + 1) % EVENT_QUEUE_CAP;
            self.q_len -= 1;
        }
        let tail = (self.q_head + self.q_len) % EVENT_QUEUE_CAP;
        self.queue[tail] = InputEventAbi {
            kind: INPUT_KIND_HW_BUTTON,
            a: key,
            b: if pressed {
                HW_BTN_ACTION_PRESS
            } else {
                HW_BTN_ACTION_RELEASE
            },
            _pad: 0,
        };
        self.q_len += 1;
    }

    fn pop_event(&mut self) -> Option<InputEventAbi> {
        if self.q_len == 0 {
            return None;
        }
        let ev = self.queue[self.q_head];
        self.q_head = (self.q_head + 1) % EVENT_QUEUE_CAP;
        self.q_len -= 1;
        Some(ev)
    }

    /// Feeds sampled raw physical button states (`vol_up`, `vol_down`, `power` = `true` when pressed)
    /// into the edge detector. Works identically for live hardware and deterministic host unit tests.
    pub fn sample_states(&mut self, vol_up: bool, vol_down: bool, power: bool) {
        if vol_up != self.vol_up_pressed {
            self.vol_up_pressed = vol_up;
            self.push_event(HW_BTN_VOL_UP, vol_up);
        }
        if vol_down != self.vol_down_pressed {
            self.vol_down_pressed = vol_down;
            self.push_event(HW_BTN_VOL_DOWN, vol_down);
        }
        if power != self.power_pressed {
            self.power_pressed = power;
            self.push_event(HW_BTN_POWER, power);
        }
    }

    /// Polls physical GPIO_X6/X7 and MAX77620 `ONOFFSTAT.EN0` (rate-limited to 50 Hz) and returns
    /// the next edge-triggered `InputEventAbi`, if any.
    pub fn poll_event(&mut self) -> Option<InputEventAbi> {
        if let Some(ev) = self.pop_event() {
            return Some(ev);
        }
        let Some(gpio) = self.gpio else {
            return None;
        };
        if let Some(tmr) = self.timer {
            let now = tmr.read32(TMRUS_CNTR_1US_OFF);
            if now.wrapping_sub(self.last_poll_us) < BUTTON_POLL_INTERVAL_US {
                return None;
            }
            self.last_poll_us = now;
        }
        if !self.configured {
            // Ensure GPIO_PORT_X pins 6 & 7 are GPIO inputs (active-low volume buttons)
            let mask = TEGRA_GPIO_X6_VOL_UP_BIT | TEGRA_GPIO_X7_VOL_DOWN_BIT;
            gpio.write32(TEGRA_GPIO_X_CNF, gpio.read32(TEGRA_GPIO_X_CNF) | mask);
            gpio.write32(TEGRA_GPIO_X_OE, gpio.read32(TEGRA_GPIO_X_OE) & !mask);
            self.configured = true;
        }

        let x_in = gpio.read32(TEGRA_GPIO_X_IN);
        let vol_up = (x_in & TEGRA_GPIO_X6_VOL_UP_BIT) == 0;
        let vol_down = (x_in & TEGRA_GPIO_X7_VOL_DOWN_BIT) == 0;

        let mut pwr = self.power_pressed;
        if let Some(i2c5) = self.pmic_i2c5
            && let Ok(st) = tegra_i2c_read_reg_normal(i2c5, MAX77620_I2C_ADDR, MAX77620_REG_ONOFFSTAT)
        {
            pwr = (st & MAX77620_ONOFFSTAT_EN0) != 0;
        }
        self.sample_states(vol_up, vol_down, pwr);
        self.pop_event()
    }
}
