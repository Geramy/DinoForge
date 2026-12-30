//! Nintendo Switch 1 Physical Console Buttons Driver (`Vol+`, `Vol-`, `Power`).
//!
//! Hardware wiring on Tegra210 (`HAC-001` Erista / Mariko `T210B01` / OLED / Lite):
//! - **Power Button:** `GPIO_PORT_X, pin 5` (active-low at `gpio_base + 0x53C`, bit 5 on Lite/Hoag)
//!   OR `MAX77620_REG_ONOFFSTAT (0x15)` `EN0` (`bit 2`) over `I2C5` (`0x7000_D000`, addr `0x3C` on Erista/Mariko/OLED)
//! - **Volume Up:** `GPIO_PORT_X, pin 6` (active-low at `gpio_base + 0x53C`, bit 6)
//! - **Volume Down:** `GPIO_PORT_X, pin 7` (active-low at `gpio_base + 0x53C`, bit 7)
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

/// Bitmask bits for [`SwitchConsoleButtonsHw::sample_raw`].
pub const BTN_MASK_POWER: u8 = 1 << 0;
pub const BTN_MASK_VOL_UP: u8 = 1 << 1;
pub const BTN_MASK_VOL_DOWN: u8 = 1 << 2;
const BTN_MASK_ALL: u8 = BTN_MASK_POWER | BTN_MASK_VOL_UP | BTN_MASK_VOL_DOWN;

// Tegra210 GPIO_PORT_X (index 23 -> bank 0x500, port 0x0C)
pub const TEGRA_GPIO_X_CNF: u64 = 0x50C;
pub const TEGRA_GPIO_X_OE: u64 = 0x51C;
pub const TEGRA_GPIO_X_OUT: u64 = 0x52C;
pub const TEGRA_GPIO_X_IN: u64 = 0x53C;
pub const TEGRA_GPIO_X5_POWER_BIT: u32 = 1 << 5;
pub const TEGRA_GPIO_X6_VOL_UP_BIT: u32 = 1 << 6;
pub const TEGRA_GPIO_X7_VOL_DOWN_BIT: u32 = 1 << 7;

// Maxim MAX77620 PMIC on Tegra I2C5 (`0x7000_D000`, 7-bit addr `0x3C`)
pub const MAX77620_I2C_ADDR: u8 = 0x3C;
pub const MAX77620_REG_ONOFFSTAT: u8 = 0x15;
pub const MAX77620_ONOFFSTAT_EN0: u8 = 1 << 2;

/// Contact debounce window (`20 ms`).
pub const BUTTON_DEBOUNCE_NS: u64 = 20_000_000;
/// Low-cadence I2C5 PMIC power-button polling interval (`50 ms`).
pub const PMIC_POWER_POLL_INTERVAL_NS: u64 = 50_000_000;
const EVENT_QUEUE_CAP: usize = 8;

/// Live/detached Nintendo Switch 1 console physical button driver (`Vol+`, `Vol-`, `Power`).
pub struct SwitchConsoleButtonsHw {
    gpio: Option<MmioRegion>,
    pmic_i2c5: Option<MmioRegion>,
    configured: bool,
    baseline_captured: bool,
    settled_mask: u8,
    candidate_mask: u8,
    candidate_since_ns: u64,
    last_pmic_poll_ns: u64,
    pmic_polled: bool,
    pmic_power_pressed: bool,
    queue: [InputEventAbi; EVENT_QUEUE_CAP],
    q_head: usize,
    q_len: usize,
}

impl DriverMeta for SwitchConsoleButtonsHw {
    const NAME: &'static str = "switch1-console-buttons";
    const KIND: DriverKind = DriverKind::Input;
}

impl SwitchConsoleButtonsHw {
    pub const fn new(gpio_mmio_virt: Option<u64>, pmic_i2c5_mmio_virt: Option<u64>) -> Self {
        Self {
            gpio: match gpio_mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            pmic_i2c5: match pmic_i2c5_mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            configured: false,
            baseline_captured: false,
            settled_mask: 0,
            candidate_mask: 0,
            candidate_since_ns: 0,
            last_pmic_poll_ns: 0,
            pmic_polled: false,
            pmic_power_pressed: false,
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
        Self::new(Some(hhdm + 0x6000_D000), Some(hhdm + 0x7000_D000))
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

    /// Feeds a raw pressed-button bitmask (`BTN_MASK_*`) at monotonic timestamp `now_ns` into
    /// the initial-baseline capture and 20 ms multi-sample debouncer.
    pub fn sample_raw(&mut self, now_ns: u64, raw_mask: u8) {
        let mask = raw_mask & BTN_MASK_ALL;
        if !self.baseline_captured {
            self.baseline_captured = true;
            self.settled_mask = mask;
            self.candidate_mask = mask;
            self.candidate_since_ns = now_ns;
            return;
        }
        if mask != self.candidate_mask {
            self.candidate_mask = mask;
            self.candidate_since_ns = now_ns;
            return;
        }
        if self.candidate_mask != self.settled_mask
            && now_ns.saturating_sub(self.candidate_since_ns) >= BUTTON_DEBOUNCE_NS
        {
            let changed = self.settled_mask ^ self.candidate_mask;
            self.settled_mask = self.candidate_mask;
            if (changed & BTN_MASK_POWER) != 0 {
                self.push_event(HW_BTN_POWER, (self.settled_mask & BTN_MASK_POWER) != 0);
            }
            if (changed & BTN_MASK_VOL_UP) != 0 {
                self.push_event(HW_BTN_VOL_UP, (self.settled_mask & BTN_MASK_VOL_UP) != 0);
            }
            if (changed & BTN_MASK_VOL_DOWN) != 0 {
                self.push_event(HW_BTN_VOL_DOWN, (self.settled_mask & BTN_MASK_VOL_DOWN) != 0);
            }
        }
    }

    /// Polls physical `GPIO_PX5/6/7` and throttled `MAX77620 ONOFFSTAT.EN0` at monotonic `now_ns`,
    /// returning the next debounced edge-triggered `InputEventAbi`, if any.
    pub fn poll_event(&mut self, now_ns: u64) -> Option<InputEventAbi> {
        if let Some(ev) = self.pop_event() {
            return Some(ev);
        }
        let Some(gpio) = self.gpio else {
            return None;
        };
        if !self.configured {
            // Configure GPIO_PX5/6/7 safely as inputs: clear OE first, then set CNF; never touch OUT.
            let mask =
                TEGRA_GPIO_X5_POWER_BIT | TEGRA_GPIO_X6_VOL_UP_BIT | TEGRA_GPIO_X7_VOL_DOWN_BIT;
            gpio.write32(TEGRA_GPIO_X_OE, gpio.read32(TEGRA_GPIO_X_OE) & !mask);
            gpio.write32(TEGRA_GPIO_X_CNF, gpio.read32(TEGRA_GPIO_X_CNF) | mask);
            self.configured = true;
        }

        let x_in = gpio.read32(TEGRA_GPIO_X_IN);
        let gpio_pwr = (x_in & TEGRA_GPIO_X5_POWER_BIT) == 0;
        let vol_up = (x_in & TEGRA_GPIO_X6_VOL_UP_BIT) == 0;
        let vol_down = (x_in & TEGRA_GPIO_X7_VOL_DOWN_BIT) == 0;

        if let Some(i2c5) = self.pmic_i2c5
            && (!self.pmic_polled
                || now_ns.saturating_sub(self.last_pmic_poll_ns) >= PMIC_POWER_POLL_INTERVAL_NS)
        {
            self.pmic_polled = true;
            self.last_pmic_poll_ns = now_ns;
            if let Ok(st) =
                tegra_i2c_read_reg_normal(i2c5, MAX77620_I2C_ADDR, MAX77620_REG_ONOFFSTAT)
            {
                self.pmic_power_pressed = (st & MAX77620_ONOFFSTAT_EN0) != 0;
            }
        }

        let mut raw_mask = 0u8;
        if gpio_pwr || self.pmic_power_pressed {
            raw_mask |= BTN_MASK_POWER;
        }
        if vol_up {
            raw_mask |= BTN_MASK_VOL_UP;
        }
        if vol_down {
            raw_mask |= BTN_MASK_VOL_DOWN;
        }
        self.sample_raw(now_ns, raw_mask);
        self.pop_event()
    }
}
