//! Read-only Tegra210 GPIO X5/X6/X7 sampling for Switch 1 side buttons.

use kernel_driver_kit::mmio::MmioRegion;
use runtime_abi::syscall::InputEventAbi;

/// Tegra210 GPIO port X (port 23): bank 5, fourth port, input register.
pub const GPIO_X_INPUT: u64 = 0x53c;
const POWER: u8 = 1 << 0;
const VOLUME_UP: u8 = 1 << 1;
const VOLUME_DOWN: u8 = 1 << 2;
const ALL_BUTTONS: u8 = POWER | VOLUME_UP | VOLUME_DOWN;
const DEBOUNCE_NS: u64 = 20_000_000;

/// `InputEventAbi.kind` for a physical side button; `a` is button ID and `b` is pressed (0/1).
pub const INPUT_KIND_SWITCH_BUTTON: u32 = 9;
pub const SWITCH_BUTTON_POWER: u32 = 1;
pub const SWITCH_BUTTON_VOLUME_UP: u32 = 2;
pub const SWITCH_BUTTON_VOLUME_DOWN: u32 = 3;

/// Samples only input registers. The bootloader owns pinmux and direction.
pub struct SwitchButtons {
    gpio: Option<MmioRegion>,
    settled: u8,
    candidate: u8,
    candidate_since_ns: u64,
    pending: u8,
    pending_pressed: u8,
    initialized: bool,
}

impl SwitchButtons {
    pub const fn new(gpio_virt: Option<u64>) -> Self {
        Self {
            gpio: match gpio_virt {
                Some(base) => Some(MmioRegion::new(base)),
                None => None,
            },
            settled: 0,
            candidate: 0,
            candidate_since_ns: 0,
            pending: 0,
            pending_pressed: 0,
            initialized: false,
        }
    }

    /// Returns one debounced edge at a time; simultaneous edges remain queued.
    pub fn poll(&mut self, now_ns: u64) -> Option<InputEventAbi> {
        let gpio = self.gpio?;
        let raw = gpio.read32(GPIO_X_INPUT);
        let active = ((!raw >> 5) as u8) & ALL_BUTTONS;
        if !self.initialized {
            self.settled = active;
            self.candidate = active;
            self.candidate_since_ns = now_ns;
            self.initialized = true;
            return None;
        }

        if active != self.candidate {
            self.candidate = active;
            self.candidate_since_ns = now_ns;
        }
        if now_ns.saturating_sub(self.candidate_since_ns) >= DEBOUNCE_NS
            && self.candidate != self.settled
        {
            let changed = self.candidate ^ self.settled;
            self.pending |= changed;
            self.pending_pressed = (self.pending_pressed & !changed) | (self.candidate & changed);
            self.settled = self.candidate;
        }

        let bit = self.pending & self.pending.wrapping_neg();
        if bit == 0 {
            return None;
        }
        self.pending &= !bit;
        let button = match bit {
            POWER => SWITCH_BUTTON_POWER,
            VOLUME_UP => SWITCH_BUTTON_VOLUME_UP,
            _ => SWITCH_BUTTON_VOLUME_DOWN,
        };
        Some(InputEventAbi {
            kind: INPUT_KIND_SWITCH_BUTTON,
            a: button,
            b: u32::from(self.pending_pressed & bit != 0),
            _pad: 0,
        })
    }
}
