//! Tegra210 UART-A uses NS16550 registers in 32-bit MMIO slots.

use kernel_driver_kit::console_crtp::ConsoleEngine;
use kernel_hal::RegBus8;

use crate::{Ns16550Hw, Ns16550Uart};

#[derive(Clone, Copy)]
pub struct TegraUartABus {
    base: u64,
}

impl TegraUartABus {
    pub const fn new(base: u64) -> Self {
        Self { base }
    }
}

impl RegBus8 for TegraUartABus {
    fn read8(&self, register: u64) -> u8 {
        unsafe { kernel_hal::mmio::mmio_read32(self.base + (register << 2)) as u8 }
    }

    fn write8(&self, register: u64, value: u8) {
        unsafe { kernel_hal::mmio::mmio_write32(self.base + (register << 2), value as u32) }
    }
}

/// Stage-0 has already set clocks, line control, and the 115200 baud divisor.
/// Attaching must not reset the UART or replace its divisor.
pub fn attach_mmio(base: u64) -> Ns16550Uart<TegraUartABus> {
    ConsoleEngine::new(Ns16550Hw::new(TegraUartABus::new(base)))
}
