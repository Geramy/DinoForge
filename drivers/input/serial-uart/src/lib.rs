#![no_std]
//! Arch-agnostic NS16550 UART CRTP leaf (`Ns16550Hw<B: RegBus8>`).

use kernel_driver_kit::console_crtp::{CharSinkHw, ConsoleEngine};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{MmioBus8, RegBus8};

const TX_READY_SPIN_LIMIT: u32 = 100_000;

/// 32-bit MMIO register bus with 4-byte stride (`reg * 4`, e.g., Tegra X1 UART-A: `THR=0x00`, `LSR=0x14`).
#[derive(Clone, Copy, Debug)]
pub struct MmioBus32Stride4 {
    base: u64,
}

impl MmioBus32Stride4 {
    pub const fn new(base: u64) -> Self { Self { base } }
    pub const fn base(&self) -> u64 { self.base }
}

impl RegBus8 for MmioBus32Stride4 {
    #[inline]
    fn read8(&self, reg: u64) -> u8 {
        unsafe { kernel_hal::mmio_read32(self.base + reg * 4) as u8 }
    }
    #[inline]
    fn write8(&self, reg: u64, val: u8) {
        unsafe { kernel_hal::mmio_write32(self.base + reg * 4, val as u32) };
    }
}

pub struct Ns16550Hw<B: RegBus8> {
    bus: B,
}

pub type Ns16550Uart<B> = ConsoleEngine<Ns16550Hw<B>>;

impl<B: RegBus8> Ns16550Hw<B> {
    pub const fn new(bus: B) -> Self { Self { bus } }

    pub fn init(&mut self) {
        for (reg, val) in [(1, 0x00), (3, 0x80), (0, 0x01), (1, 0x00), (3, 0x03), (2, 0xC7), (4, 0x0B)] {
            self.bus.write8(reg, val);
        }
    }

    pub fn try_read_byte(&self) -> Option<u8> {
        if (self.bus.read8(5) & 0x01) != 0 { Some(self.bus.read8(0)) } else { None }
    }
}

impl<B: RegBus8> DriverMeta for Ns16550Hw<B> {
    const NAME: &'static str = "ns16550-uart";
    const KIND: DriverKind = DriverKind::Input;
}

impl<B: RegBus8> CharSinkHw for Ns16550Hw<B> {
    const CRLF_TRANSLATE: bool = true;

    fn hw_put_byte(&mut self, byte: u8) {
        for _ in 0..TX_READY_SPIN_LIMIT {
            if (self.bus.read8(5) & 0x20) != 0 { break; }
            core::hint::spin_loop();
        }
        self.bus.write8(0, byte);
    }
}

pub fn new_with_bus<B: RegBus8>(bus: B) -> Ns16550Uart<B> {
    let mut hw = Ns16550Hw::new(bus);
    hw.init();
    ConsoleEngine::new(hw)
}

pub fn new_mmio(base: u64) -> Ns16550Uart<MmioBus8> { new_with_bus(MmioBus8::new(base)) }

/// 32-bit 4-byte-strided NS16550 UART console preserving bootloader-configured baud divisor.
pub fn new_mmio32_preinit(base: u64) -> Ns16550Uart<MmioBus32Stride4> {
    ConsoleEngine::new(Ns16550Hw::new(MmioBus32Stride4::new(base)))
}
