#![no_std]

//! Arch-agnostic NS16550 UART CRTP leaf (`Ns16550Hw<B: RegBus8>`).
//!
//! Zero `#[cfg(target_arch)]` and zero inline assembly: bus access is statically monomorphized
//! over `kernel_hal::MmioBus8` (ARM64/RISC-V/MMIO) or `kernel_arch_x86_64::X86PortIoBus`.

use kernel_driver_kit::console_crtp::{CharSinkHw, ConsoleEngine};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{MmioBus8, RegBus8};

pub mod devices;

pub struct Ns16550Hw<B: RegBus8> {
    bus: B,
}

pub type Ns16550Uart<B> = ConsoleEngine<Ns16550Hw<B>>;

impl<B: RegBus8> Ns16550Hw<B> {
    pub const fn new(bus: B) -> Self {
        Self { bus }
    }

    pub fn init(&mut self) {
        self.bus.write8(1, 0x00);
        self.bus.write8(3, 0x80);
        self.bus.write8(0, 0x01);
        self.bus.write8(1, 0x00);
        self.bus.write8(3, 0x03);
        self.bus.write8(2, 0xC7);
        self.bus.write8(4, 0x0B);
    }

    /// Non-blocking read of one byte from UART RX FIFO if Data Ready (LSR bit 0) is set.
    pub fn try_read_byte(&self) -> Option<u8> {
        if (self.bus.read8(5) & 0x01) != 0 {
            Some(self.bus.read8(0))
        } else {
            None
        }
    }
}

impl<B: RegBus8> DriverMeta for Ns16550Hw<B> {
    const NAME: &'static str = "ns16550-uart";
    const KIND: DriverKind = DriverKind::Input;
}

impl<B: RegBus8> CharSinkHw for Ns16550Hw<B> {
    const CRLF_TRANSLATE: bool = true;

    fn hw_put_byte(&mut self, byte: u8) {
        while (self.bus.read8(5) & 0x20) == 0 {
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

pub fn new_mmio(base: u64) -> Ns16550Uart<MmioBus8> {
    new_with_bus(MmioBus8::new(base))
}
