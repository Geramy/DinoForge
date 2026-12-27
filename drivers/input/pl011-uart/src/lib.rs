#![no_std]

use kernel_driver_kit::console_crtp::{CharSinkHw, ConsoleEngine};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};

/// ARM PrimeCell PL011 MMIO UART leaf implementing CRTP `CharSinkHw`.
pub struct Pl011Hw {
    regs: MmioRegion,
}

pub type Pl011Uart = ConsoleEngine<Pl011Hw>;

impl Pl011Hw {
    pub const fn new(base_virt: u64) -> Self {
        Self {
            regs: MmioRegion::new(base_virt),
        }
    }

    pub fn try_read_byte(&self) -> Option<u8> {
        // RXFE (bit 4 of FR @ 0x18) == 0 means RX FIFO has data
        if (self.regs.read32(0x18) & (1 << 4)) == 0 {
            Some((self.regs.read32(0x00) & 0xFF) as u8)
        } else {
            None
        }
    }
}

impl DriverMeta for Pl011Hw {
    const NAME: &'static str = "pl011-uart";
    const KIND: DriverKind = DriverKind::Input;
}

impl CharSinkHw for Pl011Hw {
    const CRLF_TRANSLATE: bool = true;

    fn hw_put_byte(&mut self, byte: u8) {
        while (self.regs.read32(0x18) & (1 << 5)) != 0 {
            core::hint::spin_loop();
        }
        self.regs.write32(0x00, byte as u32);
    }
}

pub const fn new_mmio(base_virt: u64) -> Pl011Uart {
    ConsoleEngine::new(Pl011Hw::new(base_virt))
}
