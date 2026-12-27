use crate::DriverMeta;
use core::fmt;
use kernel_hal::ConsoleWriter;

/// CRTP leaf trait for byte-oriented consoles (NS16550 UART, ARM PL011, GOP framebuffer).
pub trait CharSinkHw: DriverMeta {
    const CRLF_TRANSLATE: bool = true;

    fn hw_put_byte(&mut self, byte: u8);
}

/// CRTP base engine wrapping any `CharSinkHw` with unified `ConsoleWriter`, `fmt::Write`,
/// CRLF translation, and byte telemetry.
pub struct ConsoleEngine<H: CharSinkHw> {
    pub hw: H,
    bytes_written: u64,
}

impl<H: CharSinkHw> ConsoleEngine<H> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            bytes_written: 0,
        }
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }
}

impl<H: CharSinkHw> ConsoleWriter for ConsoleEngine<H> {
    fn write_str(&mut self, s: &str) {
        for b in s.bytes() {
            if H::CRLF_TRANSLATE && b == b'\n' {
                self.hw.hw_put_byte(b'\r');
            }
            self.hw.hw_put_byte(b);
            self.bytes_written = self.bytes_written.saturating_add(1);
        }
    }
}

impl<H: CharSinkHw> fmt::Write for ConsoleEngine<H> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        ConsoleWriter::write_str(self, s);
        Ok(())
    }
}
