//! Allocation-free Stage-1 panic output for UART, DRAM ring, and framebuffer.

use core::fmt::{self, Display, Write};

struct LogWriter<F>(F);

impl<F: FnMut(&str)> Write for LogWriter<F> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        (self.0)(text);
        Ok(())
    }
}

/// Emits a formatted panic message and source location through an allocation-free sink.
pub fn emit_panic<D: Display, F: FnMut(&str)>(
    message: D,
    location: Option<(&str, u32)>,
    emit: F,
) {
    let mut writer = LogWriter(emit);
    let _ = writer.write_str("[DINOBOOT-STAGE1] PANIC: ");
    let _ = write!(writer, "{message}");
    if let Some((file, line)) = location {
        let _ = write!(writer, " @ {file}:{line}");
    }
    let _ = writer.write_str("\n");
}
