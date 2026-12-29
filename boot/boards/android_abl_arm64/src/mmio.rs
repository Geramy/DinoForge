//! ISV-safe MMIO window and early UART console for Android ABL / Qualcomm ARM64 targets.
//!
//! Supports both live `Option<MmioRegion>` hardware MMIO (using single-register `ldr`/`str` on
//! `aarch64` so Hypervisor.framework / Stage-2 `ESR_EL2.ISV = 1` works cleanly) and detached
//! mock-MMIO register banks for deterministic host unit tests.

use runtime_abi::EarlyUartKind;

/// MMIO register window supporting live physical MMIO or detached mock mode (`base = None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioRegion {
    pub base: Option<u64>,
    pub size: u64,
}

impl MmioRegion {
    /// Creates a live hardware MMIO window at `base`.
    pub const fn live(base: u64, size: u64) -> Self {
        Self {
            base: if base != 0 { Some(base) } else { None },
            size,
        }
    }

    /// Creates a detached (no-op / mock) MMIO window for host tests.
    pub const fn detached() -> Self {
        Self { base: None, size: 0 }
    }

    pub const fn is_live(&self) -> bool {
        self.base.is_some()
    }

    /// Reads a 32-bit register at `offset`, returning `0` when detached.
    #[inline]
    pub fn read32(&self, offset: u64) -> u32 {
        let Some(base) = self.base else {
            return 0;
        };
        unsafe { mmio_read32_raw(base.saturating_add(offset)) }
    }

    /// Writes a 32-bit register at `offset`, or no-ops when detached.
    #[inline]
    pub fn write32(&self, offset: u64, val: u32) {
        let Some(base) = self.base else {
            return;
        };
        unsafe { mmio_write32_raw(base.saturating_add(offset), val) };
    }
}

/// Deterministic mock-MMIO register bank + TX byte sink for host tests.
#[derive(Debug, Clone)]
pub struct MockUartSink {
    pub regs: [u32; 64],
    pub tx_buf: [u8; 512],
    pub tx_len: usize,
}

impl MockUartSink {
    pub const fn new() -> Self {
        Self {
            regs: [0; 64],
            tx_buf: [0; 512],
            tx_len: 0,
        }
    }

    pub fn push_byte(&mut self, b: u8) {
        if self.tx_len < self.tx_buf.len() {
            self.tx_buf[self.tx_len] = b;
            self.tx_len += 1;
        }
    }

    pub fn written_bytes(&self) -> &[u8] {
        &self.tx_buf[..self.tx_len]
    }
}

impl Default for MockUartSink {
    fn default() -> Self {
        Self::new()
    }
}

/// Early UART transport supporting PL011, NS16550 MMIO, and Qualcomm QUPv3 GENI UART.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AndroidUartKind {
    None,
    Pl011,
    Ns16550,
    QcomGeni,
}

impl AndroidUartKind {
    pub const fn to_abi(self) -> EarlyUartKind {
        match self {
            Self::None => EarlyUartKind::None,
            Self::Pl011 => EarlyUartKind::Pl011Mmio,
            Self::Ns16550 => EarlyUartKind::Ns16550Mmio,
            // GENI UART uses MMIO register window; report Pl011Mmio/None fallback or Ns16550Mmio
            Self::QcomGeni => EarlyUartKind::Ns16550Mmio,
        }
    }
}

/// Early serial console over `Option<MmioRegion>` (live hardware or detached mock).
#[derive(Debug, Clone, Copy)]
pub struct EarlySerialConsole {
    pub region: MmioRegion,
    pub kind: AndroidUartKind,
}

impl EarlySerialConsole {
    pub const fn new(region: MmioRegion, kind: AndroidUartKind) -> Self {
        Self { region, kind }
    }

    pub const fn detached(kind: AndroidUartKind) -> Self {
        Self {
            region: MmioRegion::detached(),
            kind,
        }
    }

    pub fn write_byte(&self, byte: u8, mock: Option<&mut MockUartSink>) {
        if let Some(sink) = mock {
            sink.push_byte(byte);
        }
        if !self.region.is_live() {
            return;
        }
        match self.kind {
            AndroidUartKind::None => {}
            AndroidUartKind::Pl011 => {
                const UARTDR: u64 = 0x00;
                const UARTFR: u64 = 0x18;
                const TXFF: u32 = 1 << 5;
                for _ in 0..100_000u32 {
                    if (self.region.read32(UARTFR) & TXFF) == 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
                self.region.write32(UARTDR, byte as u32);
            }
            AndroidUartKind::Ns16550 => {
                const THR: u64 = 0x00;
                const LSR: u64 = 0x14;
                const THRE: u32 = 1 << 5;
                for _ in 0..100_000u32 {
                    if (self.region.read32(LSR) & THRE) != 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
                self.region.write32(THR, byte as u32);
            }
            AndroidUartKind::QcomGeni => {
                // Qualcomm QUPv3 GENI SE UART: TX_FIFO_STATUS (0x800), M_CMD0 (0x600), TX_FIFOn (0x700)
                const GENI_M_CMD0: u64 = 0x600;
                const GENI_TX_FIFON: u64 = 0x700;
                const GENI_TX_FIFO_STATUS: u64 = 0x800;
                const M_UART_START_TX: u32 = 0x0800_0000;
                for _ in 0..100_000u32 {
                    if (self.region.read32(GENI_TX_FIFO_STATUS) & 0xFFFF) < 16 {
                        break;
                    }
                    core::hint::spin_loop();
                }
                self.region.write32(GENI_M_CMD0, M_UART_START_TX | 1);
                self.region.write32(GENI_TX_FIFON, byte as u32);
            }
        }
    }

    pub fn write_str(&self, s: &str, mut mock: Option<&mut MockUartSink>) {
        for b in s.bytes() {
            if b == b'\n' {
                self.write_byte(b'\r', mock.as_deref_mut());
            }
            self.write_byte(b, mock.as_deref_mut());
        }
    }
}

/// # Safety
/// `addr` must be a valid, 4-byte-aligned mapped MMIO address.
#[inline(always)]
unsafe fn mmio_read32_raw(addr: u64) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let val: u32;
        unsafe {
            core::arch::asm!(
                "ldr {val:w}, [{addr}]",
                val = out(reg) val,
                addr = in(reg) addr,
                options(nostack, preserves_flags)
            );
        }
        val
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }
}

/// # Safety
/// `addr` must be a valid, 4-byte-aligned mapped MMIO address.
#[inline(always)]
unsafe fn mmio_write32_raw(addr: u64, val: u32) {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        unsafe {
            core::arch::asm!(
                "str {val:w}, [{addr}]",
                val = in(reg) val,
                addr = in(reg) addr,
                options(nostack, preserves_flags)
            );
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) };
    }
}
