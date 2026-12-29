//! ISV-safe Apple Silicon `Option<MmioRegion>` wrapper, mock-MMIO bank, and S5L UART console.

/// MMIO window supporting live hardware MMIO (`base = Some(...)`) and detached mode (`None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioRegion {
    pub base: Option<u64>,
    pub size: u64,
}

impl MmioRegion {
    pub const fn live(base: u64, size: u64) -> Self {
        Self {
            base: if base != 0 { Some(base) } else { None },
            size,
        }
    }

    pub const fn detached() -> Self {
        Self { base: None, size: 0 }
    }

    pub const fn is_live(&self) -> bool {
        self.base.is_some()
    }

    #[inline]
    pub fn read32(&self, offset: u64) -> u32 {
        let Some(base) = self.base else {
            return 0;
        };
        unsafe { apple_mmio_read32(base.saturating_add(offset)) }
    }

    #[inline]
    pub fn write32(&self, offset: u64, val: u32) {
        let Some(base) = self.base else {
            return;
        };
        unsafe { apple_mmio_write32(base.saturating_add(offset), val) };
    }
}

/// Deterministic mock-MMIO register bank for detached host unit tests.
#[derive(Debug, Clone)]
pub struct MockMmioBank {
    pub regs: [u32; 256],
    pub tx_buf: [u8; 512],
    pub tx_len: usize,
}

impl MockMmioBank {
    pub const fn new() -> Self {
        Self {
            regs: [0; 256],
            tx_buf: [0; 512],
            tx_len: 0,
        }
    }

    pub fn read32(&self, offset: u64) -> u32 {
        let idx = (offset as usize) / 4;
        self.regs.get(idx).copied().unwrap_or(0)
    }

    pub fn write32(&mut self, offset: u64, val: u32) {
        let idx = (offset as usize) / 4;
        if let Some(slot) = self.regs.get_mut(idx) {
            *slot = val;
        }
    }

    pub fn push_tx(&mut self, byte: u8) {
        if self.tx_len < self.tx_buf.len() {
            self.tx_buf[self.tx_len] = byte;
            self.tx_len += 1;
        }
    }

    pub fn written_bytes(&self) -> &[u8] {
        &self.tx_buf[..self.tx_len]
    }
}

impl Default for MockMmioBank {
    fn default() -> Self {
        Self::new()
    }
}

/// Apple S5L UART early serial console (`UTRSTAT = 0x010`, `UTXH = 0x020`).
#[derive(Debug, Clone, Copy)]
pub struct AppleS5lUart {
    pub mmio: Option<MmioRegion>,
}

impl AppleS5lUart {
    pub const UTRSTAT_OFF: u64 = 0x010;
    pub const UTXH_OFF: u64 = 0x020;
    pub const UTRSTAT_TX_EMPTY: u32 = 1 << 2;

    pub const fn new(mmio: Option<MmioRegion>) -> Self {
        Self { mmio }
    }

    pub fn write_byte(&self, byte: u8, mock: Option<&mut MockMmioBank>) {
        if let Some(m) = mock {
            m.push_tx(byte);
            m.write32(Self::UTXH_OFF, byte as u32);
        }
        let Some(reg) = self.mmio else {
            return;
        };
        if !reg.is_live() {
            return;
        }
        for _ in 0..100_000u32 {
            if (reg.read32(Self::UTRSTAT_OFF) & Self::UTRSTAT_TX_EMPTY) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        reg.write32(Self::UTXH_OFF, byte as u32);
    }

    pub fn write_str(&self, s: &str, mut mock: Option<&mut MockMmioBank>) {
        for b in s.bytes() {
            if b == b'\n' {
                self.write_byte(b'\r', mock.as_deref_mut());
            }
            self.write_byte(b, mock.as_deref_mut());
        }
    }
}

/// # Safety
/// `addr` must be a valid 4-byte-aligned mapped MMIO address.
#[inline(always)]
unsafe fn apple_mmio_read32(addr: u64) -> u32 {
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
/// `addr` must be a valid 4-byte-aligned mapped MMIO address.
#[inline(always)]
unsafe fn apple_mmio_write32(addr: u64, val: u32) {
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
