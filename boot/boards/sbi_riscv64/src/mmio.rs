//! `Option<MmioRegion>` wrapper, mock-MMIO bank, NS16550A UART, and PLIC early probe for RISC-V.

/// MMIO register window supporting live hardware MMIO (`Some(base)`) or detached (`None`).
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
    pub fn read8(&self, offset: u64) -> u8 {
        let Some(base) = self.base else {
            return 0;
        };
        unsafe { kernel_hal::mmio_read8(base.saturating_add(offset)) }
    }

    #[inline]
    pub fn write8(&self, offset: u64, val: u8) {
        let Some(base) = self.base else {
            return;
        };
        unsafe { kernel_hal::mmio_write8(base.saturating_add(offset), val) };
    }

    #[inline]
    pub fn read32(&self, offset: u64) -> u32 {
        let Some(base) = self.base else {
            return 0;
        };
        unsafe { kernel_hal::mmio_read32(base.saturating_add(offset)) }
    }

    #[inline]
    pub fn write32(&self, offset: u64, val: u32) {
        let Some(base) = self.base else {
            return;
        };
        unsafe { kernel_hal::mmio_write32(base.saturating_add(offset), val) };
    }
}

/// Deterministic mock-MMIO register bank + TX ring for host tests.
#[derive(Debug, Clone)]
pub struct MockMmioBank {
    pub regs: [u32; 128],
    pub tx_buf: [u8; 512],
    pub tx_len: usize,
}

impl MockMmioBank {
    pub const fn new() -> Self {
        Self {
            regs: [0; 128],
            tx_buf: [0; 512],
            tx_len: 0,
        }
    }

    pub fn write32(&mut self, offset: u64, val: u32) {
        let idx = (offset as usize) / 4;
        if let Some(slot) = self.regs.get_mut(idx) {
            *slot = val;
        }
    }

    pub fn read32(&self, offset: u64) -> u32 {
        let idx = (offset as usize) / 4;
        self.regs.get(idx).copied().unwrap_or(0)
    }

    pub fn push_tx(&mut self, b: u8) {
        if self.tx_len < self.tx_buf.len() {
            self.tx_buf[self.tx_len] = b;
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

/// Early NS16550A MMIO UART (`THR = 0x00`, `LSR = 0x05`, `THRE = 0x20`).
#[derive(Debug, Clone, Copy)]
pub struct Ns16550Uart {
    pub mmio: Option<MmioRegion>,
    pub reg_shift: u8,
}

impl Ns16550Uart {
    pub const THR_REG: u64 = 0;
    pub const LSR_REG: u64 = 5;
    pub const LSR_THRE: u8 = 1 << 5;

    pub const fn new(mmio: Option<MmioRegion>, reg_shift: u8) -> Self {
        Self { mmio, reg_shift }
    }

    pub fn write_byte(&self, byte: u8, mock: Option<&mut MockMmioBank>) {
        if let Some(m) = mock {
            m.push_tx(byte);
        }
        let Some(reg) = self.mmio else {
            return;
        };
        if !reg.is_live() {
            return;
        }
        let thr_off = Self::THR_REG << self.reg_shift;
        let lsr_off = Self::LSR_REG << self.reg_shift;
        for _ in 0..100_000u32 {
            if (reg.read8(lsr_off) & Self::LSR_THRE) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        reg.write8(thr_off, byte);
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

/// Early PLIC threshold initializer (`base + 0x20_1000` for S-mode context 1).
#[derive(Debug, Clone, Copy)]
pub struct PlicEarly {
    pub mmio: Option<MmioRegion>,
}

impl PlicEarly {
    pub const CONTEXT1_THRESHOLD_OFF: u64 = 0x20_1000;

    pub const fn new(mmio: Option<MmioRegion>) -> Self {
        Self { mmio }
    }

    pub fn mask_all_and_zero_threshold(&self, mock: Option<&mut MockMmioBank>) {
        if let Some(m) = mock {
            m.write32(0x2080, 0);
            m.write32(0x2084, 0);
            return;
        }
        if let Some(reg) = self.mmio
            && reg.is_live()
        {
            reg.write32(0x2080, 0);
            reg.write32(Self::CONTEXT1_THRESHOLD_OFF, 0);
        }
    }
}
