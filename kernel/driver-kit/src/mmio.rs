/// Typed volatile MMIO window wrapper shared by all drivers (zero runtime overhead).
#[derive(Debug, Clone, Copy)]
pub struct MmioRegion {
    base: u64,
}

impl MmioRegion {
    pub const fn new(base: u64) -> Self {
        Self { base }
    }

    pub const fn base(&self) -> u64 {
        self.base
    }

    #[inline(always)]
    pub fn read8(&self, offset: u64) -> u8 {
        unsafe { core::ptr::read_volatile((self.base + offset) as *const u8) }
    }

    #[inline(always)]
    pub fn write8(&self, offset: u64, val: u8) {
        unsafe { core::ptr::write_volatile((self.base + offset) as *mut u8, val) }
    }

    #[inline(always)]
    pub fn read16(&self, offset: u64) -> u16 {
        unsafe { core::ptr::read_volatile((self.base + offset) as *const u16) }
    }

    #[inline(always)]
    pub fn write16(&self, offset: u64, val: u16) {
        unsafe { core::ptr::write_volatile((self.base + offset) as *mut u16, val) }
    }

    #[inline(always)]
    pub fn read32(&self, offset: u64) -> u32 {
        unsafe { core::ptr::read_volatile((self.base + offset) as *const u32) }
    }

    #[inline(always)]
    pub fn write32(&self, offset: u64, val: u32) {
        unsafe { core::ptr::write_volatile((self.base + offset) as *mut u32, val) }
    }

    #[inline(always)]
    pub fn read64_lo_hi(&self, offset: u64) -> u64 {
        let lo = self.read32(offset) as u64;
        let hi = self.read32(offset + 4) as u64;
        (hi << 32) | lo
    }

    #[inline(always)]
    pub fn write64_lo_hi(&self, offset: u64, val: u64) {
        self.write32(offset, val as u32);
        self.write32(offset + 4, (val >> 32) as u32);
    }
}
