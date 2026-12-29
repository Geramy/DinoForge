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
        unsafe { kernel_hal::mmio_read8(self.base + offset) }
    }

    #[inline(always)]
    pub fn write8(&self, offset: u64, val: u8) {
        unsafe { kernel_hal::mmio_write8(self.base + offset, val) }
    }

    #[inline(always)]
    pub fn read16(&self, offset: u64) -> u16 {
        unsafe { kernel_hal::mmio_read16(self.base + offset) }
    }

    #[inline(always)]
    pub fn write16(&self, offset: u64, val: u16) {
        unsafe { kernel_hal::mmio_write16(self.base + offset, val) }
    }

    #[inline(always)]
    pub fn read32(&self, offset: u64) -> u32 {
        unsafe { kernel_hal::mmio_read32(self.base + offset) }
    }

    #[inline(always)]
    pub fn write32(&self, offset: u64, val: u32) {
        unsafe { kernel_hal::mmio_write32(self.base + offset, val) }
    }

    #[inline(always)]
    pub fn read64(&self, offset: u64) -> u64 {
        unsafe { kernel_hal::mmio_read64(self.base + offset) }
    }

    #[inline(always)]
    pub fn write64(&self, offset: u64, val: u64) {
        unsafe { kernel_hal::mmio_write64(self.base + offset, val) }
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
