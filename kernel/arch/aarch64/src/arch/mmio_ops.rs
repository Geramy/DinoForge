//! ISV-safe Device-nGnRnE CSR helpers on `Aarch64Arch` and coherent DMA trait implementation.

use kernel_hal::{DmaCoherency, VirtAddr};

use super::Aarch64Arch;

impl<const PAGE_SIZE_BYTES: usize, const GICV2: bool, const PSCI_SMC: bool>
    Aarch64Arch<PAGE_SIZE_BYTES, GICV2, PSCI_SMC>
{
    /// Registers AArch64 single-register ISV-safe MMIO read/write hooks into `kernel_hal`.
    pub fn register_isv_mmio_ops() {
        kernel_hal::register_mmio_ops(kernel_hal::MmioOps {
            read8: crate::mmio::mmio_read8,
            write8: crate::mmio::mmio_write8,
            read16: crate::mmio::mmio_read16,
            write16: crate::mmio::mmio_write16,
            read32: crate::mmio::mmio_read32,
            write32: crate::mmio::mmio_write32,
            read64: crate::mmio::mmio_read64,
            write64: crate::mmio::mmio_write64,
        });
    }

    /// ISV-safe 8-bit Device-nGnRnE CSR read (`ldrb`).
    ///
    /// # Safety
    /// `addr` must be a valid, mapped, readable 8-bit MMIO address.
    #[inline(always)]
    pub unsafe fn mmio_read8(addr: u64) -> u8 {
        unsafe { crate::mmio::mmio_read8(addr) }
    }

    /// ISV-safe 8-bit Device-nGnRnE CSR write (`strb`).
    ///
    /// # Safety
    /// `addr` must be a valid, mapped, writable 8-bit MMIO address.
    #[inline(always)]
    pub unsafe fn mmio_write8(addr: u64, val: u8) {
        unsafe { crate::mmio::mmio_write8(addr, val) }
    }

    /// ISV-safe 16-bit Device-nGnRnE CSR read (`ldrh`).
    ///
    /// # Safety
    /// `addr` must be a valid, aligned, mapped, readable 16-bit MMIO address.
    #[inline(always)]
    pub unsafe fn mmio_read16(addr: u64) -> u16 {
        unsafe { crate::mmio::mmio_read16(addr) }
    }

    /// ISV-safe 16-bit Device-nGnRnE CSR write (`strh`).
    ///
    /// # Safety
    /// `addr` must be a valid, aligned, mapped, writable 16-bit MMIO address.
    #[inline(always)]
    pub unsafe fn mmio_write16(addr: u64, val: u16) {
        unsafe { crate::mmio::mmio_write16(addr, val) }
    }

    /// ISV-safe 32-bit Device-nGnRnE CSR read (`ldr w`).
    ///
    /// # Safety
    /// `addr` must be a valid, aligned, mapped, readable 32-bit MMIO address.
    #[inline(always)]
    pub unsafe fn mmio_read32(addr: u64) -> u32 {
        unsafe { crate::mmio::mmio_read32(addr) }
    }

    /// ISV-safe 32-bit Device-nGnRnE CSR write (`str w`).
    ///
    /// # Safety
    /// `addr` must be a valid, aligned, mapped, writable 32-bit MMIO address.
    #[inline(always)]
    pub unsafe fn mmio_write32(addr: u64, val: u32) {
        unsafe { crate::mmio::mmio_write32(addr, val) }
    }

    /// ISV-safe 64-bit Device-nGnRnE CSR read (`ldr x`).
    ///
    /// # Safety
    /// `addr` must be a valid, aligned, mapped, readable 64-bit MMIO address.
    #[inline(always)]
    pub unsafe fn mmio_read64(addr: u64) -> u64 {
        unsafe { crate::mmio::mmio_read64(addr) }
    }

    /// ISV-safe 64-bit Device-nGnRnE CSR write (`str x`).
    ///
    /// # Safety
    /// `addr` must be a valid, aligned, mapped, writable 64-bit MMIO address.
    #[inline(always)]
    pub unsafe fn mmio_write64(addr: u64, val: u64) {
        unsafe { crate::mmio::mmio_write64(addr, val) }
    }
}

pub struct Aarch64CoherentDma;

impl DmaCoherency for Aarch64CoherentDma {
    const COHERENT: bool = true;
    #[inline(always)]
    fn clean_for_device(_va: VirtAddr, _len: usize) {}
    #[inline(always)]
    fn invalidate_from_device(_va: VirtAddr, _len: usize) {}
}
