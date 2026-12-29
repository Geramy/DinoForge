//! x86_64 Port I/O register bus (`in`/`out`) and coherent PCIe/DMA trait implementation.

#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use kernel_hal::{DmaCoherency, RegBus8, VirtAddr};

/// x86_64 Port I/O register bus — isolated strictly inside `kernel/arch/x86_64`.
#[derive(Clone, Copy)]
pub struct X86PortIoBus {
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    base: u16,
}

impl X86PortIoBus {
    pub const fn new(base: u16) -> Self {
        Self { base }
    }
}

impl RegBus8 for X86PortIoBus {
    #[inline]
    fn read8(&self, offset: u64) -> u8 {
        #[cfg(target_arch = "x86_64")]
        {
            let port = self.base.wrapping_add(offset as u16);
            let val: u8;
            unsafe {
                asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
            }
            val
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (self.base, offset);
            0
        }
    }

    #[inline]
    fn write8(&self, offset: u64, val: u8) {
        #[cfg(target_arch = "x86_64")]
        {
            let port = self.base.wrapping_add(offset as u16);
            unsafe {
                asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (self.base, offset, val);
        }
    }
}

/// x86_64 is cache-coherent for PCIe/DMA; cache maintenance ops compile away completely.
pub struct X86_64DmaCoherency;

impl DmaCoherency for X86_64DmaCoherency {
    const COHERENT: bool = true;

    #[inline(always)]
    fn clean_for_device(_va: VirtAddr, _len: usize) {}

    #[inline(always)]
    fn invalidate_from_device(_va: VirtAddr, _len: usize) {}
}
