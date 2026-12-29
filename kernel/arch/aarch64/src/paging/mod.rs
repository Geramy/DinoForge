//! Split-root ARM64 page table (`TTBR0_EL1` / `TTBR1_EL1`) with 4 KiB and 16 KiB granules.

mod ops;
mod reclaim;

#[cfg(target_os = "none")]
use core::arch::asm;
use kernel_hal::{FrameAllocator, HalError, MemoryType, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr};

const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;

pub(super) const DESC_VALID: u64 = 1 << 0;
pub(super) const DESC_TABLE_OR_PAGE: u64 = 1 << 1;
const ATTR_AF: u64 = 1 << 10;
const ATTR_SH_INNER: u64 = 0b11 << 8;
const ATTR_AP_RW_EL1: u64 = 0b00 << 6;
const ATTR_AP_RO_EL1: u64 = 0b10 << 6;
const ATTR_AP_RW_EL0: u64 = 0b01 << 6;
const ATTR_AP_RO_EL0: u64 = 0b11 << 6;
const ATTR_PXN: u64 = 1 << 53;
const ATTR_UXN: u64 = 1 << 54;

const MAIR_IDX_NORMAL: u64 = 0 << 2;
const MAIR_IDX_WC: u64 = 1 << 2;
const MAIR_IDX_DEVICE: u64 = 2 << 2;

/// Split-root ARM64 page table (`TTBR0_EL1` for lower-half EL0 user space, `TTBR1_EL1` for
/// higher-half EL1 kernel space) parameterized by compile-time base granule:
/// - `4096` (4 KiB): 4-level 48-bit VA, 512 entries/table (9-bit indices), 2 MiB `Large` & 1 GiB `Huge` blocks.
/// - `16384` (16 KiB Apple Silicon): 3-level 47-bit VA (L1->L2->L3), 2048 entries/table (11-bit indices),
///   32 MiB `Large` blocks.
pub struct Aarch64PageTable<const PAGE_SIZE_BYTES: usize = 4096> {
    pub(super) ttbr0_phys: PhysAddr,
    pub(super) ttbr1_phys: PhysAddr,
    hhdm_offset: u64,
}

impl<const PAGE_SIZE_BYTES: usize> Aarch64PageTable<PAGE_SIZE_BYTES> {
    pub const IS_16K: bool = PAGE_SIZE_BYTES == 16384;
    pub const ENTRIES: usize = if Self::IS_16K { 2048 } else { 512 };
    pub const PAGE_MASK: u64 = (PAGE_SIZE_BYTES as u64) - 1;
    pub const ADDR_MASK: u64 = if Self::IS_16K {
        0x0000_ffff_ffff_c000
    } else {
        0x0000_ffff_ffff_f000
    };
    /// Large block size: 32 MiB for 16 KiB granule, 2 MiB for 4 KiB granule.
    pub const LARGE_PAGE_SIZE: u64 = if Self::IS_16K { 1 << 25 } else { 1 << 21 };
    pub const LARGE_PAGE_MASK: u64 = Self::LARGE_PAGE_SIZE - 1;
    /// Huge block size: 1 GiB for 4 KiB granule (L1 block).
    pub const HUGE_PAGE_SIZE: u64 = 1 << 30;
    pub const HUGE_PAGE_MASK: u64 = Self::HUGE_PAGE_SIZE - 1;

    /// Constructs a page table handle from explicit physical roots and HHDM offset.
    pub const fn from_roots_with_hhdm(
        ttbr0_phys: PhysAddr,
        ttbr1_phys: PhysAddr,
        hhdm_offset: u64,
    ) -> Self {
        Self {
            ttbr0_phys,
            ttbr1_phys,
            hhdm_offset,
        }
    }

    pub fn from_active() -> Self {
        #[cfg(target_os = "none")]
        {
            let ttbr0: u64;
            let ttbr1: u64;
            unsafe {
                asm!("mrs {}, ttbr0_el1", out(reg) ttbr0, options(nomem, nostack));
                asm!("mrs {}, ttbr1_el1", out(reg) ttbr1, options(nomem, nostack));
            }
            Self {
                ttbr0_phys: PhysAddr::new(ttbr0 & Self::ADDR_MASK),
                ttbr1_phys: PhysAddr::new(ttbr1 & Self::ADDR_MASK),
                hhdm_offset: HHDM_OFFSET,
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            Self {
                ttbr0_phys: PhysAddr::new(0),
                ttbr1_phys: PhysAddr::new(0),
                hhdm_offset: HHDM_OFFSET,
            }
        }
    }

    pub const fn ttbr0_phys(&self) -> PhysAddr {
        self.ttbr0_phys
    }

    pub const fn ttbr1_phys(&self) -> PhysAddr {
        self.ttbr1_phys
    }

    #[inline]
    pub(super) fn root_for(&self, va: VirtAddr) -> PhysAddr {
        if (va.as_u64() >> 63) != 0 {
            self.ttbr1_phys
        } else {
            self.ttbr0_phys
        }
    }

    #[inline]
    pub(super) fn table_mut(&self, phys: PhysAddr) -> &mut [u64] {
        unsafe {
            core::slice::from_raw_parts_mut(
                (self.hhdm_offset + phys.as_u64()) as *mut u64,
                Self::ENTRIES,
            )
        }
    }

    #[inline]
    pub(super) fn table_ref(&self, phys: PhysAddr) -> &[u64] {
        unsafe {
            core::slice::from_raw_parts(
                (self.hhdm_offset + phys.as_u64()) as *const u64,
                Self::ENTRIES,
            )
        }
    }

    /// Zeroes all root entries of `TTBR0_EL1` so EL0 userspace starts with a spotless lower half.
    pub fn clear_lower_half(&mut self) {
        let root = self.table_mut(self.ttbr0_phys);
        for entry in root.iter_mut() {
            *entry = 0;
        }
        Self::flush_all_local();
    }

    pub(super) fn encode_leaf_attrs(flags: PageFlags, is_l3_page: bool) -> u64 {
        let mut bits = DESC_VALID | ATTR_AF | ATTR_SH_INNER;
        if is_l3_page {
            bits |= DESC_TABLE_OR_PAGE;
        }
        bits |= match (flags.user, flags.writable) {
            (false, true) => ATTR_AP_RW_EL1,
            (false, false) => ATTR_AP_RO_EL1,
            (true, true) => ATTR_AP_RW_EL0,
            (true, false) => ATTR_AP_RO_EL0,
        };
        if !flags.executable {
            bits |= ATTR_PXN | ATTR_UXN;
        } else if flags.user {
            bits |= ATTR_PXN;
        } else {
            bits |= ATTR_UXN;
        }
        bits |= match flags.mem_type {
            MemoryType::NormalWriteBack | MemoryType::EncryptedNormal => MAIR_IDX_NORMAL,
            MemoryType::WriteCombining => MAIR_IDX_WC,
            MemoryType::DeviceMmio => MAIR_IDX_DEVICE,
        };
        bits
    }

    pub(super) fn get_or_alloc_table(
        &self,
        table_phys: PhysAddr,
        index: usize,
        alloc: &mut impl FrameAllocator,
    ) -> Result<PhysAddr, HalError> {
        let entries = self.table_mut(table_phys);
        let entry = entries[index];
        if (entry & DESC_VALID) != 0 {
            if (entry & DESC_TABLE_OR_PAGE) == 0 {
                return Err(HalError::AlreadyMapped);
            }
            Ok(PhysAddr::new(entry & Self::ADDR_MASK))
        } else {
            let next = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
            unsafe {
                core::ptr::write_bytes(
                    (self.hhdm_offset + next.as_u64()) as *mut u8,
                    0,
                    PAGE_SIZE_BYTES,
                );
            }
            #[cfg(target_os = "none")]
            unsafe {
                asm!("dsb ishst", options(nostack, preserves_flags));
            }
            entries[index] = (next.as_u64() & Self::ADDR_MASK) | DESC_VALID | DESC_TABLE_OR_PAGE;
            Ok(next)
        }
    }

    /// Invalidates instruction cache to PoU across the inner shareable domain when executable
    /// permissions are granted or updated (W^X JIT / demand-paged `.text`).
    #[inline]
    pub fn flush_icache_all() {
        #[cfg(target_os = "none")]
        unsafe {
            asm!("dsb ish; ic ialluis; dsb ish; isb", options(nostack));
        }
    }

    /// Updates leaf PTE protection attributes for an existing base page, flushing TLB and I-cache.
    pub fn protect_page(&mut self, va: VirtAddr, flags: PageFlags) -> Result<(), HalError> {
        self.protect_page_impl(va, flags)
    }

    #[inline]
    pub(super) fn indices_4k(v: u64) -> (usize, usize, usize, usize) {
        (
            ((v >> 39) & 0x1ff) as usize,
            ((v >> 30) & 0x1ff) as usize,
            ((v >> 21) & 0x1ff) as usize,
            ((v >> 12) & 0x1ff) as usize,
        )
    }

    /// 3-level 47-bit VA indices for 16 KiB Apple Silicon granule (L1: [46:36], L2: [35:25], L3: [24:14]).
    #[inline]
    pub(super) fn indices_16k(v: u64) -> (usize, usize, usize) {
        (
            ((v >> 36) & 0x7ff) as usize,
            ((v >> 25) & 0x7ff) as usize,
            ((v >> 14) & 0x7ff) as usize,
        )
    }
}

impl<const PAGE_SIZE_BYTES: usize> PageTable for Aarch64PageTable<PAGE_SIZE_BYTES> {
    const LEVELS: usize = if PAGE_SIZE_BYTES == 16384 { 3 } else { 4 };

    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        size: PageSize,
        alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        self.map_impl(va, pa, flags, size, alloc)
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        self.unmap_impl(va)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        self.translate_impl(va)
    }

    fn root_phys(&self) -> PhysAddr {
        self.ttbr0_phys
    }

    fn clone_kernel_half(&self, alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        let new_ttbr0 = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        unsafe {
            core::ptr::write_bytes(
                (self.hhdm_offset + new_ttbr0.as_u64()) as *mut u8,
                0,
                PAGE_SIZE_BYTES,
            );
        }
        Ok(Self {
            ttbr0_phys: new_ttbr0,
            ttbr1_phys: self.ttbr1_phys,
            hhdm_offset: self.hhdm_offset,
        })
    }

    fn activate(&self) {
        #[cfg(target_os = "none")]
        unsafe {
            let cur_t0: u64;
            let cur_t1: u64;
            asm!("mrs {}, ttbr0_el1", out(reg) cur_t0, options(nomem, nostack));
            asm!("mrs {}, ttbr1_el1", out(reg) cur_t1, options(nomem, nostack));
            let new_t0 = self.ttbr0_phys.as_u64();
            let new_t1 = self.ttbr1_phys.as_u64();
            let t0_changed = (cur_t0 & Self::ADDR_MASK) != new_t0;
            let t1_changed = (cur_t1 & Self::ADDR_MASK) != new_t1;
            if t0_changed || t1_changed {
                asm!("dsb ish", options(nostack));
                if t1_changed {
                    asm!("msr ttbr1_el1, {}", in(reg) new_t1, options(nostack));
                }
                if t0_changed {
                    asm!("msr ttbr0_el1, {}", in(reg) new_t0, options(nostack));
                }
                asm!("isb; tlbi vmalle1is; dsb ish; isb", options(nostack));
            }
        }
    }

    fn reclaim_lower_half(&mut self, alloc: &mut impl FrameAllocator) -> usize {
        self.reclaim_lower_half_impl(alloc)
    }

    fn flush_page_local(va: VirtAddr) {
        #[cfg(target_os = "none")]
        {
            let page_num = va.as_u64() >> 12;
            unsafe {
                asm!(
                    "dsb ishst",
                    "tlbi vaae1is, {}",
                    "dsb ish",
                    "isb",
                    in(reg) page_num,
                    options(nostack)
                );
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = va;
        }
    }

    fn flush_all_local() {
        #[cfg(target_os = "none")]
        unsafe {
            asm!("dsb ish; tlbi vmalle1is; dsb ish; isb", options(nostack));
        }
    }
}
