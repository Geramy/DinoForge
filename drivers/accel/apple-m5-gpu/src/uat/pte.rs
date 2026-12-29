use core::sync::atomic::{Ordering, fence};
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

pub const UAT_PAGE_SIZE: usize = 16384;
pub const UAT_PAGE_SHIFT: u32 = 14;
pub const UAT_BLOCK_L1_SIZE: usize = 32 * 1024 * 1024; // 32 MiB L1 block
pub const UAT_ENTRIES_PER_TABLE: usize = 2048; // 16384 / 8

pub const UAT_PTE_VALID: u64 = 1 << 0;
/// Bit 1: `1` for L0/L1 table descriptor or L2 16 KiB page descriptor; `0` for L1 32 MiB block.
pub const UAT_PTE_TABLE_OR_PAGE: u64 = 1 << 1;
pub const UAT_PTE_ATTR_NORMAL_COHERENT: u64 = 0 << 2; // Shared CPU/GPU coherent LPDDR5X
pub const UAT_PTE_ATTR_DEVICE: u64 = 2 << 2;
pub const UAT_PTE_AP_RW: u64 = 0b01 << 6;
pub const UAT_PTE_AP_RO: u64 = 0b11 << 6;
pub const UAT_PTE_SH_INNER: u64 = 0b11 << 8;
pub const UAT_PTE_AF: u64 = 1 << 10;
pub const UAT_PTE_GPU_CACHED: u64 = 1 << 11;
pub const UAT_PTE_PXN: u64 = 1 << 53;
pub const UAT_PTE_UXN: u64 = 1 << 54;
pub const UAT_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_C000; // 16 KiB aligned PA bits [47:14]
pub const UAT_L1_BLOCK_ADDR_MASK: u64 = 0x0000_FFFF_FE00_0000; // 32 MiB aligned PA bits [47:25]

/// Hardware Translation Table Base Address Table (TTBAT) entry handed to ASC firmware.
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UatTtbatEntry {
    pub ttb0: u64,
    pub ttb1: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct UatMapping {
    pub gpuva: u64,
    pub phys: PhysAddr,
    pub len: usize,
    pub pte_flags: u64,
}

/// Apple AGX UAT GPUVM context backed by real 16 KiB ARMv8.2-A `L0`/`L1`/`L2` page tables
/// in physical DMA RAM (when bound via `bind_physical_tables`), plus software range tracking.
pub struct AgxUatContext {
    pub context_id: u16,
    pub ttbat_entry: UatTtbatEntry,
    pub(super) hhdm_offset: u64,
    pub(super) phys_backed: bool,
    pub(super) allocated_tables: usize,
    pub(super) mappings: [Option<UatMapping>; 64],
    pub(super) count: usize,
}

impl AgxUatContext {
    pub const fn new(context_id: u16, ttb0_phys: u64, ttb1_phys: u64) -> Self {
        Self {
            context_id,
            ttbat_entry: UatTtbatEntry {
                ttb0: ttb0_phys | UAT_PTE_VALID,
                ttb1: ttb1_phys | UAT_PTE_VALID,
            },
            hhdm_offset: 0,
            phys_backed: false,
            allocated_tables: 0,
            mappings: [None; 64],
            count: 0,
        }
    }

    /// Allocates a guaranteed 16 KiB-aligned table page from `alloc` (which may use 4 KiB frames)
    /// and zeroes all 2048 `u64` descriptors in physical DMA RAM.
    pub(super) fn alloc_16k_table<FA: FrameAllocator>(
        alloc: &mut FA,
        hhdm_offset: u64,
    ) -> Result<u64, HalError> {
        let first = alloc.alloc_contiguous(4).ok_or(HalError::OutOfMemory)?;
        let aligned_pa = if (first.as_u64() & ((UAT_PAGE_SIZE as u64) - 1)) == 0 {
            first.as_u64()
        } else {
            // Allocate 8 contiguous 4 KiB frames (32 KiB) so a 16 KiB-aligned 16 KiB slice fits inside.
            let wide = alloc.alloc_contiguous(8).ok_or(HalError::OutOfMemory)?;
            (wide.as_u64() + (UAT_PAGE_SIZE as u64 - 1)) & UAT_ADDR_MASK
        };
        let ptr = hhdm_offset.wrapping_add(aligned_pa) as *mut u64;
        for i in 0..UAT_ENTRIES_PER_TABLE {
            unsafe { core::ptr::write_volatile(ptr.add(i), 0u64) };
        }
        Ok(aligned_pa & UAT_ADDR_MASK)
    }

    /// Allocates real 16 KiB physical `TTB0` (user) and `TTB1` (ASC/kernel) root tables from
    /// `alloc` instead of using hardcoded placeholder addresses, and enables live RAM page-table
    /// writes & hardware walks!
    pub fn bind_physical_tables<FA: FrameAllocator>(
        &mut self,
        alloc: &mut FA,
        hhdm_offset: u64,
    ) -> Result<UatTtbatEntry, HalError> {
        let ttb0_phys = Self::alloc_16k_table(alloc, hhdm_offset)?;
        let ttb1_phys = Self::alloc_16k_table(alloc, hhdm_offset)?;
        self.hhdm_offset = hhdm_offset;
        self.ttbat_entry = UatTtbatEntry {
            ttb0: ttb0_phys | UAT_PTE_VALID,
            ttb1: ttb1_phys | UAT_PTE_VALID,
        };
        self.phys_backed = true;
        self.allocated_tables = 2;
        fence(Ordering::Release);
        Ok(self.ttbat_entry)
    }

    #[inline]
    pub const fn is_physical_backed(&self) -> bool {
        self.phys_backed
    }

    #[inline]
    pub const fn ttb0_phys(&self) -> PhysAddr {
        PhysAddr::new(self.ttbat_entry.ttb0 & UAT_ADDR_MASK)
    }

    #[inline]
    pub const fn ttb1_phys(&self) -> PhysAddr {
        PhysAddr::new(self.ttbat_entry.ttb1 & UAT_ADDR_MASK)
    }

    #[inline]
    pub const fn allocated_tables(&self) -> usize {
        self.allocated_tables
    }

    /// Encodes a hardware ARMv8.2-A 16 KiB table descriptor (`L0 -> L1` or `L1 -> L2`).
    #[inline]
    pub const fn encode_table_pte(child_table_phys: u64) -> u64 {
        (child_table_phys & UAT_ADDR_MASK) | UAT_PTE_VALID | UAT_PTE_TABLE_OR_PAGE
    }

    /// Encodes a hardware ARMv8.2-A 16 KiB level-2 leaf page PTE.
    #[inline]
    pub const fn encode_leaf_pte(
        pa: PhysAddr,
        writable: bool,
        executable: bool,
        device_mmio: bool,
    ) -> u64 {
        let mut pte = (pa.as_u64() & UAT_ADDR_MASK)
            | UAT_PTE_VALID
            | UAT_PTE_TABLE_OR_PAGE
            | UAT_PTE_AF
            | UAT_PTE_SH_INNER;
        if device_mmio {
            pte |= UAT_PTE_ATTR_DEVICE;
        } else {
            pte |= UAT_PTE_ATTR_NORMAL_COHERENT | UAT_PTE_GPU_CACHED;
        }
        pte |= if writable { UAT_PTE_AP_RW } else { UAT_PTE_AP_RO };
        if !executable {
            pte |= UAT_PTE_PXN | UAT_PTE_UXN;
        }
        pte
    }

    /// Encodes a hardware ARMv8.2-A 2-level 32 MiB level-1 block descriptor (`bit 1 = 0`).
    #[inline]
    pub const fn encode_l1_block_pte(
        pa: PhysAddr,
        writable: bool,
        executable: bool,
        device_mmio: bool,
    ) -> u64 {
        let mut pte = (pa.as_u64() & UAT_L1_BLOCK_ADDR_MASK)
            | UAT_PTE_VALID
            | UAT_PTE_AF
            | UAT_PTE_SH_INNER;
        if device_mmio {
            pte |= UAT_PTE_ATTR_DEVICE;
        } else {
            pte |= UAT_PTE_ATTR_NORMAL_COHERENT | UAT_PTE_GPU_CACHED;
        }
        pte |= if writable { UAT_PTE_AP_RW } else { UAT_PTE_AP_RO };
        if !executable {
            pte |= UAT_PTE_PXN | UAT_PTE_UXN;
        }
        pte
    }

    #[inline]
    pub const fn indices(gpuva: u64) -> (usize, usize, usize) {
        let l0 = ((gpuva >> 36) & 0xF) as usize;
        let l1 = ((gpuva >> 25) & 0x7FF) as usize;
        let l2 = ((gpuva >> 14) & 0x7FF) as usize;
        (l0, l1, l2)
    }

    #[inline]
    pub(super) fn read_entry(&self, table_phys: u64, index: usize) -> u64 {
        let ptr = self.hhdm_offset.wrapping_add(table_phys) as *const u64;
        unsafe { core::ptr::read_volatile(ptr.add(index)) }
    }

    #[inline]
    pub(super) fn write_entry(&self, table_phys: u64, index: usize, val: u64) {
        let ptr = self.hhdm_offset.wrapping_add(table_phys) as *mut u64;
        unsafe { core::ptr::write_volatile(ptr.add(index), val) };
    }

}
