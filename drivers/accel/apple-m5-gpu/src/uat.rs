//! Apple Silicon AGX UAT (Unified Address Translation) 16 KiB GPUVM Page Tables.
//!
//! Apple GPUs (M1..M5 Max) use a 40-bit GPU virtual address space with a 16 KiB base granule
//! (ARMv8.2-A stage-1 format):
//!   - Level 0: bits [39:36] (16 entries covering 64 GiB each = 1 TiB)
//!   - Level 1: bits [35:25] (2048 entries covering 32 MiB each — table OR 32 MiB block)
//!   - Level 2: bits [24:14] (2048 entries covering 16 KiB leaf pages each)
//!   - Offset : bits [13:0]  (16 KiB page offset)
//!
//! `TTB0` holds per-process user GPUVM mappings; `TTB1` holds shared ASC firmware / kernel GPUVM.
//!
//! Supports real physical DMA RAM page-table allocation via `FrameAllocator` + `hhdm_offset`
//! (`bind_physical_tables`, `write_pte_into_table`, `write_l1_block_pte`, `map_range_phys`,
//! `walk_physical`) as well as compact offline tracking when no allocator is bound yet.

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
    hhdm_offset: u64,
    phys_backed: bool,
    allocated_tables: usize,
    mappings: [Option<UatMapping>; 64],
    count: usize,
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
    fn alloc_16k_table<FA: FrameAllocator>(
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
    fn read_entry(&self, table_phys: u64, index: usize) -> u64 {
        let ptr = self.hhdm_offset.wrapping_add(table_phys) as *const u64;
        unsafe { core::ptr::read_volatile(ptr.add(index)) }
    }

    #[inline]
    fn write_entry(&self, table_phys: u64, index: usize, val: u64) {
        let ptr = self.hhdm_offset.wrapping_add(table_phys) as *mut u64;
        unsafe { core::ptr::write_volatile(ptr.add(index), val) };
    }

    /// Walks/allocates 3-level 16 KiB ARMv8.2-A UAT tables (`L0 -> L1 -> L2`) in physical DMA RAM
    /// and writes `leaf_pte` into `L2[l2]`.
    pub fn write_pte_into_table<FA: FrameAllocator>(
        &mut self,
        gpuva: u64,
        leaf_pte: u64,
        use_ttb1: bool,
        alloc: &mut FA,
    ) -> Result<(), HalError> {
        if !self.phys_backed {
            return Err(HalError::NotMapped);
        }
        if (gpuva & ((UAT_PAGE_SIZE as u64) - 1)) != 0 || (gpuva >> 40) != 0 {
            return Err(HalError::InvalidAlignment);
        }

        let (i0, i1, i2) = Self::indices(gpuva);
        let root_phys = if use_ttb1 {
            self.ttbat_entry.ttb1 & UAT_ADDR_MASK
        } else {
            self.ttbat_entry.ttb0 & UAT_ADDR_MASK
        };

        // L0 -> L1
        let mut l0_desc = self.read_entry(root_phys, i0);
        if (l0_desc & UAT_PTE_VALID) == 0 {
            let l1_phys = Self::alloc_16k_table(alloc, self.hhdm_offset)?;
            l0_desc = Self::encode_table_pte(l1_phys);
            self.write_entry(root_phys, i0, l0_desc);
            self.allocated_tables += 1;
        }
        let l1_phys = l0_desc & UAT_ADDR_MASK;

        // L1 -> L2
        let mut l1_desc = self.read_entry(l1_phys, i1);
        if (l1_desc & UAT_PTE_VALID) == 0 {
            let l2_phys = Self::alloc_16k_table(alloc, self.hhdm_offset)?;
            l1_desc = Self::encode_table_pte(l2_phys);
            self.write_entry(l1_phys, i1, l1_desc);
            self.allocated_tables += 1;
        } else if (l1_desc & UAT_PTE_TABLE_OR_PAGE) == 0 {
            // Slot is already an L1 32 MiB block mapping.
            return Err(HalError::AlreadyMapped);
        }
        let l2_phys = l1_desc & UAT_ADDR_MASK;

        // Write 16 KiB leaf descriptor into L2[i2]
        self.write_entry(l2_phys, i2, leaf_pte);
        fence(Ordering::Release);
        Ok(())
    }

    /// Writes a 2-level 32 MiB ARMv8.2-A block mapping directly into `L1[l1]` in physical DMA RAM.
    pub fn write_l1_block_pte<FA: FrameAllocator>(
        &mut self,
        gpuva: u64,
        block_pte: u64,
        use_ttb1: bool,
        alloc: &mut FA,
    ) -> Result<(), HalError> {
        if !self.phys_backed {
            return Err(HalError::NotMapped);
        }
        if (gpuva & ((UAT_BLOCK_L1_SIZE as u64) - 1)) != 0 || (gpuva >> 40) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let (i0, i1, _) = Self::indices(gpuva);
        let root_phys = if use_ttb1 {
            self.ttbat_entry.ttb1 & UAT_ADDR_MASK
        } else {
            self.ttbat_entry.ttb0 & UAT_ADDR_MASK
        };

        let mut l0_desc = self.read_entry(root_phys, i0);
        if (l0_desc & UAT_PTE_VALID) == 0 {
            let l1_phys = Self::alloc_16k_table(alloc, self.hhdm_offset)?;
            l0_desc = Self::encode_table_pte(l1_phys);
            self.write_entry(root_phys, i0, l0_desc);
            self.allocated_tables += 1;
        }
        let l1_phys = l0_desc & UAT_ADDR_MASK;

        self.write_entry(l1_phys, i1, block_pte);
        fence(Ordering::Release);
        Ok(())
    }

    /// Maps a contiguous 16 KiB-aligned range directly into physical UAT page tables in DMA RAM.
    #[allow(clippy::too_many_arguments)]
    pub fn map_range_phys<FA: FrameAllocator>(
        &mut self,
        gpuva: u64,
        pa: PhysAddr,
        len_bytes: usize,
        writable: bool,
        executable: bool,
        use_ttb1: bool,
        alloc: &mut FA,
    ) -> Result<u64, HalError> {
        if (gpuva & ((UAT_PAGE_SIZE as u64) - 1)) != 0
            || (pa.as_u64() & ((UAT_PAGE_SIZE as u64) - 1)) != 0
            || len_bytes == 0
        {
            return Err(HalError::InvalidAlignment);
        }
        let pages = len_bytes.div_ceil(UAT_PAGE_SIZE);
        let mut first_pte = 0u64;
        for p in 0..pages {
            let off = (p as u64) * (UAT_PAGE_SIZE as u64);
            let pte = Self::encode_leaf_pte(
                PhysAddr::new(pa.as_u64() + off),
                writable,
                executable,
                false,
            );
            self.write_pte_into_table(gpuva + off, pte, use_ttb1, alloc)?;
            if p == 0 {
                first_pte = pte;
            }
        }
        // Record range in software tracking table if space available
        let aligned_len = pages * UAT_PAGE_SIZE;
        for slot in self.mappings.iter_mut() {
            if slot.is_none() {
                *slot = Some(UatMapping {
                    gpuva,
                    phys: pa,
                    len: aligned_len,
                    pte_flags: first_pte,
                });
                self.count += 1;
                break;
            }
        }
        Ok(first_pte)
    }

    /// Performs a hardware-exact 2-level / 3-level walk of physical UAT tables in DMA RAM,
    /// returning `(leaf_or_block_pte, translated_phys_addr)`.
    pub fn walk_physical(&self, gpuva: u64, use_ttb1: bool) -> Option<(u64, PhysAddr)> {
        if !self.phys_backed || (gpuva >> 40) != 0 {
            return None;
        }
        fence(Ordering::Acquire);
        let (i0, i1, i2) = Self::indices(gpuva);
        let root_phys = if use_ttb1 {
            self.ttbat_entry.ttb1 & UAT_ADDR_MASK
        } else {
            self.ttbat_entry.ttb0 & UAT_ADDR_MASK
        };

        let l0_desc = self.read_entry(root_phys, i0);
        if (l0_desc & UAT_PTE_VALID) == 0 || (l0_desc & UAT_PTE_TABLE_OR_PAGE) == 0 {
            return None;
        }
        let l1_desc = self.read_entry(l0_desc & UAT_ADDR_MASK, i1);
        if (l1_desc & UAT_PTE_VALID) == 0 {
            return None;
        }
        // 2-level 32 MiB L1 block descriptor (bit 1 == 0)
        if (l1_desc & UAT_PTE_TABLE_OR_PAGE) == 0 {
            let block_base = l1_desc & UAT_L1_BLOCK_ADDR_MASK;
            let block_off = gpuva & ((UAT_BLOCK_L1_SIZE as u64) - 1);
            return Some((l1_desc, PhysAddr::new(block_base | block_off)));
        }

        // 3-level 16 KiB L2 leaf page descriptor
        let l2_desc = self.read_entry(l1_desc & UAT_ADDR_MASK, i2);
        if (l2_desc & UAT_PTE_VALID) == 0 || (l2_desc & UAT_PTE_TABLE_OR_PAGE) == 0 {
            return None;
        }
        let page_base = l2_desc & UAT_ADDR_MASK;
        let page_off = gpuva & ((UAT_PAGE_SIZE as u64) - 1);
        Some((l2_desc, PhysAddr::new(page_base | page_off)))
    }

    /// Maps a contiguous physical VMO into 16 KiB-aligned GPUVM space (software tracking mode).
    pub fn map_range(
        &mut self,
        gpuva: u64,
        pa: PhysAddr,
        len_bytes: usize,
        writable: bool,
        executable: bool,
    ) -> Result<u64, HalError> {
        if (gpuva & ((UAT_PAGE_SIZE as u64) - 1)) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let aligned_len = len_bytes.div_ceil(UAT_PAGE_SIZE).max(1) * UAT_PAGE_SIZE;
        let pte = Self::encode_leaf_pte(pa, writable, executable, false);
        for slot in self.mappings.iter_mut() {
            if slot.is_none() {
                *slot = Some(UatMapping {
                    gpuva,
                    phys: pa,
                    len: aligned_len,
                    pte_flags: pte,
                });
                self.count += 1;
                return Ok(pte);
            }
        }
        Err(HalError::Exhausted)
    }

    pub fn translate(&self, gpuva: u64) -> Option<PhysAddr> {
        if self.phys_backed {
            if let Some((_, pa)) = self.walk_physical(gpuva, false) {
                return Some(pa);
            }
            if let Some((_, pa)) = self.walk_physical(gpuva, true) {
                return Some(pa);
            }
        }
        for m in self.mappings.iter().flatten() {
            if gpuva >= m.gpuva && gpuva < m.gpuva + (m.len as u64) {
                return Some(PhysAddr::new(m.phys.as_u64() + (gpuva - m.gpuva)));
            }
        }
        None
    }

    pub const fn mapping_count(&self) -> usize {
        self.count
    }
}
