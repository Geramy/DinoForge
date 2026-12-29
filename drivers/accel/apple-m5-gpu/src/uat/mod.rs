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


mod pte;
pub use pte::*;

use core::sync::atomic::{Ordering, fence};
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

impl AgxUatContext {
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
