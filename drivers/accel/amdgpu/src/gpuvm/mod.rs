//! AMD GMC v11/v12 (GFX11.5 Strix Halo & GFX12 RDNA 4) 4-level GPUVM Page-Table Manager.
//!
//! Implements the hardware 48-bit 4-level radix page table (`PDB2 -> PDB1 -> PDB0 -> PTB`)
//! with 4 KiB leaf granularity:
//!   - PDB2 (Level 0, root): GPUVA bits `[47:39]` (512 entries, 512 GiB / entry)
//!   - PDB1 (Level 1):       GPUVA bits `[38:30]` (512 entries,   1 GiB / entry)
//!   - PDB0 (Level 2):       GPUVA bits `[29:21]` (512 entries,   2 MiB / entry)
//!   - PTB  (Level 3, leaf): GPUVA bits `[20:12]` (512 entries,   4 KiB / entry)
//!   - Offset:               GPUVA bits `[11:0]`
//!
//! Supports BOTH:
//! 1. **Real Physical DMA RAM Mode** (`bind_physical_tables` + `map_4k_range_phys`):
//!    Allocates real 4 KiB hardware page-table frames via `FrameAllocator`, writes 64-bit
//!    GMC v11/v12 PDEs/PTEs directly into physical DMA RAM via `hhdm_offset`, supports
//!    arbitrary >1 MiB multi-page mappings, exports real root `PDB2` physical address to
//!    `MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32/HI32`, and polls `VM_INVALIDATE_ENG17_ACK`.
//! 2. **Compact Zero-Alloc Offline Pool Mode** (`GpuVmSpace::new` without binding RAM):
//!    Stack-friendly `#![no_std]` bring-up and unit-test mode with bit-exact descriptors.


mod mmio;
mod pte;
pub use pte::*;

use core::sync::atomic::{Ordering, fence};
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

impl GpuVmSpace {
    /// Maps an arbitrary 4 KiB-aligned range (including >1 MiB / multi-2 MiB ranges) directly
    /// into real 4-level physical DMA RAM page tables (`PDB2 -> PDB1 -> PDB0 -> PTB`) using `alloc`.
    pub fn map_4k_range_phys<FA: FrameAllocator>(
        &mut self,
        gpu_va: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        writable: bool,
        executable: bool,
        alloc: &mut FA,
    ) -> Result<u64, HalError> {
        if !self.phys_backed {
            return Err(HalError::NotMapped);
        }
        if len_bytes == 0
            || (gpu_va & GPUVM_PAGE_MASK) != 0
            || (phys_base.as_u64() & GPUVM_PAGE_MASK) != 0
            || (gpu_va >> 48) != 0
        {
            return Err(HalError::InvalidAlignment);
        }

        let num_pages = len_bytes.div_ceil(GPUVM_PAGE_SIZE);
        let mut first_pte = 0u64;

        for page in 0..num_pages {
            let offset = (page as u64)
                .checked_mul(GPUVM_PAGE_SIZE as u64)
                .ok_or(HalError::InvalidAlignment)?;
            let va = gpu_va.checked_add(offset).ok_or(HalError::InvalidAlignment)?;
            let pa = PhysAddr::new(
                phys_base
                    .as_u64()
                    .checked_add(offset)
                    .ok_or(HalError::InvalidAlignment)?,
            );
            if (va >> 48) != 0 {
                return Err(HalError::InvalidAlignment);
            }

            let (i_pdb2, i_pdb1, i_pdb0, i_ptb) = Self::split_indices(va);
            let pdb1_phys = self.ensure_phys_child(self.root_phys, i_pdb2, 1, alloc)?;
            let pdb0_phys = self.ensure_phys_child(pdb1_phys, i_pdb1, 2, alloc)?;
            let ptb_phys = self.ensure_phys_child(pdb0_phys, i_pdb0, 3, alloc)?;

            let prev = self.read_phys_slot(ptb_phys, i_ptb);
            let pte = Self::encode_leaf_pte(pa, writable, executable, self.coherent_default);
            self.write_phys_slot(ptb_phys, i_ptb, pte);
            if (prev & PTE_VALID) == 0 {
                self.mapped_pages += 1;
            }
            if page == 0 {
                first_pte = pte;
            }
        }

        fence(Ordering::Release);
        Ok(first_pte)
    }

    fn lookup_entry(&self, node_idx: u16, slot_idx: u16) -> Option<u64> {
        for i in 0..self.entry_count {
            if self.entry_node[i] == node_idx && self.entry_slot[i] == slot_idx {
                return Some(self.entry_val[i]);
            }
        }
        None
    }

    fn write_entry(&mut self, node_idx: u16, slot_idx: u16, val: u64) -> Result<bool, HalError> {
        for i in 0..self.entry_count {
            if self.entry_node[i] == node_idx && self.entry_slot[i] == slot_idx {
                let was_valid = (self.entry_val[i] & PTE_VALID) != 0;
                self.entry_val[i] = val;
                return Ok(was_valid);
            }
        }
        if self.entry_count >= MAX_PT_ENTRIES {
            return Err(HalError::OutOfMemory);
        }
        let idx = self.entry_count;
        self.entry_node[idx] = node_idx;
        self.entry_slot[idx] = slot_idx;
        self.entry_val[idx] = val;
        self.entry_count += 1;
        Ok(false)
    }

    fn find_node_by_phys(&self, phys: u64) -> Option<u16> {
        let target = phys & PTE_ADDR_MASK;
        let lim = self.node_count.min(MAX_PT_NODES);
        for i in 0..lim {
            if self.nodes[i].in_use && self.nodes[i].phys_addr == target {
                return Some(i as u16);
            }
        }
        None
    }

    fn alloc_node(&mut self, level: u8) -> Result<(u16, u64), HalError> {
        if self.node_count >= MAX_PT_NODES {
            return Err(HalError::OutOfMemory);
        }
        let idx = self.node_count;
        let phys = self.root_phys + (idx as u64) * (GPUVM_PAGE_SIZE as u64);
        self.nodes[idx] = PtNodeMeta {
            phys_addr: phys,
            level,
            in_use: true,
        };
        self.node_count += 1;
        Ok((idx as u16, phys))
    }

    fn ensure_child_table(
        &mut self,
        parent_node: u16,
        slot_idx: u16,
        child_level: u8,
    ) -> Result<u16, HalError> {
        if let Some(pde) = self.lookup_entry(parent_node, slot_idx)
            && (pde & PTE_VALID) != 0
        {
            return self
                .find_node_by_phys(pde & PTE_ADDR_MASK)
                .ok_or(HalError::NotMapped);
        }
        let (child_idx, child_phys) = self.alloc_node(child_level)?;
        let pde = Self::encode_pde(child_phys);
        self.write_entry(parent_node, slot_idx, pde)?;
        Ok(child_idx)
    }

    /// Maps a contiguous 4 KiB-aligned physical range into 4-level GPUVM space.
    ///
    /// When physical DMA page tables are bound (`bind_physical_tables`), writes PDEs/PTEs
    /// directly into physical DMA RAM using pre-seeded PT frames; otherwise populates the
    /// offline zero-alloc table pool.
    pub fn map_4k_range(
        &mut self,
        gpu_va: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        writable: bool,
        executable: bool,
    ) -> Result<u64, HalError> {
        if len_bytes == 0
            || (gpu_va & GPUVM_PAGE_MASK) != 0
            || (phys_base.as_u64() & GPUVM_PAGE_MASK) != 0
        {
            return Err(HalError::InvalidAlignment);
        }
        if (gpu_va >> 48) != 0 {
            return Err(HalError::InvalidAlignment);
        }

        let num_pages = len_bytes.div_ceil(GPUVM_PAGE_SIZE);
        let mut first_pte = 0u64;

        if self.phys_backed {
            for page in 0..num_pages {
                let offset = (page as u64)
                    .checked_mul(GPUVM_PAGE_SIZE as u64)
                    .ok_or(HalError::InvalidAlignment)?;
                let va = gpu_va.checked_add(offset).ok_or(HalError::InvalidAlignment)?;
                let pa = PhysAddr::new(
                    phys_base
                        .as_u64()
                        .checked_add(offset)
                        .ok_or(HalError::InvalidAlignment)?,
                );
                if (va >> 48) != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                let (i_pdb2, i_pdb1, i_pdb0, i_ptb) = Self::split_indices(va);
                let pdb1_phys = self.ensure_phys_child_from_reserve(self.root_phys, i_pdb2, 1)?;
                let pdb0_phys = self.ensure_phys_child_from_reserve(pdb1_phys, i_pdb1, 2)?;
                let ptb_phys = self.ensure_phys_child_from_reserve(pdb0_phys, i_pdb0, 3)?;

                let prev = self.read_phys_slot(ptb_phys, i_ptb);
                let pte = Self::encode_leaf_pte(pa, writable, executable, self.coherent_default);
                self.write_phys_slot(ptb_phys, i_ptb, pte);
                if (prev & PTE_VALID) == 0 {
                    self.mapped_pages += 1;
                }
                if page == 0 {
                    first_pte = pte;
                }
            }
            fence(Ordering::Release);
            return Ok(first_pte);
        }

        for page in 0..num_pages {
            let offset = (page as u64)
                .checked_mul(GPUVM_PAGE_SIZE as u64)
                .ok_or(HalError::InvalidAlignment)?;
            let va = gpu_va.checked_add(offset).ok_or(HalError::InvalidAlignment)?;
            let pa = PhysAddr::new(
                phys_base
                    .as_u64()
                    .checked_add(offset)
                    .ok_or(HalError::InvalidAlignment)?,
            );
            if (va >> 48) != 0 {
                return Err(HalError::InvalidAlignment);
            }

            let (i_pdb2, i_pdb1, i_pdb0, i_ptb) = Self::split_indices(va);
            let pdb1_node = self.ensure_child_table(0, i_pdb2, 1)?;
            let pdb0_node = self.ensure_child_table(pdb1_node, i_pdb1, 2)?;
            let ptb_node = self.ensure_child_table(pdb0_node, i_pdb0, 3)?;

            let pte = Self::encode_leaf_pte(pa, writable, executable, self.coherent_default);
            let was_valid = self.write_entry(ptb_node, i_ptb, pte)?;
            if !was_valid {
                self.mapped_pages += 1;
            }
            if page == 0 {
                first_pte = pte;
            }
        }

        Ok(first_pte)
    }

    /// Performs a full 4-level page-table walk (`PDB2 -> PDB1 -> PDB0 -> PTB`) for `gpu_va`.
    ///
    /// When `bind_physical_tables` is active, walks the real hardware page tables in DMA RAM!
    pub fn translate_pte(&self, gpu_va: u64) -> Option<u64> {
        if (gpu_va >> 48) != 0 {
            return None;
        }
        let (i_pdb2, i_pdb1, i_pdb0, i_ptb) = Self::split_indices(gpu_va);

        if self.phys_backed {
            fence(Ordering::Acquire);
            let pde2 = self.read_phys_slot(self.root_phys, i_pdb2);
            if (pde2 & PTE_VALID) == 0 {
                return None;
            }
            let pde1 = self.read_phys_slot(pde2 & PTE_ADDR_MASK, i_pdb1);
            if (pde1 & PTE_VALID) == 0 {
                return None;
            }
            let pde0 = self.read_phys_slot(pde1 & PTE_ADDR_MASK, i_pdb0);
            if (pde0 & PTE_VALID) == 0 {
                return None;
            }
            let pte = self.read_phys_slot(pde0 & PTE_ADDR_MASK, i_ptb);
            if (pte & PTE_VALID) == 0 {
                return None;
            }
            return Some(pte);
        }

        let pde2 = self.lookup_entry(0, i_pdb2)?;
        if (pde2 & PTE_VALID) == 0 {
            return None;
        }
        let pdb1_node = self.find_node_by_phys(pde2 & PTE_ADDR_MASK)?;

        let pde1 = self.lookup_entry(pdb1_node, i_pdb1)?;
        if (pde1 & PTE_VALID) == 0 {
            return None;
        }
        let pdb0_node = self.find_node_by_phys(pde1 & PTE_ADDR_MASK)?;

        let pde0 = self.lookup_entry(pdb0_node, i_pdb0)?;
        if (pde0 & PTE_VALID) == 0 {
            return None;
        }
        let ptb_node = self.find_node_by_phys(pde0 & PTE_ADDR_MASK)?;

        let pte = self.lookup_entry(ptb_node, i_ptb)?;
        if (pte & PTE_VALID) == 0 {
            return None;
        }
        Some(pte)
    }

    /// Translates `gpu_va` through all 4 page-table levels into a physical address.
    pub fn translate(&self, gpu_va: u64) -> Option<PhysAddr> {
        let pte = self.translate_pte(gpu_va)?;
        let phys_page = pte & PTE_ADDR_MASK;
        Some(PhysAddr::new(phys_page | (gpu_va & GPUVM_PAGE_MASK)))
    }

}
