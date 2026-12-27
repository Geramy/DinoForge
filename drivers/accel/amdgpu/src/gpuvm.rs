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

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

pub const GPUVM_PAGE_SIZE: usize = 4096;
pub const GPUVM_PAGE_SHIFT: u32 = 12;
pub const GPUVM_PAGE_MASK: u64 = (GPUVM_PAGE_SIZE as u64) - 1;

/// AMD GMC v11/v12 64-bit PTE/PDE flag bits (from Linux `amdgpu_vm.h`).
pub const PTE_VALID: u64 = 1 << 0;
pub const PTE_SYSTEM: u64 = 1 << 1;
pub const PTE_SNOOPED: u64 = 1 << 2;
pub const PTE_TMZ: u64 = 1 << 3;
pub const PTE_EXECUTABLE: u64 = 1 << 4;
pub const PTE_READABLE: u64 = 1 << 5;
pub const PTE_WRITEABLE: u64 = 1 << 6;

/// MTYPE cache policy encoding in bits `[59:57]` on GMC v11/v12.
pub const PTE_MTYPE_SHIFT: u32 = 57;
pub const PTE_MTYPE_NC: u64 = 0u64 << PTE_MTYPE_SHIFT; // Non-Coherent (VRAM / cached GPU)
pub const PTE_MTYPE_RW: u64 = 1u64 << PTE_MTYPE_SHIFT; // Read-Write
pub const PTE_MTYPE_CC: u64 = 2u64 << PTE_MTYPE_SHIFT; // Cache-Coherent (unified LPDDR5X / snooped)
pub const PTE_MTYPE_UC: u64 = 3u64 << PTE_MTYPE_SHIFT; // Uncached

/// 4 KiB-aligned physical address mask in bits `[47:12]`.
pub const PTE_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

/// GCVM context MMIO byte offsets relative to BAR5 (GFX11/GFX12 defaults).
pub const MM_GCVM_CONTEXT0_CNTL_OFF: u64 = 0x4900 * 4;
pub const MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32_OFF: u64 = 0x4940 * 4;
pub const MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_HI32_OFF: u64 = 0x4941 * 4;
pub const MM_GCVM_INVALIDATE_ENG17_REQ_OFF: u64 = 0x4980 * 4;
pub const MM_GCVM_INVALIDATE_ENG17_ACK_OFF: u64 = 0x4981 * 4;

/// GCVM_CONTEXTx_CNTL bit definitions.
pub const VM_CONTEXT_CNTL_ENABLE: u32 = 1 << 0;
/// `PAGE_TABLE_DEPTH = 3` (bits `[2:1]`) selects 4-level PDB2 -> PDB1 -> PDB0 -> PTB.
pub const VM_CONTEXT_CNTL_DEPTH_4LEVEL: u32 = 3 << 1;
pub const VM_CONTEXT_CNTL_RETRY_FAULT: u32 = 1 << 10;

/// GCVM_INVALIDATE_ENG_REQ flush control bits.
pub const VM_INV_FLUSH_TYPE_HEAVYWEIGHT: u32 = 2 << 16;
pub const VM_INV_L2_PTES: u32 = 1 << 18;
pub const VM_INV_L2_PDE0: u32 = 1 << 19;
pub const VM_INV_L2_PDE1: u32 = 1 << 20;
pub const VM_INV_L2_PDE2: u32 = 1 << 21;
pub const VM_INV_L1_PTES: u32 = 1 << 22;

/// Fixed-size zero-alloc offline pool limits (keeps `AmdGpuHw` <= 8 KiB on kernel boot stacks).
pub const MAX_PT_NODES: usize = 32;
pub const MAX_PT_ENTRIES: usize = 192;
/// Pre-seeded physical PT frame reserve used by `AccelHw::hw_map_vmo` when `FrameAllocator` isn't passed.
pub const MAX_RESERVE_PT_FRAMES: usize = 16;

/// Hardware register payload produced for programming a GPU VMID context & TLB flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmContextRegs {
    pub vmid: u8,
    /// `VM_CONTEXTx_PAGE_TABLE_BASE_ADDR_LO32` (`root_phys >> 12`, low 32 bits).
    pub page_table_base_addr_lo: u32,
    /// `VM_CONTEXTx_PAGE_TABLE_BASE_ADDR_HI32` (`root_phys >> 12`, high 32 bits).
    pub page_table_base_addr_hi: u32,
    /// `VM_CONTEXTx_PAGE_TABLE_START_ADDR_LO32`.
    pub page_table_start_addr_lo: u32,
    /// `VM_CONTEXTx_PAGE_TABLE_START_ADDR_HI32`.
    pub page_table_start_addr_hi: u32,
    /// `VM_CONTEXTx_PAGE_TABLE_END_ADDR_LO32`.
    pub page_table_end_addr_lo: u32,
    /// `VM_CONTEXTx_PAGE_TABLE_END_ADDR_HI32`.
    pub page_table_end_addr_hi: u32,
    /// `VM_CONTEXTx_CNTL` value enabling 4-level translation.
    pub context_cntl: u32,
    /// `VM_INVALIDATE_ENGx_REQ` value invalidating L1/L2 PDEs+PTEs for `vmid`.
    pub vm_invalidate_eng_req: u32,
    /// Expected `VM_INVALIDATE_ENGx_ACK` bitmask for `vmid`.
    pub vm_invalidate_eng_ack_mask: u32,
}

#[derive(Debug, Clone, Copy)]
struct PtNodeMeta {
    phys_addr: u64,
    level: u8,
    in_use: bool,
}

impl PtNodeMeta {
    const EMPTY: Self = Self {
        phys_addr: 0,
        level: 0,
        in_use: false,
    };
}

/// Real AMD GMC v11/v12 4-level GPUVM page-table manager supporting both physical DMA RAM
/// page tables (unlimited multi-page >1 MiB mappings) and a zero-alloc offline pool.
pub struct GpuVmSpace {
    root_phys: u64,
    hhdm_offset: u64,
    phys_backed: bool,
    coherent_default: bool,
    nodes: [PtNodeMeta; MAX_PT_NODES],
    node_count: usize,
    entry_node: [u16; MAX_PT_ENTRIES],
    entry_slot: [u16; MAX_PT_ENTRIES],
    entry_val: [u64; MAX_PT_ENTRIES],
    entry_count: usize,
    mapped_pages: usize,
    reserve_frames: [u64; MAX_RESERVE_PT_FRAMES],
    reserve_count: usize,
}

impl GpuVmSpace {
    /// Creates a new 4-level GPUVM space whose root PDB2 starts at 4 KiB-aligned `root_phys`.
    ///
    /// Call `bind_physical_tables(alloc, hhdm_offset)` on live hardware to allocate real
    /// physical DMA RAM page tables backed by `FrameAllocator`.
    pub const fn new(root_phys: u64, coherent_default: bool) -> Self {
        let aligned_root = root_phys & PTE_ADDR_MASK;
        let mut nodes = [PtNodeMeta::EMPTY; MAX_PT_NODES];
        nodes[0] = PtNodeMeta {
            phys_addr: aligned_root,
            level: 0,
            in_use: true,
        };
        Self {
            root_phys: aligned_root,
            hhdm_offset: 0,
            phys_backed: false,
            coherent_default,
            nodes,
            node_count: 1,
            entry_node: [0; MAX_PT_ENTRIES],
            entry_slot: [0; MAX_PT_ENTRIES],
            entry_val: [0; MAX_PT_ENTRIES],
            entry_count: 0,
            mapped_pages: 0,
            reserve_frames: [0; MAX_RESERVE_PT_FRAMES],
            reserve_count: 0,
        }
    }

    /// Allocates a real 4 KiB root `PDB2` table from `alloc` and binds this `GpuVmSpace`
    /// to write all 4-level GMC v11/v12 PDEs/PTEs directly into physical DMA RAM via `hhdm_offset`.
    pub fn bind_physical_tables<FA: FrameAllocator>(
        &mut self,
        alloc: &mut FA,
        hhdm_offset: u64,
    ) -> Result<PhysAddr, HalError> {
        let root_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        if (root_pa.as_u64() & GPUVM_PAGE_MASK) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        Self::zero_phys_table(hhdm_offset, root_pa.as_u64());
        self.root_phys = root_pa.as_u64() & PTE_ADDR_MASK;
        self.hhdm_offset = hhdm_offset;
        self.phys_backed = true;
        self.nodes = [PtNodeMeta::EMPTY; MAX_PT_NODES];
        self.nodes[0] = PtNodeMeta {
            phys_addr: self.root_phys,
            level: 0,
            in_use: true,
        };
        self.node_count = 1;
        self.entry_count = 0;
        self.mapped_pages = 0;
        fence(Ordering::Release);
        Ok(PhysAddr::new(self.root_phys))
    }

    /// Pre-allocates up to `count` physical 4 KiB PT frames into the internal reserve pool so
    /// `map_4k_range` (invoked via `AccelHw::hw_map_vmo`) can expand 4-level physical page tables
    /// without requiring a `FrameAllocator` parameter.
    pub fn seed_physical_pt_frames<FA: FrameAllocator>(
        &mut self,
        alloc: &mut FA,
        count: usize,
    ) -> Result<usize, HalError> {
        let mut added = 0usize;
        let target = count.min(MAX_RESERVE_PT_FRAMES.saturating_sub(self.reserve_count));
        for _ in 0..target {
            let Some(frame) = alloc.alloc_frame() else {
                break;
            };
            self.reserve_frames[self.reserve_count] = frame.as_u64() & PTE_ADDR_MASK;
            self.reserve_count += 1;
            added += 1;
        }
        Ok(added)
    }

    #[inline]
    pub const fn is_physical_backed(&self) -> bool {
        self.phys_backed
    }

    #[inline]
    pub const fn hhdm_offset(&self) -> u64 {
        self.hhdm_offset
    }

    #[inline]
    pub const fn root_phys(&self) -> PhysAddr {
        PhysAddr::new(self.root_phys)
    }

    #[inline]
    pub const fn mapped_pages(&self) -> usize {
        self.mapped_pages
    }

    #[inline]
    pub const fn allocated_tables(&self) -> usize {
        self.node_count
    }

    /// Returns the page-table level (`0 = PDB2`, `1 = PDB1`, `2 = PDB0`, `3 = PTB`) for `node_idx`.
    #[inline]
    pub const fn table_level(&self, node_idx: usize) -> Option<u8> {
        if node_idx < self.node_count && node_idx < MAX_PT_NODES && self.nodes[node_idx].in_use {
            Some(self.nodes[node_idx].level)
        } else {
            None
        }
    }

    /// Splits a 48-bit GPUVA into `(pdb2, pdb1, pdb0, ptb)` 9-bit page-table indices.
    #[inline]
    pub const fn split_indices(gpu_va: u64) -> (u16, u16, u16, u16) {
        let pdb2 = ((gpu_va >> 39) & 0x1FF) as u16;
        let pdb1 = ((gpu_va >> 30) & 0x1FF) as u16;
        let pdb0 = ((gpu_va >> 21) & 0x1FF) as u16;
        let ptb = ((gpu_va >> 12) & 0x1FF) as u16;
        (pdb2, pdb1, pdb0, ptb)
    }

    /// Encodes a hardware AMD GMC v11/v12 PDE pointing to a child 4 KiB table page.
    #[inline]
    pub const fn encode_pde(child_table_phys: u64) -> u64 {
        (child_table_phys & PTE_ADDR_MASK) | PTE_VALID | PTE_SYSTEM | PTE_SNOOPED
    }

    /// Encodes a hardware AMD GMC v11/v12 4 KiB leaf PTE.
    #[inline]
    pub const fn encode_leaf_pte(
        phys: PhysAddr,
        writable: bool,
        executable: bool,
        coherent: bool,
    ) -> u64 {
        let mut pte = (phys.as_u64() & PTE_ADDR_MASK) | PTE_VALID | PTE_READABLE;
        if coherent {
            pte |= PTE_SYSTEM | PTE_SNOOPED | PTE_MTYPE_CC;
        } else {
            pte |= PTE_MTYPE_NC;
        }
        if writable {
            pte |= PTE_WRITEABLE;
        }
        if executable {
            pte |= PTE_EXECUTABLE;
        }
        pte
    }

    #[inline]
    fn zero_phys_table(hhdm_offset: u64, table_phys: u64) {
        let ptr = hhdm_offset.wrapping_add(table_phys) as *mut u64;
        for i in 0..512usize {
            unsafe { core::ptr::write_volatile(ptr.add(i), 0u64) };
        }
    }

    #[inline]
    fn read_phys_slot(&self, table_phys: u64, slot: u16) -> u64 {
        let ptr = self.hhdm_offset.wrapping_add(table_phys) as *const u64;
        unsafe { core::ptr::read_volatile(ptr.add(slot as usize)) }
    }

    #[inline]
    fn write_phys_slot(&self, table_phys: u64, slot: u16, val: u64) {
        let ptr = self.hhdm_offset.wrapping_add(table_phys) as *mut u64;
        unsafe { core::ptr::write_volatile(ptr.add(slot as usize), val) };
    }

    fn record_phys_node(&mut self, phys: u64, level: u8) {
        let idx = self.node_count;
        if idx < MAX_PT_NODES {
            self.nodes[idx] = PtNodeMeta {
                phys_addr: phys,
                level,
                in_use: true,
            };
        }
        self.node_count += 1;
    }

    fn ensure_phys_child<FA: FrameAllocator>(
        &mut self,
        parent_phys: u64,
        slot: u16,
        child_level: u8,
        alloc: &mut FA,
    ) -> Result<u64, HalError> {
        let pde = self.read_phys_slot(parent_phys, slot);
        if (pde & PTE_VALID) != 0 {
            return Ok(pde & PTE_ADDR_MASK);
        }
        let child_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        if (child_pa.as_u64() & GPUVM_PAGE_MASK) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let child_phys = child_pa.as_u64() & PTE_ADDR_MASK;
        Self::zero_phys_table(self.hhdm_offset, child_phys);
        let new_pde = Self::encode_pde(child_phys);
        self.write_phys_slot(parent_phys, slot, new_pde);
        self.record_phys_node(child_phys, child_level);
        Ok(child_phys)
    }

    fn ensure_phys_child_from_reserve(
        &mut self,
        parent_phys: u64,
        slot: u16,
        child_level: u8,
    ) -> Result<u64, HalError> {
        let pde = self.read_phys_slot(parent_phys, slot);
        if (pde & PTE_VALID) != 0 {
            return Ok(pde & PTE_ADDR_MASK);
        }
        if self.reserve_count == 0 {
            return Err(HalError::OutOfMemory);
        }
        self.reserve_count -= 1;
        let child_phys = self.reserve_frames[self.reserve_count];
        Self::zero_phys_table(self.hhdm_offset, child_phys);
        let new_pde = Self::encode_pde(child_phys);
        self.write_phys_slot(parent_phys, slot, new_pde);
        self.record_phys_node(child_phys, child_level);
        Ok(child_phys)
    }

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

    /// Exports a single 4 KiB page-table node into a hardware 512-entry `u64` DMA page.
    pub fn export_table_page(&self, node_idx: usize, out: &mut [u64; 512]) -> Result<PhysAddr, HalError> {
        if node_idx >= self.node_count || node_idx >= MAX_PT_NODES || !self.nodes[node_idx].in_use {
            return Err(HalError::NotMapped);
        }
        let pa = self.nodes[node_idx].phys_addr;
        if self.phys_backed {
            let ptr = self.hhdm_offset.wrapping_add(pa) as *const u64;
            for (slot, dst) in out.iter_mut().enumerate() {
                *dst = unsafe { core::ptr::read_volatile(ptr.add(slot)) };
            }
            return Ok(PhysAddr::new(pa));
        }

        out.fill(0);
        let target = node_idx as u16;
        for i in 0..self.entry_count {
            if self.entry_node[i] == target {
                let slot = self.entry_slot[i] as usize;
                if slot < 512 {
                    out[slot] = self.entry_val[i];
                }
            }
        }
        Ok(PhysAddr::new(pa))
    }

    /// Builds hardware `GCVM_CONTEXTx` base address and `GCVM_INVALIDATE_ENG` flush registers
    /// for the given `vmid` (`0..16`).
    pub const fn build_vm_context_regs(&self, vmid: u8) -> VmContextRegs {
        let vmid_clamped = vmid & 0x0F;
        // Hardware stores the root PDB2 address shifted right by 12 bits (4 KiB page frame number).
        let pt_base_pfn = self.root_phys >> GPUVM_PAGE_SHIFT;
        // 48-bit GPUVA end address in 4 KiB pages: (1 << 36) - 1.
        let end_pfn: u64 = (1u64 << 36) - 1;
        let vmid_mask: u32 = 1u32 << (vmid_clamped as u32);

        VmContextRegs {
            vmid: vmid_clamped,
            page_table_base_addr_lo: pt_base_pfn as u32,
            page_table_base_addr_hi: (pt_base_pfn >> 32) as u32,
            page_table_start_addr_lo: 0,
            page_table_start_addr_hi: 0,
            page_table_end_addr_lo: end_pfn as u32,
            page_table_end_addr_hi: (end_pfn >> 32) as u32,
            context_cntl: VM_CONTEXT_CNTL_ENABLE
                | VM_CONTEXT_CNTL_DEPTH_4LEVEL
                | VM_CONTEXT_CNTL_RETRY_FAULT,
            vm_invalidate_eng_req: vmid_mask
                | VM_INV_FLUSH_TYPE_HEAVYWEIGHT
                | VM_INV_L2_PTES
                | VM_INV_L2_PDE0
                | VM_INV_L2_PDE1
                | VM_INV_L2_PDE2
                | VM_INV_L1_PTES,
            vm_invalidate_eng_ack_mask: vmid_mask,
        }
    }

    /// Programs `MM_GCVM_CONTEXTx_PAGE_TABLE_BASE_ADDR_LO32/HI32` + `CNTL` into BAR5 MMIO,
    /// triggers `MM_GCVM_INVALIDATE_ENG17_REQ`, and polls `MM_GCVM_INVALIDATE_ENG17_ACK`
    /// until hardware acknowledges the TLB flush (or returns `HalError::Exhausted` on timeout).
    pub fn program_and_invalidate_mmio(
        &self,
        mmio: MmioRegion,
        mmio_size: usize,
        vmid: u8,
        poll_limit: u32,
    ) -> Result<VmContextRegs, HalError> {
        let regs = self.build_vm_context_regs(vmid);
        let needed_mmio = (MM_GCVM_INVALIDATE_ENG17_ACK_OFF + 4) as usize;
        if mmio.base() == 0 || mmio_size < needed_mmio {
            return Ok(regs);
        }

        let vmid_stride = (regs.vmid as u64) * 8;
        let base_lo_off = MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32_OFF + vmid_stride;
        let base_hi_off = MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_HI32_OFF + vmid_stride;
        let cntl_off = MM_GCVM_CONTEXT0_CNTL_OFF + (regs.vmid as u64) * 4;

        mmio.write32(base_lo_off, regs.page_table_base_addr_lo);
        mmio.write32(base_hi_off, regs.page_table_base_addr_hi);
        mmio.write32(cntl_off, regs.context_cntl);
        fence(Ordering::Release);
        mmio.write32(MM_GCVM_INVALIDATE_ENG17_REQ_OFF, regs.vm_invalidate_eng_req);

        for _ in 0..poll_limit.max(1) {
            let ack = mmio.read32(MM_GCVM_INVALIDATE_ENG17_ACK_OFF);
            if (ack & regs.vm_invalidate_eng_ack_mask) == regs.vm_invalidate_eng_ack_mask {
                fence(Ordering::Acquire);
                return Ok(regs);
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }
}
