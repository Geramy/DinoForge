use core::sync::atomic::{Ordering, fence};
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
pub(super) struct PtNodeMeta {
    pub(super) phys_addr: u64,
    pub(super) level: u8,
    pub(super) in_use: bool,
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
    pub(super) root_phys: u64,
    pub(super) hhdm_offset: u64,
    pub(super) phys_backed: bool,
    pub(super) coherent_default: bool,
    pub(super) nodes: [PtNodeMeta; MAX_PT_NODES],
    pub(super) node_count: usize,
    pub(super) entry_node: [u16; MAX_PT_ENTRIES],
    pub(super) entry_slot: [u16; MAX_PT_ENTRIES],
    pub(super) entry_val: [u64; MAX_PT_ENTRIES],
    pub(super) entry_count: usize,
    pub(super) mapped_pages: usize,
    pub(super) reserve_frames: [u64; MAX_RESERVE_PT_FRAMES],
    pub(super) reserve_count: usize,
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
    pub(super) fn zero_phys_table(hhdm_offset: u64, table_phys: u64) {
        let ptr = hhdm_offset.wrapping_add(table_phys) as *mut u64;
        for i in 0..512usize {
            unsafe { core::ptr::write_volatile(ptr.add(i), 0u64) };
        }
    }

    #[inline]
    pub(super) fn read_phys_slot(&self, table_phys: u64, slot: u16) -> u64 {
        let ptr = self.hhdm_offset.wrapping_add(table_phys) as *const u64;
        unsafe { core::ptr::read_volatile(ptr.add(slot as usize)) }
    }

    #[inline]
    pub(super) fn write_phys_slot(&self, table_phys: u64, slot: u16, val: u64) {
        let ptr = self.hhdm_offset.wrapping_add(table_phys) as *mut u64;
        unsafe { core::ptr::write_volatile(ptr.add(slot as usize), val) };
    }

    pub(super) fn record_phys_node(&mut self, phys: u64, level: u8) {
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

    pub(super) fn ensure_phys_child<FA: FrameAllocator>(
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

    pub(super) fn ensure_phys_child_from_reserve(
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

}
