//! Qualcomm `kgsl-smmu` (`0x03DA_0000`) ARM SMMUv3/v2 context-bank 4 KiB
//! page-table allocator, hardware writer, and TLB invalidation engine.


mod regs;
pub use regs::*;

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

/// Qualcomm `kgsl-smmu` Stage-1 4-level 4 KiB page-table manager for Adreno 810.
pub struct AdrenoSmmu {
    mmio: MmioRegion,
    mmio_size: usize,
    cb_index: u32,
    asid: u16,
    ttbr0_phys: u64,
    hhdm_offset: u64,
    tlb_flushes: u64,
    pt_pages_allocated: usize,
    mappings: [Option<SmmuMappingRecord>; 64],
    mapping_count: usize,
}

impl AdrenoSmmu {
    pub const fn new(mmio_va: u64, mmio_size: usize, cb_index: u32, asid: u16) -> Self {
        Self {
            mmio: MmioRegion::new(mmio_va),
            mmio_size,
            cb_index,
            asid,
            ttbr0_phys: 0,
            hhdm_offset: 0,
            tlb_flushes: 0,
            pt_pages_allocated: 0,
            mappings: [None; 64],
            mapping_count: 0,
        }
    }

    pub const fn ttbr0_phys(&self) -> PhysAddr {
        PhysAddr::new(self.ttbr0_phys)
    }

    pub const fn is_physical_backed(&self) -> bool {
        self.ttbr0_phys != 0 && self.hhdm_offset != 0
    }

    pub const fn tlb_flushes(&self) -> u64 {
        self.tlb_flushes
    }

    pub const fn pt_pages_allocated(&self) -> usize {
        self.pt_pages_allocated
    }

    pub const fn mapping_count(&self) -> usize {
        self.mapping_count
    }

    #[inline]
    fn cb_reg_offset(&self, reg: u64) -> u64 {
        SMMU_CB0_OFFSET + (self.cb_index as u64) * SMMU_CB_STRIDE + reg
    }

    fn mmio_write32(&self, off: u64, val: u32) -> bool {
        if self.mmio.base() != 0 && (off as usize) + 4 <= self.mmio_size {
            self.mmio.write32(off, val);
            true
        } else {
            false
        }
    }

    fn mmio_read32(&self, off: u64) -> Option<u32> {
        if self.mmio.base() != 0 && (off as usize) + 4 <= self.mmio_size {
            Some(self.mmio.read32(off))
        } else {
            None
        }
    }

    /// Encodes a 4 KiB ARMv8 LPAE leaf PTE for Adreno GPUVA translation.
    #[inline]
    pub const fn encode_leaf_pte(
        pa: PhysAddr,
        writable: bool,
        executable: bool,
        coherent: bool,
    ) -> u64 {
        let mut pte = (pa.as_u64() & PTE_ADDR_MASK)
            | PTE_VALID
            | PTE_TABLE_OR_PAGE
            | PTE_AF
            | PTE_SH_INNER;
        pte |= if coherent {
            PTE_ATTR_NORMAL_WB
        } else {
            PTE_ATTR_NON_CACHEABLE
        };
        pte |= if writable { PTE_AP_RW } else { PTE_AP_RO };
        if !executable {
            pte |= PTE_PXN | PTE_UXN;
        }
        pte
    }

    /// Encodes an L0/L1/L2 table descriptor pointing to the next 4 KiB table frame.
    #[inline]
    pub const fn encode_table_pte(next_table_pa: PhysAddr) -> u64 {
        (next_table_pa.as_u64() & PTE_ADDR_MASK) | PTE_VALID | PTE_TABLE_OR_PAGE
    }

    /// Allocates and zeroes a 4 KiB root L0 page table from `alloc` and programs the
    /// `kgsl-smmu` context bank (`TTBR0`, `TTBCR`, `MAIR0`, `SCTLR`).
    pub fn init_context_bank<FA: FrameAllocator>(
        &mut self,
        alloc: &mut FA,
        hhdm_offset: u64,
    ) -> Result<PhysAddr, HalError> {
        let root_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        if (root_pa.as_u64() & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let root_va = hhdm_offset.wrapping_add(root_pa.as_u64()) as *mut u8;
        unsafe {
            core::ptr::write_bytes(root_va, 0, SMMU_PAGE_SIZE);
        }
        fence(Ordering::Release);

        self.ttbr0_phys = root_pa.as_u64();
        self.hhdm_offset = hhdm_offset;
        self.pt_pages_allocated = 1;

        let ttbr0_with_asid = (root_pa.as_u64() & PTE_ADDR_MASK) | ((self.asid as u64) << 48);
        self.mmio_write32(self.cb_reg_offset(SMMU_CB_TTBR0_LO), ttbr0_with_asid as u32);
        self.mmio_write32(
            self.cb_reg_offset(SMMU_CB_TTBR0_HI),
            (ttbr0_with_asid >> 32) as u32,
        );
        self.mmio_write32(self.cb_reg_offset(SMMU_CB_TTBR1_LO), 0);
        self.mmio_write32(self.cb_reg_offset(SMMU_CB_TTBR1_HI), 0);
        self.mmio_write32(self.cb_reg_offset(SMMU_CB_TTBCR), SMMU_CB_TTBCR_48BIT_4K);
        self.mmio_write32(self.cb_reg_offset(SMMU_CB_MAIR0), SMMU_CB_MAIR0_DEFAULT);
        self.mmio_write32(self.cb_reg_offset(SMMU_CB_MAIR1), 0);
        // Clear any pending fault status before enabling Stage-1 translation.
        self.mmio_write32(self.cb_reg_offset(SMMU_CB_FSR), 0xFFFF_FFFF);
        self.mmio_write32(self.cb_reg_offset(SMMU_CB_SCTLR), SMMU_CB_SCTLR_ENABLE);
        fence(Ordering::Release);

        Ok(root_pa)
    }

    fn ensure_next_table<FA: FrameAllocator>(
        &mut self,
        table_pa: u64,
        index: usize,
        alloc: &mut FA,
    ) -> Result<u64, HalError> {
        let entry_va = self.hhdm_offset.wrapping_add(table_pa) as *mut u64;
        let existing = unsafe { core::ptr::read_volatile(entry_va.add(index)) };
        if (existing & PTE_VALID) != 0 {
            return Ok(existing & PTE_ADDR_MASK);
        }
        let child_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let child_va = self.hhdm_offset.wrapping_add(child_pa.as_u64()) as *mut u8;
        unsafe {
            core::ptr::write_bytes(child_va, 0, SMMU_PAGE_SIZE);
        }
        fence(Ordering::Release);
        let desc = Self::encode_table_pte(child_pa);
        unsafe {
            core::ptr::write_volatile(entry_va.add(index), desc);
        }
        self.pt_pages_allocated += 1;
        Ok(child_pa.as_u64())
    }

    /// Maps a contiguous physical range into GPUVA by allocating L1/L2/L3 4 KiB
    /// page tables from `alloc` and writing hardware ARMv8 LPAE descriptors.
    pub fn map_range_phys<FA: FrameAllocator>(
        &mut self,
        gpuva: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        writable: bool,
        executable: bool,
        coherent: bool,
        alloc: &mut FA,
    ) -> Result<u64, HalError> {
        if !self.is_physical_backed() {
            return Err(HalError::NotMapped);
        }
        if (gpuva & 0xFFF) != 0 || (phys_base.as_u64() & 0xFFF) != 0 || len_bytes == 0 {
            return Err(HalError::InvalidAlignment);
        }

        let pages = len_bytes.div_ceil(SMMU_PAGE_SIZE);
        let mut first_pte = 0u64;
        for p in 0..pages {
            let va = gpuva.wrapping_add((p * SMMU_PAGE_SIZE) as u64);
            let pa = PhysAddr::new(phys_base.as_u64().wrapping_add((p * SMMU_PAGE_SIZE) as u64));

            let l0_idx = ((va >> 39) & 0x1FF) as usize;
            let l1_idx = ((va >> 30) & 0x1FF) as usize;
            let l2_idx = ((va >> 21) & 0x1FF) as usize;
            let l3_idx = ((va >> 12) & 0x1FF) as usize;

            let l1_pa = self.ensure_next_table(self.ttbr0_phys, l0_idx, alloc)?;
            let l2_pa = self.ensure_next_table(l1_pa, l1_idx, alloc)?;
            let l3_pa = self.ensure_next_table(l2_pa, l2_idx, alloc)?;

            let pte = Self::encode_leaf_pte(pa, writable, executable, coherent);
            let l3_va = self.hhdm_offset.wrapping_add(l3_pa) as *mut u64;
            unsafe {
                core::ptr::write_volatile(l3_va.add(l3_idx), pte);
            }
            if p == 0 {
                first_pte = pte;
            }
        }
        fence(Ordering::Release);
        self.record_mapping(gpuva, phys_base, pages * SMMU_PAGE_SIZE, writable, executable)?;
        Ok(first_pte)
    }

    /// Records a mapping in the driver's shadow table (used by both physical & offline modes).
    pub fn record_mapping(
        &mut self,
        gpuva: u64,
        phys: PhysAddr,
        len_bytes: usize,
        writable: bool,
        executable: bool,
    ) -> Result<(), HalError> {
        if self.mapping_count >= self.mappings.len() {
            return Err(HalError::Exhausted);
        }
        self.mappings[self.mapping_count] = Some(SmmuMappingRecord {
            gpuva,
            phys,
            len_bytes,
            writable,
            executable,
        });
        self.mapping_count += 1;
        Ok(())
    }

    /// Walks the real 4-level physical 4 KiB page tables in DMA RAM to translate `gpuva`.
    pub fn walk_physical(&self, gpuva: u64) -> Option<(u64, PhysAddr)> {
        if !self.is_physical_backed() {
            return None;
        }
        let l0_idx = ((gpuva >> 39) & 0x1FF) as usize;
        let l1_idx = ((gpuva >> 30) & 0x1FF) as usize;
        let l2_idx = ((gpuva >> 21) & 0x1FF) as usize;
        let l3_idx = ((gpuva >> 12) & 0x1FF) as usize;

        let read_entry = |table_pa: u64, idx: usize| -> Option<u64> {
            let ptr = self.hhdm_offset.wrapping_add(table_pa) as *const u64;
            let val = unsafe { core::ptr::read_volatile(ptr.add(idx)) };
            if (val & PTE_VALID) != 0 {
                Some(val)
            } else {
                None
            }
        };

        let l0_ent = read_entry(self.ttbr0_phys, l0_idx)?;
        let l1_ent = read_entry(l0_ent & PTE_ADDR_MASK, l1_idx)?;
        let l2_ent = read_entry(l1_ent & PTE_ADDR_MASK, l2_idx)?;
        let l3_ent = read_entry(l2_ent & PTE_ADDR_MASK, l3_idx)?;
        let phys = (l3_ent & PTE_ADDR_MASK) | (gpuva & 0xFFF);
        Some((l3_ent, PhysAddr::new(phys)))
    }

    /// Translates `gpuva` via hardware page tables if physical-backed, otherwise shadow records.
    pub fn translate(&self, gpuva: u64) -> Option<PhysAddr> {
        if self.is_physical_backed() {
            return self.walk_physical(gpuva).map(|(_, pa)| pa);
        }
        for rec in self.mappings[..self.mapping_count].iter().flatten() {
            if gpuva >= rec.gpuva && gpuva < rec.gpuva.saturating_add(rec.len_bytes as u64) {
                let off = gpuva - rec.gpuva;
                return Some(PhysAddr::new(rec.phys.as_u64() + off));
            }
        }
        None
    }

    /// Issues a `kgsl-smmu` context-bank TLB invalidation (`CB_TLBIALL` + `CB_TLBSYNC`)
    /// and polls `CB_TLBSTATUS.SACTIVE` until cleared.
    pub fn invalidate_tlb(&mut self, poll_limit: u32) -> Result<(), HalError> {
        let wrote_inv = self.mmio_write32(self.cb_reg_offset(SMMU_CB_TLBIALL), 0);
        let wrote_sync = self.mmio_write32(self.cb_reg_offset(SMMU_CB_TLBSYNC), 0);
        fence(Ordering::Release);

        if wrote_inv && wrote_sync {
            let status_off = self.cb_reg_offset(SMMU_CB_TLBSTATUS);
            let mut completed = false;
            for _ in 0..poll_limit.max(1) {
                if let Some(st) = self.mmio_read32(status_off)
                    && (st & SMMU_CB_TLBSTATUS_SACTIVE) == 0
                {
                    completed = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !completed {
                return Err(HalError::Exhausted);
            }
        }
        self.tlb_flushes = self.tlb_flushes.saturating_add(1);
        Ok(())
    }

    /// Invalidates a single 4 KiB GPUVA page via `CB_TLBIVA` + `CB_TLBSYNC`.
    pub fn invalidate_tlb_va(&mut self, gpuva: u64, poll_limit: u32) -> Result<(), HalError> {
        let va_cmd = ((gpuva >> 12) as u32 & 0xFFFF_F000) | ((self.asid as u32) & 0xFF);
        let wrote_va = self.mmio_write32(self.cb_reg_offset(SMMU_CB_TLBIVA), va_cmd);
        let wrote_sync = self.mmio_write32(self.cb_reg_offset(SMMU_CB_TLBSYNC), 0);
        fence(Ordering::Release);
        if wrote_va && wrote_sync {
            let status_off = self.cb_reg_offset(SMMU_CB_TLBSTATUS);
            for _ in 0..poll_limit.max(1) {
                if let Some(st) = self.mmio_read32(status_off)
                    && (st & SMMU_CB_TLBSTATUS_SACTIVE) == 0
                {
                    self.tlb_flushes = self.tlb_flushes.saturating_add(1);
                    return Ok(());
                }
                core::hint::spin_loop();
            }
            return Err(HalError::Exhausted);
        }
        self.tlb_flushes = self.tlb_flushes.saturating_add(1);
        Ok(())
    }
}
