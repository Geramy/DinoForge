//! Apple Silicon DART IOMMU (2-level 16 KiB L1/L2 page-table writer for GPU, NVMe, and TB5).

use core::sync::atomic::Ordering;
use kernel_hal::{FrameAllocator, HalError, Iommu, PhysAddr};

/// Apple Silicon DART granule (16 KiB pages, 2048 64-bit entries per L1/L2 table).
pub const DART_PAGE_SIZE: usize = 16384;
pub const DART_PAGE_MASK: u64 = (DART_PAGE_SIZE as u64) - 1;
pub const DART_ENTRIES_PER_TABLE: usize = DART_PAGE_SIZE / 8; // 2048
pub const DART_MAX_STREAMS: usize = 16;

/// Apple DART descriptor & register bit definitions (T8020 / T8110 / M-series).
pub const DART_PTE_VALID: u64 = 0b11;
pub const DART_PTE_NO_WRITE: u64 = 1 << 7;
pub const DART_PTE_NO_READ: u64 = 1 << 8;
pub const DART_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_C000;
pub const DART_TTBR_VALID: u32 = 1 << 31;
pub const DART_TTBR_BASE_OFF: u64 = 0x200;
pub const DART_TLB_OP_OFF: u64 = 0x20;
pub const DART_TLB_OP_BUSY: u32 = 1 << 2;

/// Apple Silicon DART IOMMU (2-level 16 KiB L1/L2 page-table writer for GPU, NVMe, and TB5).
pub struct AppleDart {
    base_virt: u64,
    page_size: usize,
    hhdm_offset: u64,
    pool_next_phys: u64,
    pool_end_phys: u64,
    l1_roots: [u64; DART_MAX_STREAMS],
}

impl AppleDart {
    pub const fn new(base_virt: u64) -> Self {
        Self {
            base_virt,
            page_size: DART_PAGE_SIZE,
            hhdm_offset: 0xffff_8000_0000_0000,
            pool_next_phys: 0,
            pool_end_phys: 0,
            l1_roots: [0; DART_MAX_STREAMS],
        }
    }

    pub const fn page_size(&self) -> usize {
        self.page_size
    }

    /// Configures a contiguous pool of 16 KiB physical frames used to allocate real DART L1/L2
    /// translation tables accessed via `hhdm_offset + phys`.
    pub fn configure_table_pool(
        &mut self,
        pool_phys: u64,
        hhdm_offset: u64,
        num_16k_pages: usize,
    ) -> Result<(), HalError> {
        if (pool_phys & DART_PAGE_MASK) != 0 || num_16k_pages == 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.hhdm_offset = hhdm_offset;
        self.pool_next_phys = pool_phys;
        self.pool_end_phys =
            pool_phys.saturating_add((num_16k_pages as u64) * (DART_PAGE_SIZE as u64));
        Ok(())
    }

    /// Returns the physical address of the L1 table root for `domain_id`, if allocated.
    pub fn stream_l1_root(&self, domain_id: u32) -> Option<PhysAddr> {
        let sid = domain_id as usize;
        if sid < DART_MAX_STREAMS && self.l1_roots[sid] != 0 {
            Some(PhysAddr::new(self.l1_roots[sid]))
        } else {
            None
        }
    }

    #[inline]
    fn table_mut(&self, phys: PhysAddr) -> &mut [u64] {
        unsafe {
            core::slice::from_raw_parts_mut(
                (self.hhdm_offset + phys.as_u64()) as *mut u64,
                DART_ENTRIES_PER_TABLE,
            )
        }
    }

    #[inline]
    fn table_ref(&self, phys: PhysAddr) -> &[u64] {
        unsafe {
            core::slice::from_raw_parts(
                (self.hhdm_offset + phys.as_u64()) as *const u64,
                DART_ENTRIES_PER_TABLE,
            )
        }
    }

    fn alloc_pool_table(&mut self) -> Result<PhysAddr, HalError> {
        if self.pool_next_phys + (DART_PAGE_SIZE as u64) > self.pool_end_phys {
            return Err(HalError::OutOfMemory);
        }
        let phys = self.pool_next_phys;
        self.pool_next_phys += DART_PAGE_SIZE as u64;
        unsafe {
            core::ptr::write_bytes(
                (self.hhdm_offset + phys) as *mut u8,
                0,
                DART_PAGE_SIZE,
            );
        }
        Ok(PhysAddr::new(phys))
    }

    fn write_stream_ttbr(&self, sid: usize, l1_phys: PhysAddr) {
        if self.base_virt != 0 {
            let ttbr = DART_TTBR_VALID | ((l1_phys.as_u64() >> 12) as u32 & 0x7FFF_FFFF);
            let reg = self.base_virt + DART_TTBR_BASE_OFF + (sid as u64) * 16;
            unsafe { crate::mmio::mmio_write32(reg, ttbr) };
        }
    }

    #[inline]
    fn iova_indices(iova: u64) -> Option<(usize, usize)> {
        let l1 = ((iova >> 25) & 0x7FF) as usize;
        let l2 = ((iova >> 14) & 0x7FF) as usize;
        if (iova >> 36) != 0 {
            return None;
        }
        Some((l1, l2))
    }

    #[inline]
    pub const fn encode_l2_pte(pa: PhysAddr, writable: bool) -> u64 {
        let mut pte = (pa.as_u64() & DART_ADDR_MASK) | DART_PTE_VALID;
        if !writable {
            pte |= DART_PTE_NO_WRITE;
        }
        pte
    }

    /// Walks the real 2-level 16 KiB DART tables to inspect the raw L2 PTE for `(domain_id, iova)`.
    pub fn lookup_l2_pte(&self, domain_id: u32, iova: u64) -> Option<u64> {
        let sid = domain_id as usize;
        if sid >= DART_MAX_STREAMS || self.l1_roots[sid] == 0 {
            return None;
        }
        let (l1_i, l2_i) = Self::iova_indices(iova)?;
        let l1_e = self.table_ref(PhysAddr::new(self.l1_roots[sid]))[l1_i];
        if (l1_e & 1) == 0 {
            return None;
        }
        let l2_phys = PhysAddr::new(l1_e & DART_ADDR_MASK);
        let l2_e = self.table_ref(l2_phys)[l2_i];
        if (l2_e & 1) == 0 {
            return None;
        }
        Some(l2_e)
    }

    /// Translates `(domain_id, iova)` through the physical 2-level 16 KiB DART tables.
    pub fn translate_iova(&self, domain_id: u32, iova: u64) -> Option<PhysAddr> {
        let l2_e = self.lookup_l2_pte(domain_id, iova)?;
        Some(PhysAddr::new(
            (l2_e & DART_ADDR_MASK) | (iova & DART_PAGE_MASK),
        ))
    }

    /// Maps DMA pages using an explicit external 16 KiB `FrameAllocator` instead of the internal pool.
    pub fn map_dma_with_alloc(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
        alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let sid = domain_id as usize;
        if sid >= DART_MAX_STREAMS {
            return Err(HalError::Exhausted);
        }
        if (iova & DART_PAGE_MASK) != 0
            || (pa.as_u64() & DART_PAGE_MASK) != 0
            || len == 0
            || !len.is_multiple_of(DART_PAGE_SIZE)
        {
            return Err(HalError::InvalidAlignment);
        }

        if self.l1_roots[sid] == 0 {
            let l1 = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
            unsafe {
                core::ptr::write_bytes(
                    (self.hhdm_offset + l1.as_u64()) as *mut u8,
                    0,
                    DART_PAGE_SIZE,
                );
            }
            self.l1_roots[sid] = l1.as_u64();
            self.write_stream_ttbr(sid, l1);
        }
        let l1_phys = PhysAddr::new(self.l1_roots[sid]);

        let pages = len / DART_PAGE_SIZE;
        for p in 0..pages {
            let off = (p as u64) * (DART_PAGE_SIZE as u64);
            let cur_iova = iova.checked_add(off).ok_or(HalError::InvalidAlignment)?;
            let cur_pa = PhysAddr::new(pa.as_u64().checked_add(off).ok_or(HalError::InvalidAlignment)?);
            let (l1_i, l2_i) = Self::iova_indices(cur_iova).ok_or(HalError::InvalidAlignment)?;

            let l1_e = self.table_ref(l1_phys)[l1_i];
            let l2_phys = if (l1_e & 1) != 0 {
                PhysAddr::new(l1_e & DART_ADDR_MASK)
            } else {
                let l2 = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
                unsafe {
                    core::ptr::write_bytes(
                        (self.hhdm_offset + l2.as_u64()) as *mut u8,
                        0,
                        DART_PAGE_SIZE,
                    );
                }
                self.table_mut(l1_phys)[l1_i] = (l2.as_u64() & DART_ADDR_MASK) | DART_PTE_VALID;
                l2
            };
            self.table_mut(l2_phys)[l2_i] = Self::encode_l2_pte(cur_pa, writable);
        }

        core::sync::atomic::fence(Ordering::Release);
        self.flush_iotlb(domain_id);
        Ok(())
    }
}

impl Iommu for AppleDart {
    fn map_dma(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        let sid = domain_id as usize;
        if sid >= DART_MAX_STREAMS {
            return Err(HalError::Exhausted);
        }
        if (iova & DART_PAGE_MASK) != 0
            || (pa.as_u64() & DART_PAGE_MASK) != 0
            || len == 0
            || !len.is_multiple_of(self.page_size)
        {
            return Err(HalError::InvalidAlignment);
        }

        if self.l1_roots[sid] == 0 {
            let l1 = self.alloc_pool_table()?;
            self.l1_roots[sid] = l1.as_u64();
            self.write_stream_ttbr(sid, l1);
        }
        let l1_phys = PhysAddr::new(self.l1_roots[sid]);

        let pages = len / DART_PAGE_SIZE;
        for p in 0..pages {
            let off = (p as u64) * (DART_PAGE_SIZE as u64);
            let cur_iova = iova.checked_add(off).ok_or(HalError::InvalidAlignment)?;
            let cur_pa = PhysAddr::new(pa.as_u64().checked_add(off).ok_or(HalError::InvalidAlignment)?);
            let (l1_i, l2_i) = Self::iova_indices(cur_iova).ok_or(HalError::InvalidAlignment)?;

            let l1_e = self.table_ref(l1_phys)[l1_i];
            let l2_phys = if (l1_e & 1) != 0 {
                PhysAddr::new(l1_e & DART_ADDR_MASK)
            } else {
                let l2 = self.alloc_pool_table()?;
                self.table_mut(l1_phys)[l1_i] = (l2.as_u64() & DART_ADDR_MASK) | DART_PTE_VALID;
                l2
            };
            self.table_mut(l2_phys)[l2_i] = Self::encode_l2_pte(cur_pa, writable);
        }

        core::sync::atomic::fence(Ordering::Release);
        self.flush_iotlb(domain_id);
        Ok(())
    }

    fn unmap_dma(&mut self, domain_id: u32, iova: u64, len: usize) -> Result<(), HalError> {
        let sid = domain_id as usize;
        if sid >= DART_MAX_STREAMS {
            return Err(HalError::Exhausted);
        }
        if (iova & DART_PAGE_MASK) != 0 || len == 0 || !len.is_multiple_of(self.page_size) {
            return Err(HalError::InvalidAlignment);
        }
        if self.l1_roots[sid] == 0 {
            return Err(HalError::NotMapped);
        }
        let l1_phys = PhysAddr::new(self.l1_roots[sid]);

        let pages = len / DART_PAGE_SIZE;
        let mut unmapped_any = false;
        for p in 0..pages {
            let off = (p as u64) * (DART_PAGE_SIZE as u64);
            let cur_iova = iova.checked_add(off).ok_or(HalError::InvalidAlignment)?;
            let (l1_i, l2_i) = Self::iova_indices(cur_iova).ok_or(HalError::InvalidAlignment)?;
            let l1_e = self.table_ref(l1_phys)[l1_i];
            if (l1_e & 1) == 0 {
                continue;
            }
            let l2_phys = PhysAddr::new(l1_e & DART_ADDR_MASK);
            let l2 = self.table_mut(l2_phys);
            if (l2[l2_i] & 1) != 0 {
                l2[l2_i] = 0;
                unmapped_any = true;
            }
        }
        if !unmapped_any {
            return Err(HalError::NotMapped);
        }

        core::sync::atomic::fence(Ordering::Release);
        self.flush_iotlb(domain_id);
        Ok(())
    }

    fn flush_iotlb(&mut self, domain_id: u32) {
        if self.base_virt != 0 {
            // DART_TLB_OP (0x20): invalidate stream TLB and wait for busy bit to clear
            let val = (1u32 << 20) | (domain_id & 0xFF);
            let reg = self.base_virt + DART_TLB_OP_OFF;
            unsafe {
                crate::mmio::mmio_write32(reg, val);
                for _ in 0..1_000_000u32 {
                    if (crate::mmio::mmio_read32(reg) & DART_TLB_OP_BUSY) == 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
        }
    }
}
