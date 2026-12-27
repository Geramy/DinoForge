use crate::tables::{
    DomainRoot, FixedIovaTable, MAX_HW_DOMAINS, PtFramePool, find_domain_root,
    get_or_alloc_domain_root,
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, Iommu, PhysAddr};

/// Apple Silicon DART 16 KiB hardware page granule.
pub const DART_PAGE_SIZE: usize = 16_384;
const DART_PAGE_MASK: u64 = (DART_PAGE_SIZE as u64) - 1;
const DART_PT_POOL_CAPACITY: usize = 12;

/// Apple DART TTBR Valid bit (`bit 31`).
pub const DART_TTBR_VALID: u64 = 1 << 31;
/// Apple DART TTBR physical address shift (12 bits).
pub const DART_TTBR_SHIFT: u32 = 12;

/// Apple DART 16 KiB leaf PTE valid descriptor bits (`0b11`).
pub const DART_PTE_VALID: u64 = 0b11;
/// Apple DART L1 table pointer valid bits (`0b11`).
pub const DART_L1_TABLE_VALID: u64 = 0b11;
/// Apple DART PTE write-protect bit (clears write access when set).
pub const DART_PTE_NO_WRITE: u64 = 1 << 7;
/// Apple DART PTE read-protect bit.
pub const DART_PTE_NO_READ: u64 = 1 << 8;
/// Apple DART 16 KiB subpage end offset field (bits 51:40, `0xFFF` = full 16 KiB page).
pub const DART_PTE_SUBPAGE_END_FULL: u64 = 0xFFF << 40;
/// Apple DART 16 KiB aligned physical address mask (bits 39:14, covers 1 TiB unified RAM).
pub const DART_PTE_ADDR_MASK: u64 = 0x0000_00FF_FFFF_C000;

/// Apple DART `DART_TLB_OP` register offset (`0x0020`).
pub const DART_TLB_OP_REG: u64 = 0x0020;
/// Apple DART `DART_TCR` (Translation Control Register) base offset (`0x0100`).
pub const DART_TCR_REG_BASE: u64 = 0x0100;
/// Apple DART `DART_TCR` translation-enable bit (`bit 7`).
pub const DART_TCR_TRANSLATE_ENABLE: u32 = 1 << 7;
/// Apple DART `DART_TTBR` base register offset (`0x0200`).
pub const DART_TTBR_REG_BASE: u64 = 0x0200;
/// Apple DART `DART_TLB_OP` stream-flush command bit (`bit 20`).
pub const DART_TLB_OP_FLUSH: u32 = 1 << 20;
/// Apple DART `DART_TLB_OP` busy status bit (`bit 2`).
pub const DART_TLB_OP_BUSY: u32 = 1 << 2;

/// Encodes an Apple DART Translation Table Base Register value with [`DART_TTBR_VALID`].
#[inline]
pub const fn encode_dart_ttbr(pt_root: PhysAddr) -> u64 {
    DART_TTBR_VALID | ((pt_root.as_u64() >> DART_TTBR_SHIFT) & 0x7FFF_FFFF)
}

/// Encodes an Apple M5 Max DART 16 KiB leaf Page Table Entry.
#[inline]
pub const fn encode_dart_pte(pa: PhysAddr, writable: bool) -> u64 {
    let prot = if writable { 0 } else { DART_PTE_NO_WRITE };
    DART_PTE_VALID | prot | (pa.as_u64() & DART_PTE_ADDR_MASK) | DART_PTE_SUBPAGE_END_FULL
}

/// Encodes an Apple DART L1 table pointer pointing to a 16 KiB-aligned L2 table.
#[inline]
pub const fn encode_dart_l1(l2_phys: u64) -> u64 {
    DART_L1_TABLE_VALID | (l2_phys & DART_PTE_ADDR_MASK)
}

/// Encodes an Apple DART `DART_TLB_OP` invalidation word targeting `stream_id`.
#[inline]
pub const fn encode_dart_tlb_op(stream_id: u32) -> u32 {
    DART_TLB_OP_FLUSH | (1u32 << (stream_id & 0xF))
}

#[derive(Clone, Copy)]
struct DartHwState {
    hhdm_offset: u64,
    roots: [DomainRoot; MAX_HW_DOMAINS],
    pool: PtFramePool<DART_PT_POOL_CAPACITY>,
}

/// Apple Silicon M5 Max DART CRTP hardware driver (16 KiB granule) implementing `kernel_hal::Iommu`.
pub struct AppleDartIommu {
    mmio: Option<MmioRegion>,
    hw: Option<DartHwState>,
    table: FixedIovaTable,
    ttbrs: [u64; 16],
    last_tlb_op: u32,
    flush_count: u64,
}

impl DriverMeta for AppleDartIommu {
    const NAME: &'static str = "apple-dart-iommu";
    const KIND: DriverKind = DriverKind::Bus;
}

impl AppleDartIommu {
    /// Creates a new Apple DART IOMMU controller (16 KiB granule).
    pub const fn new(mmio_base: Option<u64>) -> Self {
        let mmio = match mmio_base {
            Some(base) => Some(MmioRegion::new(base)),
            None => None,
        };
        Self {
            mmio,
            hw: None,
            table: FixedIovaTable::new(),
            ttbrs: [0; 16],
            last_tlb_op: 0,
            flush_count: 0,
        }
    }

    /// Binds live Apple DART MMIO registers + 16 KiB-aligned DMA page-table frames and programs
    /// `DART_TCR` translation-enable controls.
    pub fn bind_hardware<FA: FrameAllocator>(
        &mut self,
        mmio_virt: u64,
        hhdm_offset: u64,
        alloc: &mut FA,
    ) -> Result<(), HalError> {
        let mut pool = PtFramePool::<DART_PT_POOL_CAPACITY>::empty();
        for _ in 0..DART_PT_POOL_CAPACITY {
            // Allocate 4 contiguous 4 KiB frames (= 16 KiB DART granule page)
            let Some(base) = alloc.alloc_contiguous(4) else {
                break;
            };
            if (base.as_u64() & DART_PAGE_MASK) == 0 {
                pool.frames[pool.len] = base.as_u64();
                pool.len += 1;
            }
        }
        if pool.len < 2 {
            return Err(HalError::OutOfMemory);
        }

        let mmio = MmioRegion::new(mmio_virt);
        // Enable translation mode in DART_TCR for all 16 streams
        for sid in 0..16u64 {
            mmio.write32(DART_TCR_REG_BASE + sid * 4, DART_TCR_TRANSLATE_ENABLE);
        }

        self.mmio = Some(mmio);
        self.hw = Some(DartHwState {
            hhdm_offset,
            roots: [DomainRoot::EMPTY; MAX_HW_DOMAINS],
            pool,
        });
        Ok(())
    }

    pub fn is_hw_bound(&self) -> bool {
        self.hw.is_some()
    }

    pub fn domain_pt_root(&self, stream_id: u32) -> Option<PhysAddr> {
        let hw = self.hw.as_ref()?;
        find_domain_root(&hw.roots, stream_id).map(PhysAddr::new)
    }

    /// Walks the real 2-level 16 KiB Apple DART page tables in physical DMA memory.
    pub fn walk_hw_pt(&self, stream_id: u32, iova: u64) -> Option<u64> {
        let hw = self.hw.as_ref()?;
        let l1_phys = find_domain_root(&hw.roots, stream_id)?;
        let l1_idx = ((iova >> 25) & 0x7FF) as usize;
        let l1_ptr = (hw.hhdm_offset + l1_phys + (l1_idx * 8) as u64) as *const u64;
        let l1_entry = unsafe { core::ptr::read_volatile(l1_ptr) };
        if (l1_entry & DART_L1_TABLE_VALID) != DART_L1_TABLE_VALID {
            return None;
        }
        let l2_phys = l1_entry & DART_PTE_ADDR_MASK;
        let l2_idx = ((iova >> 14) & 0x7FF) as usize;
        let l2_ptr = (hw.hhdm_offset + l2_phys + (l2_idx * 8) as u64) as *const u64;
        let pte = unsafe { core::ptr::read_volatile(l2_ptr) };
        if (pte & DART_PTE_VALID) != DART_PTE_VALID {
            return None;
        }
        Some(pte)
    }

    /// Programs the TTBR for `stream_id` (`0..16`) with [`DART_TTBR_VALID`] and enables `DART_TCR`.
    pub fn set_ttbr(&mut self, stream_id: u32, pt_root: PhysAddr) -> Result<u64, HalError> {
        let sid = stream_id as usize;
        if sid >= self.ttbrs.len() {
            return Err(HalError::Exhausted);
        }
        if (pt_root.as_u64() & DART_PAGE_MASK) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let encoded = encode_dart_ttbr(pt_root);
        self.ttbrs[sid] = encoded;
        if let Some(mmio) = self.mmio {
            mmio.write32(DART_TTBR_REG_BASE + (sid as u64) * 16, encoded as u32);
            mmio.write32(
                DART_TCR_REG_BASE + (sid as u64) * 4,
                DART_TCR_TRANSLATE_ENABLE,
            );
        }
        Ok(encoded)
    }

    pub fn ttbr(&self, stream_id: u32) -> Option<u64> {
        self.ttbrs.get(stream_id as usize).copied()
    }

    pub fn translate(&self, domain_id: u32, iova: u64) -> Option<PhysAddr> {
        self.table.translate(domain_id, iova)
    }

    pub fn lookup_pte(&self, domain_id: u32, iova: u64) -> Option<u64> {
        if let Some(hw_pte) = self.walk_hw_pt(domain_id, iova) {
            return Some(hw_pte);
        }
        self.table.lookup_pte(domain_id, iova)
    }

    pub fn active_mappings(&self) -> usize {
        self.table.count()
    }

    pub fn last_tlb_op(&self) -> u32 {
        self.last_tlb_op
    }

    pub fn flush_count(&self) -> u64 {
        self.flush_count
    }

    fn map_hw_pages(
        &mut self,
        stream_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        let Some(hw) = &mut self.hw else {
            return Ok(());
        };
        let hhdm = hw.hhdm_offset;
        let existed = find_domain_root(&hw.roots, stream_id).is_some();
        let l1_phys = get_or_alloc_domain_root(
            &mut hw.roots,
            &mut hw.pool,
            hhdm,
            DART_PAGE_SIZE,
            stream_id,
        )?;
        let pages = len / DART_PAGE_SIZE;
        for p in 0..pages {
            let off = (p * DART_PAGE_SIZE) as u64;
            let page_iova = iova + off;
            let page_pa = PhysAddr::new(pa.as_u64() + off);

            let l1_idx = ((page_iova >> 25) & 0x7FF) as usize;
            let l1_ptr = (hhdm + l1_phys + (l1_idx * 8) as u64) as *mut u64;
            let l1_cur = unsafe { core::ptr::read_volatile(l1_ptr) };
            let l2_phys = if (l1_cur & DART_L1_TABLE_VALID) == DART_L1_TABLE_VALID {
                l1_cur & DART_PTE_ADDR_MASK
            } else {
                let child = hw.pool.alloc_zeroed(hhdm, DART_PAGE_SIZE)?;
                unsafe { core::ptr::write_volatile(l1_ptr, encode_dart_l1(child)) };
                child
            };

            let l2_idx = ((page_iova >> 14) & 0x7FF) as usize;
            let l2_ptr = (hhdm + l2_phys + (l2_idx * 8) as u64) as *mut u64;
            unsafe { core::ptr::write_volatile(l2_ptr, encode_dart_pte(page_pa, writable)) };
        }
        fence(Ordering::Release);
        if !existed && (stream_id as usize) < self.ttbrs.len() {
            let _ = self.set_ttbr(stream_id, PhysAddr::new(l1_phys));
        }
        Ok(())
    }

    fn unmap_hw_pages(&mut self, stream_id: u32, iova: u64, len: usize) {
        let Some(hw) = &self.hw else {
            return;
        };
        let Some(l1_phys) = find_domain_root(&hw.roots, stream_id) else {
            return;
        };
        let hhdm = hw.hhdm_offset;
        let pages = len / DART_PAGE_SIZE;
        for p in 0..pages {
            let page_iova = iova + (p * DART_PAGE_SIZE) as u64;
            let l1_idx = ((page_iova >> 25) & 0x7FF) as usize;
            let l1_ptr = (hhdm + l1_phys + (l1_idx * 8) as u64) as *const u64;
            let l1_entry = unsafe { core::ptr::read_volatile(l1_ptr) };
            if (l1_entry & DART_L1_TABLE_VALID) != DART_L1_TABLE_VALID {
                continue;
            }
            let l2_phys = l1_entry & DART_PTE_ADDR_MASK;
            let l2_idx = ((page_iova >> 14) & 0x7FF) as usize;
            let l2_ptr = (hhdm + l2_phys + (l2_idx * 8) as u64) as *mut u64;
            unsafe { core::ptr::write_volatile(l2_ptr, 0) };
        }
        fence(Ordering::Release);
    }

    fn issue_tlb_flush(&mut self, stream_id: u32) {
        let op = encode_dart_tlb_op(stream_id);
        self.last_tlb_op = op;
        fence(Ordering::Release);
        if let Some(mmio) = self.mmio {
            mmio.write32(DART_TLB_OP_REG, op);
            let mut spins = 0u32;
            while (mmio.read32(DART_TLB_OP_REG) & DART_TLB_OP_BUSY) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                spins += 1;
            }
        }
        self.flush_count = self.flush_count.wrapping_add(1);
    }
}

impl Iommu for AppleDartIommu {
    fn map_dma(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        let pte = encode_dart_pte(pa, writable);
        self.table
            .insert(domain_id, iova, pa, len, writable, pte, DART_PAGE_MASK)?;
        if let Err(e) = self.map_hw_pages(domain_id, iova, pa, len, writable) {
            let _ = self.table.remove(domain_id, iova, len, DART_PAGE_MASK);
            return Err(e);
        }
        Ok(())
    }

    fn unmap_dma(&mut self, domain_id: u32, iova: u64, len: usize) -> Result<(), HalError> {
        self.table.remove(domain_id, iova, len, DART_PAGE_MASK)?;
        self.unmap_hw_pages(domain_id, iova, len);
        self.issue_tlb_flush(domain_id);
        Ok(())
    }

    fn flush_iotlb(&mut self, domain_id: u32) {
        self.issue_tlb_flush(domain_id);
    }
}
