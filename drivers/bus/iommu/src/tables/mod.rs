mod acpi;
pub use acpi::*;

use kernel_hal::{FrameAllocator, HalError, PhysAddr};

/// Fixed zero-allocation DMA translation capacity per IOMMU instance.
pub const MAX_IOMMU_MAPPINGS: usize = 64;
/// Fixed command ring capacity for software mirror / offline inspection.
pub const CMD_RING_LEN: usize = 16;
/// Hardware DMA command ring entries (256 * 16B = 4 KiB single page).
pub const HW_CMD_RING_ENTRIES: usize = 256;
/// Pre-allocated physical frames per bound hardware IOMMU for multi-level I/O page tables.
pub(crate) const PT_POOL_CAPACITY: usize = 32;
/// Maximum simultaneously active hardware page-table domains per IOMMU instance.
pub(crate) const MAX_HW_DOMAINS: usize = 8;

pub(crate) const PAGE_SIZE_4K: usize = 4096;
pub(crate) const PAGE_MASK_4K: u64 = (PAGE_SIZE_4K as u64) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DmaMapping {
    valid: bool,
    domain_id: u32,
    iova: u64,
    pa: PhysAddr,
    len: usize,
    writable: bool,
    pte: u64,
}

impl DmaMapping {
    const EMPTY: Self = Self {
        valid: false,
        domain_id: 0,
        iova: 0,
        pa: PhysAddr::new(0),
        len: 0,
        writable: false,
        pte: 0,
    };

    #[inline]
    const fn overlaps(&self, domain_id: u32, iova: u64, len: usize) -> bool {
        if !self.valid || self.domain_id != domain_id {
            return false;
        }
        let a_start = self.iova;
        let a_end = self.iova.saturating_add(self.len as u64);
        let b_start = iova;
        let b_end = iova.saturating_add(len as u64);
        a_start < b_end && b_start < a_end
    }
}

/// Shared zero-allocation fixed-size IOVA -> PA translation table used by all IOMMU engines.
pub(crate) struct FixedIovaTable {
    entries: [DmaMapping; MAX_IOMMU_MAPPINGS],
}

impl FixedIovaTable {
    pub(crate) const fn new() -> Self {
        Self {
            entries: [DmaMapping::EMPTY; MAX_IOMMU_MAPPINGS],
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
        pte: u64,
        page_mask: u64,
    ) -> Result<(), HalError> {
        if len == 0
            || (iova & page_mask) != 0
            || (pa.as_u64() & page_mask) != 0
            || ((len as u64) & page_mask) != 0
        {
            return Err(HalError::InvalidAlignment);
        }
        if iova.checked_add(len as u64).is_none() || pa.as_u64().checked_add(len as u64).is_none() {
            return Err(HalError::InvalidAlignment);
        }

        let mut free_slot: Option<usize> = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.overlaps(domain_id, iova, len) {
                return Err(HalError::AlreadyMapped);
            }
            if !entry.valid && free_slot.is_none() {
                free_slot = Some(idx);
            }
        }

        let slot = free_slot.ok_or(HalError::Exhausted)?;
        self.entries[slot] = DmaMapping {
            valid: true,
            domain_id,
            iova,
            pa,
            len,
            writable,
            pte,
        };
        Ok(())
    }

    pub(crate) fn remove(
        &mut self,
        domain_id: u32,
        iova: u64,
        len: usize,
        page_mask: u64,
    ) -> Result<(), HalError> {
        if len == 0 || (iova & page_mask) != 0 || ((len as u64) & page_mask) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        for entry in self.entries.iter_mut() {
            if entry.valid && entry.domain_id == domain_id && entry.iova == iova && entry.len == len
            {
                *entry = DmaMapping::EMPTY;
                return Ok(());
            }
        }
        Err(HalError::NotMapped)
    }

    pub(crate) fn translate(&self, domain_id: u32, iova: u64) -> Option<PhysAddr> {
        for entry in self.entries.iter() {
            if entry.valid && entry.domain_id == domain_id {
                let end = entry.iova.saturating_add(entry.len as u64);
                if iova >= entry.iova && iova < end {
                    let offset = iova - entry.iova;
                    return Some(PhysAddr::new(entry.pa.as_u64() + offset));
                }
            }
        }
        None
    }

    pub(crate) fn lookup_pte(&self, domain_id: u32, iova: u64) -> Option<u64> {
        for entry in self.entries.iter() {
            if entry.valid && entry.domain_id == domain_id {
                let end = entry.iova.saturating_add(entry.len as u64);
                if iova >= entry.iova && iova < end {
                    return Some(entry.pte);
                }
            }
        }
        None
    }

    pub(crate) fn count(&self) -> usize {
        let mut n = 0usize;
        for entry in self.entries.iter() {
            if entry.valid {
                n += 1;
            }
        }
        n
    }
}

/// Zero-alloc physical page-table frame pool populated during `bind_hardware`.
#[derive(Clone, Copy)]
pub(crate) struct PtFramePool<const N: usize> {
    pub(crate) frames: [u64; N],
    pub(crate) len: usize,
    pub(crate) used: usize,
}

impl<const N: usize> PtFramePool<N> {
    pub(crate) const fn empty() -> Self {
        Self {
            frames: [0; N],
            len: 0,
            used: 0,
        }
    }

    pub(crate) fn alloc_zeroed(
        &mut self,
        hhdm_offset: u64,
        page_bytes: usize,
    ) -> Result<u64, HalError> {
        if self.used >= self.len {
            return Err(HalError::OutOfMemory);
        }
        let pa = self.frames[self.used];
        self.used += 1;
        unsafe {
            core::ptr::write_bytes((hhdm_offset + pa) as *mut u8, 0, page_bytes);
        }
        Ok(pa)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DomainRoot {
    pub(crate) valid: bool,
    pub(crate) domain_id: u32,
    pub(crate) root_phys: u64,
}

impl DomainRoot {
    pub(crate) const EMPTY: Self = Self {
        valid: false,
        domain_id: 0,
        root_phys: 0,
    };
}

pub(crate) fn find_domain_root(roots: &[DomainRoot; MAX_HW_DOMAINS], domain_id: u32) -> Option<u64> {
    for r in roots {
        if r.valid && r.domain_id == domain_id {
            return Some(r.root_phys);
        }
    }
    None
}

pub(crate) fn get_or_alloc_domain_root<const N: usize>(
    roots: &mut [DomainRoot; MAX_HW_DOMAINS],
    pool: &mut PtFramePool<N>,
    hhdm_offset: u64,
    page_bytes: usize,
    domain_id: u32,
) -> Result<u64, HalError> {
    if let Some(root) = find_domain_root(roots, domain_id) {
        return Ok(root);
    }
    for r in roots.iter_mut() {
        if !r.valid {
            let pa = pool.alloc_zeroed(hhdm_offset, page_bytes)?;
            *r = DomainRoot {
                valid: true,
                domain_id,
                root_phys: pa,
            };
            return Ok(pa);
        }
    }
    Err(HalError::Exhausted)
}

pub(crate) fn alloc_zero_4k<FA: FrameAllocator>(
    hhdm_offset: u64,
    alloc: &mut FA,
) -> Result<u64, HalError> {
    let pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
    unsafe { core::ptr::write_bytes((hhdm_offset + pa) as *mut u8, 0, PAGE_SIZE_4K) };
    Ok(pa)
}

// ============================================================================
// Real ACPI IVRS (AMD-Vi) and ACPI IORT (ARM SMMUv3) Table Parsers
// ============================================================================

