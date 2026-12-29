//! RX Page-Flip pool and 0-copy PTE swap poll path.

use super::channel::ZeroCopyDmaChannel;
use super::types::*;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{DmaCoherency, FrameAllocator, Iommu, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr};

/// Fixed-capacity pool of pre-zeroed 4 KiB physical pages used by the RX page-flip allocator.
pub struct RxPageFlipPool<const CAP: usize = ZC_RX_POOL_CAP> {
    pages: [PhysAddr; CAP],
    len: usize,
}

impl<const CAP: usize> RxPageFlipPool<CAP> {
    pub const fn new() -> Self {
        Self {
            pages: [PhysAddr(0); CAP],
            len: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn capacity(&self) -> usize {
        CAP
    }

    /// Zeroes `pa` and pushes it into the spare RX page pool if capacity remains.
    pub fn push_zeroed(&mut self, pa: PhysAddr, hhdm_offset: u64) -> bool {
        if self.len >= CAP || (pa.as_u64() & ZC_PAGE_MASK) != 0 {
            return false;
        }
        unsafe {
            core::ptr::write_bytes(
                hhdm_offset.wrapping_add(pa.as_u64()) as *mut u8,
                0,
                ZC_PAGE_SIZE,
            );
        }
        self.pages[self.len] = pa;
        self.len += 1;
        true
    }

    /// Pops a pre-zeroed 4 KiB physical page from the pool.
    pub fn pop(&mut self) -> Option<PhysAddr> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        let pa = self.pages[self.len];
        self.pages[self.len] = PhysAddr(0);
        Some(pa)
    }

    /// Fills up to `target_len` spare zeroed pages from `alloc`.
    pub fn refill<FA: FrameAllocator>(
        &mut self,
        target_len: usize,
        hhdm_offset: u64,
        alloc: &mut FA,
    ) -> usize {
        let goal = target_len.min(CAP);
        let mut added = 0;
        while self.len < goal {
            let Some(pa) = alloc.alloc_frame() else {
                break;
            };
            if !self.push_zeroed(pa, hhdm_offset) {
                alloc.dealloc_frame(pa);
                break;
            }
            added += 1;
        }
        added
    }

    /// Drains all spare pool pages back to `alloc`.
    pub fn drain<FA: FrameAllocator>(&mut self, alloc: &mut FA) -> usize {
        let mut freed = 0;
        while let Some(pa) = self.pop() {
            alloc.dealloc_frame(pa);
            freed += 1;
        }
        freed
    }
}

/// Shared `#![no_std]` CRTP zero-copy DMA channel engine.
///
/// Manages:
/// - Per-channel IOMMU-isolated RX/TX descriptor rings & slot IOVA apertures
/// - Zero-copy RX page-flip PTE swapping + pre-zeroed RX pool replenishment
/// - Zero-copy TX COW pinning + concurrent user-write fault splitting + IRQ completion unpin
/// - Direct IRQ completion wakeup dispatch (zero busy-spin)
/// - Live MMIO/IOMMU binding and detached mock-DMA mode transitions

impl<Hw: ZeroCopyDmaHw, D: DmaCoherency, I: Iommu, const RING_CAP: usize>
    ZeroCopyDmaChannel<Hw, D, I, RING_CAP>
{
    /// Zero-copy RX page-flip: swaps a completed 4 KiB hardware RX DMA page straight into
    /// `user_va`'s page-table entry (`0` bytes copied) and replenishes the hardware RX descriptor
    /// with a fresh zeroed 4 KiB page from the pool (or allocator).
    pub fn poll_rx_page_flip<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<ZcRxCompletion>, ZcDmaError> {
        if caller_pid != self.domain.owner_pid {
            self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
            return Err(ZcDmaError::CrossProcessAccessDenied);
        }
        if (user_va.as_u64() & ZC_PAGE_MASK) != 0 {
            return Err(ZcDmaError::InvalidAlignment);
        }

        let idx = self.rx_head;
        let desc = unsafe {
            let ring =
                core::slice::from_raw_parts(self.rx_ring_virt as *const Hw::RxDesc, self.ring_len);
            core::ptr::read_volatile(&ring[idx])
        };
        let Some(meta) = Hw::decode_rx_desc(&desc) else {
            return Ok(None);
        };
        fence(Ordering::Acquire);

        let completed_pa = self.rx_slot_pa[idx];
        let slot_iova = self.rx_slot_iova(idx);

        // Acquire a fresh zeroed 4 KiB replenishment page BEFORE mutating IOMMU/PTEs.
        let (fresh_pa, from_pool) = if let Some(pooled) = self.rx_pool.pop() {
            (pooled, true)
        } else {
            let pa = alloc.alloc_frame().ok_or(ZcDmaError::OutOfMemory)?;
            unsafe {
                core::ptr::write_bytes(
                    hhdm_offset.wrapping_add(pa.as_u64()) as *mut u8,
                    0,
                    ZC_PAGE_SIZE,
                );
            }
            (pa, false)
        };

        // Invalidate CPU cache lines before userspace reads the flipped DMA page.
        D::invalidate_from_device(
            VirtAddr::new(hhdm_offset.wrapping_add(completed_pa.as_u64())),
            ZC_PAGE_SIZE,
        );

        // Revoke hardware IOMMU access to `completed_pa` before flipping it into userspace!
        if let Err(err) = iommu.unmap_dma(self.domain.domain_id, slot_iova, ZC_PAGE_SIZE) {
            if from_pool {
                let _ = self.rx_pool.push_zeroed(fresh_pa, hhdm_offset);
            } else {
                alloc.dealloc_frame(fresh_pa);
            }
            return Err(ZcDmaError::from(err));
        }
        self.rx_slot_mapped[idx] = false;

        // Swap the user PTE at `user_va` to point directly at `completed_pa` (0 byte copy!).
        let replaced_user_pa = pt.translate(user_va);
        if replaced_user_pa.is_some()
            && let Err(err) = pt.unmap(user_va)
        {
            let _ = iommu.map_dma(
                self.domain.domain_id,
                slot_iova,
                completed_pa,
                ZC_PAGE_SIZE,
                true,
            );
            self.rx_slot_mapped[idx] = true;
            iommu.flush_iotlb(self.domain.domain_id);
            if from_pool {
                let _ = self.rx_pool.push_zeroed(fresh_pa, hhdm_offset);
            } else {
                alloc.dealloc_frame(fresh_pa);
            }
            return Err(ZcDmaError::from(err));
        }
        if let Err(err) = pt.map(user_va, completed_pa, user_flags, PageSize::Base, alloc) {
            if let Some(old_pa) = replaced_user_pa {
                let _ = pt.map(user_va, old_pa, user_flags, PageSize::Base, alloc);
            }
            let _ = iommu.map_dma(
                self.domain.domain_id,
                slot_iova,
                completed_pa,
                ZC_PAGE_SIZE,
                true,
            );
            self.rx_slot_mapped[idx] = true;
            iommu.flush_iotlb(self.domain.domain_id);
            if from_pool {
                let _ = self.rx_pool.push_zeroed(fresh_pa, hhdm_offset);
            } else {
                alloc.dealloc_frame(fresh_pa);
            }
            return Err(ZcDmaError::from(err));
        }
        PT::flush_page_local(user_va);

        // Replenish the hardware RX descriptor slot with `fresh_pa` and re-arm IOMMU.
        iommu.map_dma(
            self.domain.domain_id,
            slot_iova,
            fresh_pa,
            ZC_PAGE_SIZE,
            true,
        )?;
        iommu.flush_iotlb(self.domain.domain_id);

        self.rx_slot_pa[idx] = fresh_pa;
        self.rx_slot_mapped[idx] = true;
        unsafe {
            let ring = core::slice::from_raw_parts_mut(
                self.rx_ring_virt as *mut Hw::RxDesc,
                self.ring_len,
            );
            core::ptr::write_volatile(&mut ring[idx], Hw::encode_rx_desc(slot_iova));
        }
        fence(Ordering::Release);
        self.hw.hw_ring_rx_doorbell(idx as u16);

        self.rx_head = (idx + 1) % self.ring_len;
        self.stats.rx_page_flips = self.stats.rx_page_flips.saturating_add(1);
        if from_pool {
            self.stats.rx_pool_hits = self.stats.rx_pool_hits.saturating_add(1);
        } else {
            self.stats.rx_pool_misses = self.stats.rx_pool_misses.saturating_add(1);
        }

        Ok(Some(ZcRxCompletion {
            phys_addr: completed_pa,
            slot_iova,
            user_va,
            len: meta.len,
            offset: meta.offset,
            csum_good: meta.csum_good,
            replaced_user_pa,
            bytes_copied: 0,
        }))
    }

}
