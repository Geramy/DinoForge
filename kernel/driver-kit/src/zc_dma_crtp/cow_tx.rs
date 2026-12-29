//! TX COW-Pin submission, fault-time private page copy, and completion reclamation.

use super::channel::ZeroCopyDmaChannel;
use super::types::*;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{DmaCoherency, FrameAllocator, Iommu, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr};

impl<Hw: ZeroCopyDmaHw, D: DmaCoherency, I: Iommu, const RING_CAP: usize>
    ZeroCopyDmaChannel<Hw, D, I, RING_CAP>
{
    /// Zero-copy TX COW-pin: pins a user VMO page read-only (COW) in both the user page table
    /// and the IOMMU (`writable = false`), enqueues the TX descriptor onto the hardware ring,
    /// and rings the TX doorbell without copying any payload bytes or busy-spinning.
    pub fn submit_tx_cow_pin<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        offset: usize,
        len: usize,
        flags: ZcTxFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxSubmission, ZcDmaError> {
        if caller_pid != self.domain.owner_pid {
            self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
            return Err(ZcDmaError::CrossProcessAccessDenied);
        }
        if (user_va.as_u64() & ZC_PAGE_MASK) != 0
            || len == 0
            || offset.saturating_add(len) > ZC_PAGE_SIZE
        {
            return Err(ZcDmaError::InvalidAlignment);
        }
        if self.tx_in_flight_count >= self.ring_len {
            return Err(ZcDmaError::RingFull);
        }

        let pinned_pa = pt.translate(user_va).ok_or(ZcDmaError::PageNotMapped)?;

        // Locate existing COW pin entry or reserve a new one before mutating PTEs.
        let pin_idx = self.find_or_alloc_cow_pin(pinned_pa, user_va)?;
        let already_pinned = self.cow_pins[pin_idx].pin_count > 0;
        if !already_pinned {
            pt.protect_page(user_va, ZC_USER_RO_FLAGS, alloc)?;
            PT::flush_page_local(user_va);
        }

        D::clean_for_device(
            VirtAddr::new(hhdm_offset.wrapping_add(pinned_pa.as_u64()) + offset as u64),
            len,
        );

        let idx = self.tx_tail;
        let slot_iova = self.tx_slot_iova(idx);
        // Map strictly read-only (`writable = false`) into the channel's IOMMU domain!
        if let Err(err) = iommu.map_dma(
            self.domain.domain_id,
            slot_iova,
            pinned_pa,
            ZC_PAGE_SIZE,
            false,
        ) {
            if !already_pinned {
                let _ = pt.protect_page(user_va, ZC_USER_RW_FLAGS, alloc);
                PT::flush_page_local(user_va);
                self.cow_pins[pin_idx] = CowPinEntry::EMPTY;
            }
            return Err(ZcDmaError::from(err));
        }
        iommu.flush_iotlb(self.domain.domain_id);

        self.cow_pins[pin_idx].active = true;
        self.cow_pins[pin_idx].phys_addr = pinned_pa;
        self.cow_pins[pin_idx].user_va = user_va;
        self.cow_pins[pin_idx].pin_count = self.cow_pins[pin_idx].pin_count.saturating_add(1);

        self.tx_slots[idx] = TxSlotEntry {
            active: true,
            pinned_pa,
            slot_iova,
            user_va,
            cow_faulted: false,
        };

        let desc = Hw::encode_tx_desc(slot_iova + offset as u64, len as u16, flags);
        unsafe {
            let ring = core::slice::from_raw_parts_mut(
                self.tx_ring_virt as *mut Hw::TxDesc,
                self.ring_len,
            );
            core::ptr::write_volatile(&mut ring[idx], desc);
        }
        fence(Ordering::Release);

        self.tx_tail = (idx + 1) % self.ring_len;
        self.tx_in_flight_count += 1;
        self.hw.hw_ring_tx_doorbell(self.tx_tail as u16);
        self.stats.tx_cow_pins = self.stats.tx_cow_pins.saturating_add(1);

        Ok(ZcTxSubmission {
            slot_idx: idx,
            slot_iova,
            pinned_pa,
            bytes_copied: 0,
        })
    }

    fn find_or_alloc_cow_pin(
        &self,
        phys_addr: PhysAddr,
        user_va: VirtAddr,
    ) -> Result<usize, ZcDmaError> {
        let mut free_idx = None;
        for (i, entry) in self.cow_pins.iter().enumerate() {
            if entry.active && entry.phys_addr == phys_addr && entry.user_va == user_va {
                return Ok(i);
            }
            if !entry.active && free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        free_idx.ok_or(ZcDmaError::RingFull)
    }

    /// Resolves a concurrent user write fault on a TX COW-pinned page by allocating a private
    /// writable copy for the user PTE while keeping the hardware DMA / IOMMU bound to the original
    /// read-only pinned page until TX completion.
    pub fn handle_tx_cow_write_fault<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        fault_va: VirtAddr,
        user_rw_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
    ) -> Result<ZcCowFaultResolution, ZcDmaError> {
        if caller_pid != self.domain.owner_pid {
            self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
            return Err(ZcDmaError::CrossProcessAccessDenied);
        }
        let page_va = VirtAddr::new(fault_va.as_u64() & !ZC_PAGE_MASK);
        let Some(pin_idx) = self
            .cow_pins
            .iter()
            .position(|e| e.active && e.user_va == page_va && e.pin_count > 0)
        else {
            return Err(ZcDmaError::PageNotPinned);
        };
        let old_pa = self.cow_pins[pin_idx].phys_addr;
        let new_pa = alloc.alloc_frame().ok_or(ZcDmaError::OutOfMemory)?;

        // Copy only on actual concurrent user mutation so the in-flight DMA buffer stays immutable.
        unsafe {
            let src = hhdm_offset.wrapping_add(old_pa.as_u64()) as *const u8;
            let dst = hhdm_offset.wrapping_add(new_pa.as_u64()) as *mut u8;
            core::ptr::copy_nonoverlapping(src, dst, ZC_PAGE_SIZE);
        }

        if let Err(err) = pt.unmap(page_va) {
            alloc.dealloc_frame(new_pa);
            return Err(ZcDmaError::from(err));
        }
        if let Err(err) = pt.map(page_va, new_pa, user_rw_flags, PageSize::Base, alloc) {
            let _ = pt.map(page_va, old_pa, ZC_USER_RO_FLAGS, PageSize::Base, alloc);
            alloc.dealloc_frame(new_pa);
            return Err(ZcDmaError::from(err));
        }
        PT::flush_page_local(page_va);

        self.cow_pins[pin_idx].cow_faulted = true;
        for slot in self.tx_slots.iter_mut() {
            if slot.active && slot.pinned_pa == old_pa && slot.user_va == page_va {
                slot.cow_faulted = true;
            }
        }
        self.stats.tx_cow_fault_splits = self.stats.tx_cow_fault_splits.saturating_add(1);

        Ok(ZcCowFaultResolution {
            fault_va: page_va,
            old_pinned_pa: old_pa,
            new_writable_pa: new_pa,
        })
    }

    /// Reclaims completed TX descriptors (typically invoked after a TX-complete IRQ), unmapping
    /// their IOMMU IOVAs and releasing COW pins (restoring user RW PTEs or freeing split COW pages).
    pub fn reclaim_tx_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxCompleteSummary, ZcDmaError> {
        let mut summary = ZcTxCompleteSummary::default();

        while self.tx_in_flight_count > 0 {
            let idx = self.tx_head;
            let desc = unsafe {
                let ring = core::slice::from_raw_parts(
                    self.tx_ring_virt as *const Hw::TxDesc,
                    self.ring_len,
                );
                core::ptr::read_volatile(&ring[idx])
            };
            if !Hw::tx_desc_done(&desc) {
                break;
            }
            fence(Ordering::Acquire);

            let slot = self.tx_slots[idx];
            if slot.active {
                iommu.unmap_dma(self.domain.domain_id, slot.slot_iova, ZC_PAGE_SIZE)?;

                if let Some(pin_idx) = self
                    .cow_pins
                    .iter()
                    .position(|e| e.active && e.phys_addr == slot.pinned_pa && e.user_va == slot.user_va)
                {
                    let pin = &mut self.cow_pins[pin_idx];
                    pin.pin_count = pin.pin_count.saturating_sub(1);
                    if pin.pin_count == 0 {
                        let was_cow_faulted = pin.cow_faulted || slot.cow_faulted;
                        let pinned_pa = pin.phys_addr;
                        let user_va = pin.user_va;
                        *pin = CowPinEntry::EMPTY;
                        summary.unpinned_pages += 1;

                        if was_cow_faulted {
                            // User already holds a private writable copy; old pinned page can be freed.
                            alloc.dealloc_frame(pinned_pa);
                            summary.freed_cow_pages += 1;
                        } else if pt.translate(user_va) == Some(pinned_pa) {
                            pt.protect_page(user_va, user_rw_flags, alloc)?;
                            PT::flush_page_local(user_va);
                            summary.restored_rw_pages += 1;
                        }
                    }
                }
                self.tx_slots[idx] = TxSlotEntry::EMPTY;
            }

            self.tx_head = (idx + 1) % self.ring_len;
            self.tx_in_flight_count -= 1;
            self.stats.tx_completions = self.stats.tx_completions.saturating_add(1);
            summary.completed_count += 1;
        }

        if summary.completed_count > 0 {
            iommu.flush_iotlb(self.domain.domain_id);
        }

        Ok(summary)
    }

}
