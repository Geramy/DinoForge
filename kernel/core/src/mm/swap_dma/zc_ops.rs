//! Shared zero-`dyn` 64 KiB `ZeroCopyBlockChannel` TX COW-pin and RX page-flip helpers.

use alloc::vec::Vec;

use kernel_driver_kit::zc_dma_crtp::{
    ZC_USER_RW_FLAGS, ZcIrqWakeSink, ZeroCopyBlockChannel, stage_block_extent_run,
};
use kernel_hal::{FrameAllocator, PageSize, PageTable, PhysAddr, VirtAddr, crc32c_sw};

use super::key::SwapDmaError;
use super::slab::{SWAP_SLAB_BYTES, SWAP_SLAB_PAGES, SwapSlabBuffer};
use crate::mm::zram::ZRAM_PAGE_SIZE;

fn rollback_mapped<PT: PageTable, FA: FrameAllocator>(
    pt: &mut PT,
    alloc: &mut FA,
    mapped: Vec<(u64, PhysAddr)>,
) {
    for (va, pa) in mapped {
        let _ = pt.unmap(VirtAddr::new(va));
        alloc.dealloc_frame(pa);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn zc_write_slab_64k<C, W, PT, FA>(
    ch: &mut C,
    iommu: &mut C::IommuDev,
    wake_sink: &W,
    channel_id: usize,
    owner_pid: u32,
    hhdm_offset: u64,
    lba_start: u64,
    slab: &SwapSlabBuffer,
    pt: &mut PT,
    alloc: &mut FA,
    slab_va: u64,
    pump: &mut impl FnMut(&mut C, usize),
) -> Result<usize, SwapDmaError>
where
    C: ZeroCopyBlockChannel,
    W: ZcIrqWakeSink,
    PT: PageTable,
    FA: FrameAllocator,
{
    let ssz = ch.sector_size_bytes().max(512) as usize;
    let sectors_per_page = (ZRAM_PAGE_SIZE / ssz) as u64;
    let total_sectors = (SWAP_SLAB_BYTES / ssz) as u64;
    if lba_start.saturating_add(total_sectors) > ch.capacity_sectors() {
        return Err(SwapDmaError::LbaOutOfBounds);
    }

    let ring_cap = ch.ring_capacity().max(1);
    let mut page_idx = 0usize;
    let mut cmds = 0usize;

    while page_idx < SWAP_SLAB_PAGES {
        let batch_end = (page_idx + ring_cap).min(SWAP_SLAB_PAGES);
        let mut mapped: Vec<(u64, PhysAddr)> = Vec::with_capacity(batch_end - page_idx);

        for p in page_idx..batch_end {
            let Some(pa) = alloc.alloc_frame() else {
                rollback_mapped(pt, alloc, mapped);
                return Err(SwapDmaError::OutOfMemory);
            };
            unsafe {
                core::ptr::copy_nonoverlapping(
                    slab.bytes.as_ptr().add(p * ZRAM_PAGE_SIZE),
                    (hhdm_offset + pa.as_u64()) as *mut u8,
                    ZRAM_PAGE_SIZE,
                );
            }
            let va = slab_va + (p as u64) * (ZRAM_PAGE_SIZE as u64);
            if pt
                .map(VirtAddr::new(va), pa, ZC_USER_RW_FLAGS, PageSize::Base, alloc)
                .is_err()
            {
                alloc.dealloc_frame(pa);
                rollback_mapped(pt, alloc, mapped);
                return Err(SwapDmaError::DmaFailed);
            }
            mapped.push((va, pa));

            let lba = lba_start + (p as u64) * sectors_per_page;
            if ch
                .submit_write_vmo_cow_pin(
                    owner_pid,
                    lba,
                    VirtAddr::new(va),
                    0,
                    ZRAM_PAGE_SIZE,
                    hhdm_offset,
                    crc32c_sw,
                    pt,
                    alloc,
                    iommu,
                )
                .is_err()
            {
                rollback_mapped(pt, alloc, mapped);
                return Err(SwapDmaError::DmaFailed);
            }
            cmds += 1;
        }

        pump(ch, batch_end - page_idx);
        let _ = ch.on_irq_targeted(wake_sink, channel_id);
        ch.reclaim_write_completions(ZC_USER_RW_FLAGS, pt, alloc, iommu)
            .map_err(|_| SwapDmaError::DmaFailed)?;
        rollback_mapped(pt, alloc, mapped);
        page_idx = batch_end;
    }

    Ok(cmds)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn zc_read_slab_64k<C, W, PT, FA>(
    ch: &mut C,
    iommu: &mut C::IommuDev,
    wake_sink: &W,
    channel_id: usize,
    cursor: &mut usize,
    owner_pid: u32,
    hhdm_offset: u64,
    lba_start: u64,
    slab: &mut SwapSlabBuffer,
    pt: &mut PT,
    alloc: &mut FA,
    slab_va: u64,
    pump: &mut impl FnMut(&mut C, usize),
) -> Result<usize, SwapDmaError>
where
    C: ZeroCopyBlockChannel,
    W: ZcIrqWakeSink,
    PT: PageTable,
    FA: FrameAllocator,
{
    let ssz = ch.sector_size_bytes().max(512) as usize;
    let sectors_per_page = (ZRAM_PAGE_SIZE / ssz) as u64;
    let total_sectors = (SWAP_SLAB_BYTES / ssz) as u64;
    if lba_start.saturating_add(total_sectors) > ch.capacity_sectors() {
        return Err(SwapDmaError::LbaOutOfBounds);
    }

    let ring_cap = ch.ring_capacity().max(1);
    let mut page_idx = 0usize;
    let mut cmds = 0usize;

    while page_idx < SWAP_SLAB_PAGES {
        let chunk = (SWAP_SLAB_PAGES - page_idx).min(ring_cap);
        let start_lba = lba_start + (page_idx as u64) * sectors_per_page;
        let staged = stage_block_extent_run(ch, *cursor % ring_cap, start_lba, chunk as u32)
            .map_err(|_| SwapDmaError::DmaFailed)?;
        *cursor = (*cursor + staged) % ring_cap;
        cmds += staged;

        pump(ch, chunk);
        let _ = ch.on_irq_targeted(wake_sink, channel_id);

        for off in 0..chunk {
            let p = page_idx + off;
            let va = VirtAddr::new(slab_va + (p as u64) * (ZRAM_PAGE_SIZE as u64));
            let Some(comp) = ch
                .complete_read_to_vmo_page(
                    owner_pid,
                    va,
                    ZC_USER_RW_FLAGS,
                    hhdm_offset,
                    None,
                    crc32c_sw,
                    pt,
                    alloc,
                    iommu,
                )
                .map_err(|_| SwapDmaError::DmaFailed)?
            else {
                return Err(SwapDmaError::DmaFailed);
            };
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (hhdm_offset + comp.dma.phys_addr.as_u64()) as *const u8,
                    slab.bytes.as_mut_ptr().add(p * ZRAM_PAGE_SIZE),
                    ZRAM_PAGE_SIZE,
                );
            }
            let _ = pt.unmap(va);
            alloc.dealloc_frame(comp.dma.phys_addr);
        }
        page_idx += chunk;
    }

    Ok(cmds)
}

impl<S: crate::mm::zram::ZramSimdBackend> super::engine::SwapDmaEngine<S> {
    /// Retires all swapped page entries for `pid` inside `[start_va, end_va)` on `munmap`/`exit`.
    pub fn retire_pid_range(&mut self, pid: u32, start_va: u64, end_va: u64) -> usize {
        let lo = start_va & !((ZRAM_PAGE_SIZE as u64) - 1);
        let hi = end_va.saturating_add((ZRAM_PAGE_SIZE as u64) - 1) & !((ZRAM_PAGE_SIZE as u64) - 1);
        if lo >= hi {
            return 0;
        }
        let entries: Vec<(u64, super::SwappedPageRef)> = self
            .page_index
            .range((pid, lo)..(pid, hi))
            .map(|(&(_, va), &r)| (va, r))
            .collect();
        let retired = entries.len();
        for (va, r) in entries {
            self.prefetch_cache.remove_key(pid, va);
            self.retire_page_entry(pid, va, r);
        }
        retired
    }

    /// Returns the starting LBA of the 64 KiB slab currently backing `(pid, page_va)`, if any.
    pub fn slab_lba_for_page(&self, pid: u32, page_va: u64) -> Option<u64> {
        let aligned = page_va & !((ZRAM_PAGE_SIZE as u64) - 1);
        let r = self.page_index.get(&(pid, aligned))?;
        self.slabs.get(&r.slab_id).map(|s| s.lba_start)
    }
}
