use alloc::vec;
use alloc::vec::Vec;
use kernel_hal::Arch;

use super::live::LiveReclaimStats;
use super::live_transport::{LIVE_ZC_SLAB_STAGING_VA, log_nvme_swap_err};
use super::pass::execute_reclaim_pass;
use super::types::{PowerClass, ReclaimPolicyConfig, ReclaimProcessEntry};
use crate::demand_elf::{
    DEMAND_PAGE_SIZE, ZramPager, sample_encrypted_swap_pages, sample_reclaim_candidates,
};
use crate::mm::frame::BitmapFrameAllocator;
use crate::mm::swap_dma::{SwapBlockTransport, SwapDmaEngine};
use crate::mm::zram::{AllocSlabBackend, PortableZramSimd, ZRAM_PAGE_SIZE};

#[allow(clippy::too_many_arguments)]
pub(super) fn drain_zpool_batches<A, T>(
    policy: &ReclaimPolicyConfig,
    eff_used_pct: u8,
    pid: u32,
    power_class: PowerClass,
    skip_va: u64,
    stack_keep_lo: u64,
    tick: u64,
    zpool_cursor_va: &mut u64,
    procs: &mut [ReclaimProcessEntry<'_, A::PageTable>],
    alloc: &mut BitmapFrameAllocator,
    hhdm: u64,
    pager: &mut ZramPager<PortableZramSimd, AllocSlabBackend>,
    swap_engine: &mut SwapDmaEngine<PortableZramSimd>,
    transport: &mut T,
    stats: &mut LiveReclaimStats,
) where
    A: Arch,
    T: SwapBlockTransport<A::PageTable, BitmapFrameAllocator>,
{
    for _ in 0..4 {
        let zcands = sample_reclaim_candidates(
            procs[0].aspace,
            0,
            pid,
            power_class,
            zpool_cursor_va,
            skip_va,
            stack_keep_lo,
            64,
            tick,
            false,
            true,
        );
        if zcands.is_empty() {
            break;
        }
        match execute_reclaim_pass::<A, _, _, _, _, _>(
            policy,
            eff_used_pct,
            0,
            true,
            procs,
            &zcands,
            alloc,
            hhdm,
            pager,
            Some((swap_engine, transport, pid, LIVE_ZC_SLAB_STAGING_VA)),
        ) {
            Ok(ps) => {
                stats.reclaim_passes += 1;
                stats.swap_dma_slabs_flushed += ps.swap_dma_slabs_flushed as u64;
                stats.swap_dma_pages_offloaded += ps.swap_dma_pages_offloaded as u64;
                stats.swap_throttled_for_wear += ps.swap_throttled_for_wear as u64;
                if ps.swap_dma_slabs_flushed == 0 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn flush_incomp_batches<A, T, Log>(
    pid: u32,
    skip_va: u64,
    tick: u64,
    swap_cursor_va: &mut u64,
    procs: &mut [ReclaimProcessEntry<'_, A::PageTable>],
    alloc: &mut BitmapFrameAllocator,
    hhdm: u64,
    pager: &mut ZramPager<PortableZramSimd, AllocSlabBackend>,
    swap_engine: &mut SwapDmaEngine<PortableZramSimd>,
    transport: &mut T,
    stats: &mut LiveReclaimStats,
    log: &mut Log,
) where
    A: Arch,
    T: SwapBlockTransport<A::PageTable, BitmapFrameAllocator>,
    Log: FnMut(&str),
{
    let mut batch = swap_engine.take_tx_batch();
    let mut page_buf = vec![0u8; ZRAM_PAGE_SIZE];
    for _ in 0..4 {
        if pager.live_swap_extents() == 0 {
            break;
        }
        let incomp = sample_encrypted_swap_pages(procs[0].aspace, swap_cursor_va, 15, 512);
        if incomp.is_empty() {
            break;
        }
        batch.reset();
        let mut flushed_items = Vec::with_capacity(incomp.len());
        let page_arr: &mut [u8; ZRAM_PAGE_SIZE] = page_buf
            .as_mut_slice()
            .try_into()
            .expect("4 KiB swap staging buffer");
        for (va, ext, flags) in incomp {
            if va == (skip_va & !(DEMAND_PAGE_SIZE - 1)) {
                continue;
            }
            if pager.read_encrypted_swap(va, ext, page_arr).is_ok()
                && batch
                    .push_uncompressed_page(pid, va, flags, page_arr)
                    .is_ok()
            {
                flushed_items.push((va, ext));
            } else {
                break;
            }
        }
        page_arr.fill(0);
        if batch.entry_count() == 0 {
            break;
        }
        if swap_engine
            .flush_batch_64k(
                &mut batch,
                transport,
                pid,
                procs[0].pt,
                alloc,
                hhdm,
                LIVE_ZC_SLAB_STAGING_VA,
            )
            .is_ok()
        {
            let count = flushed_items.len() as u64;
            for (va, ext) in flushed_items {
                pager.free_encrypted_swap(ext);
                procs[0].aspace.clear_page_backing(va);
            }
            stats.swap_dma_slabs_flushed += 1;
            stats.swap_dma_pages_offloaded += count;
        } else {
            static INCOMP_LOGS: core::sync::atomic::AtomicU32 =
                core::sync::atomic::AtomicU32::new(0);
            let cnt = INCOMP_LOGS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if cnt < 6 || (cnt & 63) == 0 {
                log_nvme_swap_err("[live/inc]", cnt, tick, log);
            }
            break;
        }
    }
    swap_engine.return_tx_batch(batch);
}
