use alloc::vec::Vec;
use kernel_hal::{Arch, FrameAllocator, PageTable};

use super::types::{
    MemoryPressureLevel, PowerClass, ReclaimCandidate, ReclaimPassStats, ReclaimPolicyConfig,
    ReclaimProcessEntry,
};
use crate::demand_elf::{
    EvictAnonOutcome, PageBacking, ZHandle, ZramPager, evict_clean_file_page, evict_cold_anon_page,
};
use crate::mm::swap_dma::{
    SWAP_MAX_PAGES_PER_SLAB, SwapBlockTransport, SwapDmaEngine, SwapDmaError,
};
use crate::mm::zram::{SlabBackend, ZramSimdBackend};

/// Executes a full 3-step, priority- and flash-wear-aware memory reclamation pass across `procs`:
/// 1. Drops clean `VmoMapFile` pages first (`0` I/O via [`evict_clean_file_page`]).
/// 2. Compresses cold `Opportunistic`/`Background`/`InactiveTab`/`Interactive` anonymous pages into
///    `ZPool` via [`evict_cold_anon_page`].
/// 3. Above high-watermark (when not throttled by `Saver`/`Ultra` or `Sdmmc`), packs cold
///    compressed `ZPool` pages into 64 KiB encrypted slabs and offloads via [`SwapDmaEngine`].
#[allow(clippy::too_many_arguments)]
pub fn execute_reclaim_pass<A, FA, S, B, T, PT>(
    config: &ReclaimPolicyConfig,
    used_ram_pct: u8,
    target_frames: usize,
    offload_zram_above_high: bool,
    procs: &mut [ReclaimProcessEntry<'_, PT>],
    candidates: &[ReclaimCandidate],
    alloc: &mut FA,
    hhdm_offset: u64,
    pager: &mut ZramPager<S, B>,
    mut swap_ctx: Option<(&mut SwapDmaEngine<S>, &mut T, u32, u64)>,
) -> Result<ReclaimPassStats, SwapDmaError>
where
    A: Arch<PageTable = PT>,
    FA: FrameAllocator,
    S: ZramSimdBackend,
    B: SlabBackend,
    T: SwapBlockTransport<PT, FA>,
    PT: PageTable,
{
    let pressure = config.classify_pressure(used_ram_pct);
    let decision = config.evaluate(pressure);
    let mut stats = ReclaimPassStats {
        pressure: Some(pressure),
        ..ReclaimPassStats::default()
    };

    if target_frames == 0 && !offload_zram_above_high {
        return Ok(stats);
    }
    if matches!(pressure, MemoryPressureLevel::Normal) {
        for c in candidates {
            if c.power_class == PowerClass::Critical {
                stats.critical_pages_protected += 1;
            }
        }
        return Ok(stats);
    }

    let mut eligible: Vec<ReclaimCandidate> = Vec::with_capacity(candidates.len());
    for &c in candidates {
        if c.power_class == PowerClass::Critical && !decision.allow_critical {
            stats.critical_pages_protected += 1;
            continue;
        }
        if c.proc_idx < procs.len() {
            eligible.push(c);
        }
    }

    eligible.sort_by(|a, b| {
        a.priority_rank()
            .cmp(&b.priority_rank())
            .then_with(|| b.cold_age_ticks.cmp(&a.cold_age_ticks))
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.page_va.cmp(&b.page_va))
    });

    // Step 1: Clean VmoMapFile pages FIRST (0 write I/O).
    if decision.allow_clean_file_drop {
        for &c in &eligible {
            if stats.frames_reclaimed >= target_frames {
                break;
            }
            if !c.is_clean_file_backed || !c.is_resident {
                continue;
            }
            let proc_entry = &mut procs[c.proc_idx];
            if evict_clean_file_page::<A, FA, S, B>(
                proc_entry.aspace,
                proc_entry.pt,
                alloc,
                pager,
                c.page_va,
            )
            .is_ok()
            {
                stats.clean_file_dropped += 1;
                stats.frames_reclaimed += 1;
            }
        }
    }

    // Step 2: Compress cold anonymous/private pages into DinoZRam (ZPool).
    if decision.allow_zram_compress && stats.frames_reclaimed < target_frames {
        for &c in &eligible {
            if stats.frames_reclaimed >= target_frames {
                break;
            }
            if c.is_clean_file_backed || !c.is_resident {
                continue;
            }
            let proc_entry = &mut procs[c.proc_idx];
            if let Ok(outcome) = evict_cold_anon_page::<A, FA, S, B>(
                proc_entry.aspace,
                proc_entry.pt,
                alloc,
                hhdm_offset,
                pager,
                c.page_va,
            ) {
                stats.frames_reclaimed += 1;
                match outcome {
                    EvictAnonOutcome::ZeroElided => stats.zram_zero_elided += 1,
                    EvictAnonOutcome::Compressed { .. } => stats.zram_compressed += 1,
                    EvictAnonOutcome::EncryptedSwapBypass => {
                        stats.zram_incompressible_bypassed += 1;
                    }
                }
            }
        }
    }

    // Step 3: Batch-DMA 64 KiB encrypted swap offload ONLY above high watermark and when allowed.
    let want_swap_offload =
        offload_zram_above_high || (stats.frames_reclaimed < target_frames);
    if want_swap_offload && pressure >= MemoryPressureLevel::High {
        if !decision.allow_flash_swap {
            // Protected flash wear / battery saver: count throttled attempts, zero SSD/SD writes!
            stats.swap_throttled_for_wear += 1;
            return Ok(stats);
        }

        if let Some((swap_engine, transport, dma_pid, staging_slab_va)) = swap_ctx.as_mut() {
            let mut batch = swap_engine.take_tx_batch();
            let mut pending: Vec<(usize, u32, u64, ZHandle)> = Vec::new();

            for &c in &eligible {
                if pending.len() >= SWAP_MAX_PAGES_PER_SLAB {
                    break;
                }
                let proc_entry = &procs[c.proc_idx];
                if let Some(PageBacking::Compressed(ZHandle::Pool(handle))) =
                    proc_entry.aspace.page_backing(c.page_va)
                    && let Ok(compressed) = pager.zpool().get_slice(handle)
                {
                    match batch.push_compressed_page(
                        c.pid,
                        c.page_va,
                        c.prot_flags,
                        compressed,
                    ) {
                        Ok(_) => pending.push((c.proc_idx, c.pid, c.page_va, ZHandle::Pool(handle))),
                        Err(SwapDmaError::SlabFull) => break,
                        Err(e) => {
                            swap_engine.return_tx_batch(batch);
                            return Err(e);
                        }
                    }
                }
            }

            if pending.len() >= decision.min_batch_pages && !procs.is_empty() {
                let pt_for_dma = &mut procs[0].pt;
                let flush_res = swap_engine.flush_batch_64k(
                    &mut batch,
                    *transport,
                    *dma_pid,
                    *pt_for_dma,
                    alloc,
                    hhdm_offset,
                    *staging_slab_va,
                );
                swap_engine.return_tx_batch(batch);
                flush_res?;
                let mut freed_bytes = 0usize;
                for (p_idx, _pid, va, zh) in &pending {
                    if let ZHandle::Pool(h) = *zh {
                        freed_bytes += h.compressed_len();
                        let _ = pager.zpool_mut().free(h);
                        procs[*p_idx].aspace.clear_page_backing(*va);
                    }
                }
                stats.swap_dma_slabs_flushed += 1;
                stats.swap_dma_pages_offloaded += pending.len();
                stats.zpool_bytes_freed += freed_bytes;
            } else {
                swap_engine.return_tx_batch(batch);
            }
        }
    }

    Ok(stats)
}
