use alloc::vec::Vec;

use super::types::{
    MemoryPressureLevel, PlannedReclaimStep, PowerClass, ReclaimActionKind, ReclaimCandidate,
    ReclaimPolicyConfig, ReclaimPolicyDecision,
};
use crate::mm::swap_dma::SWAP_MAX_PAGES_PER_SLAB;

/// Computes the strict 3-step, priority-ordered reclamation plan over `candidates`:
/// 1. Clean `VmoMapFile` drops (0 I/O)
/// 2. Cold anonymous `DinoZRam` compressions (`Opportunistic -> Background -> InactiveTab -> Interactive`)
/// 3. `64 KiB` encrypted batch-DMA swap offloads (ONLY above high watermark and when not wear/saver throttled)
///
/// `PowerClass::Critical` pages are completely excluded whenever `pressure < Emergency`.
pub fn plan_reclaim_order(
    config: &ReclaimPolicyConfig,
    used_ram_pct: u8,
    candidates: &[ReclaimCandidate],
    target_frames: usize,
) -> (ReclaimPolicyDecision, Vec<PlannedReclaimStep>, usize) {
    let pressure = config.classify_pressure(used_ram_pct);
    let decision = config.evaluate(pressure);
    let mut plan = Vec::new();
    let mut critical_protected = 0usize;

    if target_frames == 0 || matches!(pressure, MemoryPressureLevel::Normal) {
        for c in candidates {
            if c.power_class == PowerClass::Critical {
                critical_protected += 1;
            }
        }
        return (decision, plan, critical_protected);
    }

    let mut eligible: Vec<ReclaimCandidate> = Vec::with_capacity(candidates.len());
    for &c in candidates {
        if c.power_class == PowerClass::Critical && !decision.allow_critical {
            critical_protected += 1;
            continue;
        }
        eligible.push(c);
    }

    eligible.sort_by(|a, b| {
        a.priority_rank()
            .cmp(&b.priority_rank())
            .then_with(|| b.cold_age_ticks.cmp(&a.cold_age_ticks))
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.page_va.cmp(&b.page_va))
    });

    let mut planned_frames = 0usize;

    // Step 1: Clean VmoMapFile pages FIRST (0 write I/O).
    if decision.allow_clean_file_drop {
        for &c in &eligible {
            if planned_frames >= target_frames {
                break;
            }
            if c.is_clean_file_backed && c.is_resident {
                plan.push(PlannedReclaimStep {
                    action: ReclaimActionKind::DropCleanFile,
                    candidate: c,
                });
                planned_frames += 1;
            }
        }
    }

    // Step 2: Compress cold anonymous/private pages into in-RAM DinoZRam.
    if decision.allow_zram_compress && planned_frames < target_frames {
        for &c in &eligible {
            if planned_frames >= target_frames {
                break;
            }
            if !c.is_clean_file_backed && c.is_resident {
                plan.push(PlannedReclaimStep {
                    action: ReclaimActionKind::CompressToZram,
                    candidate: c,
                });
                planned_frames += 1;
            }
        }
    }

    // Step 3: Batch-DMA 64 KiB encrypted swap offload ONLY if above high watermark & allowed.
    if decision.allow_flash_swap {
        let mut zram_candidates = Vec::new();
        for &c in &eligible {
            if c.is_compressed_zpool {
                zram_candidates.push(c);
            }
        }
        if zram_candidates.len() >= decision.min_batch_pages {
            for c in zram_candidates.into_iter().take(SWAP_MAX_PAGES_PER_SLAB) {
                plan.push(PlannedReclaimStep {
                    action: ReclaimActionKind::OffloadSwapDma64k,
                    candidate: c,
                });
            }
        }
    }

    (decision, plan, critical_protected)
}
