use alloc::boxed::Box;
use alloc::vec::Vec;
use drv_nvme::NvmeDevice;
use kernel_hal::Arch;

use super::live_drain::{drain_zpool_batches, flush_incomp_batches};
use super::live_transport::{
    LIVE_SWAP_BASE_LBA, LIVE_ZC_SLAB_STAGING_VA, NvmeHwSwapTransport, RamSlabSwapTransport,
    RuntimeEntropySource, log_nvme_swap_err,
};
use super::pass::execute_reclaim_pass;
use super::types::{
    PowerClass, ReclaimPolicyConfig, ReclaimProcessEntry, StorageMediaKind,
};
use crate::demand_elf::{
    DemandAddressSpace, ZramPager, sample_reclaim_candidates,
};
use crate::mm::frame::BitmapFrameAllocator;
use crate::mm::swap_dma::{
    EphemeralSwapKey, SWAP_MAX_PAGES_PER_SLAB, SwapBlockTransport, SwapDmaEngine, SwapDmaError,
    SwapEntropySource, ZcBlkRuntimeSwapTransport,
};
use crate::mm::zram::{AllocSlabBackend, PortableZramSimd, ZRAM_PAGE_SIZE};
use crate::state::KernelCoherentDma;
use crate::sync::SpinLock;
use crate::syscall::fs::zc_blk_io_active;

const RECLAIM_SCAN_BATCH: usize = 256;
const RECLAIM_TARGET_FRAMES: usize = 128;

/// Live runtime telemetry counters for `DinoZRam` + `SwapDmaEngine` + `mm::reclaim`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LiveReclaimStats {
    pub reclaim_passes: u64,
    pub emergency_passes: u64,
    pub clean_file_drops: u64,
    pub zram_evictions: u64,
    pub zero_evictions: u64,
    pub zram_fault_ins: u64,
    pub swap_dma_slabs_flushed: u64,
    pub swap_dma_pages_offloaded: u64,
    pub swap_dma_fault_ins: u64,
    pub aead_tamper_kills: u64,
    pub swap_throttled_for_wear: u64,
}

pub struct LiveReclaimRuntime {
    pub(super) pager: Option<Box<ZramPager<PortableZramSimd, AllocSlabBackend>>>,
    pub(super) swap_engine: Option<Box<SwapDmaEngine<PortableZramSimd>>>,
    pub(super) ram_transport: RamSlabSwapTransport,
    pub(super) policy: ReclaimPolicyConfig,
    pub(super) reclaim_cursor_va: u64,
    pub(super) zpool_cursor_va: u64,
    pub(super) swap_cursor_va: u64,
    pub(super) zpool_draining: bool,
    pub(super) tick: u64,
    pub(super) stats: LiveReclaimStats,
}

pub(super) static LIVE_RECLAIM: SpinLock<LiveReclaimRuntime> = SpinLock::new(LiveReclaimRuntime::new());

impl LiveReclaimRuntime {
    pub const fn new() -> Self {
        Self {
            pager: None,
            swap_engine: None,
            ram_transport: RamSlabSwapTransport::new(),
            policy: ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme),
            reclaim_cursor_va: 0,
            zpool_cursor_va: 0,
            swap_cursor_va: 0,
            zpool_draining: false,
            tick: 1,
            stats: LiveReclaimStats {
                reclaim_passes: 0,
                emergency_passes: 0,
                clean_file_drops: 0,
                zram_evictions: 0,
                zero_evictions: 0,
                zram_fault_ins: 0,
                swap_dma_slabs_flushed: 0,
                swap_dma_pages_offloaded: 0,
                swap_dma_fault_ins: 0,
                aead_tamper_kills: 0,
                swap_throttled_for_wear: 0,
            },
        }
    }

    pub fn reset(&mut self) {
        if let Some(ref mut eng) = self.swap_engine {
            eng.shutdown_zeroize();
        }
        self.pager = None;
        self.swap_engine = None;
        self.ram_transport.clear();
        self.policy = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);
        self.reclaim_cursor_va = 0;
        self.zpool_cursor_va = 0;
        self.swap_cursor_va = 0;
        self.zpool_draining = false;
        self.tick = 1;
        self.stats = LiveReclaimStats::default();
    }

    pub(super) fn ensure_initialized<A: Arch>(&mut self) {
        if self.pager.is_none() {
            let mut src = RuntimeEntropySource::<A>::new();
            let pager_key = src.sample_entropy().map(|(k, _)| k).unwrap_or([0xA5; 32]);
            self.pager = Some(Box::new(ZramPager::with_swap_key(
                pager_key,
                AllocSlabBackend,
            )));
        }
        if self.swap_engine.is_none() {
            let mut src = RuntimeEntropySource::<A>::new();
            if let Ok(key) = EphemeralSwapKey::generate::<A, _>(&mut src, 1)
                && let Ok(eng) = SwapDmaEngine::new(key, LIVE_SWAP_BASE_LBA, u64::MAX / 2)
            {
                self.swap_engine = Some(Box::new(eng));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn reclaim_with_transport<A, T, Log>(
        &mut self,
        transport: &mut T,
        eff_used_pct: u8,
        target_frames: usize,
        offload_zram: bool,
        aspace: &mut DemandAddressSpace,
        pid: u32,
        power_class: PowerClass,
        skip_va: u64,
        stack_keep_lo: u64,
        pt: &mut A::PageTable,
        alloc: &mut BitmapFrameAllocator,
        hhdm: u64,
        log: &mut Log,
    ) where
        A: Arch,
        T: SwapBlockTransport<A::PageTable, BitmapFrameAllocator>,
        Log: FnMut(&str),
    {
        self.tick = self.tick.saturating_add(1);
        let policy = self.policy;
        let pressure = policy.classify_pressure(eff_used_pct);
        let decision = policy.evaluate(pressure);
        let can_swap = decision.allow_flash_swap
            && !(power_class == PowerClass::Critical && !decision.allow_critical);

        let candidates = if target_frames > 0 {
            sample_reclaim_candidates(
                aspace,
                0,
                pid,
                power_class,
                &mut self.reclaim_cursor_va,
                skip_va,
                stack_keep_lo,
                RECLAIM_SCAN_BATCH,
                self.tick,
                true,
                offload_zram,
            )
        } else {
            Vec::new()
        };

        let Some(ref mut pager) = self.pager else {
            return;
        };
        let Some(ref mut swap_engine) = self.swap_engine else {
            return;
        };
        if candidates.is_empty() && !offload_zram && pager.live_swap_extents() == 0 {
            return;
        }

        let mut procs = [ReclaimProcessEntry {
            pid,
            power_class,
            is_inactive_tab: false,
            aspace,
            pt,
        }];

        if !candidates.is_empty() {
            match execute_reclaim_pass::<A, _, _, _, _, _>(
                &policy,
                eff_used_pct,
                target_frames,
                offload_zram,
                &mut procs,
                &candidates,
                alloc,
                hhdm,
                pager.as_mut(),
                Some((swap_engine.as_mut(), transport, pid, LIVE_ZC_SLAB_STAGING_VA)),
            ) {
                Ok(pass_stats) => {
                    self.stats.reclaim_passes += 1;
                    if eff_used_pct >= policy.emergency_watermark_pct {
                        self.stats.emergency_passes += 1;
                    }
                    self.stats.clean_file_drops += pass_stats.clean_file_dropped as u64;
                    self.stats.zram_evictions += pass_stats.zram_compressed as u64;
                    self.stats.zero_evictions += pass_stats.zram_zero_elided as u64;
                    self.stats.swap_dma_slabs_flushed += pass_stats.swap_dma_slabs_flushed as u64;
                    self.stats.swap_dma_pages_offloaded += pass_stats.swap_dma_pages_offloaded as u64;
                    self.stats.swap_throttled_for_wear += pass_stats.swap_throttled_for_wear as u64;
                }
                Err(_) => {
                    static ERR_LOGS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
                    let cnt = ERR_LOGS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    if cnt < 6 || (cnt & 63) == 0 {
                        log_nvme_swap_err("[live/p]", cnt, self.tick, log);
                    }
                }
            }
        }

        // Drain ZPool -> SwapDmaEngine in bounded 64 KiB batches when zpool_draining is latched.
        if offload_zram && (self.zpool_draining || target_frames == 0) {
            drain_zpool_batches::<A, T>(
                &policy,
                eff_used_pct,
                pid,
                power_class,
                skip_va,
                stack_keep_lo,
                self.tick,
                &mut self.zpool_cursor_va,
                &mut procs,
                alloc,
                hhdm,
                pager.as_mut(),
                swap_engine.as_mut(),
                transport,
                &mut self.stats,
            );
        }

        // O(1)-gated flush of incompressible `EncryptedSwap` pages into 64 KiB SwapDmaEngine slabs.
        if can_swap && pager.live_swap_extents() > 0 {
            flush_incomp_batches::<A, T, Log>(
                pid,
                skip_va,
                self.tick,
                &mut self.swap_cursor_va,
                &mut procs,
                alloc,
                hhdm,
                pager.as_mut(),
                swap_engine.as_mut(),
                transport,
                &mut self.stats,
                log,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn reclaim_step<A: Arch, Log: FnMut(&str)>(
        &mut self,
        nvme_hw: &mut Option<NvmeDevice<KernelCoherentDma>>,
        aspace: &mut DemandAddressSpace,
        pid: u32,
        power_class: PowerClass,
        skip_va: u64,
        stack_keep_lo: u64,
        pt: &mut A::PageTable,
        alloc: &mut BitmapFrameAllocator,
        hhdm: u64,
        force_emergency: bool,
        log: &mut Log,
    ) {
        self.ensure_initialized::<A>();
        let total = alloc.usable_frames().max(1);
        let free = alloc.free_frames().min(total);
        let total_bytes = (total as u64) * (ZRAM_PAGE_SIZE as u64);
        let used_frame_bytes = (total.saturating_sub(free) as u64) * (ZRAM_PAGE_SIZE as u64);
        let zpool_bytes = self
            .pager
            .as_ref()
            .map_or(0, |p| p.zpool().stats().used_bytes);
        let swap_slot_bytes = self
            .pager
            .as_ref()
            .map_or(0, |p| p.live_swap_extents() * ZRAM_PAGE_SIZE);
        let eff_used_bytes = used_frame_bytes
            .saturating_add(zpool_bytes as u64)
            .saturating_add(swap_slot_bytes as u64);
        let used_pct = ((eff_used_bytes * 100) / total_bytes.max(1)).min(100) as u8;
        let reserve = (total / 16).clamp(8, 256);

        let heap_total = crate::mm::heap::KERNEL_HEAP.stats().1;
        let policy_zram_cap = ((total_bytes * (self.policy.base_zram_max_pct.max(5) as u64)) / 100)
            .clamp(32 * 1024, 8 * 1024 * 1024) as usize;
        let zpool_soft_limit = if heap_total > 0 {
            policy_zram_cap.min((heap_total / 4).max(64 * 1024))
        } else {
            policy_zram_cap
        };
        let zram_stored = zpool_bytes.saturating_add(swap_slot_bytes);
        let zpool_low_limit = (zpool_soft_limit * 3) / 4;
        if zram_stored >= zpool_soft_limit {
            self.zpool_draining = true;
        } else if zram_stored <= zpool_low_limit {
            self.zpool_draining = false;
        }
        let zpool_pressure = self.zpool_draining;
        let need_frame_reclaim =
            force_emergency || used_pct >= self.policy.low_watermark_pct || free <= reserve;
        if !need_frame_reclaim && !zpool_pressure {
            return;
        }

        let eff_used_pct = if force_emergency {
            self.policy.emergency_watermark_pct.max(used_pct)
        } else if free <= reserve || zpool_pressure {
            self.policy.high_watermark_pct.max(used_pct)
        } else {
            used_pct
        };
        let offload_zram = zpool_pressure
            || eff_used_pct >= self.policy.high_watermark_pct
            || force_emergency;
        let target_frames = if !need_frame_reclaim {
            0
        } else if force_emergency {
            RECLAIM_TARGET_FRAMES.max(32)
        } else if used_pct < self.policy.high_watermark_pct && free > reserve {
            (total / 64).clamp(4, 16)
        } else {
            RECLAIM_TARGET_FRAMES.min((total / 8).max(16))
        };

        if zc_blk_io_active() {
            let mut zc = ZcBlkRuntimeSwapTransport::live();
            self.reclaim_with_transport::<A, _, _>(&mut zc, eff_used_pct, target_frames, offload_zram, aspace, pid, power_class, skip_va, stack_keep_lo, pt, alloc, hhdm, log);
        } else if let Some(nvme) = nvme_hw.as_mut() {
            let mut tr = NvmeHwSwapTransport(nvme);
            self.reclaim_with_transport::<A, _, _>(&mut tr, eff_used_pct, target_frames, offload_zram, aspace, pid, power_class, skip_va, stack_keep_lo, pt, alloc, hhdm, log);
        } else {
            let mut ram = core::mem::replace(&mut self.ram_transport, RamSlabSwapTransport::new());
            self.reclaim_with_transport::<A, _, _>(&mut ram, eff_used_pct, target_frames, offload_zram, aspace, pid, power_class, skip_va, stack_keep_lo, pt, alloc, hhdm, log);
            self.ram_transport = ram;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn swap_in_page_with_active_transport<A: Arch>(
        &mut self,
        nvme_hw: &mut Option<NvmeDevice<KernelCoherentDma>>,
        pid: u32,
        page_va: u64,
        out_page: &mut [u8; ZRAM_PAGE_SIZE],
        pt: &mut A::PageTable,
        alloc: &mut BitmapFrameAllocator,
        hhdm: u64,
    ) -> Result<(), SwapDmaError> {
        let Some(ref mut swap_engine) = self.swap_engine else {
            return Err(SwapDmaError::PageNotFound);
        };
        let prefetch_n = SWAP_MAX_PAGES_PER_SLAB;
        if zc_blk_io_active() {
            let mut zc = ZcBlkRuntimeSwapTransport::live();
            swap_engine.swap_in_page(&mut zc, pid, page_va, out_page, prefetch_n, pt, alloc, hhdm, LIVE_ZC_SLAB_STAGING_VA)?;
        } else if let Some(nvme) = nvme_hw.as_mut() {
            let mut tr = NvmeHwSwapTransport(nvme);
            swap_engine.swap_in_page(&mut tr, pid, page_va, out_page, prefetch_n, pt, alloc, hhdm, LIVE_ZC_SLAB_STAGING_VA)?;
        } else {
            swap_engine.swap_in_page(&mut self.ram_transport, pid, page_va, out_page, prefetch_n, pt, alloc, hhdm, LIVE_ZC_SLAB_STAGING_VA)?;
        }
        Ok(())
    }
}
