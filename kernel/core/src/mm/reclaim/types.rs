use kernel_driver_kit::power_crtp::SystemPowerMode;
use kernel_hal::PageTable;

use crate::demand_elf::{DEMAND_PAGE_SIZE, DemandAddressSpace};
use crate::mm::swap_dma::{SWAP_MAX_PAGES_PER_SLAB, SWAP_MIN_BATCH_PAGES};
use crate::sysconfig_rt;

/// Service / process power & latency protection class aligned with `service-mgr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PowerClass {
    /// Opportunistic background batch jobs (indexers, prefetchers); reclaimed first.
    Opportunistic = 0,
    /// Standard background daemons/services; reclaimed before interactive workloads.
    Background = 1,
    /// Active interactive UI/apps (or inactive tabs when `is_inactive_tab == true`).
    Interactive = 2,
    /// Latency-critical UI compositor (`sessiond`), audio (`audio-universal`), and kernel;
    /// pinned in RAM below [`MemoryPressureLevel::Emergency`].
    Critical = 3,
}

/// System power profile aligned with `service-mgr` (`PowerMode`) and `driver-kit` (`SystemPowerMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerMode {
    Performance,
    Balanced,
    Saver,
    Ultra,
}

impl From<SystemPowerMode> for PowerMode {
    #[inline]
    fn from(m: SystemPowerMode) -> Self {
        match m {
            SystemPowerMode::Turbo | SystemPowerMode::Performance => Self::Performance,
            SystemPowerMode::Balanced => Self::Balanced,
            SystemPowerMode::BatterySaver => Self::Saver,
            SystemPowerMode::UltraSaver => Self::Ultra,
        }
    }
}

/// Backing storage device wear class used to protect high-wear flash (e.g., Switch `Sdmmc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageMediaKind {
    Nvme,
    Ufs4,
    AppleAns2,
    VirtioBlk,
    /// High-wear / low-random-write-endurance SD/eMMC flash (e.g., Nintendo Switch 1).
    Sdmmc,
}

impl StorageMediaKind {
    /// Returns `true` for high-wear removable/eMMC media that must avoid non-emergency swap writes.
    #[inline]
    pub const fn is_high_wear_flash(self) -> bool {
        matches!(self, Self::Sdmmc)
    }
}

/// Quantized physical RAM pressure state driving reclamation thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryPressureLevel {
    /// Below low watermark: no proactive reclamation needed.
    Normal = 0,
    /// Above low watermark: drop clean `VmoMapFile` pages & compress cold background pages to ZRAM.
    Moderate = 1,
    /// Above high watermark: aggressively reclaim + permit 64 KiB batch-DMA swap (unless wear/saver throttled).
    High = 2,
    /// Emergency OOM threshold: unlock Critical emergency relief & emergency swap bypass.
    Emergency = 3,
}

/// Tunable policy configuration for memory reclamation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimPolicyConfig {
    pub power_mode: PowerMode,
    pub storage_media: StorageMediaKind,
    pub low_watermark_pct: u8,
    pub high_watermark_pct: u8,
    pub emergency_watermark_pct: u8,
    pub base_zram_max_pct: u8,
    pub wear_saver_zram_boost_pct: u8,
    pub min_swap_batch_pages: usize,
}

impl ReclaimPolicyConfig {
    /// Balanced desktop/laptop NVMe default policy.
    pub const fn default_balanced(storage_media: StorageMediaKind) -> Self {
        Self {
            power_mode: PowerMode::Balanced,
            storage_media,
            low_watermark_pct: 65,
            high_watermark_pct: 80,
            emergency_watermark_pct: 94,
            base_zram_max_pct: 25,
            wear_saver_zram_boost_pct: 15,
            min_swap_batch_pages: SWAP_MIN_BATCH_PAGES,
        }
    }

    /// Reads live watermarks and ZRAM percentage caps from `sysconfig_rt` while applying
    /// the active `power_mode` and `storage_media`.
    pub fn from_sysconfig(power_mode: PowerMode, storage_media: StorageMediaKind) -> Self {
        let hooks = sysconfig_rt::live_hooks();
        let high = hooks
            .reclaim_watermark_pct
            .load(core::sync::atomic::Ordering::Acquire)
            .clamp(50, 95) as u8;
        let low = high.saturating_sub(15).max(35);
        let emerg = high.saturating_add(12).min(98);
        let base_zram = hooks
            .zram_max_pct
            .load(core::sync::atomic::Ordering::Acquire)
            .min(75) as u8;
        let batch_pages = (hooks
            .swap_batch_kb
            .load(core::sync::atomic::Ordering::Acquire) as usize)
            .saturating_mul(1024)
            / (DEMAND_PAGE_SIZE as usize);

        Self {
            power_mode,
            storage_media,
            low_watermark_pct: low,
            high_watermark_pct: high,
            emergency_watermark_pct: emerg,
            base_zram_max_pct: base_zram,
            wear_saver_zram_boost_pct: 15,
            min_swap_batch_pages: batch_pages.clamp(SWAP_MIN_BATCH_PAGES, SWAP_MAX_PAGES_PER_SLAB),
        }
    }

    /// Classifies physical memory utilization percentage (`0..=100`) into [`MemoryPressureLevel`].
    #[inline]
    pub const fn classify_pressure(&self, used_ram_pct: u8) -> MemoryPressureLevel {
        if used_ram_pct >= self.emergency_watermark_pct {
            MemoryPressureLevel::Emergency
        } else if used_ram_pct >= self.high_watermark_pct {
            MemoryPressureLevel::High
        } else if used_ram_pct >= self.low_watermark_pct {
            MemoryPressureLevel::Moderate
        } else {
            MemoryPressureLevel::Normal
        }
    }

    /// Returns `true` when flash swap writes should be throttled to save battery or protect SDMMC wear.
    #[inline]
    pub const fn is_swap_write_throttled(&self) -> bool {
        matches!(self.power_mode, PowerMode::Saver | PowerMode::Ultra)
            || self.storage_media.is_high_wear_flash()
    }

    /// Computes the deterministic policy decision for a given `pressure` level.
    pub const fn evaluate(&self, pressure: MemoryPressureLevel) -> ReclaimPolicyDecision {
        let throttled = self.is_swap_write_throttled();
        let allow_critical = matches!(pressure, MemoryPressureLevel::Emergency);
        let allow_flash_swap = match pressure {
            MemoryPressureLevel::Normal | MemoryPressureLevel::Moderate => false,
            MemoryPressureLevel::High => !throttled,
            MemoryPressureLevel::Emergency => true,
        };
        let prefer_zram_expansion = throttled && !matches!(pressure, MemoryPressureLevel::Normal);
        let effective_zram_max_pct = if prefer_zram_expansion && self.base_zram_max_pct > 0 {
            let boosted = self.base_zram_max_pct + self.wear_saver_zram_boost_pct;
            if boosted > 75 { 75 } else { boosted }
        } else {
            self.base_zram_max_pct
        };
        let min_batch_pages = if matches!(pressure, MemoryPressureLevel::Emergency) {
            1
        } else {
            self.min_swap_batch_pages
        };

        ReclaimPolicyDecision {
            pressure,
            allow_clean_file_drop: !matches!(pressure, MemoryPressureLevel::Normal),
            allow_zram_compress: !matches!(pressure, MemoryPressureLevel::Normal),
            allow_flash_swap,
            swap_throttled_for_wear_or_battery: throttled
                && matches!(pressure, MemoryPressureLevel::High),
            prefer_zram_expansion,
            effective_zram_max_pct,
            allow_critical,
            min_batch_pages,
        }
    }
}

/// Deterministic decision produced by [`ReclaimPolicyConfig::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimPolicyDecision {
    pub pressure: MemoryPressureLevel,
    pub allow_clean_file_drop: bool,
    pub allow_zram_compress: bool,
    pub allow_flash_swap: bool,
    pub swap_throttled_for_wear_or_battery: bool,
    pub prefer_zram_expansion: bool,
    pub effective_zram_max_pct: u8,
    pub allow_critical: bool,
    pub min_batch_pages: usize,
}

/// Process address space + power metadata submitted to [`super::execute_reclaim_pass`].
pub struct ReclaimProcessEntry<'a, PT: PageTable> {
    pub pid: u32,
    pub power_class: PowerClass,
    pub is_inactive_tab: bool,
    pub aspace: &'a mut DemandAddressSpace,
    pub pt: &'a mut PT,
}

/// Candidate page descriptor evaluated by [`super::plan_reclaim_order`] and [`super::execute_reclaim_pass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimCandidate {
    pub proc_idx: usize,
    pub pid: u32,
    pub power_class: PowerClass,
    pub is_inactive_tab: bool,
    pub page_va: u64,
    pub prot_flags: u32,
    pub cold_age_ticks: u64,
    pub is_clean_file_backed: bool,
    pub is_resident: bool,
    pub is_compressed_zpool: bool,
}

impl ReclaimCandidate {
    /// Priority tier rank (`0` = reclaim first, `4` = Critical protected last).
    #[inline]
    pub const fn priority_rank(&self) -> u8 {
        match self.power_class {
            PowerClass::Opportunistic => 0,
            PowerClass::Background => 1,
            PowerClass::Interactive => {
                if self.is_inactive_tab {
                    2
                } else {
                    3
                }
            }
            PowerClass::Critical => 4,
        }
    }
}

/// Concrete reclamation action selected by the policy planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimActionKind {
    DropCleanFile,
    CompressToZram,
    OffloadSwapDma64k,
}

/// Planned action entry returned by [`super::plan_reclaim_order`] for inspection or execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedReclaimStep {
    pub action: ReclaimActionKind,
    pub candidate: ReclaimCandidate,
}

/// Telemetry summary produced by a reclamation pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReclaimPassStats {
    pub pressure: Option<MemoryPressureLevel>,
    pub clean_file_dropped: usize,
    pub zram_compressed: usize,
    pub zram_zero_elided: usize,
    pub zram_incompressible_bypassed: usize,
    pub swap_dma_slabs_flushed: usize,
    pub swap_dma_pages_offloaded: usize,
    pub swap_throttled_for_wear: usize,
    pub critical_pages_protected: usize,
    pub frames_reclaimed: usize,
    pub zpool_bytes_freed: usize,
}
