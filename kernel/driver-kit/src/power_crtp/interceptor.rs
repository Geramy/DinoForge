//! Default Driver <-> Scheduler <-> Power DVFS Activity Interceptor (`GlobalDvfsBus`).
//!
//! Sits transparently between every CRTP driver engine (`BlockEngine`, `AccelEngine`, `NetEngine`,
//! `ZeroCopyDmaChannel`, `Display`, `Audio`), the kernel scheduler, and [`super::governor::DvfsGovernor`]:
//! - Drivers automatically stamp lightweight atomic I/O counters & optional minimum floor votes.
//! - The scheduler & I/O queues stamp CPU utilization, `PowerClass` urgency, and proactive
//!   pending-queue lookahead hints (`record_pending_queue_hint`) BEFORE dispatch so the governor
//!   can pre-burst or hold clocks low ahead of time.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, lock-free hot path.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use runtime_abi::DramOppTable;
use runtime_abi::syscall::PowerStateAbi;

use super::dvfs::{CLOCK_DOMAIN_COUNT, ClockDomain};
use super::types::SystemPowerMode;

/// Maximum concurrent driver/userspace frequency floor vote slots.
pub const MAX_DVFS_VOTE_SLOTS: usize = 16;

struct DomainActivityAtomics {
    bytes_since_tick: AtomicU32,
    ops_since_tick: AtomicU32,
    queue_depth_peak: AtomicU32,
    pending_ops_ahead: AtomicU32,
    pending_bytes_ahead: AtomicU32,
    current_freq_khz: AtomicU32,
    target_freq_khz: AtomicU32,
    max_freq_khz: AtomicU32,
    ema_bw_mb_s: AtomicU32,
}

impl DomainActivityAtomics {
    const fn new() -> Self {
        Self {
            bytes_since_tick: AtomicU32::new(0),
            ops_since_tick: AtomicU32::new(0),
            queue_depth_peak: AtomicU32::new(0),
            pending_ops_ahead: AtomicU32::new(0),
            pending_bytes_ahead: AtomicU32::new(0),
            current_freq_khz: AtomicU32::new(0),
            target_freq_khz: AtomicU32::new(0),
            max_freq_khz: AtomicU32::new(0),
            ema_bw_mb_s: AtomicU32::new(0),
        }
    }

    fn stamp(&self, bytes: u32, queue_depth: u16) {
        self.bytes_since_tick.fetch_add(bytes, Ordering::Relaxed);
        self.ops_since_tick.fetch_add(1, Ordering::Relaxed);
        let q = queue_depth as u32;
        let prev = self.queue_depth_peak.load(Ordering::Relaxed);
        if q > prev {
            self.queue_depth_peak.store(q, Ordering::Relaxed);
        }
    }

    fn set_pending_ahead(&self, pending_ops: u32, pending_bytes: u32) {
        self.pending_ops_ahead.store(pending_ops, Ordering::Relaxed);
        self.pending_bytes_ahead.store(pending_bytes, Ordering::Relaxed);
    }

    fn take_window(&self) -> (u32, u32, u32, u32, u32) {
        let bytes = self.bytes_since_tick.swap(0, Ordering::Relaxed);
        let ops = self.ops_since_tick.swap(0, Ordering::Relaxed);
        let q = self.queue_depth_peak.swap(0, Ordering::Relaxed);
        let p_ops = self.pending_ops_ahead.load(Ordering::Relaxed);
        let p_bytes = self.pending_bytes_ahead.load(Ordering::Relaxed);
        // 10ms governor tick -> ~100 ticks/sec; compute smoothed MB/s throughput
        let sample_mb_s = ((bytes as u64).saturating_mul(100) / (1024 * 1024)) as u32;
        let prev = self.ema_bw_mb_s.load(Ordering::Relaxed);
        let smoothed = (prev.saturating_mul(3).saturating_add(sample_mb_s)) / 4;
        self.ema_bw_mb_s.store(smoothed, Ordering::Relaxed);
        (bytes, ops, q, p_ops, p_bytes)
    }
}

struct FloorVoteSlot {
    domain_plus_1: AtomicU8,
    min_khz: AtomicU32,
}

impl FloorVoteSlot {
    const fn new() -> Self {
        Self {
            domain_plus_1: AtomicU8::new(0),
            min_khz: AtomicU32::new(0),
        }
    }
}

/// Lock-free global bus sitting between all CRTP drivers, the scheduler, and the power module.
pub struct GlobalDvfsBus {
    domains: [DomainActivityAtomics; CLOCK_DOMAIN_COUNT],
    votes: [FloorVoteSlot; MAX_DVFS_VOTE_SLOTS],
    sched_busy_pct: AtomicU8,
    sched_runnable: AtomicU32,
    sched_urgent: AtomicBool,
    sched_idle_cores: AtomicU32,
    sched_total_cores: AtomicU32,
    power_mode: AtomicU8,
    thermal_cap_pct: AtomicU8,
    thermal_throttled: AtomicBool,
    storage_clock_gated: AtomicBool,
    dram_opp_count: AtomicU8,
    active_dram_opp_idx: AtomicU8,
    dram_platform: AtomicU8,
    dram_id: AtomicU8,
    transitions_total: AtomicU64,
}

impl GlobalDvfsBus {
    pub const fn new() -> Self {
        Self {
            domains: [const { DomainActivityAtomics::new() }; CLOCK_DOMAIN_COUNT],
            votes: [const { FloorVoteSlot::new() }; MAX_DVFS_VOTE_SLOTS],
            sched_busy_pct: AtomicU8::new(0),
            sched_runnable: AtomicU32::new(0),
            sched_urgent: AtomicBool::new(false),
            sched_idle_cores: AtomicU32::new(0),
            sched_total_cores: AtomicU32::new(1),
            power_mode: AtomicU8::new(SystemPowerMode::Balanced as u8),
            thermal_cap_pct: AtomicU8::new(100),
            thermal_throttled: AtomicBool::new(false),
            storage_clock_gated: AtomicBool::new(false),
            dram_opp_count: AtomicU8::new(0),
            active_dram_opp_idx: AtomicU8::new(0),
            dram_platform: AtomicU8::new(0),
            dram_id: AtomicU8::new(0),
            transitions_total: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record_driver_activity(&self, domain: ClockDomain, bytes: u32, queue_depth: u16) {
        self.domains[domain.idx()].stamp(bytes, queue_depth);
        if domain == ClockDomain::Storage {
            self.storage_clock_gated.store(false, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn record_pending_queue_hint(
        &self,
        domain: ClockDomain,
        pending_ops: u32,
        pending_bytes: u32,
    ) {
        self.domains[domain.idx()].set_pending_ahead(pending_ops, pending_bytes);
    }

    #[inline]
    pub fn record_sched_load(
        &self,
        busy_pct: u8,
        runnable_tasks: u16,
        urgent_or_rt: bool,
        idle_cores: u16,
        total_cores: u16,
    ) {
        self.sched_busy_pct.store(busy_pct.min(100), Ordering::Relaxed);
        self.sched_runnable.store(runnable_tasks as u32, Ordering::Relaxed);
        if urgent_or_rt {
            self.sched_urgent.store(true, Ordering::Relaxed);
        }
        self.sched_idle_cores.store(idle_cores as u32, Ordering::Relaxed);
        self.sched_total_cores.store(total_cores.max(1) as u32, Ordering::Relaxed);
    }

    pub(super) fn take_sched_window(&self) -> (u8, u32, bool) {
        let busy = self.sched_busy_pct.load(Ordering::Relaxed);
        let runnable = self.sched_runnable.load(Ordering::Relaxed);
        let urgent = self.sched_urgent.swap(false, Ordering::Relaxed);
        (busy, runnable, urgent)
    }

    pub(super) fn take_domain_window(&self, domain: ClockDomain) -> (u32, u32, u32, u32, u32) {
        self.domains[domain.idx()].take_window()
    }

    pub fn set_floor_vote(&self, slot: usize, domain: ClockDomain, min_khz: u32) -> bool {
        if slot >= MAX_DVFS_VOTE_SLOTS {
            return false;
        }
        if min_khz == 0 {
            self.clear_floor_vote(slot);
            return true;
        }
        self.votes[slot].min_khz.store(min_khz, Ordering::Relaxed);
        self.votes[slot]
            .domain_plus_1
            .store((domain as u8) + 1, Ordering::Release);
        true
    }

    pub fn clear_floor_vote(&self, slot: usize) {
        if slot < MAX_DVFS_VOTE_SLOTS {
            self.votes[slot].domain_plus_1.store(0, Ordering::Release);
            self.votes[slot].min_khz.store(0, Ordering::Relaxed);
        }
    }

    pub fn max_floor_vote_khz(&self, domain: ClockDomain) -> u32 {
        let want = (domain as u8) + 1;
        let mut max_v = 0u32;
        let mut i = 0;
        while i < MAX_DVFS_VOTE_SLOTS {
            if self.votes[i].domain_plus_1.load(Ordering::Acquire) == want {
                let v = self.votes[i].min_khz.load(Ordering::Relaxed);
                if v > max_v {
                    max_v = v;
                }
            }
            i += 1;
        }
        max_v
    }

    pub fn set_power_mode(&self, mode: SystemPowerMode) {
        self.power_mode.store(mode as u8, Ordering::Release);
    }

    pub fn power_mode(&self) -> SystemPowerMode {
        SystemPowerMode::from_u8(self.power_mode.load(Ordering::Acquire))
    }

    pub fn set_thermal_cap_pct(&self, cap_pct: u8, throttled: bool) {
        self.thermal_cap_pct.store(cap_pct.clamp(20, 100), Ordering::Release);
        self.thermal_throttled.store(throttled, Ordering::Release);
    }

    pub fn thermal_cap_pct(&self) -> u8 {
        self.thermal_cap_pct.load(Ordering::Acquire)
    }

    pub fn record_dram_table_meta(&self, table: &DramOppTable) {
        self.dram_opp_count.store(table.opp_count, Ordering::Relaxed);
        self.active_dram_opp_idx.store(table.active_opp_idx, Ordering::Relaxed);
        self.dram_platform.store(table.platform, Ordering::Relaxed);
        self.dram_id.store(table.dram_id, Ordering::Relaxed);
        if let Some(active) = table.active_entry() {
            self.domains[ClockDomain::DramEmc.idx()]
                .current_freq_khz
                .store(active.freq_khz, Ordering::Relaxed);
            self.domains[ClockDomain::DramEmc.idx()]
                .target_freq_khz
                .store(active.freq_khz, Ordering::Relaxed);
        }
    }

    pub fn record_applied_freq(&self, domain: ClockDomain, target_khz: u32, actual_khz: u32) {
        let d = &self.domains[domain.idx()];
        let prev = d.current_freq_khz.swap(actual_khz, Ordering::Relaxed);
        d.target_freq_khz.store(target_khz, Ordering::Relaxed);
        let cur_max = d.max_freq_khz.load(Ordering::Relaxed);
        if actual_khz > cur_max {
            d.max_freq_khz.store(actual_khz, Ordering::Relaxed);
        }
        if prev != actual_khz {
            self.transitions_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_domain_max_freq(&self, domain: ClockDomain, max_khz: u32) {
        self.domains[domain.idx()]
            .max_freq_khz
            .store(max_khz, Ordering::Relaxed);
    }

    pub fn set_storage_clock_gated(&self, gated: bool) {
        self.storage_clock_gated.store(gated, Ordering::Relaxed);
    }

    pub fn snapshot_power_state(&self) -> PowerStateAbi {
        let mut domain_freq_khz = [0u32; 8];
        let mut domain_target_khz = [0u32; 8];
        let mut domain_max_khz = [0u32; 8];
        let mut i = 0;
        while i < CLOCK_DOMAIN_COUNT {
            domain_freq_khz[i] = self.domains[i].current_freq_khz.load(Ordering::Relaxed);
            domain_target_khz[i] = self.domains[i].target_freq_khz.load(Ordering::Relaxed);
            domain_max_khz[i] = self.domains[i]
                .max_freq_khz
                .load(Ordering::Relaxed)
                .max(domain_freq_khz[i]);
            i += 1;
        }
        let bw_for = |dom: ClockDomain| -> u32 {
            let d = &self.domains[dom.idx()];
            let ema = d.ema_bw_mb_s.load(Ordering::Relaxed);
            let live = ((d.bytes_since_tick.load(Ordering::Relaxed) as u64).saturating_mul(100)
                / (1024 * 1024)) as u32;
            ema.max(live)
        };
        let cpu_bw_mb_s = bw_for(ClockDomain::Cpu)
            .saturating_add(bw_for(ClockDomain::Storage))
            .saturating_add(bw_for(ClockDomain::Bus));
        let gpu_bw_mb_s = bw_for(ClockDomain::Gpu).saturating_add(bw_for(ClockDomain::Display));
        let ram_bw_mb_s = bw_for(ClockDomain::DramEmc)
            .max(cpu_bw_mb_s.saturating_add(gpu_bw_mb_s));
        // Theoretical peak DRAM bandwidth in MB/s (64-bit DDR = freq_khz * 16 / 1000)
        let ram_bw_max_mb_s = ((domain_freq_khz[ClockDomain::DramEmc.idx()] as u64 * 16) / 1000)
            .max(1_000) as u32;
        let gpu_usage_pct = if ram_bw_max_mb_s > 0 {
            ((gpu_bw_mb_s as u64 * 100) / (ram_bw_max_mb_s as u64 / 4).max(256)).min(100) as u8
        } else {
            0
        };
        PowerStateAbi {
            power_mode: self.power_mode.load(Ordering::Acquire),
            thermal_throttled: self.thermal_throttled.load(Ordering::Acquire) as u8,
            storage_clock_gated: self.storage_clock_gated.load(Ordering::Relaxed) as u8,
            dram_opp_count: self.dram_opp_count.load(Ordering::Relaxed),
            active_dram_opp_idx: self.active_dram_opp_idx.load(Ordering::Relaxed),
            dram_platform: self.dram_platform.load(Ordering::Relaxed),
            dram_id: self.dram_id.load(Ordering::Relaxed),
            sched_busy_pct: self.sched_busy_pct.load(Ordering::Relaxed),
            thermal_cap_pct: self.thermal_cap_pct.load(Ordering::Acquire),
            gpu_usage_pct,
            ram_usage_pct: 0,
            _pad0: [0; 5],
            domain_freq_khz,
            domain_target_khz,
            domain_max_khz,
            ram_used_mib: 0,
            ram_total_mib: 0,
            cpu_bw_mb_s,
            ram_bw_mb_s,
            ram_bw_max_mb_s,
            gpu_bw_mb_s,
            transitions_total: self.transitions_total.load(Ordering::Relaxed),
        }
    }
}

/// Process-wide / kernel-wide default DVFS activity interceptor shared by every driver and scheduler.
pub static DEFAULT_DVFS_BUS: GlobalDvfsBus = GlobalDvfsBus::new();

#[inline]
pub fn record_driver_activity(domain: ClockDomain, bytes: u32, queue_depth: u16) {
    DEFAULT_DVFS_BUS.record_driver_activity(domain, bytes, queue_depth);
}

#[inline]
pub fn record_pending_queue_hint(domain: ClockDomain, pending_ops: u32, pending_bytes: u32) {
    DEFAULT_DVFS_BUS.record_pending_queue_hint(domain, pending_ops, pending_bytes);
}

#[inline]
pub fn record_sched_load(
    busy_pct: u8,
    runnable_tasks: u16,
    urgent_or_rt: bool,
    idle_cores: u16,
    total_cores: u16,
) {
    DEFAULT_DVFS_BUS.record_sched_load(
        busy_pct,
        runnable_tasks,
        urgent_or_rt,
        idle_cores,
        total_cores,
    );
}
