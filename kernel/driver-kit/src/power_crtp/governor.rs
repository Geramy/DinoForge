//! Stateful Asymmetric-Hysteresis Multi-Domain DVFS Governor (`DvfsGovernor`).
//!
//! Consumes [`GlobalDvfsBus`] (driver activity, proactive pending-queue hints, scheduler load,
//! floor votes, [`SystemPowerMode`], and thermal headroom) to emit per-domain clock updates and
//! idle storage bus clock-gating directives. Strict `#![no_std]`, zero `alloc`, zero `dyn`.

use core::sync::atomic::Ordering;
use runtime_abi::DramOppTable;

use super::dvfs::{CLOCK_DOMAIN_COUNT, ClockDomain, DomainOppSet};
use super::interceptor::GlobalDvfsBus;
use super::types::SystemPowerMode;

/// Output of one DVFS governor evaluation tick: per-domain requested frequency updates (`Some(khz)`
/// when a hardware frequency transition should fire) + idle storage clock-gate directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DvfsTickDecision {
    pub updates_khz: [Option<u32>; CLOCK_DOMAIN_COUNT],
    pub storage_clock_gate: Option<bool>,
}

/// Stateful asymmetric-hysteresis multi-domain DVFS governor consuming [`GlobalDvfsBus`].
pub struct DvfsGovernor {
    opps: [DomainOppSet; CLOCK_DOMAIN_COUNT],
    current_khz: [u32; CLOCK_DOMAIN_COUNT],
    low_load_streak: [u8; CLOCK_DOMAIN_COUNT],
    storage_idle_streak: u8,
    storage_gated: bool,
    last_eval_ns: u64,
    min_eval_interval_ns: u64,
}

impl DvfsGovernor {
    pub const fn new() -> Self {
        Self {
            opps: [DomainOppSet::empty(); CLOCK_DOMAIN_COUNT],
            current_khz: [0; CLOCK_DOMAIN_COUNT],
            low_load_streak: [0; CLOCK_DOMAIN_COUNT],
            storage_idle_streak: 0,
            storage_gated: false,
            last_eval_ns: 0,
            min_eval_interval_ns: 10_000_000, // 10 ms evaluation cadence
        }
    }

    pub fn set_min_eval_interval_ns(&mut self, ns: u64) {
        self.min_eval_interval_ns = ns;
    }

    pub fn register_domain_opps(&mut self, domain: ClockDomain, freqs_khz: &[u32], initial_khz: u32) {
        let set = DomainOppSet::from_slice(freqs_khz);
        let idx = domain.idx();
        self.opps[idx] = set;
        let cur = if initial_khz > 0 {
            set.ceiling_opp(initial_khz)
        } else {
            set.min_khz()
        };
        self.current_khz[idx] = cur;
        self.low_load_streak[idx] = 0;
    }

    pub fn register_dram_opp_table(
        &mut self,
        table: &DramOppTable,
        allow_docked: bool,
        bus: &GlobalDvfsBus,
    ) {
        let set = DomainOppSet::from_dram_opp_table(table, allow_docked);
        let idx = ClockDomain::DramEmc.idx();
        self.opps[idx] = set;
        let active = table
            .active_entry()
            .map(|e| e.freq_khz)
            .unwrap_or_else(|| set.min_khz());
        self.current_khz[idx] = if active > 0 { active } else { set.min_khz() };
        self.low_load_streak[idx] = 0;
        bus.record_dram_table_meta(table);
    }

    #[inline]
    pub const fn current_freq_khz(&self, domain: ClockDomain) -> u32 {
        self.current_khz[domain.idx()]
    }

    #[inline]
    pub const fn domain_opps(&self, domain: ClockDomain) -> DomainOppSet {
        self.opps[domain.idx()]
    }

    /// Evaluates scheduler load, driver I/O windows, proactive pending-queue hints, active floor
    /// votes, power mode, and thermal cap, returning any domains whose clock should change now.
    pub fn evaluate_tick(&mut self, now_ns: u64, bus: &GlobalDvfsBus) -> DvfsTickDecision {
        let mut decision = DvfsTickDecision {
            updates_khz: [None; CLOCK_DOMAIN_COUNT],
            storage_clock_gate: None,
        };
        if self.last_eval_ns != 0
            && now_ns.saturating_sub(self.last_eval_ns) < self.min_eval_interval_ns
        {
            return decision;
        }
        self.last_eval_ns = now_ns;

        let mode = bus.power_mode();
        let thermal_cap = bus.thermal_cap_pct();
        let (mode_floor_pct, mode_ceil_pct, down_hyst, gate_idle_ticks) = match mode {
            SystemPowerMode::UltraSaver => (0u8, 35u8, 1u8, 2u8),
            SystemPowerMode::BatterySaver => (0, 60, 2, 3),
            SystemPowerMode::Balanced => (0, 100, 3, 4),
            SystemPowerMode::Performance => (50, 100, 6, 12),
            SystemPowerMode::Turbo => (100, 100, 12, u8::MAX),
        };
        let eff_ceil_pct = mode_ceil_pct.min(thermal_cap);

        let (busy_pct, runnable, urgent) = bus.take_sched_window();

        // Snapshot every domain's activity & proactive pending-queue window up front so
        // cross-domain consumers (like `DramEmc` watching `Storage` + `Gpu` + `Bus`) always see
        // the exact same tick's burst/lookahead demand regardless of domain ordering.
        let mut windows = [(0u32, 0u32, 0u32, 0u32, 0u32); CLOCK_DOMAIN_COUNT];
        for domain in ClockDomain::ALL {
            windows[domain.idx()] = bus.take_domain_window(domain);
        }
        let (storage_bytes, storage_ops, _, storage_pending_ops, storage_pending_bytes) =
            windows[ClockDomain::Storage.idx()];
        let (_, gpu_active_ops, _, gpu_pending_ops, _) = windows[ClockDomain::Gpu.idx()];
        let gpu_ops = gpu_active_ops.saturating_add(gpu_pending_ops);
        let (bus_bytes, _, _, _, bus_pending_bytes) = windows[ClockDomain::Bus.idx()];

        for domain in ClockDomain::ALL {
            let idx = domain.idx();
            let (bytes, ops, qdepth, p_ops, p_bytes) = windows[idx];
            let eff_bytes = bytes.saturating_add(p_bytes);
            let eff_ops = ops.saturating_add(p_ops);
            let opps = self.opps[idx];
            if opps.is_empty() {
                continue;
            }

            let raw_demand_pct: u8 = match domain {
                ClockDomain::Cpu => {
                    if urgent || runnable >= 4 {
                        100
                    } else if busy_pct >= 70 {
                        95
                    } else if busy_pct >= 35 {
                        60
                    } else if busy_pct >= 15 {
                        30
                    } else {
                        0
                    }
                }
                ClockDomain::DramEmc => {
                    let total_st = storage_bytes.saturating_add(storage_pending_bytes);
                    let total_net = bus_bytes.saturating_add(bus_pending_bytes);
                    if urgent
                        || gpu_ops > 0
                        || total_st >= 65_536
                        || total_net >= 65_536
                        || busy_pct >= 75
                    {
                        100
                    } else if total_st >= 8_192 || total_net >= 16_384 || busy_pct >= 40 {
                        60
                    } else if busy_pct >= 15 || storage_ops > 0 || storage_pending_ops >= 2 {
                        25
                    } else {
                        0
                    }
                }
                ClockDomain::Gpu => {
                    if eff_ops >= 4 || qdepth >= 2 {
                        100
                    } else if eff_ops > 0 {
                        55
                    } else {
                        0
                    }
                }
                ClockDomain::Storage => {
                    if eff_bytes >= 32_768 || qdepth >= 2 || p_ops >= 4 {
                        100
                    } else if eff_bytes >= 4_096 || eff_ops >= 2 {
                        55
                    } else if eff_ops > 0 {
                        25
                    } else {
                        0
                    }
                }
                ClockDomain::Bus | ClockDomain::Display | ClockDomain::Npu => {
                    if eff_bytes >= 32_768 || eff_ops >= 4 {
                        100
                    } else if eff_ops > 0 {
                        50
                    } else {
                        0
                    }
                }
            };

            let clamped_pct = raw_demand_pct.max(mode_floor_pct).min(eff_ceil_pct);
            let mut desired_khz = opps.freq_for_pct(clamped_pct);
            let vote_khz = bus.max_floor_vote_khz(domain);
            if vote_khz > desired_khz {
                let cap_khz = opps.freq_for_pct(thermal_cap);
                desired_khz = opps.ceiling_opp(vote_khz).min(cap_khz);
            }

            let cur = self.current_khz[idx];
            if desired_khz > cur {
                self.low_load_streak[idx] = 0;
                self.current_khz[idx] = desired_khz;
                decision.updates_khz[idx] = Some(desired_khz);
            } else if desired_khz < cur {
                self.low_load_streak[idx] = self.low_load_streak[idx].saturating_add(1);
                if self.low_load_streak[idx] >= down_hyst {
                    self.low_load_streak[idx] = 0;
                    let next = opps.step_down_from(cur).max(desired_khz);
                    if next != cur {
                        self.current_khz[idx] = next;
                        decision.updates_khz[idx] = Some(next);
                    }
                }
            } else {
                self.low_load_streak[idx] = 0;
            }
        }

        if storage_ops > 0
            || storage_bytes > 0
            || storage_pending_ops > 0
            || storage_pending_bytes > 0
            || mode == SystemPowerMode::Turbo
        {
            self.storage_idle_streak = 0;
            if self.storage_gated {
                self.storage_gated = false;
                bus.set_storage_clock_gated(false);
                decision.storage_clock_gate = Some(false);
            }
        } else {
            self.storage_idle_streak = self.storage_idle_streak.saturating_add(1);
            if !self.storage_gated && self.storage_idle_streak >= gate_idle_ticks {
                self.storage_gated = true;
                bus.set_storage_clock_gated(true);
                decision.storage_clock_gate = Some(true);
            }
        }

        let _ = Ordering::Relaxed;
        decision
    }
}
