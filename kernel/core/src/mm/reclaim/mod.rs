//! PowerClass & Flash-Wear-Aware Memory Reclamation Policy (`mm/reclaim`).
//!
//! Pure `#![no_std]`, zero `dyn` dispatch, zero `#[cfg(target_arch)]`.

mod live;
mod live_api;
mod live_drain;
mod live_transport;
mod pass;
mod planner;
mod types;

pub(crate) use live_api::{
    live_emergency_reclaim_state, live_handle_fault_and_reclaim_state, live_on_unmap_range,
};
pub use live::LiveReclaimStats;
pub use live_api::{
    live_reclaim_stats, reset_live_reclaim_for_test, set_live_reclaim_policy,
    set_live_reclaim_power_mode, test_tamper_live_swap_slab,
};
pub use pass::execute_reclaim_pass;
pub use planner::plan_reclaim_order;
pub use types::{
    MemoryPressureLevel, PlannedReclaimStep, PowerClass, PowerMode, ReclaimActionKind,
    ReclaimCandidate, ReclaimPassStats, ReclaimPolicyConfig, ReclaimPolicyDecision,
    ReclaimProcessEntry, StorageMediaKind,
};
