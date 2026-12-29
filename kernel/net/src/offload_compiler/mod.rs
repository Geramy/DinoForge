//! Protocol Studio + iptables + VPP L3 -> NIC Hardware Offload Compiler (`#![no_std]`).
//!
//! Compiles VPP L3 routes, `iptables`/`nftables` rules, and Protocol Studio IR programs into
//! NIC hardware flow rules with automatic capability-aware spillover, HA failover, and VPP
//! software fallback execution.

mod compiler;
mod fabric;
mod ir_extract;
mod types;
mod vpp_fallback;

pub use compiler::OffloadCompiler;
pub use fabric::{
    ActiveLocus, FlexibleFabricStats, FlexibleOffloadFabric, FlexibleRule, SpilloverReason,
};
pub use ir_extract::{
    extract_hw_prefix_from_ir, sample_hybrid_l4_l7_program, sample_l3_l4_offload_program,
};
pub use types::{
    CompiledEntry, CompiledOffloadPlan, ExtractedIrFilter, IptablesChain, IptablesMatch,
    IptablesRule, IptablesTarget, IrOffloadClass, MAX_COMPILED_RULES, NicOffloadSink,
    OffloadCompileReport, OffloadTargetCaps, Placement, RuleOrigin,
};
