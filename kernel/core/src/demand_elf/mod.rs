//! Demand-Paged ELF64 & File-Backed VMA Loader.
//!
//! Pure `#![no_std]`, zero `dyn` dispatch, zero `#[cfg(target_arch)]`.

mod aspace;
mod evict;
mod fault;
mod loader;
mod pager;
mod stack;
mod types;

pub use aspace::DemandAddressSpace;
pub use evict::{
    evict_clean_file_page, evict_clean_file_page_checked, evict_cold_anon_batch,
    evict_cold_anon_page, resolve_user_fault,
};
pub use fault::{
    map_demand_fault_page, resolve_demand_page_fault, resolve_demand_page_fault_ex,
    sample_encrypted_swap_pages, sample_reclaim_candidates,
};
pub use loader::{
    DemandElfPlan, DemandFaultPage, InterpSpan, RelroSpan, parse_elf64_to_demand_vmas,
    parse_elf64_to_demand_vmas_into,
};
pub use pager::ZramPager;
pub use runtime_abi::syscall::{PROT_R, PROT_W, PROT_X};
pub use stack::{SysvStackConfig, build_sysv_initial_stack};
pub use types::{
    DEFAULT_INTERP_LOAD_BASE, DEFAULT_PIE_LOAD_BIAS, DEMAND_PAGE_SIZE, DemandVma, EvictAnonOutcome,
    FaultInOutcome, FaultSource, MAX_DEMAND_VMAS, PageBacking, PagingEvictionStats, SwapExtent,
    ZHandle,
};
