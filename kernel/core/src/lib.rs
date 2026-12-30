//! DinoForgeOS kernel core crate root.
//!
//! Exports architecture-neutral kernel subsystems, global runtime state, syscall dispatch,
//! display compositing, live VPP/socket networking, and the [`boot_main`] entry point.

#![no_std]

extern crate alloc;

pub mod boot;
pub mod cap;
pub mod compositor;
pub mod demand_elf;
pub mod elf_audit;
pub mod mm;
pub mod net_runtime;
pub mod pipe;
pub mod power;
pub mod sandbox;
pub mod sched;
pub mod state;
pub mod sync;
pub mod syscall;
pub mod sysconfig_rt;
pub mod user_elf;

// --- Public Re-exports (Zero Public API Regressions) ---

pub use boot::{boot_main, panic_halt};
pub use compositor::{BlitLayerResult, blit_user_rect_into_layer, swizzle_rb};
pub use net_runtime::{pump_live_vpp_burst, pump_live_vpp_burst_on_nic};
pub use state::{
    CHANNELS, ChildProcRecord, FaultHandlerConfig, IRQ_WAKE_REGISTRY, IrqDispatchReport,
    IrqRegistration, IrqSourceKind, IrqWakeRegistry, KernelCoherentDma, MAX_CHILD_PROCS,
    MAX_IRQ_REGISTRATIONS, MAX_USER_THREADS, PIPES, SCHEDULER, UserThreadRecord,
    active_fault_handler, complete_user_thread, on_hardware_irq, on_hardware_irq_with_nic,
    on_kernel_timer_tick, record_child_exit, timer_hook_ticks,
};
pub use syscall::sec_perm::{
    approve_consent_request, deny_consent_request, issue_consent_approval_token,
};
pub use syscall::sysconfig::approve_sysconfig_consent;
pub use syscall::syscall_dispatch;
