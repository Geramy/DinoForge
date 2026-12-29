//! Kernel `R--` `SysConfigBlob` mapper, atomic RCU epoch swap, static-key live hooks,
//! reboot-only change detection, and pure `#![no_std]` SHA-512 + Ed25519 verification.

mod ed25519;
mod hooks;
mod json_no_std;
mod pki_trailer;
mod rcu;
mod sha512;
mod subsystems;
mod types;
mod verify;

pub use ed25519::ed25519_verify_strict;
pub use hooks::{
    SYSCONFIG_LIVE, SysConfigLiveHooks, active_epoch, active_generation, active_kernel_ro_va,
    active_phys_pa, active_status_flags, current, live_hooks, live_slabs_active,
    pending_generation, read_active_blob, record_approved_sysconfig_generation, reset_for_test,
    root_verifying_key, set_pending_generation, set_root_verifying_key, set_system_ram_bytes,
    system_ram_bytes, take_approved_sysconfig_generation,
};
pub use pki_trailer::{
    parse_sysconfig_with_pki_trailer, verify_attached_sysconfig_container,
    verify_candidate_pki_tier1,
};
pub use rcu::{apply_verified_blob, init_from_boot_handoff};
pub(crate) use sha512::sha512_compress;
pub use subsystems::{
    current_arp_cache_limit, current_ipc_limits, current_max_demand_vmas,
    current_net_slab_limits, current_user_stack_pages, current_zram_policy, sync_live_subsystems,
};
pub use types::{
    BootFallbackReport, KERNEL_SYSCONFIG_RO_VA_BASE, SYSCONFIG_BOOT_HANDOFF_MAGIC,
    SYSCONFIG_BOOT_HANDOFF_VADDR, SYSCONFIG_MAX_DIRTY_BOOTS, SYSCONFIG_PKI_ATTACHED_MAGIC,
    SYSCONFIG_PKI_SCHEMA, SysConfigBootHandoff, SysConfigBootInitReport, SysConfigPkiTrailer,
    SysConfigPkiTrustConfig, SysConfigPkiTrustState, SysConfigSwapReport, SysConfigVerifyError,
};
pub use verify::{
    detect_reboot_required, parse_blob_bytes, parse_root_verifying_key,
    select_boot_sysconfig_from_bytes, signing_transcript, verify_candidate_blob,
};
