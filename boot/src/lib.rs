//! DinoForgeOS Bootloader Library (`#![no_std]`).
//!
//! Exports ELF64 loading, A/B signed DinoSysConfig selection, Sv48 page-table helpers,
//! and Tier-0 PKI verified-boot envelope inspection shared with host tests.

#![no_std]

extern crate alloc;

pub mod dram_opp;
pub mod ed25519;
pub mod elf;
pub mod kernel_sig;
pub mod paging_riscv64;
pub mod sha512;
pub mod sig_envelope;
pub mod sysconfig_boot;
