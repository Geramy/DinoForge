#![no_std]

//! RISC-V 64-bit (Sv39/Sv48) architecture backend for DinoForgeOS.

pub mod arch;
pub mod context;
pub mod paging;
pub mod sbi;
pub mod simd_mem;
pub mod smp;
pub mod syscall;

pub(crate) use arch::mark_user_tls_active;
pub use arch::{Riscv64Arch, Riscv64CoherentDma, set_boot_hart_id};
