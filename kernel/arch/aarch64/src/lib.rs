#![no_std]

//! AArch64 architecture backend for DinoForgeOS (4 KiB generic & 16 KiB Apple Silicon).

pub mod apple;
pub mod arch;
pub mod context;
pub mod dtb;
pub mod gic;
pub mod paging;
pub mod simd_mem;
pub mod smp;
pub mod syscall;

pub use arch::{Aarch64Arch, Aarch64CoherentDma};
