#![no_std]

//! AArch64 architecture backend for DinoForgeOS (4 KiB generic & 16 KiB Apple Silicon).

pub mod apple;
pub mod arch;
pub mod context;
pub mod dtb;
pub mod gic;
pub mod mmio;
pub mod paging;
pub mod simd_mem;
pub mod smp;
pub mod syscall;

pub use arch::{Aarch64Arch, Aarch64CoherentDma, decode_ctr_el0_strides};
pub use mmio::{
    mmio_read8, mmio_read16, mmio_read32, mmio_read64, mmio_read64_lo_hi, mmio_write8,
    mmio_write16, mmio_write32, mmio_write64, mmio_write64_lo_hi,
};
