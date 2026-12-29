#![no_std]

//! Native Pure-Rust **NVIDIA Tegra X1 Maxwell GM20B** GPU Kernel Driver (`drv-tegra-gm20b`).
//!
//! Supports Nintendo Switch 1 (`HAC-001` / `T210` & Mariko `T210B01` / `HAC-001(-01)` / `HEG-001`)
//! unified-memory GPU silicon (2 Maxwell SMs / 256 CUDA cores, 40-bit GMMU, 8-byte GPFIFO push
//! buffers, and handheld/docked DVFS clock profiles) via the shared CRTP `AccelEngine<TegraGm20bHw, D>`.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

pub mod device;
pub mod regs;
pub mod zc_gm20b;

pub use device::*;
pub use regs::*;
pub use zc_gm20b::*;
