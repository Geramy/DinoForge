//! Real-silicon leaf NPU accelerator drivers (`impl AccelHw`, `AccelKind::Npu`),
//! each wrapped in `AccelEngine<H, D>`.
//!
//! Each device file owns ONLY its real silicon register map, command packet encoding,
//! firmware validation, and transport protocol—accepting its probed/runtime `mmio_base`
//! (`Option<u64>`) from the caller.

pub mod amd_xdna2;
pub mod apple_ane;
pub mod qcom_hexagon;

pub use amd_xdna2::*;
pub use apple_ane::*;
pub use qcom_hexagon::*;
