//! Real-silicon leaf display drivers (`impl DisplayHw`), each wrapped in `DisplayEngine<H>`.
//!
//! Each device file owns ONLY its real silicon register map, bring-up, and transport protocol,
//! taking its probed/runtime `mmio_base` (`Option<u64>`) from the caller rather than hardcoding
//! board addresses.

pub mod amd_dcn35;
pub mod apple_dcp;
pub mod qcom_mdss;
pub mod tegra_dc;
pub mod uefi_gop;

pub use amd_dcn35::*;
pub use apple_dcp::*;
pub use qcom_mdss::*;
pub use tegra_dc::*;
pub use uefi_gop::*;
