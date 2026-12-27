//! Real-silicon audio controller leaf drivers (`impl AudioHw`) wrapped in `AudioEngine<H>`.
//!
//! Each device module implements the exact hardware register layout, DMA ring protocol,
//! and wire framing for its silicon family, accepting runtime-probed `mmio_base` and `irq`.

pub mod amd_acp_v6;
pub mod apple_mca;
pub mod intel_hda;
pub mod qcom_lpass;
pub mod tegra_alc5639;

pub use amd_acp_v6::*;
pub use apple_mca::*;
pub use intel_hda::*;
pub use qcom_lpass::*;
pub use tegra_alc5639::*;
