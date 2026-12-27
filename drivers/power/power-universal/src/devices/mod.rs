//! Real-silicon power / PMIC / EC / SMC leaf drivers (`impl PowerHw`) wrapped in `PowerEngine<H>`.
//!
//! Each device module implements the exact hardware register layout and wire framing
//! for its silicon family, accepting runtime-probed `mmio_base` (or `None` in detached mode).

pub mod amd_smu_ec;
pub mod apple_smc;
pub mod qcom_pmic;
pub mod tegra_switch_pmic;

pub use amd_smu_ec::*;
pub use apple_smc::*;
pub use qcom_pmic::*;
pub use tegra_switch_pmic::*;
