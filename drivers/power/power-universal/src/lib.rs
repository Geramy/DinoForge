#![no_std]

//! Real-Silicon & Universal Power, PMIC, Thermal & Charger Driver Crate (`drv-power-universal`).
//!
//! Architecture:
//! - Shared CRTP power engine lives in `kernel_driver_kit::power_crtp::{PowerHw, PowerEngine}`.
//! - Real-silicon leaf drivers live in [`devices`]:
//!   - [`devices::amd_smu_ec`] — AMD SMU MP1 C2P mailbox + ACPI EC + AMD CPPC (`MSR_AMD_CPPC_REQ`)
//!   - [`devices::apple_smc`] — Apple Silicon SMC FourCC protocol over `rtkit_crtp::RtkitMailbox`
//!   - [`devices::qcom_pmic`] — Qualcomm PMIC GLink (`BATTMGR`/`UCSI`/`ALTMODE`) + QPNP LRA haptics + MIPI DCS `0x51`
//!   - [`devices::tegra_switch_pmic`] — Nintendo Switch 1 (`T210`/`T210B01`) MAX17050 + BQ24193 + MAX77620 + Tegra PWM fan
//! - [`profiles`] and [`engine`] remain exported for backwards compatibility with legacy codegen.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

pub mod devices;
pub mod engine;
pub mod profiles;

pub use devices::*;
pub use engine::*;
pub use profiles::*;
