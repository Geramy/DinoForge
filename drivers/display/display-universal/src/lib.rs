#![no_std]

//! Universal Declarative Descriptor-Driven Modesetting, VRR & Scanout Display Driver (`drv-display-universal`).
//!
//! Unifies display modesetting, VRR (FreeSync / ProMotion / LTPO), atomic page flips, HDR10/XDR
//! scanout, nit brightness control, and DPMS across:
//! - AMD Radeon 8060S DCN 3.5 (`AMD_DCN35_STRIX_HALO`)
//! - Apple M5 Max Display Coprocessor over RTKit (`APPLE_M5_MAX_DCP`)
//! - Samsung Galaxy S25 Ultra (`SM-S938W`) Dynamic AMOLED 2X MDSS/DSI (`SAMSUNG_S25_ULTRA_MDSS`)
//! - Motorola Edge 70 Fusion pOLED 144 Hz MDSS/DSI (`MOTO_EDGE70_FUSION_MDSS`)
//! - Nintendo Switch 1 NVIDIA Tegra X1 Display Controller DC0 DSI / DC1 SOR HDMI (`devices::tegra_dc`)
//! - Generic UEFI GOP Fallback (`UEFI_GOP_GENERIC`)
//!
//! Built directly on `kernel_driver_kit::display_crtp::{DisplayHw, DisplayEngine, DisplayChipDescriptor}`
//! and `kernel_driver_kit::rtkit_crtp::RtkitMailbox`: pure `#![no_std]`, zero `alloc`, zero `dyn`,
//! zero `#[cfg(target_arch)]`.

pub mod devices;
pub mod engine;
pub mod profiles;

pub use devices::*;
pub use engine::*;
pub use profiles::*;
