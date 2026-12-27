#![no_std]

//! Pure Rust, zero-alloc `#![no_std]` CRTP IOMMU drivers implementing `kernel_hal::Iommu`
//! across all three DinoForgeOS hardware architectures (zero `#[cfg(target_arch)]`):
//!
//! - [`AmdViIommu`] — AMD-Vi / IOMMUv2 (Strix Halo / Zen 4 & Zen 5, 4-level 4 KiB I/O page tables)
//! - [`ArmSmmuV3`] — ARM SMMUv3 (Snapdragon SoCs & ARM64 servers, 4-level Stage-1 4 KiB page tables)
//! - [`AppleDartIommu`] — Apple Silicon DART (M5 Max, 2-level 16 KiB granule page tables)
//! - [`parse_acpi_ivrs`] / [`parse_acpi_iort`] — Real ACPI IVRS & IORT firmware table parsers

pub mod amd_vi;
pub mod apple_dart;
pub mod smmuv3;
pub mod tables;

pub use amd_vi::*;
pub use apple_dart::*;
pub use smmuv3::*;
pub use tables::*;
