#![no_std]

//! Universal Declarative NPU Accelerator Driver (`drv-npu-universal`).
//!
//! Built directly on `kernel_driver_kit::accel_crtp::AccelEngine<UniversalNpuHw, D>`
//! (`AccelKind::Npu`): ONE shared NPU DMA/IOVA, firmware validation, command-queue,
//! and fence-completion engine parameterized by `&'static NpuChipDescriptor`:
//! - **AMD Ryzen AI Max+ PRO 395 XDNA 2 AIE2P** (`AMD_XDNA2_STRIX_HALO`, PCIe `1022:17F0`, 50 TOPS, 32 tiles)
//! - **Apple M5 Max 16-Core Neural Engine** (`APPLE_M5_MAX_ANE`, `AppleRtkitMmio` via `RtkitMailbox`)
//! - **Samsung Galaxy S25 Ultra (`SM-S938W`) Qualcomm Hexagon v79** (`QCOM_HEXAGON_V79_SM8750`, FastRPC/NSP)
//! - **Motorola Edge 70 Fusion (`SM7635`) Qualcomm Hexagon v73** (`QCOM_HEXAGON_V73_SM7635`, FastRPC/NSP)
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

pub mod devices;
pub mod engine;
pub mod profiles;
pub mod zc_npu;

pub use devices::*;
pub use engine::*;
pub use profiles::*;
pub use zc_npu::*;
