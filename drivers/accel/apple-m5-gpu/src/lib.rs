#![no_std]

//! Apple M5 Max GPU CRTP Ring-0 Leaf (`AccelEngine<AppleM5GpuHw, D>`).
//!
//! Combines `uat` (16 KiB AGX GPUVM), `rtkit` (ASC RTKit v12 boot & work rings),
//! `isa` (AGX CDM command streams & USC dispatch), `sku` (M5 Max SKU descriptors),
//! and `device` (`AppleM5GpuHw` CRTP `AccelHw` engine).

pub mod device;
pub mod isa;
pub mod rtkit;
pub mod sku;
pub mod uat;
pub mod zc_apple_gpu;

pub use device::{
    AppleM5GpuDevice, AppleM5GpuHw, new_m5_max_32core_engine, new_m5_max_40core_engine,
    new_m5_max_engine,
};
pub use rtkit::{
    AGX_RTKIT_ENDPOINTS, AgxInitData, AgxWorkQueueKind, AscRtkitChannel, RtkitEndpoint,
    RtkitMgmtMsg, RtkitState,
};
pub use sku::{AppleGpuSkuDescriptor, M5_MAX_32CORE_SKU, M5_MAX_40CORE_SKU};
pub use zc_apple_gpu::*;
