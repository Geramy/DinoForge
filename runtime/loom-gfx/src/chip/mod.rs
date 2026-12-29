//! Zero-cost CRTP `LoomChip` abstraction modeled on VisionWorld's `IChip<Derived>`.
//!
//! Drives Apple Silicon (`apple10` / M5 Max AGX), AMD RDNA 3.5 / RDNA 4 (`gfx1151` / `gfx1201`
//! over HSA AQL, zero Vulkan), and direct hardware GOP scanout through one uniform pure-compute
//! command interface.

pub mod amd_hsa;
pub mod apple_m5;
pub mod arena;
pub mod direct_scanout;
pub mod traits;

pub use amd_hsa::{
    AmdAqlCmdPacket, AmdAqlSubmitHook, AmdHsaChip, HSA_AQL_BARRIER_BIT, HSA_AQL_KERNEL_DISPATCH,
};
pub use apple_m5::{AgxCmdPacket, AgxSubmitHook, AppleM5Chip};
pub use direct_scanout::{DirectScanoutChip, ScanoutPassCmd};
pub use traits::{
    CHIP_SCRATCH_BYTES, ChipBackend, ChipMemory, GROUP_LANES_AMD, GROUP_LANES_APPLE, KernelId,
    LoomBuf, LoomChip, MAX_CHIP_BUFFERS, MAX_CMD_QUEUE, MemoryUse, Order, Workgroups,
};
