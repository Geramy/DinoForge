#![no_std]

//! DinoForgeOS Abstract Loom Graphics Library (`runtime-loom-gfx`).
//!
//! Pure-compute, zero-Vulkan graphics engine modeled on VisionWorld's CRTP `IChip<Derived>`:
//! - Drives Apple M5 Max (`apple10` / AGX UAT + ASC RTKit), AMD RDNA 3.5/4 (`gfx1151`/`gfx1201`
//!   over HSA AQL), and Direct Hardware Scanout (UEFI GOP / linear framebuffer) straight to
//!   hardware buffers.
//! - Powers the DinoForgeOS Desktop Compositor (`LoomDesktopEngine<Chip>`).

pub mod blit;
pub mod chip;
pub mod desktop;
pub mod font;
pub mod font_atlas;
pub mod icons;
pub mod surface;

pub use blit::{GpuScanoutSurface, LOOM_OP_FILL_RGBA, build_fill_kernargs};
pub use chip::{
    AgxCmdPacket, AgxSubmitHook, AmdAqlCmdPacket, AmdAqlSubmitHook, AmdHsaChip, AppleM5Chip,
    ChipBackend, ChipMemory, DirectScanoutChip, KernelId, LoomBuf, LoomChip, MemoryUse, Order,
    ScanoutPassCmd, Workgroups,
};
pub use desktop::LoomDesktopEngine;
pub use font::measure_text;
pub use surface::HardwareSurface;
