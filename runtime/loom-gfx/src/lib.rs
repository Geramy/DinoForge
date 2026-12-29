#![no_std]

//! DinoForgeOS Abstract Loom Graphics Library (`runtime-loom-gfx`).
//!
//! Pure-compute, zero-Vulkan graphics engine modeled on VisionWorld's CRTP `IChip<Derived>`
//! and static-dispatch `GfxElement` primitives:
//! - Drives Apple M5 Max (`apple10` / AGX), AMD RDNA 3.5/4 (`gfx1151`/`gfx1201`), and
//!   Direct Hardware Scanout straight to hardware buffers.
//! - Powers the DinoForgeOS Desktop Compositor (`LoomDesktopEngine<Chip>`).

pub mod blit;
pub mod chip;
pub mod desktop;
pub mod element;
pub mod elements;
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
pub use element::{DirtyRect, GfxElement};
pub use elements::{
    Circle, Cursor, FrostedGlass, Gradient, RoundedRect, Shadow, Sprite, SpriteKind, Stroke, Text,
};
pub use font::measure_text;
pub use surface::HardwareSurface;
