#![no_std]

pub mod boot_info;
pub mod syscall;
pub mod types;

pub use boot_info::{BOOT_INFO_ABI_VERSION, BOOT_INFO_MAGIC, BootInfo};
pub use types::{
    AbiSlice, EarlyUartKind, FingerprintMode, FirmwareTableKind, FramebufferInfo, MemoryKind,
    MemoryRegion, PixelFormat,
};
