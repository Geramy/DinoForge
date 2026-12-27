#![no_std]

//! Hardware Abstraction Layer (HAL) for DinoForgeOS.
//!
//! Zero-cost static-dispatch ISA, paging, DMA, platform, and checksum contracts.

pub mod addr;
pub mod crc;
pub mod memory;
pub mod platform;

pub use addr::{CpuId, HalError, PhysAddr, VirtAddr};
pub use crc::crc32c_sw;
pub use memory::{
    DmaCoherency, FrameAllocator, MemoryType, PageFlags, PageSize, PageTable, VmLayout, VmRegions,
};
pub use platform::{
    Arch, BlockDevice, ConsoleWriter, CpuTimer, Iommu, IrqController, IrqToken, MmioBus8,
    MonotonicClock, MsiConfig, NullBlockDevice, PlatformConsole, PlatformDevices, PlatformInfo,
    RegBus8, SyscallHandler, TaskContext, TimerInfo,
};
