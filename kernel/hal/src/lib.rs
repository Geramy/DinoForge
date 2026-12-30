#![no_std]

//! Hardware Abstraction Layer (HAL) for DinoForgeOS.
//!
//! Zero-cost static-dispatch ISA, paging, DMA, platform, and checksum contracts.

pub mod addr;
pub mod boot_log;
pub mod crc;
pub mod memory;
pub mod mmio;
pub mod platform;

pub use addr::{CpuId, HalError, PhysAddr, VirtAddr};
pub use boot_log::{BootLogStats, KERNEL_BOOT_DIAG_CAPACITY, KERNEL_BOOT_LOG_CAPACITY};
pub use crc::crc32c_sw;
pub use memory::{
    DmaCoherency, FrameAllocator, MemoryType, PageFlags, PageSize, PageTable, VmLayout, VmRegions,
};
pub use mmio::{
    MmioOps, clear_mmio_ops, mmio_read8, mmio_read16, mmio_read32, mmio_read64, mmio_write8,
    mmio_write16, mmio_write32, mmio_write64, register_mmio_ops,
};
pub use platform::{
    Arch, BlockDevice, ConsoleWriter, CpuTimer, Iommu, IrqController, IrqToken, MmioBus8,
    MonotonicClock, MsiConfig, NullBlockDevice, PlatformConsole, PlatformDevices, PlatformInfo,
    RegBus8, SyscallHandler, TaskContext, TimerInfo,
};
