//! Zero-allocation Flattened DeviceTree (FDT v17 / `0xD00DFEED`) parser and
//! ARM64 Linux `Image` (`ARMd`) boot handoff support for AArch64 targets.

mod devices;
mod image;
mod parse;
mod types;

pub use image::{
    ARM64_BRANCH_OVER_HEADER, ARM64_DEFAULT_FLAGS, ARM64_DEFAULT_TEXT_OFFSET,
    ARM64_FLAG_LITTLE_ENDIAN, ARM64_FLAG_PAGE_SIZE_4K, ARM64_FLAG_PHYS_PLACEMENT_ANY,
    ARM64_IMAGE_HEADER_SIZE, ARM64_IMAGE_MAGIC, Arm64LinuxImageHeader,
};
pub use parse::{FdtHeader, parse_fdt, parse_fdt_from_ptr};
pub use types::{
    ChosenInfo, DtbMemoryRegion, FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_HEADER_SIZE, FDT_MAGIC,
    FDT_MAX_TOTAL_SIZE, FDT_MIN_VERSION, FDT_NOP, FDT_PROP, FDT_VERSION, MAX_BOOTARGS_LEN,
    MAX_MEMORY_REGIONS, MAX_PERIPHERAL_NODES, MmioRegion, ParsedDeviceTree, PeripheralKind,
    PeripheralNode, PlatformPeripherals, SimpleFramebuffer,
};
