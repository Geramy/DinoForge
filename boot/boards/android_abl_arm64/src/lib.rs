//! DinoForgeOS Android ABL (`fastboot boot` v4) ARM64 boot board & `ARMd` stub crate.

#![no_std]

pub mod board;
pub mod fdt;
mod fdt_nodes;
pub mod image_stub;
pub mod mmio;
pub mod paging;
pub mod payload;

pub use board::AndroidAblBoard;
pub use boot_stage_core::{BootStageConfig, BootStageCore, BootStageOutcome, PlatformBootBoard};
pub use fdt::{
    AblChosenInfo, AblDeviceTree, FDT_MAGIC, FdtError, FdtHeader, FdtRange, SimpleFbDescriptor,
    parse_abl_fdt, parse_abl_fdt_from_ptr,
};
pub use image_stub::{
    ARM64_BRANCH_OVER_HEADER, ARM64_DEFAULT_FLAGS, ARM64_DEFAULT_TEXT_OFFSET,
    ARM64_IMAGE_HEADER_SIZE, ARM64_IMAGE_MAGIC, AndroidStubConfig, BUILTIN_STUB_PAYLOAD_OFFSET,
    StubBuildError, build_android_arm64_image_stub, parse_android_arm64_image_stub,
};
pub use mmio::{AndroidUartKind, EarlySerialConsole, MmioRegion, MockUartSink};
pub use paging::clean_dcache_pou_range;
pub use payload::{
    ParsedStubPayload, PayloadError, STUB_PAYLOAD_HEADER_SIZE, STUB_PAYLOAD_MAGIC,
    StubPayloadInputs, encode_stub_payload, parse_stub_payload,
};
