//! DinoForgeOS Apple Silicon `m1n1` / ADT boot board crate (`#![no_std]`).

#![no_std]

pub mod adt;
mod adt_parse;
pub mod board;
pub mod devices;
pub mod mmio;
pub mod paging;

pub use adt::{
    AdtError, AdtMemoryRange, AicDescriptor, AppleBootArgs, AppleBootVideo, DartDescriptor,
    DcpSimpleFbDescriptor, ParsedAdt,
};
pub use adt_parse::{parse_adt, parse_adt_from_ptr};
pub use board::AppleM1n1Board;
pub use boot_stage_core::{BootStageConfig, BootStageCore, BootStageOutcome, PlatformBootBoard};
pub use devices::{
    AicEarlyController, AicEarlyStatus, DartEarlyController, DartEarlyStatus, DcpSimpleFbHandoff,
};
pub use mmio::{AppleS5lUart, MmioRegion, MockMmioBank};
pub use paging::{
    APPLE_4K_PAGE_SIZE, APPLE_16K_PAGE_SIZE, HHDM_OFFSET, apple_tcr_el1, clean_dcache_pou_range,
};
