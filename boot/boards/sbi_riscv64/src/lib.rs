//! DinoForgeOS RISC-V 64-bit OpenSBI / Sv48 boot board crate (`#![no_std]`).

#![no_std]

pub mod board;
pub mod fdt;
mod fdt_nodes;
pub mod mmio;
pub mod paging;
pub mod sbi;

pub use board::SbiRiscv64Board;
pub use boot_stage_core::{BootStageConfig, BootStageCore, BootStageOutcome, PlatformBootBoard};
pub use fdt::{
    FDT_MAGIC, FdtError, FdtRange, RiscvDeviceTree, parse_riscv_fdt, parse_riscv_fdt_from_ptr,
};
pub use mmio::{MmioRegion, MockMmioBank, Ns16550Uart, PlicEarly};
pub use paging::{HHDM_OFFSET, SATP_MODE_SV48, sv48_satp};
pub use sbi::{
    HartStatus, MockSbiState, SBI_EXT_BASE, SBI_EXT_DBCN, SBI_EXT_HSM, SBI_EXT_SRST,
    SBI_EXT_TIME, SbiRet, sbi_console_write_byte, sbi_console_write_str, sbi_ecall,
    sbi_hart_start, sbi_hart_status, sbi_probe_extension, sbi_set_timer, sbi_spec_version,
};
