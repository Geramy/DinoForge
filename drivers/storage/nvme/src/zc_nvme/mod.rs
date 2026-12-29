//! Zero-Copy PCIe NVMe 1.4/2.0 CRTP DMA Engine (`NvmeZeroCopyHw`, `NvmeZeroCopyChannel`).
//!
//! Wires PCIe NVMe PRPs / SGLs, per-submission-queue MSI-X doorbells, and inline CRC32C
//! verification onto `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel`:
//! - **Read / `pread` / `VmoMapFile` demand page-in**: RX page-flip PTE swap (`0` bounce copies)
//!   plus inline CRC32C verification directly on the DMA-completed 4 KiB page.
//! - **Write / `pwrite`**: TX COW-pin (`0` bounce copies) with concurrent user-write mutation
//!   safety and per-SQ completion unpinning.
//! - **Interrupts**: Per-SQ MSI-X vector masking (`INTMS`/`INTMC`) and completion wakeups via
//!   `ZcIrqWakeSink` / Soonest-Release Core Targeting (zero busy-spin).


mod block;
mod channel;
mod hw;
mod io;
pub use channel::*;
pub use hw::*;
