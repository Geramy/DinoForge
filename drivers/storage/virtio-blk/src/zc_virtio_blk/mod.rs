//! Zero-Copy VirtIO 1.0+ Block CRTP DMA Engine (`VirtioBlkZeroCopyHw`, `VirtioBlkZeroCopyChannel`).
//!
//! Wires `virtio-blk` 3-descriptor split virtqueue chains directly onto
//! `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel` with zero kernel bounce copies:
//! - **Read / `pread` / `VmoMapFile` demand page-in**: `VIRTIO_BLK_T_IN` data descriptor targets
//!   the IOMMU-mapped RX page IOVA directly, followed by RX page-flip PTE swap (`0` copies) and
//!   inline CRC32C verification.
//! - **Write / `pwrite`**: `VIRTIO_BLK_T_OUT` data descriptor targets the TX COW-pinned user VMO
//!   page IOVA directly (`0` copies, IOMMU RO), with concurrent write COW-split safety.
//! - **Interrupts**: VirtIO queue/ISR acknowledgement + `VIRTQ_AVAIL_F_NO_INTERRUPT` masking and
//!   completion wakeups via `ZcIrqWakeSink` / Soonest-Release Core Targeting (zero busy-spin).


mod block;
mod channel;
mod hw;
mod io;
mod types;
pub use channel::VirtioBlkZeroCopyChannel;
pub use hw::VirtioBlkZeroCopyHw;
pub use types::*;
