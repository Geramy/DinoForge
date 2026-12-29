//! Shared `#![no_std]` CRTP Zero-Copy DMA I/O Core (`ZeroCopyDmaChannel<Hw, D, I, RING_CAP>`).
//!
//! Provides a single architecture-neutral, zero-`dyn`, zero-`alloc` zero-copy DMA engine shared
//! across high-speed NIC, NVMe, USB4, and accelerator leaf drivers:
//! - **Per-channel IOMMU isolation** (`AMD-Vi` / `ARM SMMUv3` / `Apple DART` domain & stream IOVA
//!   aperture enforcement, rejecting cross-process, cross-domain, out-of-window, or write-on-RO
//!   DMA accesses).
//! - **RX Page-Flip allocator**: swaps completed 4 KiB hardware DMA pages directly into user PTEs
//!   with 0 bytes copied and replenishes hardware RX descriptors from a pre-zeroed 4 KiB pool.
//! - **TX COW-Pin engine**: pins user VMO pages read-only (COW) in both user PTEs and IOMMU
//!   while in-flight on TX descriptor rings, handles concurrent user writes via safe COW page split,
//!   and unpins/restores/frees pages on TX-complete IRQ with 0 bytes copied on the fast path.
//! - **Direct IRQ completion wake hook**: dispatches completion wakeups into `IrqWakeSink` and
//!   `ZcIrqWakeSink` (with soonest-release core targeting) without busy-spin polling.
//! - **Dual binding mode**: supports both live MMIO/IOMMU bus binding and deterministic detached
//!   mock-DMA mode for host `cargo test`.


pub mod block;
pub mod channel;
pub mod cow_tx;
pub mod lifecycle;
pub mod rx_flip;
pub mod types;

pub use block::{ZcBlockReadCompletion, ZcBlockWriteSubmission, ZeroCopyBlockChannel, stage_block_extent_run};
pub use channel::ZeroCopyDmaChannel;
pub use rx_flip::RxPageFlipPool;
pub use types::*;
