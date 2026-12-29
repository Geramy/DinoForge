//! Ephemeral-key ChaCha20-Poly1305 AEAD 64 KiB Batch-DMA SSD Swap Offload (`mm/swap_dma`).
//!
//! Pure `#![no_std]`, zero `dyn` dispatch, zero `#[cfg(target_arch)]`.

mod engine;
mod key;
mod prefetch;
mod slab;
mod transport;
mod zc_ops;
mod zc_runtime;

pub use engine::SwapDmaEngine;
pub use key::{
    EphemeralSwapKey, SecurityHwEntropySource, SwapDmaError, SwapEntropyQuality, SwapEntropySource,
};
pub use prefetch::MAX_PREFETCH_CACHE_ENTRIES;
pub use slab::{
    SWAP_DIR_BYTES, SWAP_ENTRY_BYTES, SWAP_HEADER_BYTES, SWAP_MAX_PAGES_PER_SLAB,
    SWAP_MIN_BATCH_PAGES, SWAP_PAYLOAD_CAP, SWAP_PAYLOAD_OFFSET, SWAP_SLAB_BYTES, SWAP_SLAB_MAGIC,
    SWAP_SLAB_PAGES, SWAP_SLAB_VERSION, SealedSwapSlabMeta, SwapBatchBuilder, SwapEntryKind,
    SwapSlabBuffer, SwapSlabDirEntry, SwapSlabHeader, verify_and_decrypt_slab,
};
pub use transport::{SwapBlockTransport, ZcChannelSwapTransport};
pub use zc_runtime::{ZcBlkRuntimeSwapTransport, ZcLiveRuntimePump, ZcRuntimePump};

/// Index locator for a cold page residing inside an AEAD-encrypted 64 KiB swap slab on SSD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwappedPageRef {
    pub slab_id: u64,
    pub entry_idx: u16,
    pub prot_flags: u32,
}

/// Outcome returned when swapping a cold page back into RAM via [`SwapDmaEngine::swap_in_page`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapInResult {
    pub page_va: u64,
    pub prot_flags: u32,
    pub prefetched_neighbors: usize,
    pub served_from_prefetch: bool,
    pub dma_read_commands: usize,
}

/// Telemetry counters for [`SwapDmaEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SwapDmaStats {
    pub slabs_written: u64,
    pub slabs_read: u64,
    pub slabs_reclaimed: u64,
    pub pages_swapped_out: u64,
    pub pages_swapped_in: u64,
    pub dma_write_commands: u64,
    pub dma_read_commands: u64,
    pub prefetch_hits: u64,
    pub prefetch_populated: u64,
    pub aead_tamper_rejections: u64,
    pub key_zeroized: bool,
}
