//! In-RAM 4 KiB page compression engine (`LZ4`-class) and `ZPool` size-class slab allocator.
//!
//! Architecture-neutral (`#![no_std]`, zero `dyn`, zero `#[cfg(target_arch)]`).

mod cache;
mod lz4;
mod simd;
mod slab;
mod zpool;

pub use cache::{LockedZram, ZramSwapCache};
pub use lz4::{Lz4Scratch, PerCpuZramScratch, compress_page, decompress_page};
pub use simd::{HalArchZramSimd, PortableZramSimd, ZramSimdBackend};
pub use slab::{AllocSlabBackend, FrameSlabBackend, SlabBackend, ZPoolHandle, ZPoolStats};
pub use zpool::ZPool;

/// Base uncompressed page size handled by ZRAM (4 KiB).
pub const ZRAM_PAGE_SIZE: usize = 4096;

/// Maximum compressed chunk length stored in [`ZPool`] (87.5% of 4 KiB).
/// Pages compressing to more than this threshold bypass `ZPool` and stay uncompressed.
pub const ZRAM_MAX_COMPRESSED_BYTES: usize = 3584;

/// Maximum per-CPU scratch size permitted on kernel MM stacks (4 KiB).
pub const ZRAM_MAX_SCRATCH_BYTES: usize = 4096;

/// Total number of size classes in [`ZPool`] (`64..=3584` bytes).
pub const ZRAM_NUM_SIZE_CLASSES: usize = 32;

/// Errors returned by ZRAM compression, decompression, and [`ZPool`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZramError {
    /// Chunk length is 0 or exceeds [`ZRAM_MAX_COMPRESSED_BYTES`], or output slice is too small.
    InvalidSize,
    /// Backing slab allocator failed to provide memory.
    OutOfMemory,
    /// Handle references an invalid, unallocated, or stale slab generation.
    InvalidHandle,
    /// Handle refers to a slot that was already freed.
    DoubleFree,
    /// Compressed stream failed LZ4 bounds or structural validation.
    CorruptStream,
    /// Logical slot index is invalid or overflowed.
    SlotOutOfRange,
}

/// Outcome of compressing a single 4 KiB page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressOutcome {
    /// All 4096 bytes were zero; consumes 0 bytes of [`ZPool`] RAM.
    Zero,
    /// Compressed cleanly to `n <= ZRAM_MAX_COMPRESSED_BYTES` bytes.
    Compressed(usize),
    /// Compressed size exceeded [`ZRAM_MAX_COMPRESSED_BYTES`]; bypass [`ZPool`].
    Incompressible,
}

/// Outcome of storing a 4 KiB page in [`ZramSwapCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreOutcome {
    /// All-zero page recorded with 0 bytes of [`ZPool`] RAM.
    Zero,
    /// Page compressed and packed into a [`ZPool`] size-class slab.
    Compressed {
        compressed_bytes: usize,
        slot_bytes: usize,
    },
    /// Page was incompressible (> 3584 bytes) or ZRAM compression is disabled; bypassed [`ZPool`].
    BypassedUncompressed,
}

/// Live `DinoZRam` percentage cap, swap batch, and bypass policy driven by `SysConfigBlob`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramPolicy {
    pub enabled: bool,
    pub max_bytes: usize,
    pub max_pct: u32,
    pub swap_batch_pages: usize,
    pub max_compressed_bytes: usize,
}

impl ZramPolicy {
    pub const fn default_unbounded() -> Self {
        Self {
            enabled: true,
            max_bytes: usize::MAX,
            max_pct: 50,
            swap_batch_pages: 16,
            max_compressed_bytes: ZRAM_MAX_COMPRESSED_BYTES,
        }
    }
}

impl Default for ZramPolicy {
    fn default() -> Self {
        Self::default_unbounded()
    }
}

/// Telemetry snapshot for [`ZramSwapCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZramStats {
    pub zero_pages: usize,
    pub compressed_pages: usize,
    pub bypass_pages: usize,
    pub raw_stored_bytes: usize,
    pub zpool_used_bytes: usize,
    pub zpool_allocated_bytes: usize,
    pub bypass_bytes: usize,
    pub simd_engine: &'static str,
}
