use alloc::boxed::Box;
use core::sync::atomic::{Ordering, compiler_fence};

use kernel_dino_fs::aead::{chacha20_poly1305_decrypt, chacha20_poly1305_encrypt};

use super::key::{EphemeralSwapKey, SwapDmaError};
use crate::mm::zram::{ZRAM_MAX_COMPRESSED_BYTES, ZRAM_PAGE_SIZE};

/// Size of a single batch-DMA swap slab (64 KiB = 16 × 4 KiB pages).
pub const SWAP_SLAB_BYTES: usize = 65_536;
/// Number of 4 KiB pages per 64 KiB swap slab.
pub const SWAP_SLAB_PAGES: usize = SWAP_SLAB_BYTES / ZRAM_PAGE_SIZE;
/// Maximum number of compressed/uncompressed page extents packed into one 64 KiB slab.
pub const SWAP_MAX_PAGES_PER_SLAB: usize = 64;
/// Recommended minimum batch target when flushing cold pages to SSD.
pub const SWAP_MIN_BATCH_PAGES: usize = 16;

/// On-disk magic (`"DFSW"`) identifying an encrypted 64 KiB DinoForge swap slab.
pub const SWAP_SLAB_MAGIC: [u8; 4] = *b"DFSW";
/// Wire format version of [`SwapSlabHeader`].
pub const SWAP_SLAB_VERSION: u16 = 1;
/// Size of [`SwapSlabHeader`] in bytes.
pub const SWAP_HEADER_BYTES: usize = 64;
/// Size of a single [`SwapSlabDirEntry`] in bytes.
pub const SWAP_ENTRY_BYTES: usize = 24;
/// Size of the 64-entry extent directory in bytes.
pub const SWAP_DIR_BYTES: usize = SWAP_MAX_PAGES_PER_SLAB * SWAP_ENTRY_BYTES;
/// Byte offset where encrypted compressed payloads begin inside a 64 KiB slab.
pub const SWAP_PAYLOAD_OFFSET: usize = SWAP_HEADER_BYTES + SWAP_DIR_BYTES;
/// Total payload capacity in bytes inside a 64 KiB slab (`63,936` bytes).
pub const SWAP_PAYLOAD_CAP: usize = SWAP_SLAB_BYTES - SWAP_PAYLOAD_OFFSET;

const HEADER_AAD_LEN: usize = 48;

const _: () = assert!(core::mem::size_of::<SwapSlabHeader>() == SWAP_HEADER_BYTES);
const _: () = assert!(core::mem::size_of::<SwapSlabDirEntry>() == SWAP_ENTRY_BYTES);
const _: () = assert!(SWAP_PAYLOAD_OFFSET == 1600);

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapSlabHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub entry_count: u16,
    pub slab_id: u64,
    pub lba_start: u64,
    pub epoch: u64,
    pub payload_bytes: u32,
    pub reserved: u32,
    pub key_generation: u64,
    pub aead_tag: [u8; 16],
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapEntryKind {
    Empty = 0,
    CompressedLz4 = 1,
    RawUncompressed4K = 2,
}

impl SwapEntryKind {
    pub(super) const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Empty),
            1 => Some(Self::CompressedLz4),
            2 => Some(Self::RawUncompressed4K),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapSlabDirEntry {
    pub pid: u32,
    pub prot_flags: u32,
    pub page_va: u64,
    pub data_offset: u32,
    pub stored_len: u16,
    pub kind: u8,
    pub reserved: u8,
}

impl SwapSlabDirEntry {
    const EMPTY: Self = Self {
        pid: 0,
        prot_flags: 0,
        page_va: 0,
        data_offset: 0,
        stored_len: 0,
        kind: 0,
        reserved: 0,
    };
}

/// Page-aligned 64 KiB DMA slab buffer (always heap/frame allocated, never placed on kernel stack).
#[repr(C, align(4096))]
pub struct SwapSlabBuffer {
    pub bytes: [u8; SWAP_SLAB_BYTES],
}

impl SwapSlabBuffer {
    /// Allocates a zeroed 64 KiB, 4 KiB-aligned [`SwapSlabBuffer`] directly via the global allocator.
    pub fn new_boxed() -> Box<Self> {
        let layout = alloc::alloc::Layout::new::<Self>();
        let ptr = unsafe { alloc::alloc::alloc_zeroed(layout) };
        if ptr.is_null() {
            alloc::alloc::handle_alloc_error(layout);
        }
        unsafe { Box::from_raw(ptr as *mut Self) }
    }
}

/// Metadata summarizing a sealed, AEAD-authenticated 64 KiB swap slab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedSwapSlabMeta {
    pub slab_id: u64,
    pub lba_start: u64,
    pub sector_count: u16,
    pub epoch: u64,
    pub entry_count: u16,
    pub payload_bytes: u32,
    pub aead_tag: [u8; 16],
}

/// Packs 16–64 cold compressed `ZPool` (or uncompressed incompressible) pages into a single
/// 64 KiB aligned slab and encrypts + authenticates the entire directory and payload under
/// ChaCha20-Poly1305 AEAD.
pub struct SwapBatchBuilder {
    buf: Box<SwapSlabBuffer>,
    pub(super) dir: [SwapSlabDirEntry; SWAP_MAX_PAGES_PER_SLAB],
    entry_count: usize,
    payload_cursor: usize,
}

impl Default for SwapBatchBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl SwapBatchBuilder {
    pub fn new() -> Self {
        Self {
            buf: SwapSlabBuffer::new_boxed(),
            dir: [SwapSlabDirEntry::EMPTY; SWAP_MAX_PAGES_PER_SLAB],
            entry_count: 0,
            payload_cursor: 0,
        }
    }

    #[inline]
    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }

    #[inline]
    pub const fn payload_bytes(&self) -> usize {
        self.payload_cursor
    }

    #[inline]
    pub const fn remaining_payload_bytes(&self) -> usize {
        SWAP_PAYLOAD_CAP.saturating_sub(self.payload_cursor)
    }

    #[inline]
    pub fn buffer(&self) -> &SwapSlabBuffer {
        &self.buf
    }

    #[inline]
    pub fn buffer_mut(&mut self) -> &mut SwapSlabBuffer {
        &mut self.buf
    }

    /// Resets the builder and zeroizes any sensitive residual plaintext/ciphertext.
    pub fn reset(&mut self) {
        self.entry_count = 0;
        self.payload_cursor = 0;
        self.dir.fill(SwapSlabDirEntry::EMPTY);
        self.buf.bytes.fill(0);
    }

    /// Appends a cold compressed `ZPool` chunk (`1..=3584` bytes) into the 64 KiB batch slab.
    pub fn push_compressed_page(
        &mut self,
        pid: u32,
        page_va: u64,
        prot_flags: u32,
        compressed: &[u8],
    ) -> Result<usize, SwapDmaError> {
        if compressed.is_empty() || compressed.len() > ZRAM_MAX_COMPRESSED_BYTES {
            return Err(SwapDmaError::InvalidEntrySize);
        }
        self.push_entry(
            pid,
            page_va,
            prot_flags,
            compressed,
            SwapEntryKind::CompressedLz4,
        )
    }

    /// Appends an incompressible 4 KiB page (`4096` bytes) into the 64 KiB batch slab.
    pub fn push_uncompressed_page(
        &mut self,
        pid: u32,
        page_va: u64,
        prot_flags: u32,
        page: &[u8; ZRAM_PAGE_SIZE],
    ) -> Result<usize, SwapDmaError> {
        self.push_entry(
            pid,
            page_va,
            prot_flags,
            page,
            SwapEntryKind::RawUncompressed4K,
        )
    }

    fn push_entry(
        &mut self,
        pid: u32,
        page_va: u64,
        prot_flags: u32,
        data: &[u8],
        kind: SwapEntryKind,
    ) -> Result<usize, SwapDmaError> {
        if (page_va & ((ZRAM_PAGE_SIZE as u64) - 1)) != 0 {
            return Err(SwapDmaError::InvalidEntrySize);
        }
        if self.entry_count >= SWAP_MAX_PAGES_PER_SLAB {
            return Err(SwapDmaError::SlabFull);
        }
        if data.len() > self.remaining_payload_bytes() {
            return Err(SwapDmaError::SlabFull);
        }

        let slot_idx = self.entry_count;
        let data_offset = self.payload_cursor;
        let dst_start = SWAP_PAYLOAD_OFFSET + data_offset;
        let dst_end = dst_start + data.len();
        self.buf.bytes[dst_start..dst_end].copy_from_slice(data);

        self.dir[slot_idx] = SwapSlabDirEntry {
            pid,
            prot_flags,
            page_va,
            data_offset: data_offset as u32,
            stored_len: data.len() as u16,
            kind: kind as u8,
            reserved: 0,
        };
        self.entry_count += 1;
        self.payload_cursor += data.len();
        Ok(slot_idx)
    }

    /// Encodes the 64-byte header + directory, zeroes unused slack, and encrypts/authenticates
    /// `[SWAP_HEADER_BYTES .. SWAP_SLAB_BYTES]` with RFC 8439 ChaCha20-Poly1305 AEAD.
    pub fn seal_encrypted(
        &mut self,
        key: &EphemeralSwapKey,
        slab_id: u64,
        lba_start: u64,
        epoch: u64,
        sector_size: u32,
    ) -> Result<SealedSwapSlabMeta, SwapDmaError> {
        if self.entry_count == 0 {
            return Err(SwapDmaError::SlabEmpty);
        }
        let raw_key = key.key_bytes()?;

        let used_end = SWAP_PAYLOAD_OFFSET + self.payload_cursor;
        self.buf.bytes[used_end..SWAP_SLAB_BYTES].fill(0);

        for (i, entry) in self.dir.iter().enumerate() {
            let off = SWAP_HEADER_BYTES + i * SWAP_ENTRY_BYTES;
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (entry as *const SwapSlabDirEntry) as *const u8,
                    SWAP_ENTRY_BYTES,
                )
            };
            self.buf.bytes[off..off + SWAP_ENTRY_BYTES].copy_from_slice(raw);
        }

        let hdr = SwapSlabHeader {
            magic: SWAP_SLAB_MAGIC,
            version: SWAP_SLAB_VERSION,
            entry_count: self.entry_count as u16,
            slab_id,
            lba_start,
            epoch,
            payload_bytes: self.payload_cursor as u32,
            reserved: 0,
            key_generation: key.generation(),
            aead_tag: [0u8; 16],
        };
        let hdr_bytes = unsafe {
            core::slice::from_raw_parts(
                (&hdr as *const SwapSlabHeader) as *const u8,
                SWAP_HEADER_BYTES,
            )
        };
        self.buf.bytes[0..SWAP_HEADER_BYTES].copy_from_slice(hdr_bytes);

        let nonce = build_slab_nonce(slab_id, epoch);
        let mut aad = [0u8; HEADER_AAD_LEN];
        aad.copy_from_slice(&self.buf.bytes[0..HEADER_AAD_LEN]);

        let tag = chacha20_poly1305_encrypt(
            raw_key,
            &nonce,
            &aad,
            &mut self.buf.bytes[SWAP_HEADER_BYTES..SWAP_SLAB_BYTES],
        );
        self.buf.bytes[HEADER_AAD_LEN..SWAP_HEADER_BYTES].copy_from_slice(&tag);

        let ssz = sector_size.max(512) as usize;
        let sector_count = (SWAP_SLAB_BYTES / ssz) as u16;
        Ok(SealedSwapSlabMeta {
            slab_id,
            lba_start,
            sector_count,
            epoch,
            entry_count: self.entry_count as u16,
            payload_bytes: self.payload_cursor as u32,
            aead_tag: tag,
        })
    }
}

#[inline]
fn build_slab_nonce(slab_id: u64, epoch: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(&slab_id.to_le_bytes());
    nonce[8..12].copy_from_slice(&(epoch as u32).to_le_bytes());
    nonce
}

/// Verifies header metadata + Poly1305 AEAD tag and decrypts a 64 KiB swap slab in-place.
/// On any single-bit tamper or corruption, zeroes `slab.bytes` and returns [`SwapDmaError::AuthTagMismatch`].
pub fn verify_and_decrypt_slab(
    key: &EphemeralSwapKey,
    slab: &mut SwapSlabBuffer,
    expected_slab_id: u64,
    expected_lba_start: u64,
    expected_epoch: u64,
) -> Result<(SwapSlabHeader, [SwapSlabDirEntry; SWAP_MAX_PAGES_PER_SLAB]), SwapDmaError> {
    let raw_key = key.key_bytes()?;

    let hdr = unsafe { core::ptr::read_unaligned(slab.bytes.as_ptr() as *const SwapSlabHeader) };
    if hdr.magic != SWAP_SLAB_MAGIC
        || hdr.version != SWAP_SLAB_VERSION
        || hdr.slab_id != expected_slab_id
        || hdr.lba_start != expected_lba_start
        || hdr.epoch != expected_epoch
        || hdr.key_generation != key.generation()
        || hdr.entry_count == 0
        || (hdr.entry_count as usize) > SWAP_MAX_PAGES_PER_SLAB
        || (hdr.payload_bytes as usize) > SWAP_PAYLOAD_CAP
    {
        slab.bytes.fill(0);
        return Err(SwapDmaError::CorruptSlabHeader);
    }

    let nonce = build_slab_nonce(expected_slab_id, expected_epoch);
    let mut aad = [0u8; HEADER_AAD_LEN];
    aad.copy_from_slice(&slab.bytes[0..HEADER_AAD_LEN]);
    let tag = hdr.aead_tag;

    if !chacha20_poly1305_decrypt(
        raw_key,
        &nonce,
        &aad,
        &mut slab.bytes[SWAP_HEADER_BYTES..SWAP_SLAB_BYTES],
        &tag,
    ) {
        for b in slab.bytes.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
        return Err(SwapDmaError::AuthTagMismatch);
    }

    let mut dir = [SwapSlabDirEntry::EMPTY; SWAP_MAX_PAGES_PER_SLAB];
    for (i, slot) in dir.iter_mut().enumerate().take(hdr.entry_count as usize) {
        let off = SWAP_HEADER_BYTES + i * SWAP_ENTRY_BYTES;
        *slot = unsafe {
            core::ptr::read_unaligned(slab.bytes.as_ptr().add(off) as *const SwapSlabDirEntry)
        };
    }
    Ok((hdr, dir))
}
