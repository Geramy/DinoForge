use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};

use kernel_hal::{FrameAllocator, PageTable};

use super::key::{EphemeralSwapKey, SwapDmaError};
use super::prefetch::{SwapPrefetchCache, ZeroizeSlabGuard};
use super::slab::{
    SWAP_PAYLOAD_OFFSET, SWAP_SLAB_BYTES, SealedSwapSlabMeta, SwapBatchBuilder, SwapEntryKind,
    SwapSlabBuffer, verify_and_decrypt_slab,
};
use super::transport::{SwapBlockTransport, decode_entry_payload};
use super::{SwapDmaStats, SwapInResult, SwappedPageRef};
use crate::mm::zram::{PortableZramSimd, ZRAM_PAGE_SIZE, ZramSimdBackend};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SwappedSlabRecord {
    pub(super) lba_start: u64,
    #[allow(dead_code)]
    sector_count: u16,
    epoch: u64,
    #[allow(dead_code)]
    entry_count: u16,
    live_mask: u64,
}

/// Ephemeral-key ChaCha20-Poly1305 AEAD 64 KiB batch-DMA swap offload engine.
pub struct SwapDmaEngine<S: ZramSimdBackend = PortableZramSimd> {
    ephemeral_key: EphemeralSwapKey,
    pub(super) slabs: BTreeMap<u64, SwappedSlabRecord>,
    pub(super) page_index: BTreeMap<(u32, u64), SwappedPageRef>,
    pub(super) prefetch_cache: SwapPrefetchCache,
    rx_scratch: Box<SwapSlabBuffer>,
    tx_batch: Option<SwapBatchBuilder>,
    next_slab_id: u64,
    next_epoch: u64,
    next_lba: u64,
    free_lba_slabs: VecDeque<u64>,
    base_lba: u64,
    max_lba: u64,
    stats: SwapDmaStats,
    _simd: core::marker::PhantomData<S>,
}

impl<S: ZramSimdBackend> SwapDmaEngine<S> {
    /// Initializes a [`SwapDmaEngine`] over `[base_lba, base_lba + total_sectors)` using
    /// the given hardware/HAL-seeded [`EphemeralSwapKey`].
    pub fn new(
        ephemeral_key: EphemeralSwapKey,
        base_lba: u64,
        total_sectors: u64,
    ) -> Result<Self, SwapDmaError> {
        if !ephemeral_key.is_active() {
            return Err(SwapDmaError::KeyZeroized);
        }
        let max_lba = base_lba
            .checked_add(total_sectors)
            .ok_or(SwapDmaError::LbaOutOfBounds)?;
        Ok(Self {
            ephemeral_key,
            slabs: BTreeMap::new(),
            page_index: BTreeMap::new(),
            prefetch_cache: SwapPrefetchCache::new(),
            rx_scratch: SwapSlabBuffer::new_boxed(),
            tx_batch: Some(SwapBatchBuilder::new()),
            next_slab_id: 1,
            next_epoch: 1,
            next_lba: base_lba,
            free_lba_slabs: VecDeque::new(),
            base_lba,
            max_lba,
            stats: SwapDmaStats::default(),
            _simd: core::marker::PhantomData,
        })
    }

    #[inline]
    pub fn key(&self) -> &EphemeralSwapKey {
        &self.ephemeral_key
    }

    #[inline]
    pub fn stats(&self) -> SwapDmaStats {
        self.stats
    }

    #[inline]
    pub fn live_slab_count(&self) -> usize {
        self.slabs.len()
    }

    #[inline]
    pub fn live_swapped_pages(&self) -> usize {
        self.page_index.len()
    }

    #[inline]
    pub fn prefetch_cache_len(&self) -> usize {
        self.prefetch_cache.len()
    }

    #[inline]
    pub fn lookup_page(&self, pid: u32, page_va: u64) -> Option<SwappedPageRef> {
        self.page_index.get(&(pid, page_va)).copied()
    }

    /// Borrows the engine's persistent 64 KiB TX batch buffer (zero heap churn on flush).
    pub fn take_tx_batch(&mut self) -> SwapBatchBuilder {
        let mut batch = self.tx_batch.take().unwrap_or_else(SwapBatchBuilder::new);
        batch.reset();
        batch
    }

    /// Returns a persistent 64 KiB TX batch buffer to the engine, zeroizing sensitive state.
    pub fn return_tx_batch(&mut self, mut batch: SwapBatchBuilder) {
        batch.reset();
        if self.tx_batch.is_none() {
            self.tx_batch = Some(batch);
        }
    }

    /// Seals a 64 KiB batch of compressed/cold pages with the ephemeral ChaCha20-Poly1305 AEAD
    /// key and submits it to `transport` in a batch DMA write, recording all entries in `page_index`.
    #[allow(clippy::too_many_arguments)]
    pub fn flush_batch_64k<T, PT, FA>(
        &mut self,
        batch: &mut SwapBatchBuilder,
        transport: &mut T,
        caller_pid: u32,
        pt: &mut PT,
        alloc: &mut FA,
        hhdm_offset: u64,
        staging_slab_va: u64,
    ) -> Result<SealedSwapSlabMeta, SwapDmaError>
    where
        T: SwapBlockTransport<PT, FA>,
        PT: PageTable,
        FA: FrameAllocator,
    {
        if !self.ephemeral_key.is_active() {
            return Err(SwapDmaError::KeyZeroized);
        }
        if batch.entry_count() == 0 {
            return Err(SwapDmaError::SlabEmpty);
        }

        let ssz = transport.sector_size_bytes().max(512) as u64;
        let sectors_needed = (SWAP_SLAB_BYTES as u64) / ssz;
        let dev_cap = transport.capacity_sectors().min(self.max_lba);
        let recycled_idx = self.free_lba_slabs.iter().position(|&lba| {
            lba >= self.base_lba && lba.checked_add(sectors_needed).is_some_and(|end| end <= dev_cap)
        });
        let lba_start = if let Some(idx) = recycled_idx {
            self.free_lba_slabs[idx]
        } else {
            if self.next_lba < self.base_lba
                || self
                    .next_lba
                    .checked_add(sectors_needed)
                    .is_none_or(|end| end > dev_cap)
            {
                return Err(SwapDmaError::LbaOutOfBounds);
            }
            self.next_lba
        };

        let slab_id = self.next_slab_id;
        let epoch = self.next_epoch;
        let entry_count = batch.entry_count();

        let meta = batch.seal_encrypted(&self.ephemeral_key, slab_id, lba_start, epoch, ssz as u32)?;

        let cmds = transport.write_slab_64k(
            caller_pid, lba_start, batch.buffer(), pt, alloc, hhdm_offset, staging_slab_va,
        )?;

        self.next_slab_id = self.next_slab_id.wrapping_add(1).max(1);
        self.next_epoch = self.next_epoch.wrapping_add(1).max(1);
        if let Some(idx) = recycled_idx {
            self.free_lba_slabs.remove(idx);
        } else {
            self.next_lba += sectors_needed;
        }

        let live_mask = if entry_count == 64 { u64::MAX } else { (1u64 << entry_count) - 1 };
        self.slabs.insert(slab_id, SwappedSlabRecord {
            lba_start,
            sector_count: meta.sector_count,
            epoch,
            entry_count: entry_count as u16,
            live_mask,
        });

        for (idx, entry) in batch.dir.iter().enumerate().take(entry_count) {
            self.prefetch_cache.remove_key(entry.pid, entry.page_va);
            if let Some(prev_ref) = self.page_index.get(&(entry.pid, entry.page_va)).copied() {
                self.retire_page_entry(entry.pid, entry.page_va, prev_ref);
            }
            self.page_index.insert(
                (entry.pid, entry.page_va),
                SwappedPageRef { slab_id, entry_idx: idx as u16, prot_flags: entry.prot_flags },
            );
        }

        self.stats.slabs_written += 1;
        self.stats.pages_swapped_out += entry_count as u64;
        self.stats.dma_write_commands += cmds as u64;

        batch.reset();
        Ok(meta)
    }

    /// Faults in `(pid, page_va)` from SSD (or hot-neighbor prefetch cache), verifies the
    /// ChaCha20-Poly1305 AEAD tag, decompresses directly into `out_page`, and optionally
    /// prefetches up to `prefetch_neighbors` same-PID hot neighbors from the verified 64 KiB slab.
    #[allow(clippy::too_many_arguments)]
    pub fn swap_in_page<T, PT, FA>(
        &mut self,
        transport: &mut T,
        pid: u32,
        page_va: u64,
        out_page: &mut [u8; ZRAM_PAGE_SIZE],
        prefetch_neighbors: usize,
        pt: &mut PT,
        alloc: &mut FA,
        hhdm_offset: u64,
        staging_slab_va: u64,
    ) -> Result<SwapInResult, SwapDmaError>
    where
        T: SwapBlockTransport<PT, FA>,
        PT: PageTable,
        FA: FrameAllocator,
    {
        if !self.ephemeral_key.is_active() {
            return Err(SwapDmaError::KeyZeroized);
        }

        let aligned_va = page_va & !((ZRAM_PAGE_SIZE as u64) - 1);
        let Some(page_ref) = self.page_index.get(&(pid, aligned_va)).copied() else {
            return Err(SwapDmaError::PageNotFound);
        };

        if let Some((prot_flags, kind, len)) = self
            .prefetch_cache
            .remove_into(&(pid, aligned_va), &mut self.rx_scratch.bytes[..ZRAM_PAGE_SIZE])
        {
            let res = decode_entry_payload::<S>(kind, &self.rx_scratch.bytes[..len], out_page);
            for b in self.rx_scratch.bytes[..len].iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0) };
            }
            res?;
            self.retire_page_entry(pid, aligned_va, page_ref);
            self.stats.pages_swapped_in += 1;
            self.stats.prefetch_hits += 1;
            return Ok(SwapInResult {
                page_va: aligned_va,
                prot_flags,
                prefetched_neighbors: 0,
                served_from_prefetch: true,
                dma_read_commands: 0,
            });
        }

        let slab_rec = *self
            .slabs
            .get(&page_ref.slab_id)
            .ok_or(SwapDmaError::CorruptSlabHeader)?;

        let rx_guard = ZeroizeSlabGuard(&mut self.rx_scratch);
        let cmds = transport.read_slab_64k(
            pid,
            slab_rec.lba_start,
            rx_guard.0,
            pt,
            alloc,
            hhdm_offset,
            staging_slab_va,
        )?;
        self.stats.slabs_read += 1;
        self.stats.dma_read_commands += cmds as u64;

        let (hdr, dir) = match verify_and_decrypt_slab(
            &self.ephemeral_key,
            rx_guard.0,
            page_ref.slab_id,
            slab_rec.lba_start,
            slab_rec.epoch,
        ) {
            Ok(parsed) => parsed,
            Err(SwapDmaError::AuthTagMismatch) => {
                self.stats.aead_tamper_rejections += 1;
                return Err(SwapDmaError::AuthTagMismatch);
            }
            Err(e) => return Err(e),
        };

        let idx = page_ref.entry_idx as usize;
        if idx >= hdr.entry_count as usize {
            return Err(SwapDmaError::CorruptSlabHeader);
        }
        let target = dir[idx];
        if target.pid != pid {
            return Err(SwapDmaError::PermissionDenied);
        }
        if target.page_va != aligned_va {
            return Err(SwapDmaError::CorruptSlabHeader);
        }
        let kind = SwapEntryKind::from_u8(target.kind).ok_or(SwapDmaError::CorruptSlabHeader)?;
        let start = SWAP_PAYLOAD_OFFSET + (target.data_offset as usize);
        let end = start + (target.stored_len as usize);
        if end > SWAP_SLAB_BYTES {
            return Err(SwapDmaError::CorruptSlabHeader);
        }
        decode_entry_payload::<S>(kind, &rx_guard.0.bytes[start..end], out_page)?;

        let prefetched = self.prefetch_cache.populate_from_slab(
            &self.page_index,
            &dir,
            hdr.entry_count as usize,
            idx,
            pid,
            slab_rec.live_mask,
            prefetch_neighbors,
            &rx_guard.0.bytes,
        );
        self.stats.prefetch_populated += prefetched as u64;

        drop(rx_guard);

        self.retire_page_entry(pid, aligned_va, page_ref);
        self.stats.pages_swapped_in += 1;

        Ok(SwapInResult {
            page_va: aligned_va,
            prot_flags: target.prot_flags,
            prefetched_neighbors: prefetched,
            served_from_prefetch: false,
            dma_read_commands: cmds,
        })
    }

    pub(super) fn retire_page_entry(
        &mut self,
        pid: u32,
        aligned_va: u64,
        page_ref: SwappedPageRef,
    ) {
        self.page_index.remove(&(pid, aligned_va));
        if let Some(rec) = self.slabs.get_mut(&page_ref.slab_id) {
            rec.live_mask &= !(1u64 << page_ref.entry_idx);
            if rec.live_mask == 0 {
                if let Some(removed) = self.slabs.remove(&page_ref.slab_id) {
                    self.free_lba_slabs.push_back(removed.lba_start);
                }
                self.stats.slabs_reclaimed += 1;
            }
        }
    }

    /// Explicitly discards and zeroizes the ephemeral swap key + all in-RAM prefetch buffers
    /// on system shutdown/lock so swapped SSD blocks become cryptographically unrecoverable.
    pub fn shutdown_zeroize(&mut self) {
        self.ephemeral_key.zeroize();
        self.prefetch_cache.clear_zeroized();
        for b in self.rx_scratch.bytes.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        if let Some(ref mut batch) = self.tx_batch {
            batch.reset();
        }
        self.stats.key_zeroized = true;
    }
}

impl<S: ZramSimdBackend> Drop for SwapDmaEngine<S> {
    fn drop(&mut self) {
        self.shutdown_zeroize();
    }
}
