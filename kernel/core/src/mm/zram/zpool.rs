use alloc::vec::Vec;
use core::ptr;

use super::slab::{
    AllocSlabBackend, NONE_SLAB, NONE_SLOT, SIZE_CLASSES, SlabBackend, SlabMeta, ZPoolHandle,
    ZPoolStats,
};
use super::{ZRAM_MAX_COMPRESSED_BYTES, ZRAM_NUM_SIZE_CLASSES, ZRAM_PAGE_SIZE, ZramError};

/// O(1) size-class slab allocator packing compressed chunks (`1..=3584` bytes) tightly.
pub struct ZPool<B: SlabBackend = AllocSlabBackend> {
    backend: B,
    partial_head: [u32; ZRAM_NUM_SIZE_CLASSES],
    slabs: Vec<SlabMeta>,
    free_slab_ids: Vec<u32>,
    stats: ZPoolStats,
    max_bytes: usize,
}

unsafe impl<B: SlabBackend + Send> Send for ZPool<B> {}
unsafe impl<B: SlabBackend + Sync> Sync for ZPool<B> {}

impl ZPool<AllocSlabBackend> {
    /// Creates an empty [`ZPool`] backed by the global `alloc` allocator.
    pub const fn new() -> Self {
        Self::with_backend(AllocSlabBackend)
    }
}

impl Default for ZPool<AllocSlabBackend> {
    fn default() -> Self {
        Self::new()
    }
}

impl<B: SlabBackend> ZPool<B> {
    /// Creates an empty [`ZPool`] using a custom [`SlabBackend`].
    pub const fn with_backend(backend: B) -> Self {
        Self {
            backend,
            partial_head: [NONE_SLAB; ZRAM_NUM_SIZE_CLASSES],
            slabs: Vec::new(),
            free_slab_ids: Vec::new(),
            stats: ZPoolStats {
                live_objects: 0,
                used_bytes: 0,
                allocated_slab_bytes: 0,
                live_slabs: 0,
                total_allocs: 0,
                total_frees: 0,
                peak_slab_bytes: 0,
                peak_slabs: 0,
            },
            max_bytes: usize::MAX,
        }
    }

    #[inline]
    pub fn set_max_bytes(&mut self, max_bytes: usize) {
        self.max_bytes = max_bytes;
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Maps a compressed payload length (`1..=3584`) to its tightest size class in O(1).
    #[inline]
    pub const fn class_for_size(len: usize) -> Option<usize> {
        if len == 0 || len > ZRAM_MAX_COMPRESSED_BYTES {
            return None;
        }
        if len <= 512 {
            Some((len - 1) >> 6)
        } else {
            Some(8 + ((len - 513) >> 7))
        }
    }

    #[inline]
    pub fn class_slot_size(class_idx: usize) -> usize {
        SIZE_CLASSES[class_idx].slot_size as usize
    }

    #[inline]
    pub fn class_slab_pages(class_idx: usize) -> usize {
        SIZE_CLASSES[class_idx].slab_pages as usize
    }

    #[inline]
    pub fn class_slots_per_slab(class_idx: usize) -> usize {
        SIZE_CLASSES[class_idx].slots_per_slab as usize
    }

    #[inline]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    #[inline]
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    #[inline]
    pub fn stats(&self) -> ZPoolStats {
        self.stats
    }

    /// Stores `data` (`1..=3584` bytes) in the matching size class in O(1) time.
    pub fn store(&mut self, data: &[u8]) -> Result<ZPoolHandle, ZramError> {
        let len = data.len();
        let class_idx = Self::class_for_size(len).ok_or(ZramError::InvalidSize)?;
        let layout = SIZE_CLASSES[class_idx];
        let slot_size = layout.slot_size as usize;
        let slots_per_slab = layout.slots_per_slab;

        let slab_id = if self.partial_head[class_idx] != NONE_SLAB {
            self.partial_head[class_idx]
        } else {
            self.alloc_new_slab(class_idx)?
        };

        let (slot_idx, generation, now_full, slot_ptr) = {
            let slab = &mut self.slabs[slab_id as usize];
            let slot_idx = if slab.free_head != NONE_SLOT {
                let idx = slab.free_head;
                let ptr = unsafe { slab.data.add(idx as usize * slot_size) };
                let next_bytes = unsafe { [ptr.read(), ptr.add(1).read()] };
                slab.free_head = u16::from_le_bytes(next_bytes);
                idx
            } else {
                let idx = slab.bump_next;
                slab.bump_next += 1;
                idx
            };

            slab.used_slots += 1;
            slab.set_occupied(slot_idx);
            let slot_ptr = unsafe { slab.data.add(slot_idx as usize * slot_size) };
            (
                slot_idx,
                slab.generation,
                slab.used_slots == slots_per_slab,
                slot_ptr,
            )
        };

        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), slot_ptr, len) };

        if now_full {
            self.unlink_partial(class_idx, slab_id);
        }

        self.stats.live_objects += 1;
        self.stats.used_bytes += len;
        self.stats.total_allocs += 1;

        Ok(ZPoolHandle {
            slab_id,
            slot_idx,
            len: len as u16,
            generation,
        })
    }

    /// Returns a zero-copy borrow of the compressed bytes referenced by `handle`.
    pub fn get_slice(&self, handle: ZPoolHandle) -> Result<&[u8], ZramError> {
        let len = handle.len as usize;
        if len == 0 || len > ZRAM_MAX_COMPRESSED_BYTES {
            return Err(ZramError::InvalidSize);
        }

        let slab = self
            .slabs
            .get(handle.slab_id as usize)
            .ok_or(ZramError::InvalidHandle)?;
        if slab.data.is_null() || slab.generation != handle.generation {
            return Err(ZramError::InvalidHandle);
        }

        let layout = SIZE_CLASSES[slab.class_idx as usize];
        if handle.slot_idx >= layout.slots_per_slab || len > layout.slot_size as usize {
            return Err(ZramError::InvalidHandle);
        }
        if !slab.is_occupied(handle.slot_idx) {
            return Err(ZramError::InvalidHandle);
        }

        let src_ptr =
            unsafe { slab.data.add(handle.slot_idx as usize * layout.slot_size as usize) };
        Ok(unsafe { core::slice::from_raw_parts(src_ptr, len) })
    }

    /// Reads the compressed bytes referenced by `handle` into `out[..handle.compressed_len()]`.
    pub fn read(&self, handle: ZPoolHandle, out: &mut [u8]) -> Result<usize, ZramError> {
        let slice = self.get_slice(handle)?;
        if out.len() < slice.len() {
            return Err(ZramError::InvalidSize);
        }
        unsafe { ptr::copy_nonoverlapping(slice.as_ptr(), out.as_mut_ptr(), slice.len()) };
        Ok(slice.len())
    }

    /// Frees `handle` in O(1) time, immediately reclaiming any slab that becomes completely empty.
    pub fn free(&mut self, handle: ZPoolHandle) -> Result<(), ZramError> {
        let slab_idx = handle.slab_id as usize;
        let slab = self.slabs.get(slab_idx).ok_or(ZramError::InvalidHandle)?;
        if slab.data.is_null() || slab.generation != handle.generation {
            return Err(ZramError::InvalidHandle);
        }
        let class_idx = slab.class_idx as usize;
        let layout = SIZE_CLASSES[class_idx];
        if handle.slot_idx >= layout.slots_per_slab || (handle.len as usize) > layout.slot_size as usize
        {
            return Err(ZramError::InvalidHandle);
        }
        if !slab.is_occupied(handle.slot_idx) {
            return Err(ZramError::DoubleFree);
        }

        let (was_full, now_empty, slab_data, slab_pages) = {
            let slab = &mut self.slabs[slab_idx];
            let was_full = slab.used_slots == layout.slots_per_slab;
            slab.clear_occupied(handle.slot_idx);
            let slot_ptr = unsafe {
                slab.data
                    .add(handle.slot_idx as usize * layout.slot_size as usize)
            };
            let next_bytes = slab.free_head.to_le_bytes();
            unsafe {
                slot_ptr.write(next_bytes[0]);
                slot_ptr.add(1).write(next_bytes[1]);
            }
            slab.free_head = handle.slot_idx;
            slab.used_slots -= 1;
            (was_full, slab.used_slots == 0, slab.data, slab.slab_pages)
        };

        self.stats.live_objects -= 1;
        self.stats.used_bytes -= handle.len as usize;
        self.stats.total_frees += 1;

        if now_empty {
            if !was_full {
                self.unlink_partial(class_idx, handle.slab_id);
            }
            unsafe { self.backend.free_slab(slab_data, slab_pages as usize) };
            let slab = &mut self.slabs[slab_idx];
            slab.data = ptr::null_mut();
            slab.used_slots = 0;
            slab.bump_next = 0;
            slab.free_head = NONE_SLOT;
            slab.occupied = [0; 2];
            slab.generation = slab.generation.wrapping_add(1).max(1);
            self.free_slab_ids.push(handle.slab_id);

            self.stats.live_slabs -= 1;
            self.stats.allocated_slab_bytes -= (slab_pages as usize) * ZRAM_PAGE_SIZE;
        } else if was_full {
            self.link_partial_head(class_idx, handle.slab_id);
        }

        Ok(())
    }

    fn alloc_new_slab(&mut self, class_idx: usize) -> Result<u32, ZramError> {
        let layout = SIZE_CLASSES[class_idx];
        let pages = layout.slab_pages as usize;
        let slab_bytes = pages * ZRAM_PAGE_SIZE;
        if self
            .stats
            .allocated_slab_bytes
            .saturating_add(slab_bytes)
            > self.max_bytes
        {
            return Err(ZramError::OutOfMemory);
        }
        let data = self
            .backend
            .alloc_slab(pages)
            .ok_or(ZramError::OutOfMemory)?;

        let slab_id = if let Some(reused) = self.free_slab_ids.pop() {
            let meta = &mut self.slabs[reused as usize];
            meta.data = data;
            meta.class_idx = class_idx as u8;
            meta.slab_pages = layout.slab_pages;
            meta.used_slots = 0;
            meta.bump_next = 0;
            meta.free_head = NONE_SLOT;
            meta.prev_partial = NONE_SLAB;
            meta.next_partial = NONE_SLAB;
            meta.occupied = [0; 2];
            reused
        } else {
            let id = self.slabs.len();
            if id >= u32::MAX as usize {
                unsafe { self.backend.free_slab(data, pages) };
                return Err(ZramError::OutOfMemory);
            }
            let mut meta = SlabMeta::empty();
            meta.data = data;
            meta.class_idx = class_idx as u8;
            meta.slab_pages = layout.slab_pages;
            self.slabs.push(meta);
            id as u32
        };

        self.link_partial_head(class_idx, slab_id);

        let slab_bytes = pages * ZRAM_PAGE_SIZE;
        self.stats.live_slabs += 1;
        self.stats.allocated_slab_bytes += slab_bytes;
        if self.stats.live_slabs > self.stats.peak_slabs {
            self.stats.peak_slabs = self.stats.live_slabs;
        }
        if self.stats.allocated_slab_bytes > self.stats.peak_slab_bytes {
            self.stats.peak_slab_bytes = self.stats.allocated_slab_bytes;
        }

        Ok(slab_id)
    }

    #[inline]
    fn link_partial_head(&mut self, class_idx: usize, slab_id: u32) {
        let old_head = self.partial_head[class_idx];
        {
            let slab = &mut self.slabs[slab_id as usize];
            slab.prev_partial = NONE_SLAB;
            slab.next_partial = old_head;
        }
        if old_head != NONE_SLAB {
            self.slabs[old_head as usize].prev_partial = slab_id;
        }
        self.partial_head[class_idx] = slab_id;
    }

    #[inline]
    fn unlink_partial(&mut self, class_idx: usize, slab_id: u32) {
        let (prev, next) = {
            let slab = &mut self.slabs[slab_id as usize];
            let p = slab.prev_partial;
            let n = slab.next_partial;
            slab.prev_partial = NONE_SLAB;
            slab.next_partial = NONE_SLAB;
            (p, n)
        };
        if prev != NONE_SLAB {
            self.slabs[prev as usize].next_partial = next;
        } else {
            self.partial_head[class_idx] = next;
        }
        if next != NONE_SLAB {
            self.slabs[next as usize].prev_partial = prev;
        }
    }
}

impl<B: SlabBackend> Drop for ZPool<B> {
    fn drop(&mut self) {
        for slab in &mut self.slabs {
            if !slab.data.is_null() {
                unsafe { self.backend.free_slab(slab.data, slab.slab_pages as usize) };
                slab.data = ptr::null_mut();
            }
        }
    }
}
