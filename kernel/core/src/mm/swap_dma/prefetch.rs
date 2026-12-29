use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use super::SwappedPageRef;
use super::slab::{
    SWAP_MAX_PAGES_PER_SLAB, SWAP_PAYLOAD_OFFSET, SWAP_SLAB_BYTES, SwapEntryKind, SwapSlabBuffer,
    SwapSlabDirEntry,
};
use crate::mm::zram::ZRAM_PAGE_SIZE;

/// Maximum number of neighbor page entries retained in [`SwapDmaEngine`]'s hot-neighbor
/// prefetch cache (`1024` entries <= `4 MiB` in kernel heap, pre-allocated once with zero
/// per-fault heap churn).
pub const MAX_PREFETCH_CACHE_ENTRIES: usize = 1024;
const HASH_CAP: usize = 2048;
const HASH_MASK: usize = HASH_CAP - 1;
const HASH_EMPTY: u16 = u16::MAX;
const HASH_TOMBSTONE: u16 = u16::MAX - 1;

#[derive(Clone, Copy)]
struct PrefetchSlotMeta {
    pid: u32,
    prot_flags: u32,
    page_va: u64,
    stored_len: u16,
    kind: SwapEntryKind,
    occupied: bool,
}

impl PrefetchSlotMeta {
    const EMPTY: Self = Self {
        pid: 0,
        prot_flags: 0,
        page_va: 0,
        stored_len: 0,
        kind: SwapEntryKind::Empty,
        occupied: false,
    };
}

struct PrefetchStorage {
    data: Box<[[u8; ZRAM_PAGE_SIZE]; MAX_PREFETCH_CACHE_ENTRIES]>,
    meta: Box<[PrefetchSlotMeta; MAX_PREFETCH_CACHE_ENTRIES]>,
    table: Box<[u16; HASH_CAP]>,
    free_slots: Vec<u16>,
    fifo: VecDeque<u16>,
    tombstones: usize,
}

impl PrefetchStorage {
    fn new_boxed() -> Box<Self> {
        let data_layout = alloc::alloc::Layout::new::<[[u8; ZRAM_PAGE_SIZE]; MAX_PREFETCH_CACHE_ENTRIES]>();
        let data_ptr = unsafe { alloc::alloc::alloc_zeroed(data_layout) };
        if data_ptr.is_null() {
            alloc::alloc::handle_alloc_error(data_layout);
        }
        let data = unsafe { Box::from_raw(data_ptr as *mut [[u8; ZRAM_PAGE_SIZE]; MAX_PREFETCH_CACHE_ENTRIES]) };
        let meta = Box::new([PrefetchSlotMeta::EMPTY; MAX_PREFETCH_CACHE_ENTRIES]);
        let table = Box::new([HASH_EMPTY; HASH_CAP]);
        let mut free_slots = Vec::with_capacity(MAX_PREFETCH_CACHE_ENTRIES);
        for i in (0..MAX_PREFETCH_CACHE_ENTRIES as u16).rev() {
            free_slots.push(i);
        }
        Box::new(Self {
            data,
            meta,
            table,
            free_slots,
            fifo: VecDeque::with_capacity(MAX_PREFETCH_CACHE_ENTRIES),
            tombstones: 0,
        })
    }

    #[inline]
    fn hash_pos(pid: u32, page_va: u64) -> usize {
        let mixed = ((pid as u64).rotate_left(17) ^ (page_va >> 12))
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ((mixed >> 53) as usize) & HASH_MASK
    }

    fn find_table_idx(&self, pid: u32, page_va: u64) -> Option<usize> {
        let start = Self::hash_pos(pid, page_va);
        for step in 0..HASH_CAP {
            let h = (start + step) & HASH_MASK;
            let entry = self.table[h];
            if entry == HASH_EMPTY {
                return None;
            }
            if entry != HASH_TOMBSTONE {
                let m = &self.meta[entry as usize];
                if m.occupied && m.pid == pid && m.page_va == page_va {
                    return Some(h);
                }
            }
        }
        None
    }

    fn rebuild_hash_table(&mut self) {
        self.table.fill(HASH_EMPTY);
        self.tombstones = 0;
        for idx in 0..MAX_PREFETCH_CACHE_ENTRIES {
            let m = self.meta[idx];
            if m.occupied {
                self.insert_table_only(idx as u16, m.pid, m.page_va);
            }
        }
    }

    fn insert_table_only(&mut self, slot: u16, pid: u32, page_va: u64) {
        let start = Self::hash_pos(pid, page_va);
        let mut first_tomb: Option<usize> = None;
        for step in 0..HASH_CAP {
            let h = (start + step) & HASH_MASK;
            let v = self.table[h];
            if v == HASH_EMPTY {
                let target = first_tomb.unwrap_or(h);
                if first_tomb.is_some() {
                    self.tombstones = self.tombstones.saturating_sub(1);
                }
                self.table[target] = slot;
                return;
            }
            if v == HASH_TOMBSTONE && first_tomb.is_none() {
                first_tomb = Some(h);
            }
        }
        if let Some(t) = first_tomb {
            self.tombstones = self.tombstones.saturating_sub(1);
            self.table[t] = slot;
        }
    }

    fn evict_slot(&mut self, slot: usize, table_idx: Option<usize>) {
        let m = self.meta[slot];
        if !m.occupied {
            return;
        }
        let h_opt = table_idx.or_else(|| self.find_table_idx(m.pid, m.page_va));
        if let Some(h) = h_opt {
            self.table[h] = HASH_TOMBSTONE;
            self.tombstones += 1;
        }
        let len = (m.stored_len as usize).min(ZRAM_PAGE_SIZE);
        for b in self.data[slot][..len].iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        self.meta[slot] = PrefetchSlotMeta::EMPTY;
        self.free_slots.push(slot as u16);
    }
}

/// Bounded zero-heap-churn FIFO-evicting prefetch cache keyed by `(pid, page_va)`.
pub(super) struct SwapPrefetchCache {
    storage: Option<Box<PrefetchStorage>>,
    live_count: usize,
}

impl SwapPrefetchCache {
    pub(super) const fn new() -> Self {
        Self {
            storage: None,
            live_count: 0,
        }
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.live_count
    }

    pub(super) fn remove_into(
        &mut self,
        key: &(u32, u64),
        dst: &mut [u8],
    ) -> Option<(u32, SwapEntryKind, usize)> {
        let st = self.storage.as_mut()?;
        let h = st.find_table_idx(key.0, key.1)?;
        let slot = st.table[h] as usize;
        let m = st.meta[slot];
        let len = (m.stored_len as usize).min(dst.len()).min(ZRAM_PAGE_SIZE);
        dst[..len].copy_from_slice(&st.data[slot][..len]);
        st.evict_slot(slot, Some(h));
        self.live_count = self.live_count.saturating_sub(1);
        Some((m.prot_flags, m.kind, len))
    }

    pub(super) fn remove_key(&mut self, pid: u32, page_va: u64) {
        let Some(st) = self.storage.as_mut() else {
            return;
        };
        if let Some(h) = st.find_table_idx(pid, page_va) {
            let slot = st.table[h] as usize;
            st.evict_slot(slot, Some(h));
            self.live_count = self.live_count.saturating_sub(1);
        }
    }

    fn insert_slice(&mut self, pid: u32, page_va: u64, prot_flags: u32, kind: SwapEntryKind, bytes: &[u8]) {
        if bytes.len() > ZRAM_PAGE_SIZE {
            return;
        }
        let st = self.storage.get_or_insert_with(PrefetchStorage::new_boxed);
        if let Some(h) = st.find_table_idx(pid, page_va) {
            let existing = st.table[h] as usize;
            st.evict_slot(existing, Some(h));
            self.live_count = self.live_count.saturating_sub(1);
        }
        while st.free_slots.is_empty() {
            let Some(oldest) = st.fifo.pop_front() else {
                break;
            };
            if st.meta[oldest as usize].occupied {
                st.evict_slot(oldest as usize, None);
                self.live_count = self.live_count.saturating_sub(1);
                break;
            }
        }
        let Some(slot_u16) = st.free_slots.pop() else {
            return;
        };
        if st.tombstones > MAX_PREFETCH_CACHE_ENTRIES / 2 {
            st.rebuild_hash_table();
        }
        let slot = slot_u16 as usize;
        st.data[slot][..bytes.len()].copy_from_slice(bytes);
        st.meta[slot] = PrefetchSlotMeta {
            pid,
            prot_flags,
            page_va,
            stored_len: bytes.len() as u16,
            kind,
            occupied: true,
        };
        st.insert_table_only(slot_u16, pid, page_va);
        if st.fifo.len() >= MAX_PREFETCH_CACHE_ENTRIES * 2 {
            let meta_ref = &st.meta;
            st.fifo.retain(|&s| meta_ref[s as usize].occupied);
        }
        st.fifo.push_back(slot_u16);
        self.live_count += 1;
    }

    pub(super) fn clear_zeroized(&mut self) {
        if let Some(ref mut st) = self.storage {
            for slot in 0..MAX_PREFETCH_CACHE_ENTRIES {
                if st.meta[slot].occupied {
                    let len = (st.meta[slot].stored_len as usize).min(ZRAM_PAGE_SIZE);
                    for b in st.data[slot][..len].iter_mut() {
                        unsafe { core::ptr::write_volatile(b, 0) };
                    }
                    st.meta[slot] = PrefetchSlotMeta::EMPTY;
                }
            }
            st.table.fill(HASH_EMPTY);
            st.free_slots.clear();
            for i in (0..MAX_PREFETCH_CACHE_ENTRIES as u16).rev() {
                st.free_slots.push(i);
            }
            st.fifo.clear();
            st.tombstones = 0;
        }
        self.live_count = 0;
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn populate_from_slab(
        &mut self,
        page_index: &BTreeMap<(u32, u64), SwappedPageRef>,
        dir: &[SwapSlabDirEntry; SWAP_MAX_PAGES_PER_SLAB],
        entry_count: usize,
        target_idx: usize,
        pid: u32,
        live_mask: u64,
        prefetch_neighbors: usize,
        slab_bytes: &[u8; SWAP_SLAB_BYTES],
    ) -> usize {
        if prefetch_neighbors == 0 {
            return 0;
        }
        let mut prefetched = 0usize;
        for (n_idx, neighbor) in dir.iter().enumerate().take(entry_count) {
            if prefetched >= prefetch_neighbors {
                break;
            }
            if n_idx == target_idx || neighbor.pid != pid || (live_mask & (1u64 << n_idx)) == 0 {
                continue;
            }
            if !page_index.contains_key(&(pid, neighbor.page_va)) {
                continue;
            }
            if self
                .storage
                .as_ref()
                .is_some_and(|st| st.find_table_idx(pid, neighbor.page_va).is_some())
            {
                continue;
            }
            let Some(n_kind) = SwapEntryKind::from_u8(neighbor.kind) else {
                continue;
            };
            let n_start = SWAP_PAYLOAD_OFFSET + (neighbor.data_offset as usize);
            let n_end = n_start + (neighbor.stored_len as usize);
            if n_end <= SWAP_SLAB_BYTES {
                self.insert_slice(
                    pid,
                    neighbor.page_va,
                    neighbor.prot_flags,
                    n_kind,
                    &slab_bytes[n_start..n_end],
                );
                prefetched += 1;
            }
        }
        prefetched
    }
}

pub(super) struct ZeroizeSlabGuard<'a>(pub(super) &'a mut SwapSlabBuffer);

impl Drop for ZeroizeSlabGuard<'_> {
    fn drop(&mut self) {
        for b in self.0.bytes.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}
