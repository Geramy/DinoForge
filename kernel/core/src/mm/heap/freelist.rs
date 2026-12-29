use core::alloc::Layout;
use core::ptr;

use super::anomaly::{HeapAnomalyKind, LIVE_MAGIC, header_canary, record_heap_anomaly};
use super::tlsf::{align_down, align_up, mapping_search};

pub(super) const NODE_ALIGN: usize = 16;
pub(super) const HEADER_SIZE: usize = core::mem::size_of::<AllocHeader>();
pub(super) const HEADER_ALIGN: usize = core::mem::align_of::<AllocHeader>();
pub(super) const MIN_NODE_SIZE: usize = 48;
pub(super) const FL_COUNT: usize = 28;
pub(super) const SL_COUNT: usize = 8;
pub(super) const SL_LOG2: usize = 3;
pub(super) const FLAG_FREE: usize = 1 << 0;
pub(super) const FLAG_PREV_FREE: usize = 1 << 1;
pub(super) const FLAG_MASK: usize = 0xF;
const MAX_TRACKED_ARENAS: usize = 32;

/// Doubly-linked segregated free-list header + boundary-tag size.
///
/// Layout invariant: `magic` sits at `+0` and `size_and_flags` sits at `+8`, matching
/// [`AllocHeader`] so O(1) physical neighbor inspection works uniformly for free & live blocks.
#[repr(C, align(16))]
pub(super) struct FreeNode {
    pub(super) magic: u64,
    pub(super) size_and_flags: usize,
    pub(super) prev_free: *mut FreeNode,
    pub(super) next_free: *mut FreeNode,
}

#[repr(C, align(16))]
pub(super) struct AllocHeader {
    pub(super) magic: u64,
    pub(super) block_size_and_flags: usize,
    pub(super) canary: u64,
    pub(super) block_start: usize,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<AllocHeader>() == 32);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<FreeNode>() == 32);
const _: () = assert!(core::mem::align_of::<AllocHeader>() == 16);
const _: () = assert!(core::mem::align_of::<FreeNode>() == 16);

/// Snapshot of kernel heap utilization and free-list fragmentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeapStats {
    pub total_bytes: usize,
    pub used_bytes: usize,
    pub free_bytes: usize,
    pub free_blocks: usize,
    pub alloc_count: usize,
    pub dealloc_count: usize,
}

/// O(1) TLSF + boundary-tag kernel heap allocator with magic/canary integrity validation,
/// bidirectional O(1) adjacent block coalescing, and multi-arena dynamic `grow()` support.
pub struct FreeListHeap {
    pub(super) bins: [[*mut FreeNode; SL_COUNT]; FL_COUNT],
    pub(super) sl_bitmap: [u8; FL_COUNT],
    pub(super) fl_bitmap: u32,
    pub(super) total_bytes: usize,
    pub(super) used_bytes: usize,
    pub(super) free_bytes: usize,
    pub(super) free_blocks: usize,
    alloc_count: usize,
    pub(super) dealloc_count: usize,
    pub(super) min_arena_addr: usize,
    pub(super) max_arena_addr: usize,
    /// `(aligned_start, aligned_end, tail_is_free)` per tracked arena.
    pub(super) arenas: [(usize, usize, bool); MAX_TRACKED_ARENAS],
    pub(super) arena_count: usize,
}

unsafe impl Send for FreeListHeap {}

impl FreeListHeap {
    pub const fn empty() -> Self {
        Self {
            bins: [[ptr::null_mut(); SL_COUNT]; FL_COUNT],
            sl_bitmap: [0; FL_COUNT],
            fl_bitmap: 0,
            total_bytes: 0,
            used_bytes: 0,
            free_bytes: 0,
            free_blocks: 0,
            alloc_count: 0,
            dealloc_count: 0,
            min_arena_addr: usize::MAX,
            max_arena_addr: 0,
            arenas: [(0, 0, false); MAX_TRACKED_ARENAS],
            arena_count: 0,
        }
    }

    /// Initializes the heap with an initial contiguous arena `[start, start + size)`.
    ///
    /// # Safety
    /// `[start, start + size)` must be mapped, writable, unused memory that remains valid for
    /// the lifetime of the heap.
    pub unsafe fn init(&mut self, start: usize, size: usize) {
        self.bins = [[ptr::null_mut(); SL_COUNT]; FL_COUNT];
        self.sl_bitmap = [0; FL_COUNT];
        self.fl_bitmap = 0;
        self.total_bytes = 0;
        self.used_bytes = 0;
        self.free_bytes = 0;
        self.free_blocks = 0;
        self.alloc_count = 0;
        self.dealloc_count = 0;
        self.min_arena_addr = usize::MAX;
        self.max_arena_addr = 0;
        self.arenas = [(0, 0, false); MAX_TRACKED_ARENAS];
        self.arena_count = 0;
        unsafe { self.grow(start, size) };
    }

    /// Dynamically expands the heap by adding a new arena `[base, base + size)`.
    /// Adjacent arenas are automatically coalesced via O(1) boundary tags.
    ///
    /// # Safety
    /// `[base, base + size)` must be mapped, writable, unused memory disjoint from all
    /// currently managed heap regions.
    pub unsafe fn grow(&mut self, base: usize, size: usize) {
        let Some(aligned_start) = align_up(base, NODE_ALIGN) else {
            return;
        };
        let Some(raw_end) = base.checked_add(size) else {
            return;
        };
        let aligned_end = align_down(raw_end, NODE_ALIGN);
        if aligned_end <= aligned_start {
            return;
        }
        let usable = aligned_end - aligned_start;
        if usable < MIN_NODE_SIZE {
            return;
        }
        for i in 0..self.arena_count {
            let (a_start, a_end, _) = self.arenas[i];
            if aligned_start < a_end && a_start < aligned_end {
                record_heap_anomaly(
                    HeapAnomalyKind::FreeListOverlapOrCycle,
                    aligned_start,
                    a_start as u64,
                    usable,
                );
                return;
            }
        }
        if !unsafe { self.insert_arena_block(aligned_start, usable) } {
            return;
        }
        self.min_arena_addr = self.min_arena_addr.min(aligned_start);
        self.max_arena_addr = self.max_arena_addr.max(aligned_end);
        self.total_bytes = self.total_bytes.saturating_add(usable);
    }

    pub fn alloc(&mut self, layout: Layout) -> *mut u8 {
        let req_size = layout.size().max(1);
        let vec_align = if req_size >= 256 { 64 } else { 16 };
        let req_align = layout.align().max(vec_align).max(HEADER_ALIGN).max(NODE_ALIGN);

        let Some(raw_min) = HEADER_SIZE.checked_add(req_size) else {
            return ptr::null_mut();
        };
        let Some(aligned_min) = align_up(raw_min, NODE_ALIGN) else {
            return ptr::null_mut();
        };
        let min_consumed = aligned_min.max(MIN_NODE_SIZE);

        let (start_fl, start_sl) = mapping_search(min_consumed);
        let mut chosen = self
            .search_bin_at_least(start_fl, start_sl)
            .and_then(|(fl, sl)| self.try_fit_in_bin(fl, sl, req_size, req_align, 8));

        if chosen.is_none() && req_align > NODE_ALIGN {
            if let Some(worst_case) = min_consumed
                .checked_add(MIN_NODE_SIZE)
                .and_then(|v| v.checked_add(req_align - NODE_ALIGN))
            {
                let (wfl, wsl) = mapping_search(worst_case);
                chosen = self
                    .search_bin_at_least(wfl, wsl)
                    .and_then(|(fl, sl)| self.try_fit_in_bin(fl, sl, req_size, req_align, 1));
            }
            if chosen.is_none() {
                let mut cur_bin = self.search_bin_at_least(start_fl, start_sl);
                while let Some((fl, sl)) = cur_bin {
                    if let Some(found) = self.try_fit_in_bin(fl, sl, req_size, req_align, 64) {
                        chosen = Some(found);
                        break;
                    }
                    let (nfl, nsl) = if sl + 1 < SL_COUNT {
                        (fl, sl + 1)
                    } else if fl + 1 < FL_COUNT {
                        (fl + 1, 0)
                    } else {
                        break;
                    };
                    cur_bin = self.search_bin_at_least(nfl, nsl);
                }
            }
        }

        let Some((node, alloc_start)) = chosen else {
            return ptr::null_mut();
        };

        let block_start = node as usize;
        let Some(arena_idx) = self.find_arena_idx(block_start) else {
            record_heap_anomaly(HeapAnomalyKind::OutOfArena, block_start, 0, req_size);
            return ptr::null_mut();
        };
        let (block_size, prev_phys_free) = unsafe { self.unlink_free_node(node) };
        let block_end = block_start + block_size;
        let header_start = alloc_start - HEADER_SIZE;
        let prefix_len = header_start - block_start;

        let (actual_start, live_prev_free) = if prefix_len >= MIN_NODE_SIZE {
            let p_node = unsafe { self.write_free_block(block_start, prefix_len, prev_phys_free) };
            unsafe { self.link_free_node(p_node, prefix_len) };
            (header_start, true)
        } else {
            (block_start, prev_phys_free)
        };

        let alloc_end = alloc_start + req_size;
        let suffix_start = align_up(alloc_end, NODE_ALIGN).unwrap_or(block_end);
        let suffix_len = block_end.saturating_sub(suffix_start);

        let actual_end = if suffix_len >= MIN_NODE_SIZE {
            let s_node = unsafe { self.write_free_block(suffix_start, suffix_len, false) };
            unsafe { self.link_free_node(s_node, suffix_len) };
            suffix_start
        } else {
            unsafe { self.set_next_phys_prev_free(block_end, arena_idx, false) };
            block_end
        };

        let consumed = actual_end - actual_start;
        let prev_flag = if live_prev_free { FLAG_PREV_FREE } else { 0 };
        let hdr_ptr = header_start as *mut AllocHeader;
        unsafe {
            hdr_ptr.write(AllocHeader {
                magic: LIVE_MAGIC,
                block_size_and_flags: consumed | prev_flag,
                canary: header_canary(actual_start, consumed),
                block_start: actual_start,
            });
        }

        self.used_bytes += consumed;
        self.alloc_count += 1;
        alloc_start as *mut u8
    }

    pub fn stats(&self) -> HeapStats {
        HeapStats {
            total_bytes: self.total_bytes,
            used_bytes: self.used_bytes,
            free_bytes: self.free_bytes,
            free_blocks: self.free_blocks,
            alloc_count: self.alloc_count,
            dealloc_count: self.dealloc_count,
        }
    }
}
