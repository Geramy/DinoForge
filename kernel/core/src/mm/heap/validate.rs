use core::alloc::Layout;

use super::anomaly::{FREED_MAGIC, HeapAnomalyKind, LIVE_MAGIC, header_canary, record_heap_anomaly};
use super::freelist::{
    AllocHeader, FLAG_FREE, FLAG_MASK, FLAG_PREV_FREE, FreeListHeap, FreeNode, HEADER_ALIGN,
    HEADER_SIZE, MIN_NODE_SIZE, NODE_ALIGN,
};

impl FreeListHeap {
    /// Inserts a newly added arena `[addr, addr + size)` into the TLSF allocator and arena
    /// directory, coalescing in O(1) with any directly adjacent existing arena.
    pub(super) unsafe fn insert_arena_block(&mut self, addr: usize, size: usize) -> bool {
        let Some(addr_end) = addr.checked_add(size) else {
            record_heap_anomaly(HeapAnomalyKind::FreeListOverlapOrCycle, addr, 0, size);
            return false;
        };
        let pred_idx = (0..self.arena_count).find(|&i| self.arenas[i].1 == addr);
        let succ_idx = (0..self.arena_count).find(|&i| self.arenas[i].0 == addr_end);

        let mut merged_addr = addr;
        let mut merged_size = size;
        let mut prev_phys_free = false;
        let mut tail_free = true;

        if let Some(pi) = pred_idx {
            if self.arenas[pi].2 {
                let prev_size = unsafe { *((addr - core::mem::size_of::<usize>()) as *const usize) };
                let prev_addr = addr - prev_size;
                let (unlinked_sz, ppf) = unsafe { self.unlink_free_node(prev_addr as *mut FreeNode) };
                merged_addr = prev_addr;
                merged_size += unlinked_sz;
                prev_phys_free = ppf;
            }
            self.arenas[pi].1 = addr_end;
            self.arenas[pi].2 = true;
            if let Some(si) = succ_idx {
                let (_, s_end, s_tail_free) = self.arenas[si];
                tail_free = unsafe {
                    self.coalesce_with_successor_arena(
                        addr_end,
                        s_end,
                        s_tail_free,
                        &mut merged_size,
                    )
                };
                self.arenas[pi].1 = s_end;
                self.arenas[pi].2 = tail_free;
                self.remove_arena_slot(si);
            }
            let node = unsafe { self.write_free_block(merged_addr, merged_size, prev_phys_free) };
            unsafe { self.link_free_node(node, merged_size) };
            return true;
        }

        if let Some(si) = succ_idx {
            let (_, s_end, s_tail_free) = self.arenas[si];
            tail_free = unsafe {
                self.coalesce_with_successor_arena(addr_end, s_end, s_tail_free, &mut merged_size)
            };
            self.arenas[si].0 = addr;
            self.arenas[si].2 = tail_free;
            let node = unsafe { self.write_free_block(merged_addr, merged_size, false) };
            unsafe { self.link_free_node(node, merged_size) };
            return true;
        }

        if self.arena_count >= self.arenas.len() {
            record_heap_anomaly(HeapAnomalyKind::FreeListOverlapOrCycle, addr, 0, size);
            return false;
        }
        let idx = self.arena_count;
        self.arenas[idx] = (addr, addr_end, tail_free);
        self.arena_count += 1;
        let node = unsafe { self.write_free_block(merged_addr, merged_size, false) };
        unsafe { self.link_free_node(node, merged_size) };
        true
    }

    unsafe fn coalesce_with_successor_arena(
        &mut self,
        succ_start: usize,
        succ_end: usize,
        succ_tail_free: bool,
        merged_size: &mut usize,
    ) -> bool {
        let succ_node = succ_start as *mut FreeNode;
        let saf = unsafe { (*succ_node).size_and_flags };
        if unsafe { (*succ_node).magic } == FREED_MAGIC && (saf & FLAG_FREE) != 0 {
            let (succ_sz, _) = unsafe { self.unlink_free_node(succ_node) };
            *merged_size += succ_sz;
            if succ_start + succ_sz >= succ_end {
                true
            } else {
                let next_hdr = (succ_start + succ_sz) as *mut AllocHeader;
                unsafe { (*next_hdr).block_size_and_flags |= FLAG_PREV_FREE };
                succ_tail_free
            }
        } else {
            let next_hdr = succ_start as *mut AllocHeader;
            unsafe { (*next_hdr).block_size_and_flags |= FLAG_PREV_FREE };
            succ_tail_free
        }
    }

    fn remove_arena_slot(&mut self, idx: usize) {
        let last = self.arena_count - 1;
        if idx != last {
            self.arenas[idx] = self.arenas[last];
        }
        self.arenas[last] = (0, 0, false);
        self.arena_count -= 1;
    }

    /// Test helper exercising raw free-range overlap/cycle rejection against tracked arenas
    /// and active TLSF free blocks.
    ///
    /// # Safety
    /// Only valid on a test `FreeListHeap`.
    pub unsafe fn test_insert_free_range(&mut self, addr: usize, size: usize) -> bool {
        if addr % NODE_ALIGN != 0 || size < MIN_NODE_SIZE {
            return false;
        }
        let Some(addr_end) = addr.checked_add(size) else {
            record_heap_anomaly(HeapAnomalyKind::FreeListOverlapOrCycle, addr, 0, size);
            return false;
        };
        if addr < self.min_arena_addr
            || addr_end > self.max_arena_addr
            || self.range_overlaps_free_block(addr, size)
        {
            record_heap_anomaly(HeapAnomalyKind::FreeListOverlapOrCycle, addr, 0, size);
            return false;
        }
        true
    }

    /// O(1) validated deallocation with boundary-tag coalescing and segregated TLSF insertion.
    ///
    /// # Safety
    /// `ptr` must have been returned by a prior `alloc` call on this heap and not yet freed.
    pub unsafe fn dealloc(&mut self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let addr = ptr as usize;
        if addr < HEADER_SIZE || addr % HEADER_ALIGN != 0 {
            record_heap_anomaly(HeapAnomalyKind::CorruptHeader, addr, 0, layout.size());
            return;
        }
        let header_start = addr - HEADER_SIZE;
        let Some(min_end) = addr.checked_add(layout.size()) else {
            record_heap_anomaly(HeapAnomalyKind::OutOfArena, addr, 0, layout.size());
            return;
        };
        if header_start < self.min_arena_addr || min_end > self.max_arena_addr {
            record_heap_anomaly(HeapAnomalyKind::OutOfArena, addr, 0, layout.size());
            return;
        }
        let Some(arena_idx) = self.find_arena_idx(header_start) else {
            record_heap_anomaly(HeapAnomalyKind::OutOfArena, addr, 0, layout.size());
            return;
        };
        let (a_start, a_end, _) = self.arenas[arena_idx];

        let hdr_ptr = header_start as *mut AllocHeader;
        let hdr = unsafe { hdr_ptr.read() };
        if hdr.magic == FREED_MAGIC {
            record_heap_anomaly(
                HeapAnomalyKind::DoubleFree,
                addr,
                hdr.magic,
                hdr.block_size_and_flags & !FLAG_MASK,
            );
            return;
        }
        let block_size = hdr.block_size_and_flags & !FLAG_MASK;
        if hdr.magic != LIVE_MAGIC
            || (hdr.block_size_and_flags & FLAG_FREE) != 0
            || hdr.canary != header_canary(hdr.block_start, block_size)
            || block_size < MIN_NODE_SIZE
            || hdr.block_start != header_start
            || hdr.block_start % NODE_ALIGN != 0
            || hdr.block_start < a_start
        {
            record_heap_anomaly(HeapAnomalyKind::CorruptHeader, addr, hdr.magic, block_size);
            return;
        }
        let Some(block_end) = hdr.block_start.checked_add(block_size) else {
            record_heap_anomaly(HeapAnomalyKind::CorruptHeader, addr, hdr.magic, block_size);
            return;
        };
        if block_end > a_end || block_end < min_end {
            record_heap_anomaly(HeapAnomalyKind::CorruptHeader, addr, hdr.magic, block_size);
            return;
        }

        // Flip to FREED_MAGIC immediately before boundary-tag coalescing so any double-free
        // on a coalesced interior header slot is caught with DoubleFree.
        unsafe {
            hdr_ptr.write(AllocHeader {
                magic: FREED_MAGIC,
                block_size_and_flags: block_size,
                canary: 0,
                block_start: hdr.block_start,
            });
        }

        let mut merged_start = hdr.block_start;
        let mut merged_size = block_size;
        let mut prev_phys_free = (hdr.block_size_and_flags & FLAG_PREV_FREE) != 0;

        if prev_phys_free && merged_start > a_start {
            let prev_size =
                unsafe { *((merged_start - core::mem::size_of::<usize>()) as *const usize) };
            let prev_addr = merged_start.saturating_sub(prev_size);
            if prev_size >= MIN_NODE_SIZE && prev_addr >= a_start && prev_addr + prev_size == merged_start
            {
                let prev_node = prev_addr as *mut FreeNode;
                let psaf = unsafe { (*prev_node).size_and_flags };
                if unsafe { (*prev_node).magic } == FREED_MAGIC && (psaf & FLAG_FREE) != 0 {
                    let (psz, ppf) = unsafe { self.unlink_free_node(prev_node) };
                    merged_start = prev_addr;
                    merged_size += psz;
                    prev_phys_free = ppf;
                } else {
                    prev_phys_free = false;
                }
            } else {
                prev_phys_free = false;
            }
        } else {
            prev_phys_free = false;
        }

        let next_addr = merged_start + merged_size;
        if next_addr < a_end {
            let next_node = next_addr as *mut FreeNode;
            let nsaf = unsafe { (*next_node).size_and_flags };
            if unsafe { (*next_node).magic } == FREED_MAGIC && (nsaf & FLAG_FREE) != 0 {
                let (nsz, _) = unsafe { self.unlink_free_node(next_node) };
                merged_size += nsz;
            }
        }

        let new_node = unsafe { self.write_free_block(merged_start, merged_size, prev_phys_free) };
        unsafe {
            self.link_free_node(new_node, merged_size);
            self.set_next_phys_prev_free(merged_start + merged_size, arena_idx, true);
        }

        self.used_bytes = self.used_bytes.saturating_sub(block_size);
        self.dealloc_count += 1;
    }
}
