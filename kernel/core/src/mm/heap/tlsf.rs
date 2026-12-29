use core::ptr;

use super::anomaly::{FREED_MAGIC, HeapAnomalyKind, record_heap_anomaly};
use super::freelist::{
    AllocHeader, FLAG_FREE, FLAG_MASK, FLAG_PREV_FREE, FL_COUNT, FreeListHeap, FreeNode,
    MIN_NODE_SIZE, NODE_ALIGN, SL_COUNT, SL_LOG2,
};

const FL_INDEX_OFFSET: usize = 7;

#[inline]
pub(super) const fn align_up(addr: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    match addr.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

#[inline]
pub(super) const fn align_down(addr: usize, align: usize) -> usize {
    addr & !(align - 1)
}

#[inline]
pub(super) fn mapping_insert(size: usize) -> (usize, usize) {
    if size < 128 {
        (0, (size >> 4).min(SL_COUNT - 1))
    } else {
        let msb = (usize::BITS as usize - 1) - (size.leading_zeros() as usize);
        let fl = (msb - FL_INDEX_OFFSET + 1).min(FL_COUNT - 1);
        let shift = msb - SL_LOG2;
        let sl = (size >> shift) & (SL_COUNT - 1);
        (fl, sl)
    }
}

#[inline]
pub(super) fn mapping_search(size: usize) -> (usize, usize) {
    let round = if size < 128 {
        0
    } else {
        let msb = (usize::BITS as usize - 1) - (size.leading_zeros() as usize);
        (1usize << (msb - SL_LOG2)) - 1
    };
    mapping_insert(size.saturating_add(round))
}

impl FreeListHeap {
    #[inline]
    pub(super) fn find_arena_idx(&self, addr: usize) -> Option<usize> {
        (0..self.arena_count).find(|&i| {
            let (s, e, _) = self.arenas[i];
            addr >= s && addr < e
        })
    }

    #[inline]
    pub(super) unsafe fn write_free_block(
        &mut self,
        addr: usize,
        size: usize,
        prev_free: bool,
    ) -> *mut FreeNode {
        let flags = FLAG_FREE | if prev_free { FLAG_PREV_FREE } else { 0 };
        let node = addr as *mut FreeNode;
        unsafe {
            node.write(FreeNode {
                magic: FREED_MAGIC,
                size_and_flags: size | flags,
                prev_free: ptr::null_mut(),
                next_free: ptr::null_mut(),
            });
            let footer_ptr = (addr + size - core::mem::size_of::<usize>()) as *mut usize;
            footer_ptr.write(size);
        }
        node
    }

    #[inline]
    pub(super) unsafe fn link_free_node(&mut self, node: *mut FreeNode, size: usize) {
        let (fl, sl) = mapping_insert(size);
        let head = self.bins[fl][sl];
        unsafe {
            (*node).prev_free = ptr::null_mut();
            (*node).next_free = head;
            if !head.is_null() {
                (*head).prev_free = node;
            }
        }
        self.bins[fl][sl] = node;
        self.sl_bitmap[fl] |= 1u8 << sl;
        self.fl_bitmap |= 1u32 << fl;
        self.free_blocks = self.free_blocks.saturating_add(1);
        self.free_bytes = self.free_bytes.saturating_add(size);
    }

    #[inline]
    pub(super) unsafe fn unlink_free_node(&mut self, node: *mut FreeNode) -> (usize, bool) {
        let size_and_flags = unsafe { (*node).size_and_flags };
        let size = size_and_flags & !FLAG_MASK;
        let prev_free = (size_and_flags & FLAG_PREV_FREE) != 0;
        let (fl, sl) = mapping_insert(size);
        let prev = unsafe { (*node).prev_free };
        let next = unsafe { (*node).next_free };

        if !prev.is_null() {
            unsafe { (*prev).next_free = next };
        } else {
            self.bins[fl][sl] = next;
            if next.is_null() {
                self.sl_bitmap[fl] &= !(1u8 << sl);
                if self.sl_bitmap[fl] == 0 {
                    self.fl_bitmap &= !(1u32 << fl);
                }
            }
        }
        if !next.is_null() {
            unsafe { (*next).prev_free = prev };
        }
        unsafe {
            (*node).prev_free = ptr::null_mut();
            (*node).next_free = ptr::null_mut();
        }
        self.free_blocks = self.free_blocks.saturating_sub(1);
        self.free_bytes = self.free_bytes.saturating_sub(size);
        (size, prev_free)
    }

    #[inline]
    pub(super) unsafe fn set_next_phys_prev_free(
        &mut self,
        next_addr: usize,
        arena_idx: usize,
        is_prev_free: bool,
    ) {
        let (_, a_end, _) = self.arenas[arena_idx];
        if next_addr >= a_end {
            self.arenas[arena_idx].2 = is_prev_free;
            return;
        }
        let hdr = next_addr as *mut AllocHeader;
        let saf = unsafe { (*hdr).block_size_and_flags };
        let updated = if is_prev_free {
            saf | FLAG_PREV_FREE
        } else {
            saf & !FLAG_PREV_FREE
        };
        unsafe { (*hdr).block_size_and_flags = updated };
    }

    pub(super) fn search_bin_at_least(
        &self,
        start_fl: usize,
        start_sl: usize,
    ) -> Option<(usize, usize)> {
        let sl_map = self.sl_bitmap[start_fl] & (!0u8 << start_sl);
        if sl_map != 0 {
            return Some((start_fl, sl_map.trailing_zeros() as usize));
        }
        let fl_shift = start_fl + 1;
        if fl_shift >= FL_COUNT {
            return None;
        }
        let fl_map = self.fl_bitmap & (!0u32 << fl_shift);
        if fl_map == 0 {
            return None;
        }
        let fl = fl_map.trailing_zeros() as usize;
        let sl = self.sl_bitmap[fl].trailing_zeros() as usize;
        Some((fl, sl))
    }

    pub(super) fn try_fit_in_bin(
        &self,
        fl: usize,
        sl: usize,
        req_size: usize,
        req_align: usize,
        max_probe: usize,
    ) -> Option<(*mut FreeNode, usize)> {
        let mut curr = self.bins[fl][sl];
        let mut probed = 0usize;
        while !curr.is_null() && probed < max_probe {
            let block_start = curr as usize;
            if block_start % NODE_ALIGN != 0
                || block_start < self.min_arena_addr
                || block_start >= self.max_arena_addr
            {
                record_heap_anomaly(HeapAnomalyKind::FreeListOverlapOrCycle, block_start, 0, 0);
                return None;
            }
            let saf = unsafe { (*curr).size_and_flags };
            let block_size = saf & !FLAG_MASK;
            if (saf & FLAG_FREE) == 0 || block_size < MIN_NODE_SIZE {
                record_heap_anomaly(
                    HeapAnomalyKind::FreeListOverlapOrCycle,
                    block_start,
                    0,
                    block_size,
                );
                return None;
            }
            if let Some(alloc_start) = compute_aligned_alloc_start(block_start, req_align)
                && let Some(alloc_end) = alloc_start.checked_add(req_size)
                && alloc_end <= block_start.saturating_add(block_size)
            {
                return Some((curr, alloc_start));
            }
            curr = unsafe { (*curr).next_free };
            probed += 1;
        }
        None
    }

    /// Scans TLSF bins to check whether `[addr, addr + size)` overlaps any currently free block.
    pub(super) fn range_overlaps_free_block(&self, addr: usize, size: usize) -> bool {
        let Some(addr_end) = addr.checked_add(size) else {
            return true;
        };
        let mut fl_mask = self.fl_bitmap;
        while fl_mask != 0 {
            let fl = fl_mask.trailing_zeros() as usize;
            fl_mask &= fl_mask - 1;
            let mut sl_mask = self.sl_bitmap[fl];
            while sl_mask != 0 {
                let sl = sl_mask.trailing_zeros() as usize;
                sl_mask &= sl_mask - 1;
                let mut curr = self.bins[fl][sl];
                while !curr.is_null() {
                    let cs = curr as usize;
                    let c_size = unsafe { (*curr).size_and_flags } & !FLAG_MASK;
                    let ce = cs.saturating_add(c_size);
                    if addr < ce && cs < addr_end {
                        return true;
                    }
                    curr = unsafe { (*curr).next_free };
                }
            }
        }
        false
    }
}

#[inline]
pub(super) fn compute_aligned_alloc_start(block_start: usize, req_align: usize) -> Option<usize> {
    let min_payload = block_start.checked_add(super::freelist::HEADER_SIZE)?;
    let first = align_up(min_payload, req_align)?;
    let prefix_len = (first - super::freelist::HEADER_SIZE) - block_start;
    if prefix_len == 0 || prefix_len >= MIN_NODE_SIZE {
        Some(first)
    } else {
        align_up(min_payload.checked_add(MIN_NODE_SIZE)?, req_align)
    }
}
