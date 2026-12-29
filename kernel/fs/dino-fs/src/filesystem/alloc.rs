//! Copy-on-Write block, multi-extent, and top-down extended metadata allocation.

use super::DinoFs;
use crate::layout::{DinoExtent, FIRST_DATA_BLOCK, MAX_EXTENTS};

impl DinoFs {
    /// Scans both live inodes and all snapshot-pinned extents to locate the next occupied boundary
    /// relative to `cursor`.
    pub(super) fn next_occupied_bounds(&self, cursor: u64) -> (Option<u64>, u64) {
        let mut jump_to: Option<u64> = None;
        let mut next_occ = self.sb.total_blocks;

        for ino in self.inodes.iter().filter(|i| i.in_use != 0) {
            for ext in &ino.extents {
                let cnt = ext.block_count as u64;
                if cnt == 0 {
                    continue;
                }
                let s = ext.start_block;
                let e = s + cnt;
                if cursor >= s && cursor < e {
                    jump_to = Some(jump_to.map_or(e, |cur| cur.max(e)));
                } else if s > cursor && s < next_occ {
                    next_occ = s;
                }
            }
        }

        for pin in &self.pinned_extents {
            let cnt = pin.block_count as u64;
            if cnt == 0 {
                continue;
            }
            let s = pin.start_block;
            let e = s + cnt;
            if cursor >= s && cursor < e {
                jump_to = Some(jump_to.map_or(e, |cur| cur.max(e)));
            } else if s > cursor && s < next_occ {
                next_occ = s;
            }
        }

        if self.sb.ext_meta_blocks > 0 && self.sb.ext_meta_block >= FIRST_DATA_BLOCK {
            let s = self.sb.ext_meta_block;
            let e = s + (self.sb.ext_meta_blocks as u64);
            if cursor >= s && cursor < e {
                jump_to = Some(jump_to.map_or(e, |cur| cur.max(e)));
            } else if s > cursor && s < next_occ {
                next_occ = s;
            }
        }

        (jump_to, next_occ)
    }

    /// Returns the exclusive upper bound below which `self.sb.next_free_block` is guaranteed free.
    pub(super) fn bump_ceiling(&self) -> u64 {
        let mut ceil = self.sb.total_blocks;
        if self.sb.ext_meta_blocks > 0 && self.sb.ext_meta_block >= self.sb.next_free_block {
            ceil = ceil.min(self.sb.ext_meta_block);
        }
        for pin in &self.pinned_extents {
            if pin.block_count > 0 && pin.start_block >= self.sb.next_free_block {
                ceil = ceil.min(pin.start_block);
            }
        }
        ceil
    }

    /// Allocates `blocks_needed` contiguous blocks from the top of the volume downward so CoW
    /// extended inode tables ping-pong cleanly without fragmenting `next_free_block` data runs.
    pub(super) fn alloc_ext_meta_top_down(&self, blocks_needed: u64) -> Option<u64> {
        if blocks_needed == 0 {
            return Some(FIRST_DATA_BLOCK);
        }
        if blocks_needed > self.sb.total_blocks {
            return None;
        }
        let mut end = self.sb.total_blocks;
        while end >= FIRST_DATA_BLOCK + blocks_needed {
            let start = end - blocks_needed;
            if let Some(conflict_start) = self.highest_occupied_overlap(start, end) {
                if conflict_start <= FIRST_DATA_BLOCK {
                    break;
                }
                end = conflict_start;
            } else {
                return Some(start);
            }
        }
        self.alloc_contiguous_blocks(blocks_needed)
    }

    /// Returns the highest `start_block` of any live extent/pin/active-ext-meta overlapping `[start, end)`.
    fn highest_occupied_overlap(&self, start: u64, end: u64) -> Option<u64> {
        let mut conflict: Option<u64> = None;
        let mut check_range = |s: u64, e: u64| {
            if s < end && e > start {
                conflict = Some(conflict.map_or(s, |cur| cur.max(s)));
            }
        };
        if self.sb.ext_meta_blocks > 0 && self.sb.ext_meta_block >= FIRST_DATA_BLOCK {
            check_range(
                self.sb.ext_meta_block,
                self.sb.ext_meta_block + (self.sb.ext_meta_blocks as u64),
            );
        }
        for pin in &self.pinned_extents {
            if pin.block_count > 0 {
                check_range(pin.start_block, pin.start_block + (pin.block_count as u64));
            }
        }
        for ino in self.inodes.iter().filter(|i| i.in_use != 0) {
            for ext in &ino.extents {
                if ext.block_count > 0 {
                    check_range(ext.start_block, ext.start_block + (ext.block_count as u64));
                }
            }
        }
        conflict
    }

    pub(super) fn alloc_contiguous_blocks(&self, blocks_needed: u64) -> Option<u64> {
        if blocks_needed == 0 {
            return Some(FIRST_DATA_BLOCK);
        }
        if self.sb.next_free_block + blocks_needed <= self.bump_ceiling() {
            return Some(self.sb.next_free_block);
        }
        let mut cursor = FIRST_DATA_BLOCK;
        while cursor + blocks_needed <= self.sb.total_blocks {
            let (jump_to, next_occ) = self.next_occupied_bounds(cursor);
            if let Some(end) = jump_to {
                cursor = end;
                continue;
            }
            if next_occ - cursor >= blocks_needed {
                return Some(cursor);
            }
            cursor = next_occ;
        }
        None
    }

    /// Allocates up to `MAX_EXTENTS` (16) extents totaling `blocks_needed` blocks.
    /// Prefers a single contiguous bump-allocated extent; falls back to reclaiming unreferenced
    /// CoW free runs while strictly skipping ALL extents pinned by active snapshots!
    pub(super) fn alloc_extents(&self, blocks_needed: u64) -> Option<[DinoExtent; MAX_EXTENTS]> {
        let mut out = [DinoExtent::empty(); MAX_EXTENTS];
        if blocks_needed == 0 {
            return Some(out);
        }

        if self.sb.next_free_block + blocks_needed <= self.bump_ceiling()
            && let Ok(cnt) = u32::try_from(blocks_needed)
        {
            out[0] = DinoExtent {
                start_block: self.sb.next_free_block,
                block_count: cnt,
            };
            return Some(out);
        }

        let mut remaining = blocks_needed;
        let mut ext_idx = 0usize;
        let mut cursor = FIRST_DATA_BLOCK;

        while remaining > 0 && ext_idx < MAX_EXTENTS && cursor < self.sb.total_blocks {
            let (jump_to, next_occ) = self.next_occupied_bounds(cursor);
            if let Some(end) = jump_to {
                cursor = end;
                continue;
            }

            let run_len = next_occ - cursor;
            let take = run_len.min(remaining).min(u32::MAX as u64);
            if take == 0 {
                break;
            }
            out[ext_idx] = DinoExtent {
                start_block: cursor,
                block_count: take as u32,
            };
            ext_idx += 1;
            remaining -= take;
            cursor += take;
        }

        if remaining == 0 { Some(out) } else { None }
    }

    /// Merges CoW-allocated extents for `[first_dirty_blk..=last_dirty_blk]` with unmodified
    /// prefix/suffix physical blocks from `old_extents`. Returns `None` if `MAX_EXTENTS` (16)
    /// would be exceeded so the caller can consolidate via `write_file_with_mode`.
    pub(super) fn build_cow_patch_extents(
        &self,
        old_extents: &[DinoExtent; MAX_EXTENTS],
        old_blocks: u64,
        first_dirty_blk: u64,
        last_dirty_blk: u64,
    ) -> Option<[DinoExtent; MAX_EXTENTS]> {
        let dirty_count = last_dirty_blk.checked_sub(first_dirty_blk)?.saturating_add(1);
        let dirty_extents = self.alloc_extents(dirty_count)?;
        let mut out = [DinoExtent::empty(); MAX_EXTENTS];
        let mut out_len = 0usize;

        let push_run = |out: &mut [DinoExtent; MAX_EXTENTS],
                        out_len: &mut usize,
                        start: u64,
                        count: u32|
         -> bool {
            if count == 0 {
                return true;
            }
            if *out_len > 0 {
                let prev = &mut out[*out_len - 1];
                if prev.start_block + (prev.block_count as u64) == start
                    && let Some(sum) = prev.block_count.checked_add(count)
                {
                    prev.block_count = sum;
                    return true;
                }
            }
            if *out_len >= MAX_EXTENTS {
                return false;
            }
            out[*out_len] = DinoExtent {
                start_block: start,
                block_count: count,
            };
            *out_len += 1;
            true
        };

        let prefix_end = first_dirty_blk.min(old_blocks);
        if prefix_end > 0 {
            let mut lpos = 0u64;
            for ext in old_extents {
                let cnt = ext.block_count as u64;
                if cnt == 0 {
                    continue;
                }
                if lpos >= prefix_end {
                    break;
                }
                let take = (prefix_end - lpos).min(cnt) as u32;
                if !push_run(&mut out, &mut out_len, ext.start_block, take) {
                    return None;
                }
                lpos += cnt;
            }
        }

        for ext in &dirty_extents {
            if !push_run(&mut out, &mut out_len, ext.start_block, ext.block_count) {
                return None;
            }
        }

        let suffix_start = last_dirty_blk.saturating_add(1);
        if suffix_start < old_blocks {
            let mut lpos = 0u64;
            for ext in old_extents {
                let cnt = ext.block_count as u64;
                if cnt == 0 {
                    continue;
                }
                let ext_end = lpos + cnt;
                if ext_end > suffix_start {
                    let skip = suffix_start.saturating_sub(lpos);
                    let take = (cnt - skip) as u32;
                    if !push_run(&mut out, &mut out_len, ext.start_block + skip, take) {
                        return None;
                    }
                }
                lpos = ext_end;
            }
        }

        Some(out)
    }
}
