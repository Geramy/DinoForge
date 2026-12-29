use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use runtime_abi::syscall::{Errno, PROT_R, PROT_W, PROT_X};

use super::types::{DEMAND_PAGE_SIZE, DemandVma, PageBacking, slice_vma};
use crate::user_elf::{USER_VA_MAX, USER_VA_MIN};

/// Heap-backed per-process demand-paged address space (zero `.bss` bloat, supporting up to
/// `MAX_DEMAND_VMAS >= 4096` VMAs) with strict W^X enforcement, O(log N) VMA lookup,
/// and demand-paging telemetry.
#[derive(Debug, Clone)]
pub struct DemandAddressSpace {
    vmas: BTreeMap<u64, DemandVma>,
    file_paths: BTreeMap<u32, String>,
    pub(super) page_backings: BTreeMap<u64, PageBacking>,
    next_file_id: u32,
    /// Total virtual bytes covered by registered VMAs.
    pub total_mapped_bytes: u64,
    /// Number of 4 KiB pages faulted in on demand.
    pub demand_pages_faulted: u64,
    /// Total bytes materialized via demand faults (`demand_pages_faulted * 4096`).
    pub demand_bytes_faulted: u64,
    /// Bytes saved by avoiding eager loading (`total_mapped_bytes - demand_bytes_faulted`).
    pub demand_bytes_saved: u64,
}

impl Default for DemandAddressSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl DemandAddressSpace {
    pub const fn new() -> Self {
        Self {
            vmas: BTreeMap::new(),
            file_paths: BTreeMap::new(),
            page_backings: BTreeMap::new(),
            next_file_id: 0x1000_0001,
            total_mapped_bytes: 0,
            demand_pages_faulted: 0,
            demand_bytes_faulted: 0,
            demand_bytes_saved: 0,
        }
    }

    pub fn clear(&mut self) {
        self.vmas.clear();
        self.file_paths.clear();
        self.page_backings.clear();
        self.next_file_id = 0x1000_0001;
        self.total_mapped_bytes = 0;
        self.demand_pages_faulted = 0;
        self.demand_bytes_faulted = 0;
        self.demand_bytes_saved = 0;
    }

    #[inline]
    pub fn page_backing(&self, va: u64) -> Option<PageBacking> {
        let page_va = va & !(DEMAND_PAGE_SIZE - 1);
        self.page_backings.get(&page_va).copied()
    }

    #[inline]
    pub fn set_page_backing(&mut self, va: u64, backing: PageBacking) {
        let page_va = va & !(DEMAND_PAGE_SIZE - 1);
        self.page_backings.insert(page_va, backing);
    }

    #[inline]
    pub fn clear_page_backing(&mut self, va: u64) -> Option<PageBacking> {
        let page_va = va & !(DEMAND_PAGE_SIZE - 1);
        self.page_backings.remove(&page_va)
    }

    pub fn iter_page_backings(&self) -> impl Iterator<Item = (u64, PageBacking)> + '_ {
        self.page_backings.iter().map(|(&va, &b)| (va, b))
    }

    /// Returns all tracked resident/compressed/swapped page VAs in `[start_va, end_va)`.
    pub fn resident_pages_in_range(&self, start_va: u64, end_va: u64) -> Vec<u64> {
        if start_va >= end_va {
            return Vec::new();
        }
        self.page_backings
            .range(start_va..end_va)
            .map(|(&va, _)| va)
            .collect()
    }

    #[inline]
    pub fn vma_count(&self) -> usize {
        self.vmas.len()
    }

    #[inline]
    pub fn max_vmas_limit() -> usize {
        crate::sysconfig_rt::current_max_demand_vmas()
    }

    pub fn register_file_path(&mut self, path: &str) -> u32 {
        let id = self.next_file_id;
        self.next_file_id = self.next_file_id.wrapping_add(1).max(0x1000_0001);
        self.file_paths.insert(id, String::from(path));
        id
    }

    pub fn bind_file_path(&mut self, file_id: u32, path: &str) {
        if file_id != 0 {
            self.file_paths.insert(file_id, String::from(path));
        }
    }

    pub fn file_path(&self, file_id: u32) -> Option<&str> {
        self.file_paths.get(&file_id).map(|s| s.as_str())
    }

    pub fn add_vma(&mut self, vma: DemandVma) -> Result<(), i64> {
        self.add_vma_internal(vma, false, false)?;
        self.coalesce_anon_at(vma.start_va);
        Ok(())
    }

    pub fn add_anon_vma(&mut self, vma: DemandVma) -> Result<(), i64> {
        self.add_vma_internal(vma, true, false)?;
        self.coalesce_anon_at(vma.start_va);
        Ok(())
    }

    fn add_vma_internal(
        &mut self,
        vma: DemandVma,
        allow_prot_none: bool,
        bypass_limit: bool,
    ) -> Result<(), i64> {
        if vma.violates_wx() {
            return Err(Errno::Perm as i64);
        }
        if (vma.flags & !(PROT_R | PROT_W | PROT_X)) != 0 || (!allow_prot_none && vma.flags == 0) {
            return Err(Errno::Inval as i64);
        }
        if vma.start_va < USER_VA_MIN || vma.end_va > USER_VA_MAX || vma.start_va >= vma.end_va {
            return Err(Errno::Inval as i64);
        }
        if (vma.start_va & (DEMAND_PAGE_SIZE - 1)) != 0
            || (vma.end_va & (DEMAND_PAGE_SIZE - 1)) != 0
        {
            return Err(Errno::Inval as i64);
        }
        if vma.seg_va_base < vma.start_va || vma.seg_va_base >= vma.end_va {
            return Err(Errno::Inval as i64);
        }
        if vma.file_size > vma.mem_size {
            return Err(Errno::Inval as i64);
        }
        let seg_end = vma
            .seg_va_base
            .checked_add(vma.mem_size)
            .ok_or(Errno::Inval as i64)?;
        if seg_end > vma.end_va {
            return Err(Errno::Inval as i64);
        }
        if !bypass_limit && self.vmas.len() >= Self::max_vmas_limit() {
            return Err(Errno::NoMem as i64);
        }
        if self.overlaps(vma.start_va, vma.end_va) {
            return Err(Errno::Busy as i64);
        }

        self.vmas.insert(vma.start_va, vma);
        self.total_mapped_bytes = self
            .total_mapped_bytes
            .saturating_add(vma.end_va - vma.start_va);
        self.demand_bytes_saved = self.total_mapped_bytes.saturating_sub(self.demand_bytes_faulted);
        Ok(())
    }

    fn coalesce_anon_at(&mut self, mut key: u64) {
        if let Some((&prev_k, prev)) = self.vmas.range(..key).next_back()
            && let Some(cur) = self.vmas.get(&key)
            && prev.is_anon_coalesceable(cur)
        {
            let mut merged = *prev;
            merged.end_va = cur.end_va;
            merged.mem_size = merged.end_va - merged.start_va;
            self.vmas.remove(&key);
            self.vmas.insert(prev_k, merged);
            key = prev_k;
        }
        let next_key = self.vmas.get(&key).and_then(|cur| {
            self.vmas
                .get(&cur.end_va)
                .filter(|next| cur.is_anon_coalesceable(next))
                .map(|next| next.end_va)
        });
        if let Some(new_end) = next_key
            && let Some(mut merged) = self.vmas.get(&key).copied()
        {
            self.vmas.remove(&merged.end_va);
            merged.end_va = new_end;
            merged.mem_size = merged.end_va - merged.start_va;
            self.vmas.insert(key, merged);
        }
    }

    /// Unmaps `[start_va, end_va)` across any overlapping VMAs, splitting partial overlaps cleanly.
    pub fn remove_range(&mut self, start_va: u64, end_va: u64) -> usize {
        if start_va >= end_va {
            return 0;
        }
        let rem_start = start_va & !(DEMAND_PAGE_SIZE - 1);
        let rem_end = end_va.saturating_add(DEMAND_PAGE_SIZE - 1) & !(DEMAND_PAGE_SIZE - 1);
        if rem_start >= rem_end {
            return 0;
        }
        let keys: Vec<u64> = self
            .vmas
            .range(..rem_end)
            .filter_map(|(&k, v)| {
                if v.start_va < rem_end && v.end_va > rem_start {
                    Some(k)
                } else {
                    None
                }
            })
            .collect();
        let mut removed = 0usize;
        for k in keys {
            if let Some(vma) = self.vmas.remove(&k) {
                self.total_mapped_bytes = self
                    .total_mapped_bytes
                    .saturating_sub(vma.end_va - vma.start_va);

                let ov_start = vma.start_va.max(rem_start);
                let ov_end = vma.end_va.min(rem_end);

                if vma.start_va < ov_start {
                    let left = slice_vma(&vma, vma.start_va, ov_start, vma.flags, vma.is_shared_ro);
                    let _ = self.add_vma_internal(left, true, true);
                }

                if ov_end < vma.end_va {
                    let right = slice_vma(&vma, ov_end, vma.end_va, vma.flags, vma.is_shared_ro);
                    let _ = self.add_vma_internal(right, true, true);
                }

                removed += 1;
            }
        }
        let backing_keys: Vec<u64> = self
            .page_backings
            .range(rem_start..rem_end)
            .map(|(&va, _)| va)
            .collect();
        for va in backing_keys {
            self.page_backings.remove(&va);
        }
        self.demand_bytes_saved = self.total_mapped_bytes.saturating_sub(self.demand_bytes_faulted);
        removed
    }

    /// Updates protection flags (`new_flags`) across `[start_va, end_va)`, splitting VMAs cleanly.
    pub fn protect_range(&mut self, start_va: u64, end_va: u64, new_flags: u32) -> Result<(), i64> {
        if (new_flags & PROT_W) != 0 && (new_flags & PROT_X) != 0 {
            return Err(Errno::Perm as i64);
        }
        if (new_flags & !(PROT_R | PROT_W | PROT_X)) != 0 {
            return Err(Errno::Inval as i64);
        }
        if start_va >= end_va
            || (start_va & (DEMAND_PAGE_SIZE - 1)) != 0
            || (end_va & (DEMAND_PAGE_SIZE - 1)) != 0
        {
            return Err(Errno::Inval as i64);
        }

        let keys: Vec<u64> = self
            .vmas
            .range(..end_va)
            .filter_map(|(&k, v)| {
                if v.start_va < end_va && v.end_va > start_va {
                    Some(k)
                } else {
                    None
                }
            })
            .collect();

        if keys.is_empty() {
            return Err(Errno::Fault as i64);
        }

        let mut extra_needed = 0usize;
        for &k in &keys {
            if let Some(v) = self.vmas.get(&k) {
                if v.start_va < start_va {
                    extra_needed += 1;
                }
                if v.end_va > end_va {
                    extra_needed += 1;
                }
            }
        }
        if self.vmas.len().saturating_add(extra_needed) > Self::max_vmas_limit() {
            return Err(Errno::NoMem as i64);
        }

        let mut coalesce_starts: Vec<u64> = Vec::with_capacity(keys.len());
        for k in keys {
            let Some(vma) = self.vmas.remove(&k) else {
                continue;
            };
            self.total_mapped_bytes = self
                .total_mapped_bytes
                .saturating_sub(vma.end_va - vma.start_va);

            let ov_start = vma.start_va.max(start_va);
            let ov_end = vma.end_va.min(end_va);

            if vma.start_va < ov_start {
                let left = slice_vma(&vma, vma.start_va, ov_start, vma.flags, vma.is_shared_ro);
                let _ = self.add_vma_internal(left, true, true);
            }

            let mid_shared = vma.is_shared_ro && (new_flags & PROT_W) == 0;
            let mid = slice_vma(&vma, ov_start, ov_end, new_flags, mid_shared);
            let _ = self.add_vma_internal(mid, true, true);
            coalesce_starts.push(ov_start);

            if ov_end < vma.end_va {
                let right = slice_vma(&vma, ov_end, vma.end_va, vma.flags, vma.is_shared_ro);
                let _ = self.add_vma_internal(right, true, true);
            }
        }
        for s in coalesce_starts {
            self.coalesce_anon_at(s);
        }
        self.demand_bytes_saved = self.total_mapped_bytes.saturating_sub(self.demand_bytes_faulted);
        Ok(())
    }

    pub fn find_vma(&self, va: u64) -> Option<&DemandVma> {
        self.vmas
            .range(..=va)
            .next_back()
            .map(|(_, vma)| vma)
            .filter(|vma| vma.contains(va))
    }

    pub fn overlaps(&self, start_va: u64, end_va: u64) -> bool {
        if start_va >= end_va {
            return false;
        }
        self.vmas
            .range(..end_va)
            .next_back()
            .is_some_and(|(_, vma)| vma.end_va > start_va)
    }

    pub fn find_free_region(
        &self,
        min_va: u64,
        size: u64,
        guard_pages: u64,
        page_size: u64,
    ) -> Option<u64> {
        let guard_bytes = guard_pages.saturating_mul(page_size);
        let mut cand = min_va.max(USER_VA_MIN.saturating_add(guard_bytes));
        cand = (cand + page_size - 1) & !(page_size - 1);

        for (_, vma) in &self.vmas {
            let need_end = cand.checked_add(size)?.checked_add(guard_bytes)?;
            if need_end > USER_VA_MAX {
                return None;
            }
            if need_end <= vma.start_va {
                return Some(cand);
            }
            if cand.saturating_sub(guard_bytes) < vma.end_va {
                cand = vma.end_va.saturating_add(guard_bytes);
                cand = (cand + page_size - 1) & !(page_size - 1);
            }
        }
        let need_end = cand.checked_add(size)?.checked_add(guard_bytes)?;
        if need_end <= USER_VA_MAX {
            Some(cand)
        } else {
            None
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &DemandVma> {
        self.vmas.values()
    }
}
