//! Shared virtual-range unmap, candidate-page collection, and partial VMO-slice helpers
//! for `VmoUnmap`, `VmoProtect`, and `MmapAnon(MAP_FIXED)`.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_hal::{Arch, FrameAllocator, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr};
use runtime_abi::syscall::Errno;

use crate::demand_elf::DemandAddressSpace;
use crate::mm::frame::{BitmapFrameAllocator, LockedFrameAllocator};
use crate::state::{ActiveSyscallState, ProcessMm, SharedVmoKey, VMA_OP_MUNMAP};
use crate::sync::SpinLock;
use crate::user_elf::USER_VA_MAX;

pub(super) const HUGE_SPAN_PAGE_THRESHOLD: usize = 4096;

/// Collects page-aligned VAs in `[start_va, end_va)` that may currently have PTEs installed,
/// avoiding multi-million-iteration linear walks across sparse 4 GiB+ virtual reservations.
pub(super) fn collect_candidate_mapped_vas(
    aspace: &DemandAddressSpace,
    shared_ro: &BTreeMap<u64, SharedVmoKey>,
    mapped_vmos: &BTreeMap<u64, (u64, u64, usize)>,
    start_va: u64,
    end_va: u64,
    ps: u64,
) -> Vec<u64> {
    let mut vas = aspace.resident_pages_in_range(start_va, end_va);
    for (&va, _) in shared_ro.range(start_va..end_va) {
        vas.push(va);
    }
    for (&vbase, &(_, vlen, _)) in mapped_vmos {
        let vend = vbase.saturating_add(vlen);
        let ov_start = vbase.max(start_va);
        let ov_end = vend.min(end_va);
        let mut p = ov_start;
        while p < ov_end {
            vas.push(p);
            p = p.saturating_add(ps);
        }
    }
    let stack_probe_start = USER_VA_MAX.saturating_sub(16 * ps);
    if end_va > stack_probe_start && start_va < USER_VA_MAX {
        let mut p = start_va.max(stack_probe_start);
        let stop = end_va.min(USER_VA_MAX);
        while p < stop {
            vas.push(p);
            p = p.saturating_add(ps);
        }
    }
    vas.sort_unstable();
    vas.dedup();
    vas
}

/// Splits any `mapped_vmos` entries overlapping `[unmap_start, unmap_end)`, keeping surviving
/// prefix/suffix slices registered (and adjusting `VmoBacking::map_refcount` for split slices).
fn detach_overlapping_vmos(
    st: &mut ActiveSyscallState,
    proc_mm: Option<&Arc<SpinLock<ProcessMm>>>,
    unmap_start: u64,
    unmap_end: u64,
) -> (Vec<(u64, u64)>, Vec<u64>) {
    let removed_entries: Vec<(u64, (u64, u64, usize))> = if let Some(mm) = proc_mm {
        let mut mm_g = mm.lock();
        let keys: Vec<u64> = mm_g
            .mapped_vmos
            .iter()
            .filter_map(|(&vbase, &(_, vlen, _))| {
                let vend = vbase.saturating_add(vlen);
                if vbase < unmap_end && vend > unmap_start {
                    Some(vbase)
                } else {
                    None
                }
            })
            .collect();
        keys.into_iter()
            .filter_map(|k| mm_g.mapped_vmos.remove(&k).map(|v| (k, v)))
            .collect()
    } else {
        let keys: Vec<u64> = st
            .va_to_vmo
            .iter()
            .filter_map(|(&vbase, &(_, vlen, _))| {
                let vend = vbase.saturating_add(vlen);
                if vbase < unmap_end && vend > unmap_start {
                    Some(vbase)
                } else {
                    None
                }
            })
            .collect();
        keys.into_iter()
            .filter_map(|k| st.va_to_vmo.remove(&k).map(|v| (k, v)))
            .collect()
    };

    let mut unmapped_spans = Vec::with_capacity(removed_entries.len());
    let mut keys_to_release = Vec::new();

    for (vbase, (vmo_key, vlen, vps)) in removed_entries {
        let vend = vbase.saturating_add(vlen);
        let ov_start = vbase.max(unmap_start);
        let ov_end = vend.min(unmap_end);
        unmapped_spans.push((ov_start, ov_end));

        let mut survivors = 0usize;
        if vbase < ov_start {
            let left_len = ov_start - vbase;
            if let Some(mm) = proc_mm {
                mm.lock().mapped_vmos.insert(vbase, (vmo_key, left_len, vps));
            } else {
                st.va_to_vmo.insert(vbase, (vmo_key, left_len, vps));
            }
            survivors += 1;
        }
        if ov_end < vend {
            let right_len = vend - ov_end;
            if let Some(mm) = proc_mm {
                mm.lock().mapped_vmos.insert(ov_end, (vmo_key, right_len, vps));
            } else {
                st.va_to_vmo.insert(ov_end, (vmo_key, right_len, vps));
            }
            survivors += 1;
        }

        if survivors == 0 {
            keys_to_release.push(vmo_key);
        } else if survivors == 2
            && let Some(b) = st.vmo_store.get_mut(&vmo_key)
        {
            b.map_refcount = b.map_refcount.saturating_add(1);
        }
    }

    (unmapped_spans, keys_to_release)
}

/// Unmaps `[unmap_start, unmap_end)` from hardware page tables, updates `shared_ro`/`mapped_vmos`,
/// reclaims non-shared physical frames, issues an SMP TLB shootdown IPI when any PTE changed,
/// and removes `[unmap_start, unmap_end)` from `demand_aspace`.
pub(super) fn unmap_va_range<A: Arch>(
    st: &mut ActiveSyscallState,
    proc_mm: Option<&Arc<SpinLock<ProcessMm>>>,
    caller_pid: u32,
    caller_tid: u32,
    unmap_start: u64,
    unmap_end: u64,
) {
    let ps = A::PAGE_SIZE as u64;
    let pages = ((unmap_end - unmap_start) / ps) as usize;
    let alloc_ptr = st.alloc_ptr;
    let mut pt = A::active_page_table();

    let candidate_vas: Option<Vec<u64>> = if pages > HUGE_SPAN_PAGE_THRESHOLD {
        Some(if let Some(mm) = proc_mm {
            let mm_g = mm.lock();
            collect_candidate_mapped_vas(
                &mm_g.demand_aspace,
                &mm_g.shared_ro_vas,
                &mm_g.mapped_vmos,
                unmap_start,
                unmap_end,
                ps,
            )
        } else {
            collect_candidate_mapped_vas(
                &st.demand_aspace,
                &st.shared_ro_va_map,
                &st.va_to_vmo,
                unmap_start,
                unmap_end,
                ps,
            )
        })
    } else {
        None
    };
    let (vmo_spans, keys_to_release) = detach_overlapping_vmos(st, proc_mm, unmap_start, unmap_end);

    let mut freed = 0usize;
    let mut touched_any = false;
    let mut deferred_free: Vec<PhysAddr> = Vec::new();
    let mut process_page = |raw_page_va: u64| {
        let page_va = VirtAddr::new(raw_page_va);
        let shared_removed = match proc_mm {
            Some(mm) => mm.lock().shared_ro_vas.remove(&raw_page_va),
            None => st.shared_ro_va_map.remove(&raw_page_va),
        };
        if let Some(shared_key) = shared_removed {
            if pt.unmap(page_va).is_ok() {
                A::PageTable::flush_page_local(page_va);
                touched_any = true;
            }
            if let Some(pa) = st.shared_ro_vmos.release(&shared_key) {
                deferred_free.push(pa);
            }
        } else if vmo_spans
            .iter()
            .any(|&(s, e)| raw_page_va >= s && raw_page_va < e)
        {
            if pt.unmap(page_va).is_ok() {
                A::PageTable::flush_page_local(page_va);
                touched_any = true;
            }
        } else if let Ok(phys) = pt.unmap(page_va) {
            A::PageTable::flush_page_local(page_va);
            touched_any = true;
            deferred_free.push(phys);
        }
    };

    if let Some(vas) = candidate_vas {
        for raw_page_va in vas {
            process_page(raw_page_va);
        }
    } else {
        for p in 0..pages {
            process_page(unmap_start + (p as u64) * ps);
        }
    }

    if touched_any {
        A::flush_tlb_shootdown_ipi();
    }
    if alloc_ptr != 0 && !deferred_free.is_empty() {
        let mut alloc =
            LockedFrameAllocator(unsafe { &*(alloc_ptr as *const BitmapFrameAllocator) });
        for pa in deferred_free {
            alloc.dealloc_frame(pa);
            freed += 1;
        }
    }
    st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
    for vmo_key in keys_to_release {
        st.release_vmo_mapping(vmo_key);
    }
    if let Some(mm) = proc_mm {
        let mut mm_g = mm.lock();
        let pid = mm_g.pid;
        crate::mm::reclaim::live_on_unmap_range(pid, &mm_g.demand_aspace, unmap_start, unmap_end);
        mm_g.demand_aspace.remove_range(unmap_start, unmap_end);
        mm_g.record_vma_op(
            VMA_OP_MUNMAP,
            caller_tid,
            unmap_start,
            unmap_end.saturating_sub(unmap_start),
            0,
        );
    } else {
        let eff_pid = if caller_pid != 0 { caller_pid } else { st.active_pid };
        crate::mm::reclaim::live_on_unmap_range(eff_pid, &st.demand_aspace, unmap_start, unmap_end);
        st.demand_aspace.remove_range(unmap_start, unmap_end);
    }
}

/// Updates PTE flags on one mapped virtual page while holding `proc_mm` (if any), CoW-copying
/// shared read-only frames into private frames whenever `new_flags.writable` is requested.
pub(super) fn protect_mapped_page<A: Arch>(
    st: &mut ActiveSyscallState,
    proc_mm: Option<&Arc<SpinLock<ProcessMm>>>,
    pt: &mut A::PageTable,
    raw_va: u64,
    new_flags: PageFlags,
) -> Result<bool, Errno> {
    let alloc_ptr = st.alloc_ptr;
    if alloc_ptr == 0 {
        return Ok(false);
    }
    let page_va = VirtAddr::new(raw_va);
    let hhdm = st.hhdm_offset;
    let mut alloc = LockedFrameAllocator(unsafe { &*(alloc_ptr as *const BitmapFrameAllocator) });
    let mut mm_guard = proc_mm.map(|m| m.lock());
    if pt.translate(page_va).is_none() {
        return Ok(false);
    }
    let shared_cow = if new_flags.writable {
        match mm_guard.as_deref_mut() {
            Some(mm_g) => mm_g.shared_ro_vas.remove(&raw_va),
            None => st.shared_ro_va_map.remove(&raw_va),
        }
    } else {
        None
    };
    if let Some(shared_key) = shared_cow {
        let Some(priv_pa) = alloc.alloc_frame() else {
            match mm_guard.as_deref_mut() {
                Some(mm_g) => {
                    mm_g.shared_ro_vas.insert(raw_va, shared_key);
                }
                None => {
                    st.shared_ro_va_map.insert(raw_va, shared_key);
                }
            }
            return Err(Errno::NoMem);
        };
        let Ok(cur_pa) = pt.unmap(page_va) else {
            alloc.dealloc_frame(priv_pa);
            match mm_guard.as_deref_mut() {
                Some(mm_g) => {
                    mm_g.shared_ro_vas.insert(raw_va, shared_key);
                }
                None => {
                    st.shared_ro_va_map.insert(raw_va, shared_key);
                }
            }
            return Ok(false);
        };
        unsafe {
            core::ptr::copy_nonoverlapping(
                (hhdm + cur_pa.as_u64()) as *const u8,
                (hhdm + priv_pa.as_u64()) as *mut u8,
                A::PAGE_SIZE,
            );
        }
        if pt
            .map(page_va, priv_pa, new_flags, PageSize::Base, &mut alloc)
            .is_err()
        {
            let _ = pt.map(
                page_va,
                cur_pa,
                PageFlags {
                    writable: false,
                    ..new_flags
                },
                PageSize::Base,
                &mut alloc,
            );
            alloc.dealloc_frame(priv_pa);
            match mm_guard.as_deref_mut() {
                Some(mm_g) => {
                    mm_g.shared_ro_vas.insert(raw_va, shared_key);
                }
                None => {
                    st.shared_ro_va_map.insert(raw_va, shared_key);
                }
            }
            return Err(Errno::NoMem);
        }
        if let Some(old_pa) = st.shared_ro_vmos.release(&shared_key) {
            alloc.dealloc_frame(old_pa);
        }
    } else {
        let Ok(pa) = pt.unmap(page_va) else {
            return Ok(false);
        };
        if pt
            .map(page_va, pa, new_flags, PageSize::Base, &mut alloc)
            .is_err()
        {
            return Err(Errno::NoMem);
        }
    }
    A::PageTable::flush_page_local(page_va);
    if new_flags.executable {
        A::flush_icache_range(raw_va, A::PAGE_SIZE);
    }
    Ok(true)
}
