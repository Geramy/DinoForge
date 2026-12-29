//! `SyscallNr::VmoMadvise` (`139`) handler (`MADV_DONTNEED`, `MADV_FREE`).

use super::current_task_ids_and_mm;
use super::unmap_ops::{HUGE_SPAN_PAGE_THRESHOLD, collect_candidate_mapped_vas};
use crate::demand_elf::DemandAddressSpace;
use crate::mm::frame::{BitmapFrameAllocator, LockedFrameAllocator, record_madvise_stat};
use crate::state::{SYSCALL_STATE, SharedVmoKey, VMA_OP_MADVISE};
use crate::user_elf::{USER_VA_MAX, USER_VA_MIN};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_hal::{Arch, FrameAllocator, PageTable, PhysAddr, VirtAddr};
use runtime_abi::syscall::{Errno, MADV_DONTNEED, MADV_FREE, PROT_W};

fn collect_and_retire_madvise_pages(
    eff_pid: u32,
    aspace: &mut DemandAddressSpace,
    shared_ro: &BTreeMap<u64, SharedVmoKey>,
    mapped_vmos: &BTreeMap<u64, (u64, u64, usize)>,
    start_va: u64,
    end_va: u64,
    ps: u64,
) -> Vec<u64> {
    let mut eligible_spans: Vec<(u64, u64)> = Vec::new();
    for vma in aspace.iter() {
        if vma.start_va >= end_va {
            break;
        }
        if vma.end_va <= start_va {
            continue;
        }
        if vma.file_id == 0
            && (vma.flags & PROT_W) != 0
            && !vma.violates_wx()
            && !vma.is_shared_ro
        {
            eligible_spans.push((vma.start_va.max(start_va), vma.end_va.min(end_va)));
        }
    }

    let mut pages_to_unmap: Vec<u64> = Vec::new();
    for (sub_start, sub_end) in eligible_spans {
        let span_pages = ((sub_end - sub_start) / ps) as usize;
        if span_pages > HUGE_SPAN_PAGE_THRESHOLD {
            for va in collect_candidate_mapped_vas(aspace, shared_ro, mapped_vmos, sub_start, sub_end, ps) {
                if !shared_ro.contains_key(&va)
                    && !mapped_vmos
                        .iter()
                        .any(|(&vb, &(_, vl, _))| va >= vb && va < vb.saturating_add(vl))
                {
                    pages_to_unmap.push(va);
                }
            }
        } else {
            let mut va = sub_start;
            while va < sub_end {
                if !shared_ro.contains_key(&va)
                    && !mapped_vmos
                        .iter()
                        .any(|(&vb, &(_, vl, _))| va >= vb && va < vb.saturating_add(vl))
                {
                    pages_to_unmap.push(va);
                }
                va = va.saturating_add(ps);
            }
        }

        crate::mm::reclaim::live_on_unmap_range(eff_pid, aspace, sub_start, sub_end);
        let backings = aspace.resident_pages_in_range(sub_start, sub_end);
        let cleared = backings.len() as u64;
        for va in backings {
            aspace.clear_page_backing(va);
        }
        aspace.demand_pages_faulted = aspace.demand_pages_faulted.saturating_sub(cleared);
        aspace.demand_bytes_faulted = aspace.demand_pages_faulted.saturating_mul(ps);
        aspace.demand_bytes_saved = aspace
            .total_mapped_bytes
            .saturating_sub(aspace.demand_bytes_faulted);
    }
    pages_to_unmap.sort_unstable();
    pages_to_unmap.dedup();
    pages_to_unmap
}

/// `SyscallNr::VmoMadvise` (`139`): `(addr, len, advice) -> 0 / -errno`.
///
/// On `MADV_DONTNEED` (`4`) and `MADV_FREE` (`8`), discards resident/zram/swapped pages in
/// writable anonymous `DemandVma` subranges while preserving VMA protections and skipping
/// file-backed, `mapped_vmos`, `shared_ro`, and non-writable regions.
pub fn handle_vmo_madvise<A: Arch>(a0: u64, a1: u64, a2: u64) -> isize {
    let addr = a0;
    let len = a1;
    let advice = a2 as u32;
    let ps = A::PAGE_SIZE as u64;

    if (addr & (ps - 1)) != 0 || addr < USER_VA_MIN || addr > USER_VA_MAX {
        return Errno::Inval as isize;
    }
    if len == 0 {
        return 0;
    }
    let Some(end_va) = addr
        .checked_add(len)
        .and_then(|e| e.checked_add(ps - 1))
        .map(|e| e & !(ps - 1))
    else {
        return Errno::Inval as isize;
    };
    if end_va > USER_VA_MAX || end_va <= addr {
        return Errno::Inval as isize;
    }

    if advice != MADV_DONTNEED && advice != MADV_FREE {
        record_madvise_stat(0);
        return 0;
    }

    let (caller_pid, caller_tid, task_mm) = current_task_ids_and_mm::<A>();
    let mut st = SYSCALL_STATE.lock();
    if st.is_revoked_for(caller_pid) {
        return Errno::Perm as isize;
    }
    let eff_pid = if caller_pid != 0 { caller_pid } else { st.active_pid };
    let proc_mm = task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));

    let pages_to_unmap = if let Some(ref mm) = proc_mm {
        let mut mm_g = mm.lock();
        let pid = if mm_g.pid != 0 { mm_g.pid } else { eff_pid };
        let res = {
            let crate::state::ProcessMm {
                ref mut demand_aspace,
                ref shared_ro_vas,
                ref mapped_vmos,
                ..
            } = *mm_g;
            collect_and_retire_madvise_pages(
                pid,
                demand_aspace,
                shared_ro_vas,
                mapped_vmos,
                addr,
                end_va,
                ps,
            )
        };
        if !res.is_empty() {
            mm_g.record_vma_op(VMA_OP_MADVISE, caller_tid, addr, end_va - addr, advice);
        }
        res
    } else {
        let crate::state::ActiveSyscallState {
            ref mut demand_aspace,
            ref shared_ro_va_map,
            ref va_to_vmo,
            ..
        } = *st;
        collect_and_retire_madvise_pages(
            eff_pid,
            demand_aspace,
            shared_ro_va_map,
            va_to_vmo,
            addr,
            end_va,
            ps,
        )
    };

    if pages_to_unmap.is_empty() {
        record_madvise_stat(0);
        return 0;
    }

    let mut pt = A::active_page_table();
    let mut touched_any = false;
    let mut deferred_free: Vec<PhysAddr> = Vec::new();
    for raw_va in pages_to_unmap {
        let page_va = VirtAddr::new(raw_va);
        if let Ok(phys) = pt.unmap(page_va) {
            A::PageTable::flush_page_local(page_va);
            touched_any = true;
            deferred_free.push(phys);
        }
    }
    if touched_any {
        A::flush_tlb_shootdown_ipi();
    }
    let mut freed = 0usize;
    if st.alloc_ptr != 0 && !deferred_free.is_empty() {
        let mut alloc =
            LockedFrameAllocator(unsafe { &*(st.alloc_ptr as *const BitmapFrameAllocator) });
        for pa in deferred_free {
            alloc.dealloc_frame(pa);
            freed += 1;
        }
        st.reclaimed_frames_total = st.reclaimed_frames_total.saturating_add(freed);
    }
    record_madvise_stat(freed as u64);
    0
}
