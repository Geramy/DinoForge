use alloc::vec::Vec;
use kernel_hal::{Arch, FrameAllocator, HalError, PageSize, PageTable, PhysAddr, VirtAddr};
use runtime_abi::syscall::{Errno, PROT_W, PROT_X};

use super::aspace::DemandAddressSpace;
use super::loader::DemandFaultPage;
use super::types::{DEMAND_PAGE_SIZE, PageBacking, SwapExtent, ZHandle};
use crate::mm::reclaim::{PowerClass, ReclaimCandidate};

/// Resolves a single-page demand fault for `fault_va` within `aspace`.
pub fn resolve_demand_page_fault<F>(
    aspace: &mut DemandAddressSpace,
    fault_va: u64,
    is_write: bool,
    mut read_page_fn: F,
) -> Result<DemandFaultPage, i64>
where
    F: FnMut(u32, u64, &mut [u8]) -> Result<usize, i64>,
{
    resolve_demand_page_fault_ex(aspace, fault_va, is_write, false, &mut read_page_fn)
}

/// Extended single-page demand fault resolver checking read/write/exec permissions (`PROT_NONE`,
/// `PROT_W`, `PROT_X`) and returning `file_page_offset` + `is_shared_ro` for `SharedVmoRegistry`.
pub fn resolve_demand_page_fault_ex<F>(
    aspace: &mut DemandAddressSpace,
    fault_va: u64,
    is_write: bool,
    is_exec: bool,
    mut read_page_fn: F,
) -> Result<DemandFaultPage, i64>
where
    F: FnMut(u32, u64, &mut [u8]) -> Result<usize, i64>,
{
    let Some(vma) = aspace.find_vma(fault_va).copied() else {
        return Err(Errno::Fault as i64);
    };
    if vma.flags == 0 || vma.violates_wx() {
        return Err(Errno::Perm as i64);
    }
    if is_write && (vma.flags & PROT_W) == 0 {
        return Err(Errno::Perm as i64);
    }
    if is_exec && (vma.flags & PROT_X) == 0 {
        return Err(Errno::Perm as i64);
    }

    let page_va = fault_va & !(DEMAND_PAGE_SIZE - 1);
    if matches!(
        aspace.page_backing(page_va),
        Some(PageBacking::Compressed(ZHandle::Pool(_))) | Some(PageBacking::EncryptedSwap(_))
    ) {
        return Err(Errno::Fault as i64);
    }
    let page_end = page_va + DEMAND_PAGE_SIZE;
    let mut frame_data = [0u8; DEMAND_PAGE_SIZE as usize];

    let file_va_start = vma.seg_va_base;
    let file_va_end = vma.seg_va_base.saturating_add(vma.file_size);
    let copy_start = page_va.max(file_va_start);
    let copy_end = page_end.min(file_va_end);

    let mut bytes_read_from_file = 0usize;
    let mut file_page_offset = 0u64;
    if vma.file_id != 0 && copy_end > copy_start {
        let dst_off = (copy_start - page_va) as usize;
        let want = (copy_end - copy_start) as usize;
        let file_off = vma.file_offset.saturating_add(copy_start - file_va_start);
        file_page_offset = file_off;
        let got = read_page_fn(vma.file_id, file_off, &mut frame_data[dst_off..dst_off + want])?;
        let clamped = got.min(want);
        if clamped < want {
            frame_data[dst_off + clamped..dst_off + want].fill(0);
        }
        bytes_read_from_file = clamped;
    }

    let bytes_zero_filled = (DEMAND_PAGE_SIZE as usize).saturating_sub(bytes_read_from_file);
    let can_share_ro = vma.is_shared_ro
        && bytes_read_from_file == DEMAND_PAGE_SIZE as usize
        && (page_va >= file_va_start);

    aspace.demand_pages_faulted = aspace.demand_pages_faulted.saturating_add(1);
    aspace.demand_bytes_faulted = aspace
        .demand_bytes_faulted
        .saturating_add(DEMAND_PAGE_SIZE);
    aspace.demand_bytes_saved = aspace
        .total_mapped_bytes
        .saturating_sub(aspace.demand_bytes_faulted);
    aspace.set_page_backing(page_va, PageBacking::Resident);

    Ok(DemandFaultPage {
        page_va,
        flags: vma.flags,
        page_flags: vma.to_page_flags(),
        file_id: vma.file_id,
        file_page_offset,
        is_shared_ro: can_share_ro,
        bytes_read_from_file,
        bytes_zero_filled,
        frame_data,
    })
}

/// Allocates a physical frame, copies a resolved [`DemandFaultPage`] into HHDM memory,
/// and maps it into the active hardware [`PageTable`] with exact W^X permissions.
pub fn map_demand_fault_page<A: Arch, FA: FrameAllocator>(
    pt: &mut A::PageTable,
    alloc: &mut FA,
    hhdm_offset: u64,
    page: &DemandFaultPage,
) -> Result<PhysAddr, HalError> {
    let pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
    let dst = (hhdm_offset + pa.as_u64()) as *mut u8;
    unsafe {
        core::ptr::copy_nonoverlapping(
            page.frame_data.as_ptr(),
            dst,
            DEMAND_PAGE_SIZE as usize,
        );
    }
    if let Err(e) = pt.map(
        VirtAddr::new(page.page_va),
        pa,
        page.page_flags,
        PageSize::Base,
        alloc,
    ) {
        alloc.dealloc_frame(pa);
        return Err(e);
    }
    if page.page_flags.executable {
        A::flush_icache_range(page.page_va, DEMAND_PAGE_SIZE as usize);
    }
    Ok(pa)
}

/// Samples up to `max_items` bounded reclamation candidates starting from `*cursor_va`
/// (wrapping around the `BTreeMap` within a bounded `max_scan` entry window) so live
/// page-fault reclaim never scans an entire oversubscribed address space linearly.
#[allow(clippy::too_many_arguments)]
pub fn sample_reclaim_candidates(
    aspace: &DemandAddressSpace,
    proc_idx: usize,
    pid: u32,
    power_class: PowerClass,
    cursor_va: &mut u64,
    skip_va: u64,
    stack_keep_lo: u64,
    max_items: usize,
    tick: u64,
    include_resident: bool,
    include_zpool: bool,
) -> Vec<ReclaimCandidate> {
    let mut out = Vec::with_capacity(max_items.min(256));
    if max_items == 0 || (!include_resident && !include_zpool) || aspace.page_backings.is_empty() {
        return out;
    }

    let skip_page = skip_va & !(DEMAND_PAGE_SIZE - 1);
    let max_scan = max_items.saturating_mul(8).clamp(128, 2048);
    let mut scanned = 0usize;
    let mut last_seen = *cursor_va;
    let iter = aspace
        .page_backings
        .range(*cursor_va..)
        .chain(aspace.page_backings.range(..*cursor_va));

    for (&va, &backing) in iter {
        last_seen = va.saturating_add(DEMAND_PAGE_SIZE);
        scanned += 1;
        if va == skip_page || (stack_keep_lo != 0 && va >= stack_keep_lo) {
            if scanned >= max_scan {
                break;
            }
            continue;
        }
        let (is_resident, is_compressed_zpool) = match backing {
            PageBacking::Resident if include_resident => (true, false),
            PageBacking::Compressed(ZHandle::Pool(_)) if include_zpool => (false, true),
            _ => {
                if scanned >= max_scan {
                    break;
                }
                continue;
            }
        };
        let Some(vma) = aspace.find_vma(va) else {
            if scanned >= max_scan {
                break;
            }
            continue;
        };
        if vma.flags == 0 || vma.violates_wx() {
            if scanned >= max_scan {
                break;
            }
            continue;
        }
        let is_clean_file_backed =
            vma.file_id != 0 && (vma.flags & PROT_W) == 0 && !vma.was_writable;
        if is_clean_file_backed && vma.is_shared_ro {
            if scanned >= max_scan {
                break;
            }
            continue;
        }
        // Protect ELF `.data`/`.bss` and `GNU_RELRO` (`was_writable` after `ld-dino` `VmoProtect`)
        // so musl stdio/TLS buffers and relocated `.got.plt` stay untouched by clean-file drops.
        if vma.file_id != 0 && ((vma.flags & PROT_W) != 0 || vma.was_writable) {
            if scanned >= max_scan {
                break;
            }
            continue;
        }
        out.push(ReclaimCandidate {
            proc_idx,
            pid,
            power_class,
            is_inactive_tab: false,
            page_va: va,
            prot_flags: vma.flags,
            cold_age_ticks: tick,
            is_clean_file_backed,
            is_resident,
            is_compressed_zpool,
        });
        if out.len() >= max_items || scanned >= max_scan {
            break;
        }
    }

    *cursor_va = last_seen;
    out
}

/// Collects up to `max_items` incompressible pages currently stored in [`ZramPager`]
/// `EncryptedSwap` slots within a bounded `max_scan` BTree window so live reclaim offloads
/// them in 64 KiB `SwapDmaEngine` batches without `O(N)` scans when none exist.
pub fn sample_encrypted_swap_pages(
    aspace: &DemandAddressSpace,
    cursor_va: &mut u64,
    max_items: usize,
    max_scan: usize,
) -> Vec<(u64, SwapExtent, u32)> {
    let mut out = Vec::with_capacity(max_items.min(32));
    if max_items == 0 || max_scan == 0 || aspace.page_backings.is_empty() {
        return out;
    }
    let mut scanned = 0usize;
    let mut last_seen = *cursor_va;
    let iter = aspace
        .page_backings
        .range(*cursor_va..)
        .chain(aspace.page_backings.range(..*cursor_va));
    for (&va, &backing) in iter {
        last_seen = va.saturating_add(DEMAND_PAGE_SIZE);
        scanned += 1;
        if let PageBacking::EncryptedSwap(ext) = backing
            && let Some(vma) = aspace.find_vma(va)
        {
            out.push((va, ext, vma.flags));
            if out.len() >= max_items {
                break;
            }
        }
        if scanned >= max_scan {
            break;
        }
    }
    *cursor_va = last_seen;
    out
}
