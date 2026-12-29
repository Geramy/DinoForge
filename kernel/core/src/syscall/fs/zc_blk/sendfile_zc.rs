//! Zero-copy `ZeroCopyBlockChannel` RX page-flip -> TX COW-pin and page-aligned source
//! readers backing `DF_SYS_SENDFILE`.

use core::sync::atomic::Ordering;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use kernel_dino_fs::{BLOCK_SIZE, DinoExtentPlan};
use kernel_driver_kit::zc_dma_crtp::ZC_USER_RW_FLAGS;
use kernel_hal::{Arch, FrameAllocator, HalError, PageTable, PlatformDevices, PhysAddr, VirtAddr};
use runtime_abi::syscall::Errno;

use super::super::cache_flush::{flush_path_from_cache, sync_write_cache_mount};
use super::super::fs_io::{fs_extent_plan, fs_read_file_range, with_fs_blk, with_fs_mut};
use super::super::write_cache::FILE_WRITE_CACHE;
use super::{
    ZC_SENDFILE_BYTES_TOTAL, ZC_SENDFILE_OPS_TOTAL, try_zc_read_page_from_plan, try_zc_write_plan,
    zc_blk_io_active,
};
use crate::mm::frame::{BitmapFrameAllocator, LockedFrameAllocator};
use crate::sched::MAX_CORES;
use crate::state::{ProcessMm, SCHEDULER, SYSCALL_STATE, current_caller_pid_registered};
use crate::sync::SpinLock;

fn find_unmapped_scratch_base<PT: PageTable>(pt: &PT, pages: usize) -> Option<u64> {
    if pages == 0 {
        return None;
    }
    let span = (pages as u64).saturating_mul(BLOCK_SIZE as u64);
    let mut base = 0x0000_7DF0_0000_0000u64.saturating_sub(span);
    for _ in 0..64 {
        let ok = (0..pages)
            .all(|p| pt.translate(VirtAddr::new(base + (p * BLOCK_SIZE) as u64)).is_none());
        if ok {
            return Some(base);
        }
        base = base.saturating_sub(span.max(BLOCK_SIZE as u64));
        if base < 0x1000_0000 {
            break;
        }
    }
    None
}

fn current_task_mm_for_sf<A: Arch>() -> Option<Arc<SpinLock<ProcessMm>>> {
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let sched = SCHEDULER.lock();
    sched
        .current_task(cpu_id)
        .and_then(|idx| sched.task(idx))
        .and_then(|tcb| tcb.mm.as_ref().map(Arc::clone))
}

fn release_scratch_pages<A: Arch, FA: FrameAllocator>(
    pt: &mut A::PageTable,
    alloc: &mut FA,
    mapped: &[(u64, PhysAddr)],
) {
    if mapped.is_empty() {
        return;
    }
    let mut freed_list: Vec<PhysAddr> = Vec::with_capacity(mapped.len());
    for &(va, orig_pa) in mapped {
        let pa = pt.unmap(VirtAddr::new(va)).unwrap_or(orig_pa);
        A::PageTable::flush_page_local(VirtAddr::new(va));
        freed_list.push(pa);
    }
    A::flush_tlb_shootdown_ipi();
    for pa in freed_list {
        alloc.dealloc_frame(pa);
    }
}

/// Zero-copy `ZeroCopyBlockChannel` RX page-flip -> TX COW-pin path for aligned `file -> file`.
pub(crate) fn try_zc_file_to_file<A: Arch, P: PlatformDevices>(
    in_name: &str,
    read_pos: usize,
    out_name: &str,
    want: usize,
) -> Result<bool, Errno> {
    if (read_pos & 0xFFF) != 0 || want < BLOCK_SIZE || (want & 0xFFF) != 0 || in_name == out_name {
        return Ok(false);
    }
    if FILE_WRITE_CACHE.lock().contains(in_name) {
        return Ok(false);
    }
    let pages = want / BLOCK_SIZE;
    let sched_pid = current_caller_pid_registered();
    let (alloc_ptr, caller_pid, dev_ptr) = {
        let st = SYSCALL_STATE.lock();
        if st.alloc_ptr == 0 || st.devices_ptr == 0 || !zc_blk_io_active() {
            return Ok(false);
        }
        let caller_pid = if sched_pid != 0 { sched_pid } else { st.active_pid };
        (st.alloc_ptr, caller_pid, st.devices_ptr)
    };
    if let Err(e) = flush_path_from_cache::<P>(out_name, true) {
        return Err(match e {
            HalError::Unsupported => Errno::Perm,
            HalError::OutOfMemory => Errno::NoMem,
            _ => Errno::NoEnt,
        });
    }
    let Some((in_plan, out_plan, out_inode_id)) = with_fs_mut(|fs_opt| {
        let fs = fs_opt?;
        let old_out = fs.stat_file(out_name).map(|(sz, _, _)| sz as usize).unwrap_or(0);
        if old_out > want {
            return None;
        }
        let in_plan = fs.file_extent_plan(in_name).ok()?;
        if in_plan.protection_class == 4
            || read_pos.saturating_add(want) > in_plan.size_bytes as usize
        {
            return None;
        }
        let size_u32 = u32::try_from(want).ok()?;
        let (out_plan, inode_id) = fs.prepare_zc_write_plan(out_name, size_u32).ok()?;
        Some((in_plan, out_plan, inode_id))
    }) else {
        return Ok(false);
    };

    let zc_res = {
        let task_mm = current_task_mm_for_sf::<A>();
        let (eff_alloc_ptr, proc_mm) = {
            let st = SYSCALL_STATE.lock();
            let ptr = if st.alloc_ptr != 0 { st.alloc_ptr } else { alloc_ptr };
            let mm = task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));
            (ptr, mm)
        };
        if eff_alloc_ptr == 0 {
            return Ok(false);
        }
        let mut pt = A::active_page_table();
        let mut alloc =
            LockedFrameAllocator(unsafe { &*(eff_alloc_ptr as *const BitmapFrameAllocator) });
        let Some(scratch_base) = ({
            let _mm_g = proc_mm.as_ref().map(|m| m.lock());
            find_unmapped_scratch_base(&pt, pages)
        }) else {
            return Ok(false);
        };

        let mut mapped: Vec<(u64, PhysAddr)> = Vec::with_capacity(pages);
        for p in 0..pages {
            let off = (read_pos + p * BLOCK_SIZE) as u64;
            let va = scratch_base + (p * BLOCK_SIZE) as u64;
            match try_zc_read_page_from_plan::<A, _, _>(
                &in_plan,
                off,
                VirtAddr::new(va),
                ZC_USER_RW_FLAGS,
                &mut pt,
                &mut alloc,
                None,
                proc_mm.as_deref(),
                false,
            ) {
                Ok(Some((pa, _))) => mapped.push((va, pa)),
                Ok(None) => {
                    let _mm_g = proc_mm.as_ref().map(|m| m.lock());
                    release_scratch_pages::<A, _>(&mut pt, &mut alloc, &mapped);
                    return Ok(false);
                }
                Err(_) => {
                    let _mm_g = proc_mm.as_ref().map(|m| m.lock());
                    release_scratch_pages::<A, _>(&mut pt, &mut alloc, &mapped);
                    return Err(Errno::Perm);
                }
            }
        }

        let res = try_zc_write_plan::<A, _, _>(
            caller_pid,
            &out_plan,
            scratch_base,
            &mut pt,
            &mut alloc,
            proc_mm.as_deref(),
        );
        {
            let _mm_g = proc_mm.as_ref().map(|m| m.lock());
            release_scratch_pages::<A, _>(&mut pt, &mut alloc, &mapped);
        }
        res
    };

    let Ok(Some((whole_crc, aead_tag))) = zc_res else {
        return if zc_res.is_err() {
            Err(Errno::Perm)
        } else {
            Ok(false)
        };
    };

    let committed = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| match (fs_opt, blk_opt) {
        (Some(fs), Some(blk)) => fs
            .commit_zc_write_plan(
                blk,
                out_name,
                &out_plan,
                out_inode_id,
                whole_crc,
                aead_tag,
                None,
            )
            .is_ok(),
        _ => false,
    });
    if committed {
        sync_write_cache_mount();
        ZC_SENDFILE_OPS_TOTAL.fetch_add(1, Ordering::Relaxed);
        ZC_SENDFILE_BYTES_TOTAL.fetch_add(want as u64, Ordering::Relaxed);
        return Ok(true);
    }
    Err(Errno::NoMem)
}

/// Reads `want` bytes from `in_name` at `read_pos` using `ZeroCopyBlockChannel` for page-aligned
/// chunks and `DinoFs::read_file_range` / `FILE_WRITE_CACHE` for unaligned/cached ranges.
pub(crate) fn read_chunk_for_sendfile<A: Arch, P: PlatformDevices>(
    in_name: &str,
    read_pos: usize,
    want: usize,
) -> Result<Vec<u8>, Errno> {
    let mut out = vec![0u8; want];
    let (alloc_ptr, hhdm, dev_ptr) = {
        let st = SYSCALL_STATE.lock();
        (st.alloc_ptr, st.hhdm_offset, st.devices_ptr)
    };
    sync_write_cache_mount();
    let cached_read = FILE_WRITE_CACHE.lock().read_range(in_name, read_pos, &mut out);
    if let Some(n) = cached_read {
        out.truncate(n);
        return Ok(out);
    }
    let in_plan_opt: Option<DinoExtentPlan> = if zc_blk_io_active() && alloc_ptr != 0 {
        fs_extent_plan(in_name)
            .ok()
            .filter(|p| p.protection_class != 4)
    } else {
        None
    };

    let mut filled = 0usize;
    let mut zc_bytes = 0usize;
    if let Some(ref plan) = in_plan_opt
        && (read_pos & 0xFFF) == 0
        && want >= BLOCK_SIZE
        && alloc_ptr != 0
    {
        let full_pages =
            want.min((plan.size_bytes as usize).saturating_sub(read_pos)) / BLOCK_SIZE;
        if full_pages > 0 {
            let task_mm = current_task_mm_for_sf::<A>();
            let (eff_alloc_ptr, proc_mm) = {
                let st = SYSCALL_STATE.lock();
                let ptr = if st.alloc_ptr != 0 { st.alloc_ptr } else { alloc_ptr };
                let mm = task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));
                (ptr, mm)
            };
            if eff_alloc_ptr != 0 {
                let mut pt = A::active_page_table();
                let mut alloc =
                    LockedFrameAllocator(unsafe { &*(eff_alloc_ptr as *const BitmapFrameAllocator) });
                let scratch_opt = {
                    let _mm_g = proc_mm.as_ref().map(|m| m.lock());
                    find_unmapped_scratch_base(&pt, 1)
                };
                if let Some(scratch) = scratch_opt {
                    for p in 0..full_pages {
                        let off = (read_pos + p * BLOCK_SIZE) as u64;
                        match try_zc_read_page_from_plan::<A, _, _>(
                            plan,
                            off,
                            VirtAddr::new(scratch),
                            ZC_USER_RW_FLAGS,
                            &mut pt,
                            &mut alloc,
                            None,
                            proc_mm.as_deref(),
                            false,
                        ) {
                            Ok(Some((pa, _))) => {
                                let src = hhdm.wrapping_add(pa.as_u64()) as *const u8;
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        src,
                                        out[filled..].as_mut_ptr(),
                                        BLOCK_SIZE,
                                    );
                                }
                                let _mm_g = proc_mm.as_ref().map(|m| m.lock());
                                let freed = pt.unmap(VirtAddr::new(scratch)).unwrap_or(pa);
                                A::PageTable::flush_page_local(VirtAddr::new(scratch));
                                A::flush_tlb_shootdown_ipi();
                                alloc.dealloc_frame(freed);
                                filled += BLOCK_SIZE;
                                zc_bytes += BLOCK_SIZE;
                            }
                            _ => break,
                        }
                    }
                }
            }
        }
    }

    if filled < want {
        let n = fs_read_file_range::<P>(dev_ptr, in_name, read_pos + filled, &mut out[filled..])
            .map_err(|e| match e {
                HalError::Unsupported => Errno::Perm,
                _ => Errno::NoEnt,
            })?;
        filled += n;
    }

    if zc_bytes > 0 {
        ZC_SENDFILE_OPS_TOTAL.fetch_add(1, Ordering::Relaxed);
        ZC_SENDFILE_BYTES_TOTAL.fetch_add(zc_bytes as u64, Ordering::Relaxed);
    }
    out.truncate(filled);
    Ok(out)
}
