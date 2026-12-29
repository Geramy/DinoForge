//! Zero-copy `FsRead` page-flip driver and `SYSCALL_STATE`-free verification helper.

use core::sync::atomic::Ordering;

use kernel_dino_fs::{BLOCK_SIZE, DinoCrc32cStream, DinoExtentPlan};
use kernel_driver_kit::zc_dma_crtp::ZC_USER_RW_FLAGS;
use kernel_hal::{Arch, HalError, PageTable, PhysAddr, VirtAddr};

use super::io::try_zc_read_page_from_plan;
use super::{ZC_FS_READS_TOTAL, ZC_FS_READ_MAPPED_FN};
use crate::state::ProcessMm;
use crate::sync::SpinLock;

pub(super) fn try_zc_fs_read_mapped_for_arch<A: Arch>(
    plan: &DinoExtentPlan,
    _name: &str,
    read_offset: usize,
    buf_va: u64,
    buf_len: usize,
    alloc_ptr: usize,
    proc_mm_ptr: usize,
) -> Option<(usize, u32)> {
    if buf_len < BLOCK_SIZE || (buf_va & 0xFFF) != 0 || (read_offset & 0xFFF) != 0 || alloc_ptr == 0
    {
        return None;
    }
    if plan.protection_class == 4 {
        return None;
    }
    let avail = (plan.size_bytes as usize).saturating_sub(read_offset);
    let full_pages = avail.min(buf_len) / BLOCK_SIZE;
    if full_pages == 0 {
        return None;
    }
    let proc_mm = if proc_mm_ptr != 0 {
        Some(unsafe { &*(proc_mm_ptr as *const SpinLock<ProcessMm>) })
    } else {
        None
    };
    let mut pt = A::active_page_table();
    {
        let _mm_g = proc_mm.map(|m| m.lock());
        if !(0..full_pages)
            .all(|p| pt.translate(VirtAddr::new(buf_va + (p * BLOCK_SIZE) as u64)).is_some())
        {
            return None;
        }
    }
    let alloc_ref = unsafe { &*(alloc_ptr as *const crate::mm::frame::BitmapFrameAllocator) };
    let mut alloc = crate::mm::frame::LockedFrameAllocator(alloc_ref);
    let mut crc_stream = DinoCrc32cStream::new();
    let mut zc_done = 0usize;
    for p in 0..full_pages {
        let off = read_offset + p * BLOCK_SIZE;
        let uva = VirtAddr::new(buf_va + (p * BLOCK_SIZE) as u64);
        match try_zc_read_page_from_plan::<A, _, _>(
            plan,
            off as u64,
            uva,
            ZC_USER_RW_FLAGS,
            &mut pt,
            &mut alloc,
            Some(&mut crc_stream),
            proc_mm,
            true,
        ) {
            Ok(Some(_)) => zc_done += BLOCK_SIZE,
            _ => break,
        }
    }
    if zc_done == 0 {
        return None;
    }
    ZC_FS_READS_TOTAL.fetch_add(1, Ordering::Relaxed);
    Some((zc_done, crc_stream.finalize()))
}

pub(crate) fn try_zc_fs_read_mapped(
    plan: &DinoExtentPlan,
    name: &str,
    read_offset: usize,
    buf_va: u64,
    buf_len: usize,
    alloc_ptr: usize,
    proc_mm_ptr: usize,
) -> Option<(usize, u32)> {
    let addr = ZC_FS_READ_MAPPED_FN.load(Ordering::Acquire);
    if addr == 0 {
        return None;
    }
    let f: fn(&DinoExtentPlan, &str, usize, u64, usize, usize, usize) -> Option<(usize, u32)> =
        unsafe { core::mem::transmute(addr as usize) };
    f(plan, name, read_offset, buf_va, buf_len, alloc_ptr, proc_mm_ptr)
}

/// Direct test helper invoking `try_zc_read_page_from_plan` to verify lock-held non-blocking
/// behavior and non-destructive `AlreadyMapped` handling.
pub fn test_zc_read_page_from_plan_for_arch<A: Arch>(
    path: &str,
    user_va: u64,
    alloc: &mut crate::mm::frame::BitmapFrameAllocator,
    hold_syscall_state_lock: bool,
) -> Result<Option<(PhysAddr, u32)>, HalError> {
    let plan = super::super::fs_io::fs_extent_plan(path)?;
    let _st = hold_syscall_state_lock.then(|| crate::state::SYSCALL_STATE.lock());
    let mut pt = A::active_page_table();
    try_zc_read_page_from_plan::<A, _, _>(
        &plan,
        0,
        VirtAddr::new(user_va),
        ZC_USER_RW_FLAGS,
        &mut pt,
        alloc,
        None,
        None,
        false,
    )
}

pub fn try_zc_fs_read_mapped_io(
    name: &str,
    read_offset: usize,
    buf_va: u64,
    buf_len: usize,
    alloc_ptr: usize,
) -> Option<usize> {
    if buf_len < BLOCK_SIZE || (buf_va & 0xFFF) != 0 || (read_offset & 0xFFF) != 0 || alloc_ptr == 0
    {
        return None;
    }
    let plan = super::super::fs_io::fs_extent_plan(name).ok()?;
    let check_pages =
        (buf_len / BLOCK_SIZE).min((plan.size_bytes as usize).saturating_sub(read_offset) / BLOCK_SIZE);
    if check_pages == 0 {
        return None;
    }
    let task_mm = {
        let cpu = crate::state::current_cpu_id_u16();
        let sched = crate::state::SCHEDULER.lock();
        sched
            .current_task(cpu)
            .and_then(|idx| sched.task(idx))
            .and_then(|tcb| tcb.mm.clone())
    };
    let proc_mm = {
        let st = crate::state::SYSCALL_STATE.lock();
        let proc_mm = task_mm.or_else(|| st.active_mm.clone());
        let mm_g = proc_mm.as_ref().map(|m| m.lock());
        let (aspace, shared_ro, mapped_vmos) = if let Some(ref g) = mm_g {
            (&g.demand_aspace, &g.shared_ro_vas, &g.mapped_vmos)
        } else {
            (&st.demand_aspace, &st.shared_ro_va_map, &st.va_to_vmo)
        };
        for p in 0..check_pages {
            let page = buf_va.saturating_add((p * BLOCK_SIZE) as u64);
            let vma = aspace.find_vma(page)?;
            if (vma.flags & runtime_abi::syscall::PROT_W) == 0
                || vma.violates_wx()
                || vma.is_shared_ro
                || shared_ro.contains_key(&page)
                || mapped_vmos.iter().any(|(&vbase, &(_, vlen, _))| {
                    page >= vbase && page < vbase.saturating_add(vlen)
                })
            {
                return None;
            }
        }
        drop(mm_g);
        proc_mm
    };
    let proc_mm_ptr = proc_mm
        .as_ref()
        .map_or(0usize, |m| (&**m as *const SpinLock<ProcessMm>) as usize);
    let (zc_done, whole_crc) =
        try_zc_fs_read_mapped(&plan, name, read_offset, buf_va, buf_len, alloc_ptr, proc_mm_ptr)?;
    if read_offset == 0 && zc_done == plan.size_bytes as usize {
        let _ = super::super::fs_io::with_fs_ref(|fs_opt| {
            fs_opt.map(|fs| fs.mark_verified_if_crc_matches(&plan, whole_crc))
        });
    }
    Some(zc_done)
}
