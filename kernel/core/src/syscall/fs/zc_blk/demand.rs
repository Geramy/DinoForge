//! Zero-copy demand-paging helper for `state/faults.rs` (`VmoMapFile` & `PT_LOAD`).

use alloc::string::String;
use alloc::sync::Arc;
use kernel_hal::{Arch, PageSize, PageTable, VirtAddr};
use runtime_abi::syscall::PROT_W;

use crate::demand_elf::{DEMAND_PAGE_SIZE, DemandVma, PROT_X, PageBacking, ZHandle};
use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{ActiveSyscallState, ProcessMm, SharedVmoKey, UserFaultResolution};
use crate::sync::SpinLock;

use super::super::fs_io::{fs_extent_plan, with_fs_ref};
use super::{record_zc_vmo_read_hit, try_zc_read_page_from_plan, zc_blk_io_active};

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_zc_demand_fault_map<A: Arch>(
    st: &mut ActiveSyscallState,
    task_mm: Option<&Arc<SpinLock<ProcessMm>>>,
    use_task_mm: bool,
    vma: DemandVma,
    fault_va: u64,
    is_write: bool,
    is_exec: bool,
    file_path_opt: Option<&String>,
    pt: &mut A::PageTable,
) -> Option<UserFaultResolution> {
    if !zc_blk_io_active() || st.alloc_ptr == 0 || vma.file_id == 0 {
        return None;
    }
    if vma.flags == 0
        || vma.violates_wx()
        || (is_write && (vma.flags & PROT_W) == 0)
        || (is_exec && (vma.flags & PROT_X) == 0)
    {
        return None;
    }
    let page_va = fault_va & !(DEMAND_PAGE_SIZE - 1);
    let page_end = page_va + DEMAND_PAGE_SIZE;
    let file_va_start = vma.seg_va_base;
    let file_va_end = vma.seg_va_base.saturating_add(vma.file_size);
    if page_va < file_va_start || page_end > file_va_end {
        return None;
    }
    let zc_off = vma.file_offset.saturating_add(page_va - file_va_start);
    if (zc_off & (DEMAND_PAGE_SIZE - 1)) != 0 {
        return None;
    }
    let backing_ok = if use_task_mm {
        task_mm.is_some_and(|m| {
            !matches!(
                m.lock().demand_aspace.page_backing(page_va),
                Some(PageBacking::Compressed(ZHandle::Pool(_)))
                    | Some(PageBacking::EncryptedSwap(_))
            )
        })
    } else {
        !matches!(
            st.demand_aspace.page_backing(page_va),
            Some(PageBacking::Compressed(ZHandle::Pool(_)))
                | Some(PageBacking::EncryptedSwap(_))
        )
    };
    if !backing_ok {
        return None;
    }
    let fpath = file_path_opt?;
    let ActiveSyscallState {
        ref mut shared_ro_vmos,
        ref mut demand_aspace,
        ref mut shared_ro_va_map,
        alloc_ptr,
        ..
    } = *st;
    let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
    let skey_opt = vma.is_shared_ro.then(|| SharedVmoKey {
        file_path: fpath.clone(),
        file_page_offset: zc_off,
    });
    let mut mapped_pa = skey_opt.as_ref().and_then(|k| shared_ro_vmos.retain(k));
    if let Some(spa) = mapped_pa {
        if pt
            .map(VirtAddr::new(page_va), spa, vma.to_page_flags(), PageSize::Base, alloc)
            .is_err()
        {
            if let Some(ref k) = skey_opt {
                let _ = shared_ro_vmos.release(k);
            }
            mapped_pa = None;
        }
    } else if let Ok(plan) = fs_extent_plan(fpath.as_str())
        && let Ok(Some((pa, page_crc))) = try_zc_read_page_from_plan::<A, _, _>(
            &plan,
            zc_off,
            VirtAddr::new(page_va),
            vma.to_page_flags(),
            pt,
            alloc,
            None,
        )
    {
        if plan.size_bytes as usize == kernel_dino_fs::BLOCK_SIZE && zc_off == 0 {
            let _ = with_fs_ref(|fs_opt| {
                fs_opt.map(|fs| fs.mark_verified_if_crc_matches(&plan, page_crc))
            });
        }
        record_zc_vmo_read_hit();
        if let Some(ref k) = skey_opt {
            let _ = shared_ro_vmos.insert_or_retain(k.clone(), pa);
        }
        mapped_pa = Some(pa);
    }
    mapped_pa?;

    if use_task_mm
        && let Some(m) = task_mm
    {
        let mut mg = m.lock();
        mg.demand_aspace.demand_pages_faulted =
            mg.demand_aspace.demand_pages_faulted.saturating_add(1);
        mg.demand_aspace.demand_bytes_faulted = mg
            .demand_aspace
            .demand_bytes_faulted
            .saturating_add(DEMAND_PAGE_SIZE);
        mg.demand_aspace.demand_bytes_saved = mg
            .demand_aspace
            .total_mapped_bytes
            .saturating_sub(mg.demand_aspace.demand_bytes_faulted);
        mg.demand_aspace.set_page_backing(page_va, PageBacking::Resident);
        if let Some(k) = skey_opt {
            mg.shared_ro_vas.insert(page_va, k);
        }
    } else {
        demand_aspace.demand_pages_faulted =
            demand_aspace.demand_pages_faulted.saturating_add(1);
        demand_aspace.demand_bytes_faulted = demand_aspace
            .demand_bytes_faulted
            .saturating_add(DEMAND_PAGE_SIZE);
        demand_aspace.demand_bytes_saved = demand_aspace
            .total_mapped_bytes
            .saturating_sub(demand_aspace.demand_bytes_faulted);
        demand_aspace.set_page_backing(page_va, PageBacking::Resident);
        if let Some(k) = skey_opt {
            shared_ro_va_map.insert(page_va, k);
        }
    }
    Some(UserFaultResolution::DemandMapped)
}
