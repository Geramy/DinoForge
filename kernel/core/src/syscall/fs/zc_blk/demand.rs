//! Zero-copy demand-paging helper for `state/faults.rs` (`VmoMapFile` & `PT_LOAD`).

use alloc::string::String;
use alloc::sync::Arc;
use kernel_hal::{Arch, FrameAllocator, PageSize, PageTable, VirtAddr};
use runtime_abi::syscall::PROT_W;

use crate::demand_elf::{DEMAND_PAGE_SIZE, DemandVma, PROT_X, PageBacking, ZHandle};
use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{ActiveSyscallState, ProcessMm, SYSCALL_STATE, SharedVmoKey, UserFaultResolution};
use crate::sync::{SpinLock, SpinLockGuard};

use super::super::fs_io::{fs_extent_plan, with_fs_ref};
use super::{record_zc_vmo_read_hit, try_zc_read_page_from_plan, zc_blk_io_active};

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_zc_demand_fault_map<'a, A: Arch>(
    mut st: SpinLockGuard<'a, ActiveSyscallState>,
    task_mm: Option<&Arc<SpinLock<ProcessMm>>>,
    use_task_mm: bool,
    vma: DemandVma,
    fault_va: u64,
    is_write: bool,
    is_exec: bool,
    file_path_opt: Option<&String>,
    pt: &mut A::PageTable,
) -> Result<UserFaultResolution, SpinLockGuard<'a, ActiveSyscallState>> {
    if !zc_blk_io_active() || st.alloc_ptr == 0 || vma.file_id == 0 {
        return Err(st);
    }
    if vma.flags == 0
        || vma.violates_wx()
        || (is_write && (vma.flags & PROT_W) == 0)
        || (is_exec && (vma.flags & PROT_X) == 0)
    {
        return Err(st);
    }
    let page_va = fault_va & !(DEMAND_PAGE_SIZE - 1);
    let page_end = page_va + DEMAND_PAGE_SIZE;
    let file_va_start = vma.seg_va_base;
    let file_va_end = vma.seg_va_base.saturating_add(vma.file_size);
    if page_va < file_va_start || page_end > file_va_end {
        return Err(st);
    }
    let zc_off = vma.file_offset.saturating_add(page_va - file_va_start);
    if (zc_off & (DEMAND_PAGE_SIZE - 1)) != 0 {
        return Err(st);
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
        return Err(st);
    }
    let Some(fpath) = file_path_opt else {
        return Err(st);
    };
    let alloc_ptr = st.alloc_ptr;
    let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
    let skey_opt = vma.is_shared_ro.then(|| SharedVmoKey {
        file_path: fpath.clone(),
        file_page_offset: zc_off,
    });
    let mut mapped_pa = skey_opt
        .as_ref()
        .and_then(|k| st.shared_ro_vmos.retain(k));
    if let Some(spa) = mapped_pa {
        if pt
            .map(VirtAddr::new(page_va), spa, vma.to_page_flags(), PageSize::Base, alloc)
            .is_err()
        {
            if let Some(ref k) = skey_opt {
                let _ = st.shared_ro_vmos.release(k);
            }
            mapped_pa = None;
        }
    } else if let Ok(plan) = fs_extent_plan(fpath.as_str()) {
        // Release SYSCALL_STATE BEFORE try_zc_read_page_from_plan so wait_for_zc_ipc never holds
        // SYSCALL_STATE / ProcessMm / FS_IO_STATE across SCHEDULER.lock() or execute_switch_plan.
        drop(st);
        let zc_read = try_zc_read_page_from_plan::<A, _, _>(
            &plan,
            zc_off,
            VirtAddr::new(page_va),
            vma.to_page_flags(),
            pt,
            alloc,
            None,
            task_mm.map(|m| &**m),
            false,
        );
        st = SYSCALL_STATE.lock();
        if let Ok(Some((pa, page_crc))) = zc_read {
            let vma_still_valid = if use_task_mm {
                task_mm.is_some_and(|m| m.lock().demand_aspace.find_vma(fault_va).copied() == Some(vma))
            } else {
                st.demand_aspace.find_vma(fault_va).copied() == Some(vma)
            };
            if !vma_still_valid {
                let _mm_g = task_mm.map(|m| m.lock());
                let _ = pt.unmap(VirtAddr::new(page_va));
                A::PageTable::flush_page_local(VirtAddr::new(page_va));
                A::flush_tlb_shootdown_ipi();
                alloc.dealloc_frame(pa);
                return Err(st);
            }
            if plan.size_bytes as usize == kernel_dino_fs::BLOCK_SIZE && zc_off == 0 {
                let _ = with_fs_ref(|fs_opt| {
                    fs_opt.map(|fs| fs.mark_verified_if_crc_matches(&plan, page_crc))
                });
            }
            record_zc_vmo_read_hit();
            if let Some(ref k) = skey_opt {
                let (actual_pa, inserted) = st.shared_ro_vmos.insert_or_retain(k.clone(), pa);
                if !inserted && actual_pa != pa {
                    let map_res = {
                        let _mm_g = task_mm.map(|m| m.lock());
                        if pt.unmap(VirtAddr::new(page_va)).is_ok() {
                            A::PageTable::flush_page_local(VirtAddr::new(page_va));
                            A::flush_tlb_shootdown_ipi();
                            pt.map(
                                VirtAddr::new(page_va),
                                actual_pa,
                                vma.to_page_flags(),
                                PageSize::Base,
                                alloc,
                            )
                        } else {
                            Err(kernel_hal::HalError::NotMapped)
                        }
                    };
                    alloc.dealloc_frame(pa);
                    if map_res.is_err() {
                        let _ = st.shared_ro_vmos.release(k);
                        return Err(st);
                    }
                    if vma.to_page_flags().executable {
                        A::flush_icache_range(page_va, A::PAGE_SIZE);
                    }
                    mapped_pa = Some(actual_pa);
                } else {
                    mapped_pa = Some(pa);
                }
            } else {
                mapped_pa = Some(pa);
            }
        }
    }
    if mapped_pa.is_none() {
        return Err(st);
    }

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
            if mg.shared_ro_vas.contains_key(&page_va) {
                let _ = st.shared_ro_vmos.release(&k);
            } else {
                mg.shared_ro_vas.insert(page_va, k);
            }
        }
    } else {
        st.demand_aspace.demand_pages_faulted =
            st.demand_aspace.demand_pages_faulted.saturating_add(1);
        st.demand_aspace.demand_bytes_faulted = st
            .demand_aspace
            .demand_bytes_faulted
            .saturating_add(DEMAND_PAGE_SIZE);
        st.demand_aspace.demand_bytes_saved = st
            .demand_aspace
            .total_mapped_bytes
            .saturating_sub(st.demand_aspace.demand_bytes_faulted);
        st.demand_aspace.set_page_backing(page_va, PageBacking::Resident);
        if let Some(k) = skey_opt {
            if st.shared_ro_va_map.contains_key(&page_va) {
                let _ = st.shared_ro_vmos.release(&k);
            } else {
                st.shared_ro_va_map.insert(page_va, k);
            }
        }
    }
    Ok(UserFaultResolution::DemandMapped)
}
