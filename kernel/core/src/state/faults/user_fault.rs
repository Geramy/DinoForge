use alloc::sync::Arc;
use kernel_hal::{Arch, PageTable, PlatformDevices, VirtAddr};
use runtime_abi::syscall::Errno;

use super::super::{
    ActiveSyscallState, FaultHandlerConfig, ProcessMm, SCHEDULER, SYSCALL_STATE, SharedVmoKey,
    UserFaultResolution,
};
use super::diag::{FaultDiagInfo, log_fatal_user_fault, log_heap_anomaly_if_any};
use super::install::{
    build_fault_page, handle_already_mapped, install_fault_page, resolve_file_path,
    trampoline_or_err, try_retain_shared_ro, vma_permits,
};
use super::proc_ops::read_demand_file_page;
use crate::demand_elf::{DEMAND_PAGE_SIZE, PageBacking, ZHandle};
use crate::sched::MAX_CORES;
use crate::sync::{SpinLock, SpinLockGuard};
use crate::syscall::fs::try_zc_demand_fault_map;

#[allow(clippy::too_many_arguments)]
fn map_with_task_mm<A: Arch, P: PlatformDevices>(
    mut st: SpinLockGuard<'_, ActiveSyscallState>,
    mm_ref: &Arc<SpinLock<ProcessMm>>,
    mut pt: A::PageTable,
    fault_va: u64,
    is_write: bool,
    is_exec: bool,
    is_present: bool,
    eff_pid: u32,
    dev_ptr: usize,
    fh: Option<FaultHandlerConfig>,
    diag: &mut FaultDiagInfo,
) -> UserFaultResolution {
    let page_va = fault_va & !(DEMAND_PAGE_SIZE - 1);
    let page_end = page_va + DEMAND_PAGE_SIZE;

    for _attempt in 0..2 {
        let mut mm_g = mm_ref.lock();
        let Some(vma) = mm_g.demand_aspace.find_vma(fault_va).copied() else {
            diag.vma = None;
            return trampoline_or_err(fh, is_exec, false, Errno::Fault);
        };
        diag.vma = Some(vma);
        if !vma_permits(vma, is_write, is_exec) {
            return trampoline_or_err(
                fh, is_exec, false, if is_present { Errno::Perm } else { Errno::Fault },
            );
        }
        if pt.translate(VirtAddr::new(page_va)).is_some() {
            return handle_already_mapped::<A>(&st, &mut pt, vma, page_va, is_write, is_exec, is_present, eff_pid, fh);
        }
        if matches!(
            mm_g.demand_aspace.page_backing(page_va),
            Some(PageBacking::Compressed(ZHandle::Pool(_))) | Some(PageBacking::EncryptedSwap(_))
        ) {
            return trampoline_or_err(fh, is_exec, false, Errno::Fault);
        }
        let cur_fpath = resolve_file_path(&st, &mm_g.demand_aspace, vma.file_id, true);
        if vma.is_shared_ro
            && vma.file_id != 0
            && page_va >= vma.seg_va_base
            && page_va < vma.seg_va_base.saturating_add(vma.file_size)
            && st.alloc_ptr != 0
            && let Some(ref fpath) = cur_fpath
        {
            let key = SharedVmoKey {
                file_path: fpath.clone(),
                file_page_offset: vma.file_offset.saturating_add(page_va - vma.seg_va_base),
            };
            let alloc_ptr = st.alloc_ptr;
            let ProcessMm { ref mut demand_aspace, ref mut shared_ro_vas, .. } = *mm_g;
            if let Some(Ok(res)) = try_retain_shared_ro::<A>(
                &mut st.shared_ro_vmos, alloc_ptr, demand_aspace, shared_ro_vas,
                &mut pt, page_va, vma.to_page_flags(), key,
            ) {
                return res;
            }
        }

        let copy_start = page_va.max(vma.seg_va_base);
        let copy_end = page_end.min(vma.seg_va_base.saturating_add(vma.file_size));
        let mut frame_data = [0u8; DEMAND_PAGE_SIZE as usize];
        let mut bytes_read = 0usize;
        let mut file_page_offset = 0u64;
        let mut now_vma = vma;

        if vma.file_id != 0 && copy_end > copy_start {
            let dst_off = (copy_start - page_va) as usize;
            let want = (copy_end - copy_start) as usize;
            let file_off = vma.file_offset.saturating_add(copy_start - vma.seg_va_base);
            file_page_offset = file_off;
            drop(mm_g);
            drop(st);
            let read_res = read_demand_file_page::<P>(
                cur_fpath.as_ref(), dev_ptr, vma.file_id, file_off, &mut frame_data[dst_off..dst_off + want],
            );
            st = SYSCALL_STATE.lock();
            mm_g = mm_ref.lock();
            let Ok(got) = read_res else {
                return trampoline_or_err(fh, is_exec, false, Errno::Fault);
            };
            if got < want {
                return trampoline_or_err(fh, is_exec, false, Errno::Fault);
            }
            bytes_read = want;
            let Some(fresh) = mm_g.demand_aspace.find_vma(fault_va).copied() else {
                diag.vma = None;
                return trampoline_or_err(fh, is_exec, false, Errno::Fault);
            };
            diag.vma = Some(fresh);
            if !vma_permits(fresh, is_write, is_exec) {
                return trampoline_or_err(
                    fh, is_exec, false, if is_present { Errno::Perm } else { Errno::Fault },
                );
            }
            if (fresh.file_id, fresh.file_offset, fresh.seg_va_base, fresh.file_size, fresh.is_shared_ro)
                != (vma.file_id, vma.file_offset, vma.seg_va_base, vma.file_size, vma.is_shared_ro)
            {
                continue;
            }
            now_vma = fresh;
        }

        if pt.translate(VirtAddr::new(page_va)).is_some() {
            return handle_already_mapped::<A>(&st, &mut pt, now_vma, page_va, is_write, is_exec, is_present, eff_pid, fh);
        }
        let page = build_fault_page(now_vma, page_va, bytes_read, file_page_offset, frame_data);
        let mapped = {
            let alloc_ptr = st.alloc_ptr;
            let hhdm = st.hhdm_offset;
            let ProcessMm { ref mut demand_aspace, ref mut shared_ro_vas, .. } = *mm_g;
            install_fault_page::<A>(
                &mut st.shared_ro_vmos, alloc_ptr, hhdm, demand_aspace, shared_ro_vas,
                &mut pt, &page, cur_fpath.as_ref(),
            )
        };
        if let Ok(res) = mapped {
            return res;
        }
        drop(mm_g);
        if crate::mm::reclaim::live_emergency_reclaim_state::<A>(
            &mut st, Some(mm_ref), true, eff_pid, fault_va, &mut pt,
        ) {
            let mut mm_g2 = mm_ref.lock();
            if let Some(fresh2) = mm_g2.demand_aspace.find_vma(fault_va).copied()
                && vma_permits(fresh2, is_write, is_exec)
            {
                let page2 = build_fault_page(fresh2, page_va, bytes_read, file_page_offset, page.frame_data);
                let alloc_ptr = st.alloc_ptr;
                let hhdm = st.hhdm_offset;
                let ProcessMm { ref mut demand_aspace, ref mut shared_ro_vas, .. } = *mm_g2;
                if let Ok(res) = install_fault_page::<A>(
                    &mut st.shared_ro_vmos, alloc_ptr, hhdm, demand_aspace, shared_ro_vas,
                    &mut pt, &page2, cur_fpath.as_ref(),
                ) {
                    return res;
                }
            }
        }
        return UserFaultResolution::Terminate { errno: Errno::NoMem as isize };
    }
    UserFaultResolution::DemandMapped
}

/// Resolves a Ring-3 / EL0 page fault (`#PF` on x86_64 or Data/Instruction Abort on AArch64).
pub fn handle_user_page_fault<A: Arch, P: PlatformDevices>(
    fault_va: u64,
    fault_rip: u64,
    is_write: bool,
    is_exec: bool,
    is_present: bool,
) -> UserFaultResolution {
    handle_user_fault_ex::<A, P>(fault_va, fault_rip, is_write, is_exec, is_present, false)
}

/// Extended Ring-3 / EL0 fault resolver supporting demand-paged memory and `FaultHandlerRegister` (`28`).
pub fn handle_user_fault_ex<A: Arch, P: PlatformDevices>(
    fault_va: u64,
    fault_rip: u64,
    is_write: bool,
    is_exec: bool,
    is_present: bool,
    is_illegal: bool,
) -> UserFaultResolution {
    let mut diag = FaultDiagInfo::default();
    let (res, mm_opt) = resolve_user_fault_inner::<A, P>(
        fault_va, fault_rip, is_write, is_exec, is_present, is_illegal, &mut diag,
    );
    log_heap_anomaly_if_any::<P>(diag.dev_ptr);
    if !matches!(res, UserFaultResolution::DemandMapped) {
        if let Some(ref mm) = mm_opt {
            let mm_g = mm.lock();
            let (ops, len) = mm_g.snapshot_vma_ops();
            diag.vma_ops = ops;
            diag.vma_ops_len = len;
        }
        log_fatal_user_fault::<A, P>(
            &diag, fault_va, fault_rip, is_write, is_exec, is_present, is_illegal,
        );
    }
    res
}

fn resolve_user_fault_inner<A: Arch, P: PlatformDevices>(
    fault_va: u64,
    _fault_rip: u64,
    is_write: bool,
    is_exec: bool,
    is_present: bool,
    is_illegal: bool,
    diag: &mut FaultDiagInfo,
) -> (UserFaultResolution, Option<Arc<SpinLock<ProcessMm>>>) {
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let (caller_pid, caller_tid, task_fh, task_mm) = {
        let sched = SCHEDULER.lock();
        sched
            .current_task(cpu_id)
            .and_then(|idx| sched.task(idx))
            .map_or((0, 0, None, None), |t| {
                (t.pid.0, t.tid.0, t.fault_handler, t.mm.as_ref().map(Arc::clone))
            })
    };

    let mut st = SYSCALL_STATE.lock();
    let eff_pid = if caller_pid != 0 { caller_pid } else { st.active_pid };
    let eff_mm = task_mm.clone().or_else(|| st.active_mm.as_ref().map(Arc::clone));
    diag.dev_ptr = st.devices_ptr;
    diag.alloc_ptr = st.alloc_ptr;
    diag.pid = eff_pid;
    diag.tid = caller_tid;
    diag.cpu = cpu_id;
    let mm_root = eff_mm.as_ref().map_or(0, |m| m.lock().pt_root_phys);
    diag.ttbr0 = if mm_root != 0 {
        mm_root
    } else {
        A::active_page_table().root_phys().as_u64()
    };
    diag.pc_vma = task_mm
        .as_ref()
        .and_then(|m| m.lock().demand_aspace.find_vma(_fault_rip).copied())
        .or_else(|| st.demand_aspace.find_vma(_fault_rip).copied());

    let effective_fh = if task_mm.is_some() {
        task_fh.or_else(|| task_mm.as_ref().and_then(|m| m.lock().fault_handler))
    } else {
        task_fh.or(st.fault_handler)
    };
    if is_illegal {
        diag.vma = task_mm
            .as_ref()
            .and_then(|m| m.lock().demand_aspace.find_vma(fault_va).copied())
            .or_else(|| st.demand_aspace.find_vma(fault_va).copied());
        return (trampoline_or_err(effective_fh, false, true, Errno::Fault), eff_mm);
    }

    let use_task_mm = task_mm.is_some();
    let vma_opt = if let Some(ref mm) = task_mm {
        mm.lock().demand_aspace.find_vma(fault_va).copied()
    } else {
        st.demand_aspace.find_vma(fault_va).copied()
    };
    diag.vma = vma_opt;

    if let Some(vma) = vma_opt {
        let page_va = fault_va & !(DEMAND_PAGE_SIZE - 1);
        let mut pt = A::active_page_table();
        if pt.translate(VirtAddr::new(page_va)).is_some() {
            let r = handle_already_mapped::<A>(
                &st, &mut pt, vma, page_va, is_write, is_exec, is_present, eff_pid, effective_fh,
            );
            return (r, eff_mm);
        }
        if !vma_permits(vma, is_write, is_exec) {
            let r = trampoline_or_err(
                effective_fh, is_exec, false, if is_present { Errno::Perm } else { Errno::Fault },
            );
            return (r, eff_mm);
        }

        let file_path_opt = if use_task_mm {
            task_mm.as_ref().and_then(|m| resolve_file_path(&st, &m.lock().demand_aspace, vma.file_id, true))
        } else {
            resolve_file_path(&st, &st.demand_aspace, vma.file_id, false)
        };
        let dev_ptr = st.devices_ptr;

        let mut log_fn = |msg: &str| {
            if dev_ptr != 0 {
                use core::fmt::Write;
                let devs = unsafe { &mut *(dev_ptr as *mut P) };
                let _ = writeln!(kernel_hal::PlatformConsole(devs), "{}", msg);
            }
        };
        if let Some(res) = crate::mm::reclaim::live_handle_fault_and_reclaim_state::<A, _>(
            &mut st, task_mm.as_ref(), use_task_mm, eff_pid, fault_va, is_write, is_exec, &mut pt, &mut log_fn,
        ) {
            return (res, eff_mm);
        }
        if crate::syscall::fs::zc_blk_io_active() {
            match try_zc_demand_fault_map::<A>(
                st,
                task_mm.as_ref(),
                use_task_mm,
                vma,
                fault_va,
                is_write,
                is_exec,
                file_path_opt.as_ref(),
                &mut pt,
            ) {
                Ok(res) => return (res, eff_mm),
                Err(returned_st) => {
                    st = returned_st;
                }
            }
        }
        if use_task_mm && let Some(ref mm_ref) = task_mm {
            let r = map_with_task_mm::<A, P>(
                st, mm_ref, pt, fault_va, is_write, is_exec, is_present, eff_pid, dev_ptr, effective_fh, diag,
            );
            return (r, eff_mm);
        }
        if pt.translate(VirtAddr::new(page_va)).is_some() {
            let r = handle_already_mapped::<A>(
                &st, &mut pt, vma, page_va, is_write, is_exec, is_present, eff_pid, effective_fh,
            );
            return (r, eff_mm);
        }

        let mut frame_data = [0u8; DEMAND_PAGE_SIZE as usize];
        let mut bytes_read = 0usize;
        let mut file_page_offset = 0u64;
        let copy_start = page_va.max(vma.seg_va_base);
        let copy_end = (page_va + DEMAND_PAGE_SIZE).min(vma.seg_va_base.saturating_add(vma.file_size));
        if vma.file_id != 0 && copy_end > copy_start {
            let dst_off = (copy_start - page_va) as usize;
            let want = (copy_end - copy_start) as usize;
            let file_off = vma.file_offset.saturating_add(copy_start - vma.seg_va_base);
            file_page_offset = file_off;
            match read_demand_file_page::<P>(
                file_path_opt.as_ref(), dev_ptr, vma.file_id, file_off, &mut frame_data[dst_off..dst_off + want],
            ) {
                Ok(got) if got >= want => {
                    bytes_read = want;
                }
                Ok(_) | Err(_) => {
                    return (trampoline_or_err(effective_fh, is_exec, false, Errno::Fault), eff_mm);
                }
            }
        }
        let page = build_fault_page(vma, page_va, bytes_read, file_page_offset, frame_data);
        for attempt in 0..2 {
            let ActiveSyscallState {
                ref mut shared_ro_vmos,
                ref mut demand_aspace,
                ref mut shared_ro_va_map,
                alloc_ptr,
                hhdm_offset,
                ..
            } = *st;
            if let Ok(res) = install_fault_page::<A>(
                shared_ro_vmos, alloc_ptr, hhdm_offset, demand_aspace, shared_ro_va_map,
                &mut pt, &page, file_path_opt.as_ref(),
            ) {
                return (res, eff_mm);
            }
            if attempt == 0
                && crate::mm::reclaim::live_emergency_reclaim_state::<A>(&mut st, None, false, eff_pid, fault_va, &mut pt)
            {
                continue;
            }
            break;
        }
        return (UserFaultResolution::Terminate { errno: Errno::NoMem as isize }, eff_mm);
    }

    (trampoline_or_err(effective_fh, is_exec, false, Errno::Fault), eff_mm)
}
