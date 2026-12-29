use alloc::collections::BTreeMap;
use alloc::string::String;
use kernel_hal::{Arch, FrameAllocator, HalError, PageFlags, PageSize, PageTable, VirtAddr};
use runtime_abi::syscall::{CapId, CapRights, Errno, PROT_W};

use super::super::{
    ActiveSyscallState, FaultHandlerConfig, SharedVmoKey, SharedVmoRegistry, UserFaultResolution,
};
use crate::demand_elf::{
    DEMAND_PAGE_SIZE, DemandAddressSpace, DemandFaultPage, DemandVma, PROT_X, PageBacking,
    map_demand_fault_page,
};
use crate::mm::frame::{BitmapFrameAllocator, LockedFrameAllocator};
use crate::syscall::fs::try_handle_blk_tx_cow_fault;

#[inline]
pub(super) fn fault_handler_matches(cfg: FaultHandlerConfig, is_exec: bool, is_illegal: bool) -> bool {
    if is_illegal {
        (cfg.fault_mask & (1 << 2)) != 0
    } else if is_exec {
        (cfg.fault_mask & ((1 << 1) | (1 << 0))) != 0
    } else {
        (cfg.fault_mask & (1 << 0)) != 0
    }
}

#[inline]
pub(super) fn trampoline_or_err(
    fh: Option<FaultHandlerConfig>,
    is_exec: bool,
    is_illegal: bool,
    errno: Errno,
) -> UserFaultResolution {
    if let Some(cfg) = fh
        && fault_handler_matches(cfg, is_exec, is_illegal)
    {
        return UserFaultResolution::Trampoline {
            handler_va: cfg.handler_va,
            alt_stack_top: cfg.alt_stack_top,
        };
    }
    UserFaultResolution::Terminate { errno: errno as isize }
}

#[inline]
pub(super) fn vma_permits(vma: DemandVma, is_write: bool, is_exec: bool) -> bool {
    vma.flags != 0
        && !vma.violates_wx()
        && (!is_write || (vma.flags & PROT_W) != 0)
        && (!is_exec || (vma.flags & PROT_X) != 0)
}

#[inline]
pub(super) fn record_resident_mapped(aspace: &mut DemandAddressSpace, page_va: u64) {
    aspace.demand_pages_faulted = aspace.demand_pages_faulted.saturating_add(1);
    aspace.demand_bytes_faulted = aspace.demand_bytes_faulted.saturating_add(DEMAND_PAGE_SIZE);
    aspace.demand_bytes_saved = aspace.total_mapped_bytes.saturating_sub(aspace.demand_bytes_faulted);
    aspace.set_page_backing(page_va, PageBacking::Resident);
}

#[inline]
pub(super) fn resolve_file_path(
    st: &ActiveSyscallState,
    aspace: &DemandAddressSpace,
    file_id: u32,
    use_task_mm: bool,
) -> Option<String> {
    if file_id == 0 {
        return None;
    }
    if let Some(p) = aspace.file_path(file_id) {
        return Some(String::from(p));
    }
    if !use_task_mm
        && let Some(entry) = st.caps.get(CapId(file_id), CapRights::READ)
        && let crate::cap::CapObject::File { name, name_len, .. } = entry.object
    {
        return core::str::from_utf8(&name[..(name_len as usize).min(name.len())])
            .ok()
            .map(String::from);
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_already_mapped<A: Arch>(
    st: &ActiveSyscallState,
    pt: &mut A::PageTable,
    vma: DemandVma,
    page_va: u64,
    is_write: bool,
    is_exec: bool,
    is_present: bool,
    eff_pid: u32,
    fh: Option<FaultHandlerConfig>,
) -> UserFaultResolution {
    if !vma_permits(vma, is_write, is_exec) {
        return trampoline_or_err(fh, is_exec, false, Errno::Perm);
    }
    if st.alloc_ptr != 0 {
        let mut alloc = LockedFrameAllocator(unsafe { &*(st.alloc_ptr as *const BitmapFrameAllocator) });
        if is_write && (vma.flags & PROT_W) != 0 {
            let rw = vma.to_page_flags();
            if try_handle_blk_tx_cow_fault(eff_pid, VirtAddr::new(page_va), rw, st.hhdm_offset, pt, &mut alloc)
                || crate::net_runtime::try_handle_tx_cow_fault_locked::<A>(
                    eff_pid, page_va, rw, st.hhdm_offset, pt, &mut alloc,
                )
                .is_some()
            {
                return UserFaultResolution::DemandMapped;
            }
        }
        if is_present
            && ((is_write && (vma.flags & PROT_W) != 0) || (is_exec && (vma.flags & PROT_X) != 0))
            && let Ok(pa) = pt.unmap(VirtAddr::new(page_va))
        {
            let _ = pt.map(VirtAddr::new(page_va), pa, vma.to_page_flags(), PageSize::Base, &mut alloc);
            A::PageTable::flush_page_local(VirtAddr::new(page_va));
            A::flush_tlb_shootdown_ipi();
            if (vma.flags & PROT_X) != 0 {
                A::flush_icache_range(page_va, DEMAND_PAGE_SIZE as usize);
            }
            return UserFaultResolution::DemandMapped;
        }
    }
    A::PageTable::flush_page_local(VirtAddr::new(page_va));
    UserFaultResolution::DemandMapped
}

#[allow(clippy::too_many_arguments)]
#[inline]
pub(super) fn try_retain_shared_ro<A: Arch>(
    shared_ro_vmos: &mut SharedVmoRegistry,
    alloc_ptr: usize,
    aspace: &mut DemandAddressSpace,
    shared_vas: &mut BTreeMap<u64, SharedVmoKey>,
    pt: &mut A::PageTable,
    page_va: u64,
    page_flags: PageFlags,
    key: SharedVmoKey,
) -> Option<Result<UserFaultResolution, HalError>> {
    let spa = shared_ro_vmos.retain(&key)?;
    let mut alloc = LockedFrameAllocator(unsafe { &*(alloc_ptr as *const BitmapFrameAllocator) });
    Some(match pt.map(VirtAddr::new(page_va), spa, page_flags, PageSize::Base, &mut alloc) {
        Ok(()) => {
            if page_flags.executable {
                A::flush_icache_range(page_va, DEMAND_PAGE_SIZE as usize);
            }
            record_resident_mapped(aspace, page_va);
            shared_vas.insert(page_va, key);
            Ok(UserFaultResolution::DemandMapped)
        }
        Err(HalError::AlreadyMapped) => {
            let _ = shared_ro_vmos.release(&key);
            A::PageTable::flush_page_local(VirtAddr::new(page_va));
            Ok(UserFaultResolution::DemandMapped)
        }
        Err(e) => {
            let _ = shared_ro_vmos.release(&key);
            Err(e)
        }
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn install_fault_page<A: Arch>(
    shared_ro_vmos: &mut SharedVmoRegistry,
    alloc_ptr: usize,
    hhdm_offset: u64,
    aspace: &mut DemandAddressSpace,
    shared_vas: &mut BTreeMap<u64, SharedVmoKey>,
    pt: &mut A::PageTable,
    page: &DemandFaultPage,
    file_path_opt: Option<&String>,
) -> Result<UserFaultResolution, HalError> {
    if pt.translate(VirtAddr::new(page.page_va)).is_some() {
        A::PageTable::flush_page_local(VirtAddr::new(page.page_va));
        return Ok(UserFaultResolution::DemandMapped);
    }
    if alloc_ptr == 0 {
        return Err(HalError::OutOfMemory);
    }
    if page.is_shared_ro && let Some(fpath) = file_path_opt {
        let key = SharedVmoKey { file_path: fpath.clone(), file_page_offset: page.file_page_offset };
        if let Some(res) = try_retain_shared_ro::<A>(
            shared_ro_vmos, alloc_ptr, aspace, shared_vas, pt, page.page_va, page.page_flags, key.clone(),
        ) {
            return res;
        }
        let mut alloc = LockedFrameAllocator(unsafe { &*(alloc_ptr as *const BitmapFrameAllocator) });
        return match map_demand_fault_page::<A, _>(pt, &mut alloc, hhdm_offset, page) {
            Ok(pa) => {
                let (actual_pa, _) = shared_ro_vmos.insert_or_retain(key.clone(), pa);
                if actual_pa != pa {
                    if pt.unmap(VirtAddr::new(page.page_va)).is_ok() {
                        A::PageTable::flush_page_local(VirtAddr::new(page.page_va));
                        let _ = pt.map(
                            VirtAddr::new(page.page_va),
                            actual_pa,
                            page.page_flags,
                            PageSize::Base,
                            &mut alloc,
                        );
                        if page.page_flags.executable {
                            A::flush_icache_range(page.page_va, DEMAND_PAGE_SIZE as usize);
                        }
                    }
                    alloc.dealloc_frame(pa);
                }
                record_resident_mapped(aspace, page.page_va);
                shared_vas.insert(page.page_va, key);
                Ok(UserFaultResolution::DemandMapped)
            }
            Err(HalError::AlreadyMapped) => {
                A::PageTable::flush_page_local(VirtAddr::new(page.page_va));
                Ok(UserFaultResolution::DemandMapped)
            }
            Err(e) => Err(e),
        };
    }

    let mut alloc = LockedFrameAllocator(unsafe { &*(alloc_ptr as *const BitmapFrameAllocator) });
    match map_demand_fault_page::<A, _>(pt, &mut alloc, hhdm_offset, page) {
        Ok(_) => {
            record_resident_mapped(aspace, page.page_va);
            Ok(UserFaultResolution::DemandMapped)
        }
        Err(HalError::AlreadyMapped) => {
            A::PageTable::flush_page_local(VirtAddr::new(page.page_va));
            Ok(UserFaultResolution::DemandMapped)
        }
        Err(e) => Err(e),
    }
}

pub(super) fn build_fault_page(
    vma: DemandVma,
    page_va: u64,
    bytes_read_from_file: usize,
    file_page_offset: u64,
    frame_data: [u8; DEMAND_PAGE_SIZE as usize],
) -> DemandFaultPage {
    DemandFaultPage {
        page_va,
        flags: vma.flags,
        page_flags: vma.to_page_flags(),
        file_id: vma.file_id,
        file_page_offset,
        is_shared_ro: vma.is_shared_ro
            && bytes_read_from_file == DEMAND_PAGE_SIZE as usize
            && page_va >= vma.seg_va_base,
        bytes_read_from_file,
        bytes_zero_filled: (DEMAND_PAGE_SIZE as usize).saturating_sub(bytes_read_from_file),
        frame_data,
    }
}
