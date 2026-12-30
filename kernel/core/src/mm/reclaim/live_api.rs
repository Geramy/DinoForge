use alloc::sync::Arc;
use drv_nvme::NvmeDevice;
use kernel_hal::{Arch, FrameAllocator, PageSize, PageTable, VirtAddr};
use runtime_abi::syscall::{Errno, PROT_W, PROT_X};

use super::live::{LIVE_RECLAIM, LiveReclaimStats};
use super::types::{PowerClass, ReclaimPolicyConfig};
use crate::demand_elf::{
    DEMAND_PAGE_SIZE, DemandAddressSpace, PageBacking, resolve_user_fault,
};
use crate::mm::frame::BitmapFrameAllocator;
use crate::mm::swap_dma::SwapDmaError;
use crate::mm::zram::ZRAM_PAGE_SIZE;
use crate::state::{ActiveSyscallState, KernelCoherentDma, ProcessMm, UserFaultResolution};
use crate::sync::SpinLock;

#[allow(clippy::too_many_arguments)]
pub(crate) fn live_try_fault_in_and_reclaim<A: Arch, Log: FnMut(&str)>(
    nvme_hw: &mut Option<NvmeDevice<KernelCoherentDma>>,
    aspace: &mut DemandAddressSpace,
    pid: u32,
    power_class: PowerClass,
    stack_keep_lo: u64,
    fault_va: u64,
    is_write: bool,
    is_exec: bool,
    pt: &mut A::PageTable,
    alloc: &mut BitmapFrameAllocator,
    hhdm: u64,
    log: &mut Log,
) -> Option<UserFaultResolution> {
    let vma = aspace.find_vma(fault_va).copied()?;
    if vma.flags == 0
        || vma.violates_wx()
        || (is_write && (vma.flags & PROT_W) == 0)
        || (is_exec && (vma.flags & PROT_X) == 0)
    {
        return None;
    }
    let page_va = fault_va & !(DEMAND_PAGE_SIZE - 1);

    let mut lr = LIVE_RECLAIM.lock();
    lr.ensure_initialized::<A>();
    lr.reclaim_step::<A, _>(
        nvme_hw,
        aspace,
        pid,
        power_class,
        page_va,
        stack_keep_lo,
        pt,
        alloc,
        hhdm,
        false,
        log,
    );

    if lr
        .swap_engine
        .as_ref()
        .is_some_and(|eng| eng.lookup_page(pid, page_va).is_some())
    {
        if alloc.free_frames() <= 2 {
            lr.reclaim_step::<A, _>(
                nvme_hw,
                aspace,
                pid,
                power_class,
                page_va,
                stack_keep_lo,
                pt,
                alloc,
                hhdm,
                true,
                log,
            );
        }
        let Some(pa) = alloc.alloc_frame() else {
            return Some(UserFaultResolution::Terminate {
                errno: Errno::NoMem as isize,
            });
        };
        let dst = unsafe { &mut *((hhdm + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
        if let Err(err) = lr.swap_in_page_with_active_transport::<A>(
            nvme_hw, pid, page_va, dst, pt, alloc, hhdm,
        ) {
            alloc.dealloc_frame(pa);
            if matches!(
                err,
                SwapDmaError::AuthTagMismatch
                    | SwapDmaError::CorruptSlabHeader
                    | SwapDmaError::PermissionDenied
            ) {
                lr.stats.aead_tamper_kills += 1;
            }
            return Some(UserFaultResolution::Terminate {
                errno: if matches!(err, SwapDmaError::OutOfMemory) {
                    Errno::NoMem as isize
                } else {
                    Errno::Fault as isize
                },
            });
        }
        let page_flags = vma.to_page_flags();
        if pt
            .map(
                VirtAddr::new(page_va),
                pa,
                page_flags,
                PageSize::Base,
                alloc,
            )
            .is_err()
        {
            alloc.dealloc_frame(pa);
            return Some(UserFaultResolution::Terminate {
                errno: Errno::NoMem as isize,
            });
        }
        if page_flags.executable {
            A::flush_icache_range(page_va, DEMAND_PAGE_SIZE as usize);
        }
        aspace.set_page_backing(page_va, PageBacking::Resident);
        lr.stats.swap_dma_fault_ins += 1;
        return Some(UserFaultResolution::DemandMapped);
    }

    if matches!(
        aspace.page_backing(page_va),
        Some(PageBacking::Compressed(_)) | Some(PageBacking::EncryptedSwap(_))
    ) {
        if alloc.free_frames() <= 2 {
            lr.reclaim_step::<A, _>(
                nvme_hw,
                aspace,
                pid,
                power_class,
                page_va,
                stack_keep_lo,
                pt,
                alloc,
                hhdm,
                true,
                log,
            );
        }
        let pager = lr.pager.as_mut()?;
        let res = resolve_user_fault::<A, _, _, _, _>(
            aspace,
            pt,
            alloc,
            hhdm,
            pager,
            fault_va,
            is_write,
            is_exec,
            |_, _, _| Err(Errno::NoEnt as i64),
        );
        return match res {
            Ok(_) => {
                lr.stats.zram_fault_ins += 1;
                Some(UserFaultResolution::DemandMapped)
            }
            Err(e) if e == Errno::NoMem as i64 => None,
            Err(_) => Some(UserFaultResolution::Terminate {
                errno: Errno::Fault as isize,
            }),
        };
    }

    None
}

fn effective_power_class(st: &ActiveSyscallState, eff_pid: u32) -> PowerClass {
    st.processes
        .get(&eff_pid)
        .map_or(PowerClass::Interactive, |p| {
            if p.pid <= 1
                || matches!(
                    p.app_id.as_str(),
                    "sessiond" | "userd" | "serviced" | "audio-universal"
                )
            {
                PowerClass::Critical
            } else {
                p.power_class
            }
        })
}

/// Fault-in + watermark reclaim helper over `ActiveSyscallState` + optional `ProcessMm`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn live_handle_fault_and_reclaim_state<A: Arch, Log: FnMut(&str)>(
    st: &mut ActiveSyscallState,
    task_mm: Option<&Arc<SpinLock<ProcessMm>>>,
    use_task_mm: bool,
    eff_pid: u32,
    fault_va: u64,
    is_write: bool,
    is_exec: bool,
    pt: &mut A::PageTable,
    log: &mut Log,
) -> Option<UserFaultResolution> {
    if st.alloc_ptr == 0 {
        return None;
    }
    let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
    let hhdm = st.hhdm_offset;
    let power_class = effective_power_class(st, eff_pid);

    if use_task_mm {
        let mm_ref = task_mm?;
        let mut mm_g = mm_ref.lock();
        let keep_lo = mm_g.user_stack_guard_va;
        live_try_fault_in_and_reclaim::<A, _>(
            &mut st.nvme_hw,
            &mut mm_g.demand_aspace,
            eff_pid,
            power_class,
            keep_lo,
            fault_va,
            is_write,
            is_exec,
            pt,
            alloc,
            hhdm,
            log,
        )
    } else {
        let ActiveSyscallState {
            ref mut nvme_hw,
            ref mut demand_aspace,
            ..
        } = *st;
        live_try_fault_in_and_reclaim::<A, _>(
            nvme_hw,
            demand_aspace,
            eff_pid,
            power_class,
            0,
            fault_va,
            is_write,
            is_exec,
            pt,
            alloc,
            hhdm,
            log,
        )
    }
}

/// Emergency reclaim over `ActiveSyscallState` + optional `ProcessMm` on `NoMem`.
pub(crate) fn live_emergency_reclaim_state<A: Arch>(
    st: &mut ActiveSyscallState,
    task_mm: Option<&Arc<SpinLock<ProcessMm>>>,
    use_task_mm: bool,
    eff_pid: u32,
    fault_va: u64,
    pt: &mut A::PageTable,
) -> bool {
    if st.alloc_ptr == 0 {
        return false;
    }
    let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
    let hhdm = st.hhdm_offset;
    let power_class = effective_power_class(st, eff_pid);
    let before = alloc.free_frames();
    let mut lr = LIVE_RECLAIM.lock();
    lr.ensure_initialized::<A>();
    if use_task_mm {
        let Some(mm_ref) = task_mm else {
            return false;
        };
        let mut mm_g = mm_ref.lock();
        let keep_lo = mm_g.user_stack_guard_va;
        lr.reclaim_step::<A, _>(
            &mut st.nvme_hw,
            &mut mm_g.demand_aspace,
            eff_pid,
            power_class,
            fault_va,
            keep_lo,
            pt,
            alloc,
            hhdm,
            true,
            &mut |_| {},
        );
    } else {
        let ActiveSyscallState {
            ref mut nvme_hw,
            ref mut demand_aspace,
            ..
        } = *st;
        lr.reclaim_step::<A, _>(
            nvme_hw,
            demand_aspace,
            eff_pid,
            power_class,
            fault_va,
            0,
            pt,
            alloc,
            hhdm,
            true,
            &mut |_| {},
        );
    }
    alloc.free_frames() > before
}

pub(crate) fn live_on_unmap_range(
    pid: u32,
    aspace: &DemandAddressSpace,
    start_va: u64,
    end_va: u64,
) {
    let mut lr = LIVE_RECLAIM.lock();
    if let Some(ref mut eng) = lr.swap_engine {
        eng.retire_pid_range(pid, start_va, end_va);
    }
    let lo = start_va & !(DEMAND_PAGE_SIZE - 1);
    let hi = end_va.saturating_add(DEMAND_PAGE_SIZE - 1) & !(DEMAND_PAGE_SIZE - 1);
    if lo < hi
        && let Some(ref mut pager) = lr.pager
    {
        for va in aspace.resident_pages_in_range(lo, hi) {
            if let Some(backing) = aspace.page_backing(va) {
                pager.release_page_backing(backing);
            }
        }
    }
}

pub fn live_reclaim_stats() -> LiveReclaimStats {
    LIVE_RECLAIM.lock().stats
}

pub fn set_live_reclaim_policy(policy: ReclaimPolicyConfig) {
    LIVE_RECLAIM.lock().policy = policy;
}

pub fn set_live_reclaim_power_mode(mode: super::types::PowerMode) {
    LIVE_RECLAIM.lock().policy.power_mode = mode;
}

pub fn reset_live_reclaim_for_test() {
    LIVE_RECLAIM.lock().reset();
}

/// Test helper: injects single-bit tamper into the live `RamSlabSwapTransport` slab backing
/// for `(pid, page_va)` (returning `true` if a live slab existed to tamper).
pub fn test_tamper_live_swap_slab(pid: u32, page_va: u64) -> bool {
    let mut lr = LIVE_RECLAIM.lock();
    let lba = lr
        .swap_engine
        .as_ref()
        .and_then(|eng| eng.slab_lba_for_page(pid, page_va));
    if let Some(lba_start) = lba
        && let Some(slab) = lr.ram_transport.slabs.get_mut(&lba_start)
    {
        slab.bytes[128] ^= 0x01;
        return true;
    }
    false
}
