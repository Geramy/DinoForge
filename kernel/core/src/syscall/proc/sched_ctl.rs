//! Exclusive core-lease acquisition/release and cooperative safe-point yield syscalls.

use crate::cap::CapObject;
use crate::demand_elf::{DemandVma, PageBacking};
use crate::mm::frame::BitmapFrameAllocator;
use crate::sched::{CoreLease, MAX_CORES};
use crate::state::{
    ProcessMm, SCHEDULER, SYSCALL_STATE, USER_VA_LIMIT, ensure_cpu_idle_ctx, execute_switch_plan,
    valid_user_range,
};
use crate::sync::SpinLock;
use crate::user_elf::{USER_VA_MAX, USER_VA_MIN};
use alloc::sync::Arc;
use core::alloc::Layout;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{Arch, FrameAllocator, MemoryType, PageFlags, PageSize, PageTable, VirtAddr};
use runtime_abi::sched::{PreemptControlPage, YIELD_SAFE_POINT_VALID_FLAGS};
use runtime_abi::syscall::{CapId, CapRights, CoreLeaseRequest, Errno, PROT_R, PROT_W};

pub(crate) fn handle_core_lease_acquire(a0: u64) -> isize {
    if !valid_user_range(a0, 16, 16) {
        return Errno::Inval as isize;
    }
    let req = unsafe { *(a0 as *const CoreLeaseRequest) };
    let preferred = if req.core_id == u32::MAX {
        None
    } else {
        Some(req.core_id as usize)
    };
    let mut st = SYSCALL_STATE.lock();
    let lease = match st.topo.as_mut() {
        Some(t) => match t.acquire_exclusive_lease(100, preferred) {
            Ok(l) => l,
            Err(_) => return Errno::Busy as isize,
        },
        None => return Errno::Busy as isize,
    };
    match st.caps.insert(
        CapObject::CoreLease {
            core_id: lease.core_id,
            nohz_full: lease.nohz_full,
        },
        CapRights::PIN_CORE,
    ) {
        Some(cap_id) => cap_id.0 as isize,
        None => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_core_lease_release(a0: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    let mut st = SYSCALL_STATE.lock();
    let (core_id, nohz_full) = match st.caps.get(cap_id, CapRights::PIN_CORE) {
        Some(e) => match e.object {
            CapObject::CoreLease { core_id, nohz_full } => (core_id, nohz_full),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let _ = st.caps.remove(cap_id);
    if let Some(ref mut topo) = st.topo {
        topo.release_lease(CoreLease {
            core_id,
            task_id: 100,
            nohz_full,
        });
    }
    0
}

/// `SyscallNr::YieldSafePoint` (`127`): `(flags, safe_point_pc, 0, 0, 0, 0) -> 0 / -errno`.
///
/// Cooperative safe-point yield: clears `PREEMPT_REQUESTED` / grace deadlines cleanly,
/// charges exact elapsed ns (including grace ns) to `vruntime_ns`, and uses a minimal-frame
/// context switch skipping full FPU/NEON/AVX bank save/restore when lazy SIMD state is clean.
pub(crate) fn handle_yield_safe_point<A: Arch>(a0: u64, a1: u64) -> isize {
    if (a0 & !YIELD_SAFE_POINT_VALID_FLAGS) != 0 {
        return Errno::Inval as isize;
    }
    if a1 != 0 && (a1 < USER_VA_MIN || a1 >= USER_VA_LIMIT) {
        return Errno::Inval as isize;
    }

    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let cur_tls = A::get_user_tls();
    let now_ns = A::now_ns();
    let hw_simd_dirty = A::simd_lazy_trapping_supported() && !A::is_lazy_simd_trap_armed();
    let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);

    let (preemptive, plan_opt) = {
        let mut sched = SCHEDULER.lock();
        let pre = sched.is_preemptive_mode();
        let cur_tid = sched.current_tid(cpu_id);
        if let Some(idx) = sched.current_task(cpu_id)
            && let Some(tcb) = sched.task_mut(idx)
        {
            tcb.user_tls = cur_tls;
        }
        let plan = if pre {
            sched.yield_safe_point_on(cpu_id, now_ns, a0, a1, hw_simd_dirty)
        } else {
            sched.yield_current_on(cpu_id);
            if sched.pick_next(cpu_id).is_none()
                && let Some(tid) = cur_tid
            {
                sched.restore_current_running_tid(cpu_id, tid);
            }
            None
        };
        (pre, plan)
    };

    if let Some(plan) = plan_opt {
        execute_switch_plan::<A>(cpu_id, plan, 0);
    } else if !preemptive {
        A::spin_hint();
    }
    0
}

fn free_host_preempt_page(kva: u64, cap: usize) {
    let align = 4096usize.min(cap).max(64);
    if let Ok(layout) = Layout::from_size_align(cap, align) {
        unsafe { alloc::alloc::dealloc(kva as *mut u8, layout) };
    }
}

/// `SyscallNr::PreemptCtlMap` (`126`): `(user_flags, 0, 0, 0, 0, 0) -> va / -errno`.
///
/// Allocates and maps a per-thread 4 KiB R/W shared [`PreemptControlPage`] into userspace,
/// preserving idempotency when invoked repeatedly on the same thread.
pub(crate) fn handle_preempt_ctl_map<A: Arch>(a0: u64) -> isize {
    if (a0 >> 32) != 0 {
        return Errno::Inval as isize;
    }
    let user_flags = a0 as u32;
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;

    let (tid, mm_opt): (_, Option<Arc<SpinLock<ProcessMm>>>) = {
        let mut sched = SCHEDULER.lock();
        let Some(cur_idx) = sched.current_task(cpu_id) else {
            return Errno::NoEnt as isize;
        };
        let tcb = sched.task_at_mut(cur_idx);
        if tcb.mapped_preempt_va != 0 && tcb.preempt_ctl_kva != 0 {
            if user_flags != 0 {
                tcb.preempt_ctl_mut().user_flags = user_flags;
                fence(Ordering::Release);
            }
            return tcb.mapped_preempt_va as isize;
        }
        (tcb.tid, tcb.mm.as_ref().map(Arc::clone))
    };

    let ps = A::PAGE_SIZE as u64;
    let real_hw = {
        let st = SYSCALL_STATE.lock();
        st.alloc_ptr != 0
    };

    if !real_hw {
        let cap = A::PAGE_SIZE.max(core::mem::size_of::<PreemptControlPage>());
        let align = 4096usize.min(cap).max(64);
        let Ok(layout) = Layout::from_size_align(cap, align) else {
            return Errno::NoMem as isize;
        };
        let raw = unsafe { alloc::alloc::alloc_zeroed(layout) };
        if raw.is_null() {
            return Errno::NoMem as isize;
        }
        let kva = raw as u64;
        let bound = SCHEDULER.lock().bind_preempt_ctl_page(
            tid,
            kva,
            kva,
            None,
            Some((cap, free_host_preempt_page)),
            user_flags,
        );
        if !bound {
            free_host_preempt_page(kva, cap);
            return Errno::NoEnt as isize;
        }
        return kva as isize;
    }

    let (user_va, kva, pa) = {
        let mut st = SYSCALL_STATE.lock();
        if st.alloc_ptr == 0 {
            return Errno::NoMem as isize;
        }
        let hhdm = st.hhdm_offset;
        let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
        let Some(pa) = alloc.alloc_frame() else {
            return Errno::NoMem as isize;
        };
        let kva = pa.as_u64() + hhdm;
        unsafe { core::ptr::write_bytes(kva as *mut u8, 0, A::PAGE_SIZE) };

        let proc_mm = mm_opt.clone().or_else(|| st.active_mm.as_ref().map(Arc::clone));
        let user_va_opt = if let Some(ref mm) = proc_mm {
            let mut mm_g = mm.lock();
            let min_va = (mm_g.next_user_mmap_va + ps - 1) & !(ps - 1);
            let cand = mm_g
                .demand_aspace
                .find_free_region(min_va, ps, 0, ps)
                .or_else(|| mm_g.demand_aspace.find_free_region(USER_VA_MIN, ps, 0, ps));
            if let Some(va) = cand {
                let vma = DemandVma::new_anon(va, va + ps, PROT_R | PROT_W);
                if mm_g.demand_aspace.add_vma(vma).is_ok() {
                    mm_g.demand_aspace.set_page_backing(va, PageBacking::Resident);
                    if va < USER_VA_MAX && va + ps > mm_g.next_user_mmap_va {
                        mm_g.next_user_mmap_va = va + ps;
                    }
                    Some(va)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            let min_va = (st.next_user_mmap_va + ps - 1) & !(ps - 1);
            let cand = st
                .demand_aspace
                .find_free_region(min_va, ps, 0, ps)
                .or_else(|| st.demand_aspace.find_free_region(USER_VA_MIN, ps, 0, ps));
            if let Some(va) = cand {
                let vma = DemandVma::new_anon(va, va + ps, PROT_R | PROT_W);
                if st.demand_aspace.add_vma(vma).is_ok() {
                    st.demand_aspace.set_page_backing(va, PageBacking::Resident);
                    if va < USER_VA_MAX && va + ps > st.next_user_mmap_va {
                        st.next_user_mmap_va = va + ps;
                    }
                    Some(va)
                } else {
                    None
                }
            } else {
                None
            }
        };

        let Some(user_va) = user_va_opt else {
            alloc.dealloc_frame(pa);
            return Errno::NoMem as isize;
        };

        let flags = PageFlags {
            readable: true,
            writable: true,
            executable: false,
            user: true,
            global: false,
            mem_type: MemoryType::NormalWriteBack,
        };
        let mut active_pt = A::active_page_table();
        if active_pt
            .map(VirtAddr::new(user_va), pa, flags, PageSize::Base, alloc)
            .is_err()
        {
            if let Some(ref mm) = proc_mm {
                mm.lock().demand_aspace.remove_range(user_va, user_va + ps);
            } else {
                st.demand_aspace.remove_range(user_va, user_va + ps);
            }
            alloc.dealloc_frame(pa);
            return Errno::NoMem as isize;
        }
        A::PageTable::flush_page_local(VirtAddr::new(user_va));
        (user_va, kva, pa)
    };

    let bound = SCHEDULER.lock().bind_preempt_ctl_page(
        tid,
        user_va,
        kva,
        Some(pa.as_u64()),
        None,
        user_flags,
    );
    if !bound {
        let mut st = SYSCALL_STATE.lock();
        if let Some(ref mm) = mm_opt.or_else(|| st.active_mm.as_ref().map(Arc::clone)) {
            let mut mm_g = mm.lock();
            let _ = mm_g.unmap_pt_page(user_va);
            mm_g.demand_aspace.remove_range(user_va, user_va + ps);
        } else {
            let _ = A::active_page_table().unmap(VirtAddr::new(user_va));
            st.demand_aspace.remove_range(user_va, user_va + ps);
        }
        A::PageTable::flush_page_local(VirtAddr::new(user_va));
        A::flush_tlb_shootdown_ipi();
        if st.alloc_ptr != 0 {
            let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
            alloc.dealloc_frame(pa);
        }
        return Errno::NoEnt as isize;
    }
    user_va as isize
}
