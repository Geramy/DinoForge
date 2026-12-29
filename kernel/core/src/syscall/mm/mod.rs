//! Virtual memory object (VMO), scatter-gather backing, file-backed demand mapping,
//! `VmoProtect`, `MmapAnon`, device discovery, and DMA syscalls.

mod dma;
mod dma_pin;
mod file_map;
mod file_prefault;
mod madvise;
mod memfd;
mod protect_mmap;
mod unmap_ops;

pub(crate) use dma::{handle_dma_map, handle_dma_remap, handle_dma_unmap};
pub(crate) use dma_pin::{handle_dev_list, handle_dev_lookup, handle_vmo_pin_dma};
pub(crate) use file_map::handle_vmo_map_file;
pub use madvise::handle_vmo_madvise;
pub(crate) use memfd::handle_memfd_create;
pub use protect_mmap::{handle_mmap_anon, handle_vmo_protect};

use crate::cap::CapObject;
use crate::demand_elf::{DemandVma, PageBacking};
use crate::mm::frame::BitmapFrameAllocator;
use crate::sched::MAX_CORES;
use crate::state::{
    ProcessMm, SCHEDULER, SYSCALL_STATE, VMA_OP_MMAP, VmoBacking, valid_user_range,
};
use crate::sync::SpinLock;
use crate::user_elf::{USER_VA_MAX, USER_VA_MIN};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::{Arch, FrameAllocator, MemoryType, PageFlags, PageSize, PageTable, VirtAddr};
use runtime_abi::syscall::{CapId, CapRights, Errno, PROT_R, PROT_W};

const VMO_KEY_TAG: u64 = 0x4000_0000_0000_0000;
static NEXT_VMO_KEY: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_vmo_key() -> u64 {
    VMO_KEY_TAG | NEXT_VMO_KEY.fetch_add(1, Ordering::Relaxed)
}

/// Resolves `(pid, tid, ProcessMm)` of the calling task (must be called BEFORE `SYSCALL_STATE.lock()`).
pub(super) fn current_task_ids_and_mm<A: Arch>() -> (u32, u32, Option<Arc<SpinLock<ProcessMm>>>) {
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let sched = SCHEDULER.lock();
    if let Some(idx) = sched.current_task(cpu_id)
        && let Some(tcb) = sched.task(idx)
    {
        (tcb.pid.0, tcb.tid.0, tcb.mm.as_ref().map(Arc::clone))
    } else {
        (0, 0, None)
    }
}

pub(crate) fn handle_vmo_create<A: Arch>(a0: u64) -> isize {
    if a0 == 0 {
        return Errno::Inval as isize;
    }
    let Some(pages) = (a0 as usize)
        .checked_add(A::PAGE_SIZE - 1)
        .map(|v| v / A::PAGE_SIZE)
        .filter(|&p| p > 0)
    else {
        return Errno::Inval as isize;
    };
    let size_bytes = (pages as u64).saturating_mul(A::PAGE_SIZE as u64);

    let caller_pid = crate::state::current_caller_pid::<A>();
    let mut st = SYSCALL_STATE.lock();
    if st.is_revoked_for(caller_pid) || !st.sandbox_for(caller_pid).allows_vmo_bytes(size_bytes) {
        return Errno::Perm as isize;
    }
    if st.alloc_ptr == 0 {
        return Errno::NoMem as isize;
    }
    let hhdm = st.hhdm_offset;

    // Scatter-gather physical allocation: allocate individual frames without requiring
    // contiguous physical RAM; VmoPinDma flattens/IOMMU-maps only when DMA is requested.
    let mut sg_raw = Vec::new();
    {
        let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
        if !alloc.alloc_scatter_gather(pages, &mut sg_raw) {
            return Errno::NoMem as isize;
        }
    }
    let mut sg_pages = Vec::with_capacity(pages);
    for pa in sg_raw {
        unsafe {
            A::fast_zero((hhdm + pa.as_u64()) as *mut u8, A::PAGE_SIZE);
        }
        sg_pages.push(Some(pa));
    }

    let key = next_vmo_key();

    let cap_id = match st.caps.insert(
        CapObject::Vmo {
            phys_base: key,
            size_bytes,
        },
        CapRights(
            CapRights::READ.0 | CapRights::WRITE.0 | CapRights::MAP.0 | CapRights::DMA.0,
        ),
    ) {
        Some(id) => id,
        None => {
            let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
            for slot in sg_pages.into_iter().flatten() {
                alloc.dealloc_frame(slot);
            }
            return Errno::NoMem as isize;
        }
    };

    st.vmo_store.insert(
        key,
        VmoBacking::new_scatter_gather(key, size_bytes, A::PAGE_SIZE, sg_pages),
    );
    cap_id.0 as isize
}

pub(crate) fn handle_vmo_map<A: Arch>(a0: u64) -> isize {
    let (caller_pid, caller_tid, task_mm) = current_task_ids_and_mm::<A>();
    let mut st = SYSCALL_STATE.lock();
    if st.is_revoked_for(caller_pid) {
        return Errno::Perm as isize;
    }
    let proc_mm = task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));
    let alloc_ptr = st.alloc_ptr;
    let hhdm = st.hhdm_offset;
    if alloc_ptr == 0 {
        return Errno::NoMem as isize;
    }
    let (phys_base, size_bytes, cap_rights) = match st.caps.get(CapId(a0 as u32), CapRights::MAP) {
        Some(e) => match e.object {
            CapObject::Vmo {
                phys_base,
                size_bytes,
            } => (phys_base, size_bytes, e.rights),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let Some((backing_ps, backing_writable)) = st
        .vmo_store
        .get(&phys_base)
        .map(|b| (b.page_size, cap_rights.contains(CapRights::WRITE) && (b.prot & PROT_W) != 0))
    else {
        // Stale VMO capability whose backing frames were already unmapped and reclaimed.
        // Never fall back to raw `phys_base` (which would zero/map arbitrary physical RAM).
        return Errno::NoEnt as isize;
    };
    let ps = A::PAGE_SIZE as u64;
    let pages = (size_bytes as usize).div_ceil(A::PAGE_SIZE).max(1);
    let mapped_len = (pages as u64).saturating_mul(ps);
    let va_base = if let Some(ref mm) = proc_mm {
        let mm_g = mm.lock();
        let min_va = (mm_g.next_user_mmap_va + ps - 1) & !(ps - 1);
        let Some(va) = mm_g
            .demand_aspace
            .find_free_region(min_va, mapped_len, 0, ps)
            .or_else(|| mm_g.demand_aspace.find_free_region(USER_VA_MIN, mapped_len, 0, ps))
        else {
            return Errno::NoMem as isize;
        };
        va
    } else {
        let min_va = (st.next_user_mmap_va + ps - 1) & !(ps - 1);
        let Some(va) = st
            .demand_aspace
            .find_free_region(min_va, mapped_len, 0, ps)
            .or_else(|| st.demand_aspace.find_free_region(USER_VA_MIN, mapped_len, 0, ps))
        else {
            return Errno::NoMem as isize;
        };
        va
    };

    let mut pt = A::active_page_table();
    let flags = PageFlags {
        readable: true,
        writable: backing_writable,
        executable: false,
        user: true,
        global: false,
        mem_type: MemoryType::NormalWriteBack,
    };

    {
        let mut mapped_pas = Vec::with_capacity(pages);
        let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
        let backing = st.vmo_store.get_mut(&phys_base).unwrap();
        for p in 0..pages {
            let pa = if let Some(Some(existing)) = backing.pages.get(p) {
                *existing
            } else {
                let Some(fresh) = alloc.alloc_frame() else {
                    for r in 0..mapped_pas.len() {
                        let _ = pt.unmap(VirtAddr::new(va_base + (r as u64) * ps));
                    }
                    return Errno::NoMem as isize;
                };
                unsafe {
                    A::fast_zero((hhdm + fresh.as_u64()) as *mut u8, A::PAGE_SIZE);
                }
                if p < backing.pages.len() {
                    backing.pages[p] = Some(fresh);
                }
                fresh
            };
            if pt
                .map(
                    VirtAddr::new(va_base + (p as u64) * ps),
                    pa,
                    flags,
                    PageSize::Base,
                    alloc,
                )
                .is_err()
            {
                for r in 0..mapped_pas.len() {
                    let _ = pt.unmap(VirtAddr::new(va_base + (r as u64) * ps));
                }
                return Errno::NoMem as isize;
            }
            mapped_pas.push(pa);
        }
        backing.mapped_va = Some(va_base);
        backing.map_refcount = backing.map_refcount.saturating_add(1);
    }

    let vma_prot = PROT_R | if backing_writable { PROT_W } else { 0 };
    if let Some(ref mm) = proc_mm {
        let mut mm_g = mm.lock();
        let _ = mm_g
            .demand_aspace
            .add_vma(DemandVma::new_anon(va_base, va_base + mapped_len, vma_prot));
        for p in 0..pages {
            mm_g.demand_aspace
                .set_page_backing(va_base + (p as u64) * ps, PageBacking::Resident);
        }
        mm_g.next_user_mmap_va = if va_base >= mm_g.next_user_mmap_va && va_base < 0x7000_0000_0000 {
            va_base.saturating_add(mapped_len).saturating_add(ps)
        } else {
            mm_g.next_user_mmap_va
        };
        mm_g.mapped_vmos
            .insert(va_base, (phys_base, mapped_len, backing_ps));
        mm_g.record_vma_op(VMA_OP_MMAP, caller_tid, va_base, mapped_len, vma_prot);
    } else {
        let _ = st
            .demand_aspace
            .add_vma(DemandVma::new_anon(va_base, va_base + mapped_len, vma_prot));
        for p in 0..pages {
            st.demand_aspace
                .set_page_backing(va_base + (p as u64) * ps, PageBacking::Resident);
        }
        st.next_user_mmap_va = if va_base >= st.next_user_mmap_va && va_base < 0x7000_0000_0000 {
            va_base.saturating_add(mapped_len).saturating_add(ps)
        } else {
            st.next_user_mmap_va
        };
        st.va_to_vmo
            .insert(va_base, (phys_base, mapped_len, backing_ps));
    }
    va_base as isize
}

pub(crate) fn handle_vmo_unmap<A: Arch>(a0: u64, a1: u64) -> isize {
    let va = a0;
    let len = a1;
    let max_span = USER_VA_MAX.saturating_sub(USER_VA_MIN);
    if len == 0 || !valid_user_range(va, len, max_span) {
        return Errno::Inval as isize;
    }
    let ps = A::PAGE_SIZE as u64;
    let aligned_va = va & !(ps - 1);
    let Some(unmap_end) = va
        .checked_add(len)
        .and_then(|e| e.checked_add(ps - 1))
        .map(|e| e & !(ps - 1))
    else {
        return Errno::Inval as isize;
    };
    if unmap_end > USER_VA_MAX {
        return Errno::Inval as isize;
    }
    let (caller_pid, caller_tid, task_mm) = current_task_ids_and_mm::<A>();
    let mut st = SYSCALL_STATE.lock();
    let proc_mm = task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));
    unmap_ops::unmap_va_range::<A>(
        &mut st,
        proc_mm.as_ref(),
        caller_pid,
        caller_tid,
        aligned_va,
        unmap_end,
    );
    0
}
