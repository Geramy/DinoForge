//! `MemfdCreate` (`140`) and `VmoMapFile(MAP_SHARED / MAP_PRIVATE)` over `CapObject::Memfd`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use kernel_hal::{
    Arch, FrameAllocator, MemoryType, PageFlags, PageSize, PageTable, VirtAddr,
};
use runtime_abi::syscall::{
    CapId, CapRights, Errno, F_SEAL_SEAL, F_SEAL_WRITE, FileStat, MAP_PRIVATE, MAP_SHARED,
    MFD_ALLOW_SEALING, MFD_CLOEXEC, PROT_R, PROT_W, PROT_X,
};

use crate::cap::CapObject;
use crate::demand_elf::{DemandVma, PageBacking};
use crate::mm::frame::{BitmapFrameAllocator, LockedFrameAllocator};
use crate::state::{ProcessMm, SYSCALL_STATE, VMA_OP_MAPFILE, VmoBacking, valid_user_range};
use crate::sync::SpinLock;
use crate::syscall::fs::O_CLOEXEC;
use crate::syscall::ipc::{current_pid_and_tid, register_cap_for_pid};

/// `SyscallNr::MemfdCreate` (`140`): `(name_ptr_or_0, flags) -> cap_id / -errno`.
pub(crate) fn handle_memfd_create<A: Arch>(a0: u64, a1: u64) -> isize {
    let flags = a1 as u32;
    if (flags & !(MFD_CLOEXEC | MFD_ALLOW_SEALING)) != 0 {
        return Errno::Inval as isize;
    }
    if a0 != 0 {
        if !valid_user_range(a0, 1, 256) {
            return Errno::Fault as isize;
        }
        let mut found_nul = false;
        for i in 0..256u64 {
            let b = unsafe { core::ptr::read_volatile((a0 + i) as *const u8) };
            if b == 0 {
                found_nul = true;
                break;
            }
        }
        if !found_nul {
            return Errno::Inval as isize;
        }
    }

    let caller_pid = crate::state::current_caller_pid::<A>();
    let (pid, _) = current_pid_and_tid();
    let fd_flags = if (flags & MFD_CLOEXEC) != 0 {
        O_CLOEXEC
    } else {
        0
    };
    let seals = if (flags & MFD_ALLOW_SEALING) != 0 {
        0
    } else {
        F_SEAL_SEAL
    };
    let rights = CapRights(
        CapRights::READ.0 | CapRights::WRITE.0 | CapRights::MAP.0 | CapRights::TRANSFER.0,
    );

    let (cid, obj) = {
        let mut st = SYSCALL_STATE.lock();
        if st.is_revoked_for(caller_pid) {
            return Errno::Perm as isize;
        }
        let vmo_key = super::next_vmo_key();
        let mut backing =
            VmoBacking::new_scatter_gather(vmo_key, 0, A::PAGE_SIZE, Vec::new());
        backing.fd_refcount = 1;
        backing.seals = seals;
        let obj = CapObject::Memfd {
            vmo_key,
            flags: 0,
            offset: 0,
        };
        let Some(cid) = st.caps.insert_with_flags(obj, rights, fd_flags) else {
            return Errno::NoMem as isize;
        };
        st.vmo_store.insert(vmo_key, backing);
        (cid, obj)
    };
    register_cap_for_pid(pid, cid, obj, rights, fd_flags);
    cid.0 as isize
}

/// Maps `CapObject::Memfd` into `[va_base, va_base + mapped_len)` for `VmoMapFile`.
#[allow(clippy::too_many_arguments)]
pub(super) fn map_memfd_vmo<A: Arch>(
    st: &mut crate::state::ActiveSyscallState,
    proc_mm: Option<&Arc<SpinLock<ProcessMm>>>,
    caller_pid: u32,
    caller_tid: u32,
    va_base: u64,
    file_offset: u64,
    mapped_len: u64,
    prot: u32,
    map_flags: u32,
    cap_rights: CapRights,
    vmo_key: u64,
    placed_via_bump: bool,
) -> isize {
    let ps = A::PAGE_SIZE as u64;
    if (file_offset & (ps - 1)) != 0 {
        return Errno::Inval as isize;
    }
    let Some(end_off_bytes) = file_offset.checked_add(mapped_len) else {
        return Errno::Inval as isize;
    };
    if !st.sandbox_for(caller_pid).allows_vmo_bytes(end_off_bytes) {
        return Errno::Perm as isize;
    }

    let is_private = (map_flags & MAP_PRIVATE) != 0 && (map_flags & MAP_SHARED) == 0;
    let want_write = (prot & PROT_W) != 0;
    let alloc_ptr = st.alloc_ptr;
    let hhdm = st.hhdm_offset;
    if alloc_ptr == 0 {
        return Errno::NoMem as isize;
    }

    {
        let Some(backing) = st.vmo_store.get(&vmo_key) else {
            return Errno::BadCap as isize;
        };
        if !is_private && want_write {
            if !cap_rights.contains(CapRights::WRITE) || (backing.seals & F_SEAL_WRITE) != 0 {
                return Errno::Perm as isize;
            }
        }
    }

    let start_pg = (file_offset / ps) as usize;
    let pages = (mapped_len / ps) as usize;
    let need_pages = start_pg + pages;
    let page_flags = PageFlags {
        readable: (prot & PROT_R) != 0 || (prot & (PROT_W | PROT_X)) != 0,
        writable: want_write,
        executable: (prot & PROT_X) != 0,
        user: prot != 0,
        global: false,
        mem_type: MemoryType::NormalWriteBack,
    };

    let mut pt = A::active_page_table();
    let mut alloc = LockedFrameAllocator(unsafe { &*(alloc_ptr as *const BitmapFrameAllocator) });

    let mut priv_pas = Vec::new();
    let mut shared_rollback: Option<(usize, Vec<usize>)> = None;

    if is_private {
        priv_pas.reserve(pages);
        let backing_snapshot = {
            let Some(b) = st.vmo_store.get(&vmo_key) else {
                return Errno::BadCap as isize;
            };
            (b.pages.clone(), b.size_bytes)
        };
        for p in 0..pages {
            let Some(pa) = alloc.alloc_frame() else {
                for r in 0..priv_pas.len() {
                    let _ = pt.unmap(VirtAddr::new(va_base + (r as u64) * ps));
                    alloc.dealloc_frame(priv_pas[r]);
                }
                return Errno::NoMem as isize;
            };
            let dst = (hhdm + pa.as_u64()) as *mut u8;
            unsafe { A::fast_zero(dst, A::PAGE_SIZE) };
            let page_byte_off = ((start_pg + p) as u64).saturating_mul(ps);
            if page_byte_off < backing_snapshot.1
                && let Some(Some(src_pa)) = backing_snapshot.0.get(start_pg + p)
            {
                let copy_n = ((backing_snapshot.1 - page_byte_off) as usize).min(A::PAGE_SIZE);
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (hhdm + src_pa.as_u64()) as *const u8,
                        dst,
                        copy_n,
                    );
                }
            }
            if pt
                .map(
                    VirtAddr::new(va_base + (p as u64) * ps),
                    pa,
                    page_flags,
                    PageSize::Base,
                    &mut alloc,
                )
                .is_err()
            {
                alloc.dealloc_frame(pa);
                for r in 0..priv_pas.len() {
                    let _ = pt.unmap(VirtAddr::new(va_base + (r as u64) * ps));
                    alloc.dealloc_frame(priv_pas[r]);
                }
                return Errno::NoMem as isize;
            }
            priv_pas.push(pa);
        }
    } else {
        let backing = st.vmo_store.get_mut(&vmo_key).unwrap();
        let old_len = backing.pages.len();
        if backing.pages.len() < need_pages {
            backing.pages.resize(need_pages, None);
        }
        let mut newly_allocated_indices: Vec<usize> = Vec::new();
        for p in 0..pages {
            let slot_idx = start_pg + p;
            let pa = if let Some(existing) = backing.pages[slot_idx] {
                existing
            } else {
                let Some(fresh) = alloc.alloc_frame() else {
                    for r in 0..p {
                        let _ = pt.unmap(VirtAddr::new(va_base + (r as u64) * ps));
                    }
                    for idx in newly_allocated_indices {
                        if let Some(fpa) = backing.pages[idx].take() {
                            alloc.dealloc_frame(fpa);
                        }
                    }
                    backing.pages.truncate(old_len);
                    return Errno::NoMem as isize;
                };
                unsafe { A::fast_zero((hhdm + fresh.as_u64()) as *mut u8, A::PAGE_SIZE) };
                backing.pages[slot_idx] = Some(fresh);
                newly_allocated_indices.push(slot_idx);
                fresh
            };
            if pt
                .map(
                    VirtAddr::new(va_base + (p as u64) * ps),
                    pa,
                    page_flags,
                    PageSize::Base,
                    &mut alloc,
                )
                .is_err()
            {
                for r in 0..p {
                    let _ = pt.unmap(VirtAddr::new(va_base + (r as u64) * ps));
                }
                for idx in newly_allocated_indices {
                    if let Some(fpa) = backing.pages[idx].take() {
                        alloc.dealloc_frame(fpa);
                    }
                }
                backing.pages.truncate(old_len);
                return Errno::NoMem as isize;
            }
        }
        backing.mapped_va = Some(va_base);
        backing.map_refcount = backing.map_refcount.saturating_add(1);
        shared_rollback = Some((old_len, newly_allocated_indices));
    }

    let vma = DemandVma::new_anon(va_base, va_base + mapped_len, prot);
    let add_res = if let Some(mm) = proc_mm {
        let mut mm_g = mm.lock();
        let res = mm_g.demand_aspace.add_vma(vma);
        if res.is_ok() {
            for p in 0..pages {
                mm_g.demand_aspace
                    .set_page_backing(va_base + (p as u64) * ps, PageBacking::Resident);
            }
            if !is_private {
                mm_g.mapped_vmos
                    .insert(va_base, (vmo_key, mapped_len, A::PAGE_SIZE));
            }
            if placed_via_bump {
                mm_g.next_user_mmap_va = va_base + mapped_len;
            }
            mm_g.record_vma_op(VMA_OP_MAPFILE, caller_tid, va_base, mapped_len, prot);
        }
        res
    } else {
        let res = st.demand_aspace.add_vma(vma);
        if res.is_ok() {
            for p in 0..pages {
                st.demand_aspace
                    .set_page_backing(va_base + (p as u64) * ps, PageBacking::Resident);
            }
            if !is_private {
                st.va_to_vmo
                    .insert(va_base, (vmo_key, mapped_len, A::PAGE_SIZE));
            }
            if placed_via_bump {
                st.next_user_mmap_va = va_base + mapped_len;
            }
        }
        res
    };
    if let Err(err_code) = add_res {
        for r in 0..pages {
            let uva = VirtAddr::new(va_base + (r as u64) * ps);
            let _ = pt.unmap(uva);
            A::PageTable::flush_page_local(uva);
        }
        A::flush_tlb_shootdown_ipi();
        if is_private {
            for pa in priv_pas {
                alloc.dealloc_frame(pa);
            }
        } else if let Some((old_len, new_indices)) = shared_rollback
            && let Some(backing) = st.vmo_store.get_mut(&vmo_key)
        {
            for idx in new_indices {
                if let Some(fpa) = backing.pages[idx].take() {
                    alloc.dealloc_frame(fpa);
                }
            }
            backing.pages.truncate(old_len);
            backing.map_refcount = backing.map_refcount.saturating_sub(1);
        }
        return err_code as isize;
    }

    if page_flags.executable {
        A::flush_icache_range(va_base, mapped_len as usize);
    }

    let _ = (size_of::<FileStat>(), size_of::<CapId>());
    va_base as isize
}
