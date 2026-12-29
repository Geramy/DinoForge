//! `VmoProtect` and `MmapAnon` (including `MAP_FIXED` replacement) syscalls.

use super::current_task_ids_and_mm;
use super::unmap_ops::{collect_candidate_mapped_vas, protect_mapped_page, unmap_va_range};
use crate::cap::CapObject;
use crate::demand_elf::DemandVma;
use crate::state::{SYSCALL_STATE, VMA_OP_MMAP, VMA_OP_MPROTECT};
use crate::user_elf::{USER_VA_MAX, USER_VA_MIN};
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_hal::{Arch, MemoryType, PageFlags};
use runtime_abi::syscall::{CapId, CapRights, Errno, PROT_R, PROT_W, PROT_X};

const MAP_FIXED: u64 = 0x10;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const HUGE_PROTECT_PAGE_THRESHOLD: usize = 4096;

/// `SyscallNr::VmoProtect` (`109`): `(vmo_or_addr, len, prot_flags, is_va_mode) -> 0 / -errno`.
///
/// Enforces strict W^X (`PROT_W | PROT_X` rejected with `Errno::Perm`), updates VMA/PTE
/// permissions, and flushes local/shootdown TLB (plus AArch64 I-cache via `PageTable::map`
/// when `PROT_X` is enabled).
pub fn handle_vmo_protect<A: Arch>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let prot = a2 as u32;
    let is_va_mode = a3 != 0;

    if (prot & !(PROT_R | PROT_W | PROT_X)) != 0 {
        return Errno::Inval as isize;
    }
    if (prot & PROT_W) != 0 && (prot & PROT_X) != 0 {
        return Errno::Perm as isize;
    }

    let ps = A::PAGE_SIZE as u64;
    let (caller_pid, caller_tid, task_mm) = current_task_ids_and_mm::<A>();
    let mut st = SYSCALL_STATE.lock();
    if st.is_revoked_for(caller_pid) {
        return Errno::Perm as isize;
    }
    let proc_mm = task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));

    let (va_start, len) = if is_va_mode {
        if a0 < USER_VA_MIN || (a0 & (ps - 1)) != 0 || a0 > USER_VA_MAX {
            return Errno::Inval as isize;
        }
        if a1 == 0 {
            return 0;
        }
        let aligned_len = match a1.checked_add(ps - 1) {
            Some(v) => v & !(ps - 1),
            None => return Errno::Inval as isize,
        };
        if a0.checked_add(aligned_len).is_none_or(|e| e > USER_VA_MAX) {
            return Errno::Inval as isize;
        }
        if prot != 0 && !st.sandbox_for(caller_pid).allows_vmo_bytes(aligned_len) {
            return Errno::Perm as isize;
        }
        (a0, aligned_len)
    } else {
        let cap_id = CapId(a0 as u32);
        let (phys_base, size_bytes) = match st.caps.get(cap_id, CapRights::MAP) {
            Some(e) => match e.object {
                CapObject::Vmo {
                    phys_base,
                    size_bytes,
                } => (phys_base, size_bytes),
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        };
        let Some(backing) = st.vmo_store.get_mut(&phys_base) else {
            return Errno::NoEnt as isize;
        };
        backing.prot = prot;
        let Some(mapped_va) = backing.mapped_va else {
            return 0;
        };
        let eff_len = if a1 == 0 { size_bytes } else { a1.min(size_bytes) };
        let aligned_len = (eff_len.saturating_add(ps - 1)) & !(ps - 1);
        (mapped_va, aligned_len)
    };

    let va_end = va_start + len;
    let pages = (len / ps) as usize;
    let candidate_vas: Option<Vec<u64>> = if pages > HUGE_PROTECT_PAGE_THRESHOLD {
        Some(if let Some(ref mm) = proc_mm {
            let mm_g = mm.lock();
            collect_candidate_mapped_vas(
                &mm_g.demand_aspace,
                &mm_g.shared_ro_vas,
                &mm_g.mapped_vmos,
                va_start,
                va_end,
                ps,
            )
        } else {
            collect_candidate_mapped_vas(
                &st.demand_aspace,
                &st.shared_ro_va_map,
                &st.va_to_vmo,
                va_start,
                va_end,
                ps,
            )
        })
    } else {
        None
    };

    let prot_res = if let Some(ref mm) = proc_mm {
        let mut mm_g = mm.lock();
        let res = mm_g.demand_aspace.protect_range(va_start, va_end, prot);
        if res.is_ok() {
            mm_g.record_vma_op(VMA_OP_MPROTECT, caller_tid, va_start, len, prot);
        }
        res
    } else {
        st.demand_aspace.protect_range(va_start, va_end, prot)
    };
    if let Err(errno) = prot_res {
        return errno as isize;
    }

    let new_flags = PageFlags {
        readable: (prot & PROT_R) != 0 || (prot & (PROT_W | PROT_X)) != 0,
        writable: (prot & PROT_W) != 0,
        executable: (prot & PROT_X) != 0,
        user: prot != 0,
        global: false,
        mem_type: MemoryType::NormalWriteBack,
    };

    let mut pt = A::active_page_table();
    let mut touched_any = false;
    if let Some(vas) = candidate_vas {
        for raw_va in vas {
            match protect_mapped_page::<A>(&mut st, proc_mm.as_ref(), &mut pt, raw_va, new_flags) {
                Ok(true) => touched_any = true,
                Ok(false) => {}
                Err(e) => return e as isize,
            }
        }
    } else {
        for p in 0..pages {
            let raw_va = va_start + (p as u64) * ps;
            match protect_mapped_page::<A>(&mut st, proc_mm.as_ref(), &mut pt, raw_va, new_flags) {
                Ok(true) => touched_any = true,
                Ok(false) => {}
                Err(e) => return e as isize,
            }
        }
    }
    if touched_any {
        A::flush_tlb_shootdown_ipi();
    }
    0
}

/// `SyscallNr::MmapAnon` (`125`): `(hint_va, len, prot, flags, fd_or_vmo, offset) -> va / -errno`.
///
/// Allocates non-overlapping lower-half virtual address space with surrounding guard pages and
/// registers a demand-zero [`DemandVma`] (zero physical frames allocated upfront).
pub fn handle_mmap_anon<A: Arch>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    _a4: u64,
    _a5: u64,
) -> isize {
    let hint_va = a0;
    let len = a1;
    let prot = a2 as u32;
    let flags = a3;

    let max_span = USER_VA_MAX.saturating_sub(USER_VA_MIN);
    if len == 0 || len > max_span {
        return Errno::Inval as isize;
    }
    if (prot & !(PROT_R | PROT_W | PROT_X)) != 0 {
        return Errno::Inval as isize;
    }
    if (prot & PROT_W) != 0 && (prot & PROT_X) != 0 {
        return Errno::Perm as isize;
    }

    let ps = A::PAGE_SIZE as u64;
    let Some(aligned_len) = len.checked_add(ps - 1).map(|v| v & !(ps - 1)) else {
        return Errno::Inval as isize;
    };
    if aligned_len == 0 {
        return Errno::Inval as isize;
    }

    let (caller_pid, caller_tid, task_mm) = current_task_ids_and_mm::<A>();
    let mut st = SYSCALL_STATE.lock();
    let proc_mm = task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));
    if st.is_revoked_for(caller_pid)
        || (prot != 0 && !st.sandbox_for(caller_pid).allows_vmo_bytes(aligned_len))
    {
        return Errno::Perm as isize;
    }

    let is_fixed = (flags & MAP_FIXED) != 0;
    let is_fixed_noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;
    let mut bump_alloc = hint_va == 0;

    let va_base = if hint_va != 0 {
        let valid_hint = (hint_va & (ps - 1)) == 0
            && hint_va >= USER_VA_MIN
            && hint_va
                .checked_add(aligned_len)
                .is_some_and(|e| e <= USER_VA_MAX);
        if !valid_hint {
            if is_fixed || is_fixed_noreplace {
                return Errno::Inval as isize;
            }
            bump_alloc = true;
            if let Some(ref mm) = proc_mm {
                let mm_g = mm.lock();
                let min_va = (mm_g.next_user_mmap_va + ps - 1) & !(ps - 1);
                let Some(cand) = mm_g
                    .demand_aspace
                    .find_free_region(min_va, aligned_len, 1, ps)
                    .or_else(|| mm_g.demand_aspace.find_free_region(USER_VA_MIN, aligned_len, 1, ps))
                else {
                    return Errno::NoMem as isize;
                };
                cand
            } else {
                let min_va = (st.next_user_mmap_va + ps - 1) & !(ps - 1);
                let Some(cand) = st
                    .demand_aspace
                    .find_free_region(min_va, aligned_len, 1, ps)
                    .or_else(|| st.demand_aspace.find_free_region(USER_VA_MIN, aligned_len, 1, ps))
                else {
                    return Errno::NoMem as isize;
                };
                cand
            }
        } else {
            let overlaps = if let Some(ref mm) = proc_mm {
                mm.lock()
                    .demand_aspace
                    .overlaps(hint_va, hint_va + aligned_len)
            } else {
                st.demand_aspace.overlaps(hint_va, hint_va + aligned_len)
            };
            if overlaps {
                if is_fixed_noreplace {
                    return Errno::Exist as isize;
                } else if is_fixed {
                    unmap_va_range::<A>(
                        &mut st,
                        proc_mm.as_ref(),
                        caller_pid,
                        caller_tid,
                        hint_va,
                        hint_va + aligned_len,
                    );
                    hint_va
                } else {
                    bump_alloc = true;
                    if let Some(ref mm) = proc_mm {
                        let mm_g = mm.lock();
                        let min_va = (mm_g.next_user_mmap_va + ps - 1) & !(ps - 1);
                        let Some(cand) = mm_g
                            .demand_aspace
                            .find_free_region(min_va, aligned_len, 1, ps)
                            .or_else(|| mm_g.demand_aspace.find_free_region(USER_VA_MIN, aligned_len, 1, ps))
                        else {
                            return Errno::NoMem as isize;
                        };
                        cand
                    } else {
                        let min_va = (st.next_user_mmap_va + ps - 1) & !(ps - 1);
                        let Some(cand) = st
                            .demand_aspace
                            .find_free_region(min_va, aligned_len, 1, ps)
                            .or_else(|| st.demand_aspace.find_free_region(USER_VA_MIN, aligned_len, 1, ps))
                        else {
                            return Errno::NoMem as isize;
                        };
                        cand
                    }
                }
            } else {
                hint_va
            }
        }
    } else if let Some(ref mm) = proc_mm {
        let mm_g = mm.lock();
        let min_va = (mm_g.next_user_mmap_va + ps - 1) & !(ps - 1);
        let Some(cand) = mm_g
            .demand_aspace
            .find_free_region(min_va, aligned_len, 1, ps)
            .or_else(|| mm_g.demand_aspace.find_free_region(USER_VA_MIN, aligned_len, 1, ps))
        else {
            return Errno::NoMem as isize;
        };
        cand
    } else {
        let min_va = (st.next_user_mmap_va + ps - 1) & !(ps - 1);
        let Some(cand) = st
            .demand_aspace
            .find_free_region(min_va, aligned_len, 1, ps)
            .or_else(|| st.demand_aspace.find_free_region(USER_VA_MIN, aligned_len, 1, ps))
        else {
            return Errno::NoMem as isize;
        };
        cand
    };

    let vma = DemandVma::new_anon(va_base, va_base + aligned_len, prot);
    if let Some(ref mm) = proc_mm {
        let mut mm_g = mm.lock();
        if let Err(errno) = mm_g.demand_aspace.add_anon_vma(vma) {
            return errno as isize;
        }
        mm_g.record_vma_op(VMA_OP_MMAP, caller_tid, va_base, aligned_len, prot);
        // Only advance the dynamic bump cursor for dynamic allocations below `LIVE_DSO_BASE`
        // (`MAP_FIXED` / explicit hints must NEVER hijack `next_user_mmap_va` into `LIVE_DSO_BASE`).
        if bump_alloc && va_base >= mm_g.next_user_mmap_va && va_base < 0x7000_0000_0000 {
            mm_g.next_user_mmap_va = va_base.saturating_add(aligned_len).saturating_add(ps);
        }
    } else {
        if let Err(errno) = st.demand_aspace.add_anon_vma(vma) {
            return errno as isize;
        }
        if bump_alloc && va_base >= st.next_user_mmap_va && va_base < 0x7000_0000_0000 {
            st.next_user_mmap_va = va_base.saturating_add(aligned_len).saturating_add(ps);
        }
    }
    va_base as isize
}
