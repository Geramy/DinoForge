//! Demand-paged file mapping (`VmoMapFile`) with W^X enforcement and shared-RO dedup.

use super::current_task_ids_and_mm;
use super::file_prefault::prefault_single_file_page;
use super::memfd::map_memfd_vmo;
use super::unmap_ops::unmap_va_range;
use crate::cap::CapObject;
use crate::demand_elf::DemandVma;
use crate::state::{SYSCALL_STATE, VMA_OP_MAPFILE};
use crate::user_elf::{USER_VA_MAX, USER_VA_MIN};
use alloc::string::String;
use alloc::sync::Arc;
use kernel_hal::{Arch, PlatformDevices};
use runtime_abi::syscall::{CapId, CapRights, Errno, MAP_FIXED, PROT_R, PROT_W, PROT_X};

/// `SyscallNr::VmoMapFile` (`a0 = file_handle`, `a1 = file_offset`, `a2 = len`, `a3 = prot_flags`,
/// `a4 = hint_va`, `a5 = map_flags`) -> registers a W^X-checked file-backed or memfd mapping.
pub(crate) fn handle_vmo_map_file<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    let file_cap = CapId(a0 as u32);
    let file_offset = a1;
    let len = a2;
    let prot = a3 as u32;
    let hint_va = a4;
    let map_flags = a5 as u32;

    let max_span = USER_VA_MAX.saturating_sub(USER_VA_MIN);
    if len == 0 || len > max_span {
        return Errno::Inval as isize;
    }
    if prot == 0 || (prot & !(PROT_R | PROT_W | PROT_X)) != 0 {
        return Errno::Inval as isize;
    }
    // Strict W^X enforcement: never permit writable + executable file mappings!
    if (prot & PROT_W) != 0 && (prot & PROT_X) != 0 {
        return Errno::Perm as isize;
    }

    let ps = A::PAGE_SIZE as u64;
    let pages = (len as usize).div_ceil(A::PAGE_SIZE).max(1);
    let mapped_len = (pages as u64).saturating_mul(ps);

    enum MapSource {
        File(String),
        Memfd { vmo_key: u64, rights: CapRights },
    }

    let (caller_pid, caller_tid, task_mm) = current_task_ids_and_mm::<A>();
    let (proc_mm, source, alloc_ptr, dev_ptr, hhdm) = {
        let st = SYSCALL_STATE.lock();
        let proc_mm = task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));
        if st.is_revoked_for(caller_pid) || !st.sandbox_for(caller_pid).allows_vmo_bytes(mapped_len)
        {
            return Errno::Perm as isize;
        }
        let source = match st.caps.get(file_cap, CapRights::READ) {
            Some(entry) => match entry.object {
                CapObject::File { name, name_len, .. } => {
                    let Ok(name_slice) = core::str::from_utf8(&name[..(name_len as usize).min(name.len())])
                    else {
                        return Errno::Inval as isize;
                    };
                    MapSource::File(String::from(name_slice))
                }
                CapObject::Memfd { vmo_key, .. } => MapSource::Memfd {
                    vmo_key,
                    rights: entry.rights,
                },
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        };
        if st.alloc_ptr == 0 {
            return Errno::NoMem as isize;
        }
        (proc_mm, source, st.alloc_ptr, st.devices_ptr, st.hhdm_offset)
    };

    let file_total = match &source {
        MapSource::File(name) => {
            let _ = crate::syscall::fs::flush_path_for_external::<P>(name);
            crate::syscall::fs::fs_stat_file(name)
                .map(|(sz, _, _)| sz)
                .unwrap_or(0)
        }
        MapSource::Memfd { .. } => 0,
    };

    let find_bump_va = |st_ref: &crate::state::ActiveSyscallState| -> Result<u64, isize> {
        if let Some(ref mm) = proc_mm {
            let mm_g = mm.lock();
            let min_va = (mm_g.next_user_mmap_va + ps - 1) & !(ps - 1);
            mm_g.demand_aspace
                .find_free_region(min_va, mapped_len, 0, ps)
                .or_else(|| mm_g.demand_aspace.find_free_region(USER_VA_MIN, mapped_len, 0, ps))
                .ok_or(Errno::NoMem as isize)
        } else {
            let min_va = (st_ref.next_user_mmap_va + ps - 1) & !(ps - 1);
            st_ref
                .demand_aspace
                .find_free_region(min_va, mapped_len, 0, ps)
                .or_else(|| st_ref.demand_aspace.find_free_region(USER_VA_MIN, mapped_len, 0, ps))
                .ok_or(Errno::NoMem as isize)
        }
    };

    let is_fixed = (map_flags & MAP_FIXED) != 0;
    let mut placed_via_bump = hint_va == 0;
    let mut st = SYSCALL_STATE.lock();
    let va_base = if hint_va != 0 {
        let valid_hint = (hint_va & (ps - 1)) == 0
            && hint_va >= USER_VA_MIN
            && hint_va.checked_add(mapped_len).is_some_and(|e| e <= USER_VA_MAX);
        if !valid_hint {
            if is_fixed {
                return Errno::Inval as isize;
            }
            placed_via_bump = true;
            match find_bump_va(&st) {
                Ok(v) => v,
                Err(e) => return e,
            }
        } else {
            let overlaps = if let Some(ref mm) = proc_mm {
                mm.lock().demand_aspace.overlaps(hint_va, hint_va + mapped_len)
            } else {
                st.demand_aspace.overlaps(hint_va, hint_va + mapped_len)
            };
            if overlaps {
                if is_fixed {
                    unmap_va_range::<A>(
                        &mut st,
                        proc_mm.as_ref(),
                        caller_pid,
                        caller_tid,
                        hint_va,
                        hint_va + mapped_len,
                    );
                    hint_va
                } else {
                    placed_via_bump = true;
                    match find_bump_va(&st) {
                        Ok(v) => v,
                        Err(e) => return e,
                    }
                }
            } else {
                hint_va
            }
        }
    } else {
        match find_bump_va(&st) {
            Ok(v) => v,
            Err(e) => return e,
        }
    };

    let name = match source {
        MapSource::Memfd { vmo_key, rights } => {
            return map_memfd_vmo::<A>(
                &mut st,
                proc_mm.as_ref(),
                caller_pid,
                caller_tid,
                va_base,
                file_offset,
                mapped_len,
                prot,
                map_flags,
                rights,
                vmo_key,
                placed_via_bump,
            );
        }
        MapSource::File(name) => name,
    };

    let vma_file_size = file_total.saturating_sub(file_offset).min(len);
    let (vma, add_res) = if let Some(ref mm) = proc_mm {
        let mut mm_g = mm.lock();
        let file_id = mm_g.demand_aspace.register_file_path(&name);
        let vma = DemandVma::new_aligned(
            va_base,
            va_base + mapped_len,
            file_offset,
            vma_file_size,
            len,
            prot,
            file_id,
        );
        let res = mm_g.demand_aspace.add_vma(vma);
        if res.is_ok() {
            mm_g.record_vma_op(VMA_OP_MAPFILE, caller_tid, va_base, mapped_len, prot);
        }
        (vma, res)
    } else {
        let file_id = st.demand_aspace.register_file_path(&name);
        let vma = DemandVma::new_aligned(
            va_base,
            va_base + mapped_len,
            file_offset,
            vma_file_size,
            len,
            prot,
            file_id,
        );
        let res = st.demand_aspace.add_vma(vma);
        (vma, res)
    };
    if let Err(errno) = add_res {
        return errno as isize;
    }

    // Multi-page mappings (> 1 page) stay 100% lazy demand-paged so 100+ MiB files map in O(1)
    // with zero upfront RAM/disk reads; single-page maps prefault immediately.
    if pages == 1 {
        return prefault_single_file_page::<A, P>(
            st,
            proc_mm.as_ref(),
            caller_pid,
            caller_tid,
            va_base,
            mapped_len,
            file_offset,
            vma,
            vma_file_size,
            &name,
            alloc_ptr,
            dev_ptr,
            hhdm,
            placed_via_bump,
        );
    }

    if placed_via_bump {
        if let Some(ref mm) = proc_mm {
            mm.lock().next_user_mmap_va = va_base + mapped_len;
        } else {
            st.next_user_mmap_va = va_base + mapped_len;
        }
    }
    va_base as isize
}
