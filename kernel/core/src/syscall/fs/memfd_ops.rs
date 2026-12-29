//! Filesystem, truncate, sealing, and read-only dup operations over `CapObject::Memfd`.

use super::O_CLOEXEC;
use crate::cap::CapObject;
use crate::mm::frame::{BitmapFrameAllocator, LockedFrameAllocator};
use crate::state::{SYSCALL_STATE, current_caller_pid_registered};
use crate::syscall::ipc::{current_pid_and_tid, register_cap_for_pid};
use kernel_dino_fs::INODE_FILE;
use kernel_hal::FrameAllocator;
use runtime_abi::syscall::{
    CapId, CapRights, Errno, F_ADD_SEALS, F_GET_SEALS, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK,
    F_SEAL_WRITE, FileStat, PROT_W, SEEK_CUR, SEEK_END, SEEK_SET,
};

#[inline]
fn zero_phys_range(hhdm: u64, pa: u64, start: usize, len: usize) {
    if len == 0 {
        return;
    }
    unsafe {
        core::ptr::write_bytes((hhdm + pa) as *mut u8, 0, start + len);
    }
}

#[inline]
fn zero_phys_slice(hhdm: u64, pa: u64, start: usize, len: usize) {
    if len == 0 {
        return;
    }
    unsafe {
        core::ptr::write_bytes(((hhdm + pa) as *mut u8).add(start), 0, len);
    }
}

pub(super) fn memfd_stat(vmo_key: u64) -> Option<(FileStat, u32)> {
    let st = SYSCALL_STATE.lock();
    let b = st.vmo_store.get(&vmo_key)?;
    Some((
        FileStat {
            size_bytes: b.size_bytes,
            crc32c: 0,
            kind: INODE_FILE as u32,
        },
        0o600,
    ))
}

pub(super) fn memfd_read(
    cap_id: CapId,
    vmo_key: u64,
    cur_offset: u64,
    a3: u64,
    user_out: &mut [u8],
) -> isize {
    let use_cursor = a3 == 0 || a3 == u64::MAX;
    let read_offset = if use_cursor {
        cur_offset as usize
    } else {
        a3 as usize
    };
    let mut st = SYSCALL_STATE.lock();
    let hhdm = st.hhdm_offset;
    let Some(b) = st.vmo_store.get(&vmo_key) else {
        return Errno::BadCap as isize;
    };
    let total = b.size_bytes as usize;
    if read_offset >= total || user_out.is_empty() {
        return 0;
    }
    let ps = b.page_size.max(4096);
    let to_read = (total - read_offset).min(user_out.len());
    let mut copied = 0usize;
    while copied < to_read {
        let pos = read_offset + copied;
        let pg = pos / ps;
        let pg_off = pos % ps;
        let chunk = (ps - pg_off).min(to_read - copied);
        if let Some(Some(pa)) = b.pages.get(pg) {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    ((hhdm + pa.as_u64()) as *const u8).add(pg_off),
                    user_out.as_mut_ptr().add(copied),
                    chunk,
                );
            }
        } else {
            user_out[copied..copied + chunk].fill(0);
        }
        copied += chunk;
    }
    if use_cursor
        && let Some(entry) = st.caps.get_mut(cap_id, CapRights::READ)
        && let CapObject::Memfd { ref mut offset, .. } = entry.object
    {
        *offset = cur_offset.saturating_add(copied as u64);
    }
    copied as isize
}

pub(super) fn memfd_write(
    cap_id: CapId,
    vmo_key: u64,
    cur_offset: u64,
    data: &[u8],
) -> isize {
    if data.is_empty() {
        return 0;
    }
    let pos = cur_offset as usize;
    let Some(end) = pos.checked_add(data.len()) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid_registered();
    let mut st = SYSCALL_STATE.lock();
    let alloc_ptr = st.alloc_ptr;
    let hhdm = st.hhdm_offset;
    if alloc_ptr == 0 {
        return Errno::NoMem as isize;
    }
    if !st.sandbox_for(caller_pid).allows_vmo_bytes(end as u64) {
        return Errno::Perm as isize;
    }
    let mut alloc = LockedFrameAllocator(unsafe { &*(alloc_ptr as *const BitmapFrameAllocator) });
    let Some(b) = st.vmo_store.get_mut(&vmo_key) else {
        return Errno::BadCap as isize;
    };
    if (b.seals & F_SEAL_WRITE) != 0 {
        return Errno::Perm as isize;
    }
    if end as u64 > b.size_bytes && (b.seals & F_SEAL_GROW) != 0 {
        return Errno::Perm as isize;
    }
    let ps = b.page_size.max(4096);
    let need_pages = end.div_ceil(ps);
    if b.pages.len() < need_pages {
        b.pages.resize(need_pages, None);
    }
    let mut wrote = 0usize;
    while wrote < data.len() {
        let cur = pos + wrote;
        let pg = cur / ps;
        let pg_off = cur % ps;
        let chunk = (ps - pg_off).min(data.len() - wrote);
        let pa = if let Some(existing) = b.pages[pg] {
            existing
        } else {
            let Some(fresh) = alloc.alloc_frame() else {
                return Errno::NoMem as isize;
            };
            zero_phys_range(hhdm, fresh.as_u64(), 0, ps);
            b.pages[pg] = Some(fresh);
            fresh
        };
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr().add(wrote),
                ((hhdm + pa.as_u64()) as *mut u8).add(pg_off),
                chunk,
            );
        }
        wrote += chunk;
    }
    if end as u64 > b.size_bytes {
        b.size_bytes = end as u64;
    }
    if let Some(entry) = st.caps.get_mut(cap_id, CapRights::WRITE)
        && let CapObject::Memfd { ref mut offset, .. } = entry.object
    {
        *offset = end as u64;
    }
    wrote as isize
}

pub(super) fn memfd_seek(
    cap_id: CapId,
    vmo_key: u64,
    cur_offset: u64,
    delta: i64,
    whence: u32,
) -> isize {
    let mut st = SYSCALL_STATE.lock();
    let Some(file_size) = st.vmo_store.get(&vmo_key).map(|b| b.size_bytes) else {
        return Errno::BadCap as isize;
    };
    let new_off_i128 = match whence {
        SEEK_SET => delta as i128,
        SEEK_CUR => (cur_offset as i128) + (delta as i128),
        SEEK_END => (file_size as i128) + (delta as i128),
        _ => return Errno::Inval as isize,
    };
    if new_off_i128 < 0 || new_off_i128 > (isize::MAX as i128) {
        return Errno::Inval as isize;
    }
    let new_off = new_off_i128 as u64;
    if let Some(entry) = st.caps.get_mut(cap_id, CapRights::NONE)
        && let CapObject::Memfd { ref mut offset, .. } = entry.object
    {
        *offset = new_off;
    }
    new_off as isize
}

pub(super) fn memfd_truncate(cap_id: CapId, vmo_key: u64, new_len: usize) -> isize {
    let caller_pid = current_caller_pid_registered();
    let mut st = SYSCALL_STATE.lock();
    let Some(entry) = st.caps.get_any(cap_id) else {
        return Errno::BadCap as isize;
    };
    if !entry.rights.contains(CapRights::WRITE) {
        return Errno::Perm as isize;
    }
    let alloc_ptr = st.alloc_ptr;
    let hhdm = st.hhdm_offset;
    let Some(old_len) = st.vmo_store.get(&vmo_key).map(|b| b.size_bytes as usize) else {
        return Errno::BadCap as isize;
    };
    if new_len > old_len && !st.sandbox_for(caller_pid).allows_vmo_bytes(new_len as u64) {
        return Errno::Perm as isize;
    }
    let b = st.vmo_store.get_mut(&vmo_key).unwrap();
    if (b.seals & F_SEAL_WRITE) != 0 {
        return Errno::Perm as isize;
    }
    if new_len < old_len && (b.seals & F_SEAL_SHRINK) != 0 {
        return Errno::Perm as isize;
    }
    if new_len > old_len && (b.seals & F_SEAL_GROW) != 0 {
        return Errno::Perm as isize;
    }
    let ps = b.page_size.max(4096);
    let new_pages = new_len.div_ceil(ps);
    if new_len >= old_len {
        if b.pages.len() < new_pages {
            b.pages.resize(new_pages, None);
        }
        b.size_bytes = new_len as u64;
        return 0;
    }

    if new_len > 0 && (new_len % ps) != 0 {
        let tail_pg = new_len / ps;
        let tail_off = new_len % ps;
        if let Some(Some(pa)) = b.pages.get(tail_pg) {
            zero_phys_slice(hhdm, pa.as_u64(), tail_off, ps - tail_off);
        }
    }
    b.size_bytes = new_len as u64;
    if b.map_refcount == 0 {
        if alloc_ptr != 0 && b.pages.len() > new_pages {
            let mut alloc =
                LockedFrameAllocator(unsafe { &*(alloc_ptr as *const BitmapFrameAllocator) });
            for pa in b.pages.drain(new_pages..).flatten() {
                alloc.dealloc_frame(pa);
            }
        } else {
            b.pages.truncate(new_pages);
        }
    } else {
        for slot in b.pages.iter().skip(new_pages) {
            if let Some(pa) = slot {
                zero_phys_slice(hhdm, pa.as_u64(), 0, ps);
            }
        }
    }
    0
}

pub(super) fn memfd_fcntl_seals(cap_id: CapId, cmd: u32, arg: u64) -> isize {
    let mut st = SYSCALL_STATE.lock();
    let Some(entry) = st.caps.get_any(cap_id) else {
        return Errno::BadCap as isize;
    };
    let CapObject::Memfd { vmo_key, .. } = entry.object else {
        return Errno::Inval as isize;
    };
    let cap_rights = entry.rights;
    if cmd == F_GET_SEALS {
        return st
            .vmo_store
            .get(&vmo_key)
            .map(|b| b.seals as isize)
            .unwrap_or(Errno::BadCap as isize);
    }
    if cmd != F_ADD_SEALS {
        return Errno::Inval as isize;
    }
    if !cap_rights.contains(CapRights::WRITE) {
        return Errno::Perm as isize;
    }
    let add_mask = arg as u32;
    let valid_mask = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    if (add_mask & !valid_mask) != 0 {
        return Errno::Inval as isize;
    }
    let Some(existing_seals) = st.vmo_store.get(&vmo_key).map(|b| b.seals) else {
        return Errno::BadCap as isize;
    };
    if (existing_seals & F_SEAL_SEAL) != 0 {
        return Errno::Perm as isize;
    }
    if (add_mask & F_SEAL_WRITE) != 0 && (existing_seals & F_SEAL_WRITE) == 0 {
        let mut has_writable_map = false;
        for (&va_base, &(vk, _, _)) in &st.va_to_vmo {
            if vk == vmo_key
                && st
                    .demand_aspace
                    .find_vma(va_base)
                    .is_some_and(|v| (v.flags & PROT_W) != 0)
            {
                has_writable_map = true;
                break;
            }
        }
        if !has_writable_map {
            for pcb in st.processes.values() {
                let mm_g = pcb.mm.lock();
                for (&va_base, &(vk, _, _)) in &mm_g.mapped_vmos {
                    if vk == vmo_key
                        && mm_g
                            .demand_aspace
                            .find_vma(va_base)
                            .is_some_and(|v| (v.flags & PROT_W) != 0)
                    {
                        has_writable_map = true;
                        break;
                    }
                }
                if has_writable_map {
                    break;
                }
            }
        }
        if has_writable_map {
            return Errno::Busy as isize;
        }
    }
    if let Some(b) = st.vmo_store.get_mut(&vmo_key) {
        b.seals |= add_mask;
    }
    0
}

pub(super) fn memfd_dup_ro(cap_id: CapId) -> isize {
    let (pid, _) = current_pid_and_tid();
    let (new_cid, new_obj, ro_rights) = {
        let mut st = SYSCALL_STATE.lock();
        let Some(entry) = st.caps.get_any(cap_id) else {
            return Errno::BadCap as isize;
        };
        let CapObject::Memfd { vmo_key, flags, .. } = entry.object else {
            return Errno::Inval as isize;
        };
        if !st.vmo_store.contains_key(&vmo_key) {
            return Errno::BadCap as isize;
        }
        let ro_rights = CapRights(entry.rights.0 & !CapRights::WRITE.0);
        let new_obj = CapObject::Memfd {
            vmo_key,
            flags,
            offset: 0,
        };
        st.retain_memfd_ref(vmo_key);
        let Some(new_cid) = st.caps.insert_with_flags(new_obj, ro_rights, O_CLOEXEC) else {
            st.release_memfd_ref(vmo_key);
            return Errno::NoMem as isize;
        };
        (new_cid, new_obj, ro_rights)
    };
    register_cap_for_pid(pid, new_cid, new_obj, ro_rights, O_CLOEXEC);
    new_cid.0 as isize
}
