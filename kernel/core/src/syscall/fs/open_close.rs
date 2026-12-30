//! `FsOpen`, `FsClose`, `FsGetCwd`, and `FsChdir` syscall handlers.

use super::cache_flush::{flush_path_from_cache, make_cache_room, sync_write_cache_mount};
use super::flock_ioctl::release_flocks_for_cap;
use super::fs_io::{fs_explicit_mode, fs_is_mounted, with_fs_blk, with_fs_ref};
use super::write_cache::FILE_WRITE_CACHE;
use super::{O_CLOEXEC, O_NONBLOCK, copy_path_into_256, read_user_path};
use crate::cap::{CapObject, MAX_CAP_PATH_LEN};
use crate::net_runtime::close_inet_socket;
use crate::state::{
    CHANNELS, PIPES, SYSCALL_STATE, current_caller_pid_registered, resolve_abs_cwd_string,
    resolve_rel_path_string, valid_user_range,
};
use crate::syscall::ipc::{
    close_epoll, close_eventfd, current_pid_and_tid, notify_epoll_channel_ready,
    notify_epoll_pipe_ready, notify_epoll_pty_ready, register_cap_for_pid, remove_cap_for_pid,
    unix_close,
};
use crate::syscall::pty::{PTY_TABLE, is_dev_ptmx_path, parse_dev_pts_index};
use crate::syscall::sec_perm::try_auto_consent_path;
use alloc::vec::Vec;
use kernel_dino_fs::{INODE_DIR, INODE_FILE};
use kernel_hal::{HalError, PlatformDevices};
use runtime_abi::syscall::{
    CapId, CapRights, Errno, FS_MODE_VALID, FS_OPEN_CREATE, FS_OPEN_EXCL, FS_OPEN_READ,
    FS_OPEN_TRUNC, FS_OPEN_WRITE,
};

pub(crate) fn handle_fs_open<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let Some(raw_str) = read_user_path(a0, a1) else {
        return Errno::Inval as isize;
    };
    let flags = a2 as u32;
    let write_req = (a2 & (FS_OPEN_WRITE | FS_OPEN_CREATE | FS_OPEN_TRUNC)) != 0;
    let (pid, _) = current_pid_and_tid();
    let caller_pid = current_caller_pid_registered();

    let mut st = SYSCALL_STATE.lock();
    let Some(name) = resolve_rel_path_string(st.cwd_str_for(caller_pid), &raw_str) else {
        return Errno::Inval as isize;
    };
    let Some((name_arr, name_len)) = copy_path_into_256(&name) else {
        return Errno::Inval as isize;
    };
    if !st.sandbox_for(caller_pid).allows_path(&name, write_req)
        && let Err(e) = try_auto_consent_path::<P>(&mut st, caller_pid, &name, write_req)
    {
        return e as isize;
    }

    let owner_pid = if caller_pid != 0 { caller_pid } else { pid };
    let fd_flags = flags & (O_CLOEXEC | O_NONBLOCK);
    if is_dev_ptmx_path(&name) {
        drop(st);
        let pty_id = match PTY_TABLE.lock().open_master(owner_pid.max(1)) {
            Ok((id, _)) => id,
            Err(e) => return e as isize,
        };
        let obj = CapObject::PtyMaster { pty_id };
        let rights = CapRights(CapRights::READ.0 | CapRights::WRITE.0 | CapRights::TRANSFER.0);
        let cid = {
            let mut st = SYSCALL_STATE.lock();
            match st.caps.insert_with_flags(obj, rights, fd_flags) {
                Some(cid) => cid,
                None => {
                    drop(st);
                    let _ = PTY_TABLE.lock().close_end(pty_id, true);
                    return Errno::NoMem as isize;
                }
            }
        };
        register_cap_for_pid(pid, cid, obj, rights, fd_flags);
        return cid.0 as isize;
    }
    if let Some(pts_idx) = parse_dev_pts_index(&name) {
        drop(st);
        let pty_id = match PTY_TABLE.lock().open_slave(pts_idx, owner_pid.max(1)) {
            Ok(id) => id,
            Err(e) => return e as isize,
        };
        let obj = CapObject::PtySlave { pty_id };
        let rights = CapRights(CapRights::READ.0 | CapRights::WRITE.0 | CapRights::TRANSFER.0);
        let cid = {
            let mut st = SYSCALL_STATE.lock();
            match st.caps.insert_with_flags(obj, rights, fd_flags) {
                Some(cid) => cid,
                None => {
                    drop(st);
                    let _ = PTY_TABLE.lock().close_end(pty_id, false);
                    return Errno::NoMem as isize;
                }
            }
        };
        register_cap_for_pid(pid, cid, obj, rights, fd_flags);
        notify_epoll_pty_ready(pty_id);
        return cid.0 as isize;
    }

    let dev_ptr = st.devices_ptr;
    drop(st);

    // Virtual read-only kernel boot diagnostic files (always readable even if DinoFS failed to mount).
    if matches!(name.as_str(), "proc/bootdiag" | "proc/bootlog") {
        if write_req {
            return Errno::Perm as isize;
        }
        let rights = CapRights(CapRights::READ.0 | CapRights::TRANSFER.0);
        let obj = CapObject::File { name: name_arr, name_len, flags, offset: 0 };
        let cid = {
            let mut st = SYSCALL_STATE.lock();
            let Some(cid) = st.caps.insert_with_flags(obj, rights, fd_flags) else {
                return Errno::NoMem as isize;
            };
            cid
        };
        register_cap_for_pid(pid, cid, obj, rights, fd_flags);
        return cid.0 as isize;
    }

    sync_write_cache_mount();
    let cached_exists = FILE_WRITE_CACHE.lock().contains(&name);
    let fs_meta = match with_fs_ref(|fs| fs.map(|f| f.stat_file_ex(&name))) {
        Some(meta) => meta,
        None => return Errno::NoEnt as isize,
    };
    let exists = cached_exists || fs_meta.is_some();
    if (a2 & FS_OPEN_CREATE) != 0 && (a2 & FS_OPEN_EXCL) != 0 && exists {
        return Errno::Exist as isize;
    }
    if (a2 & FS_OPEN_CREATE) == 0 && !exists {
        return Errno::NoEnt as isize;
    }
    if (a2 & FS_OPEN_CREATE) != 0 && !exists {
        let explicit_mode = if (a3 & FS_MODE_VALID) != 0 {
            Some((a3 & 0o7777) as u32)
        } else {
            None
        };
        let create_res = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
            let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
                return Ok(false);
            };
            fs.write_file_with_mode(blk, &name, &[], 0, explicit_mode)
                .map(|()| true)
        });
        let persisted_empty = match create_res {
            Ok(p) => p,
            Err(HalError::OutOfMemory) => return Errno::NoMem as isize,
            Err(HalError::Unsupported) => return Errno::Inval as isize,
            Err(_) => return Errno::NoEnt as isize,
        };
        sync_write_cache_mount();
        if make_cache_room::<P>(None, 0, true).is_ok() {
            FILE_WRITE_CACHE.lock().insert_new(
                &name,
                Vec::new(),
                !persisted_empty,
                explicit_mode,
            );
        }
    } else if (a2 & FS_OPEN_TRUNC) != 0 && write_req && exists {
        if fs_meta.is_some_and(|(_, _, kind, _, _)| kind != INODE_FILE) {
            return Errno::Perm as isize;
        }
        let nlink = fs_meta.map(|(_, _, _, nl, _)| nl).unwrap_or(1);
        if nlink > 1 {
            let _ = flush_path_from_cache::<P>(&name, true);
            with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
                if let (Some(fs), Some(blk)) = (fs_opt, blk_opt) {
                    let _ = fs.truncate_file(blk, &name, 0);
                }
            });
        } else {
            let cached_len = FILE_WRITE_CACHE.lock().entry_len(&name);
            if let Some(old_cached) = cached_len {
                let _ = FILE_WRITE_CACHE
                    .lock()
                    .truncate_existing(&name, 0, old_cached > 0);
            } else {
                let old_size = fs_meta.map(|(sz, _, _, _, _)| sz).unwrap_or(0);
                let cur_mode = fs_explicit_mode(&name);
                if make_cache_room::<P>(None, 0, true).is_ok() {
                    FILE_WRITE_CACHE.lock().insert_new(
                        &name,
                        Vec::new(),
                        old_size > 0,
                        cur_mode,
                    );
                } else if old_size > 0 {
                    with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
                        if let (Some(fs), Some(blk)) = (fs_opt, blk_opt) {
                            let _ = fs.truncate_file(blk, &name, 0);
                        }
                    });
                }
            }
        }
    }
    let mut rights = CapRights::TRANSFER.0;
    if (a2 & FS_OPEN_READ) != 0 {
        rights |= CapRights::READ.0;
    }
    if (a2 & FS_OPEN_WRITE) != 0 || (a2 & FS_OPEN_CREATE) != 0 {
        rights |= CapRights::WRITE.0;
    }
    let fd_flags = flags & (O_CLOEXEC | O_NONBLOCK);
    let obj = CapObject::File {
        name: name_arr,
        name_len,
        flags,
        offset: 0,
    };
    let cid = {
        let mut st = SYSCALL_STATE.lock();
        let Some(cid) = st.caps.insert_with_flags(obj, CapRights(rights), fd_flags) else {
            return Errno::NoMem as isize;
        };
        cid
    };
    register_cap_for_pid(pid, cid, obj, CapRights(rights), fd_flags);
    cid.0 as isize
}

pub(crate) fn handle_fs_get_cwd(a0: u64, a1: u64) -> isize {
    if a1 == 0 {
        return Errno::Inval as isize;
    }
    let check_len = a1.min(65536);
    if !valid_user_range(a0, check_len, 65536) {
        return Errno::Inval as isize;
    }
    let caller_pid = current_caller_pid_registered();
    let st = SYSCALL_STATE.lock();
    let cwd = st.cwd_str_for(caller_pid);
    let buf_cap = a1 as usize;
    if buf_cap < cwd.len() {
        // -ERANGE (34) so POSIX/musl getcwd() can grow or detect insufficient buffer.
        return -34;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(cwd.as_ptr(), a0 as *mut u8, cwd.len());
        if buf_cap > cwd.len() {
            core::ptr::write((a0 as *mut u8).add(cwd.len()), 0);
        }
    }
    cwd.len() as isize
}

pub(crate) fn handle_fs_chdir(a0: u64, a1: u64) -> isize {
    let Some(raw_str) = read_user_path(a0, a1) else {
        return Errno::Inval as isize;
    };
    if raw_str.is_empty() {
        return Errno::Inval as isize;
    }
    let caller_pid = current_caller_pid_registered();
    let next_abs = {
        let st = SYSCALL_STATE.lock();
        let Some(next_abs) = resolve_abs_cwd_string(st.cwd_str_for(caller_pid), &raw_str) else {
            return Errno::Inval as isize;
        };
        if next_abs.len() > MAX_CAP_PATH_LEN {
            return Errno::Inval as isize;
        }
        if next_abs.len() > 1 && !st.sandbox_for(caller_pid).allows_path(&next_abs[1..], false) {
            return Errno::Perm as isize;
        }
        next_abs
    };
    if next_abs.len() > 1 {
        let rel = &next_abs[1..];
        let dir_status = with_fs_ref(|fs_opt| {
            let Some(fs) = fs_opt else {
                return Ok(());
            };
            match fs.stat_file(rel) {
                Some((_, _, kind)) if kind == INODE_DIR => Ok(()),
                Some(_) => Err(Errno::Inval as isize),
                None => {
                    let has_child = fs.inodes.iter().any(|ino| {
                        if ino.in_use == 0 {
                            return false;
                        }
                        let n = ino.name_str();
                        n.len() > rel.len()
                            && n.starts_with(rel)
                            && n.as_bytes()[rel.len()] == b'/'
                    });
                    if has_child {
                        Ok(())
                    } else {
                        Err(Errno::NoEnt as isize)
                    }
                }
            }
        });
        if let Err(errno) = dir_status {
            return errno;
        }
    }
    SYSCALL_STATE.lock().set_cwd_str_for(caller_pid, &next_abs);
    0
}

pub(crate) fn handle_fs_close<P: PlatformDevices>(a0: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    let (pid, _) = current_pid_and_tid();
    let (close_sock_idx, removed, _dev_ptr) = {
        let mut st = SYSCALL_STATE.lock();
        let close_sock_idx = st.release_socket_cap_ref(cap_id);
        let removed = st.caps.remove(cap_id);
        (close_sock_idx, removed, st.devices_ptr)
    };
    if let Some(ref entry) = removed
        && let CapObject::File { name, name_len, .. } = entry.object
        && let Ok(fname) =
            core::str::from_utf8(&name[..(name_len as usize).min(MAX_CAP_PATH_LEN)])
    {
        sync_write_cache_mount();
        if fs_is_mounted() {
            let _ = flush_path_from_cache::<P>(fname, true);
        } else {
            FILE_WRITE_CACHE.lock().remove(fname);
        }
    }
    remove_cap_for_pid(pid, cap_id);
    release_flocks_for_cap(pid, cap_id);
    match removed {
        Some(entry) => {
            match entry.object {
                CapObject::Channel { channel_id } => {
                    let _ = CHANNELS.lock().close(channel_id);
                    notify_epoll_channel_ready(channel_id);
                }
                CapObject::PipeRead { pipe_id } => {
                    let _ = PIPES.lock().close_read(pipe_id);
                    notify_epoll_pipe_ready(pipe_id);
                }
                CapObject::PipeWrite { pipe_id } => {
                    let _ = PIPES.lock().close_write(pipe_id);
                    notify_epoll_pipe_ready(pipe_id);
                }
                CapObject::EventFd { efd_id } => {
                    close_eventfd(efd_id);
                }
                CapObject::UnixSocket { sock_id, .. } => {
                    unix_close(sock_id);
                }
                CapObject::Socket { .. } => {
                    if let Some(sock_idx) = close_sock_idx {
                        close_inet_socket(sock_idx);
                    }
                }
                CapObject::EpollFd { ep_id, .. } => {
                    close_epoll(ep_id);
                }
                CapObject::PtyMaster { pty_id } => {
                    let _ = PTY_TABLE.lock().close_end(pty_id, true);
                    notify_epoll_pty_ready(pty_id);
                }
                CapObject::PtySlave { pty_id } => {
                    let _ = PTY_TABLE.lock().close_end(pty_id, false);
                    notify_epoll_pty_ready(pty_id);
                }
                CapObject::Memfd { vmo_key, .. } => {
                    SYSCALL_STATE.lock().release_memfd_ref(vmo_key);
                }
                _ => {}
            }
            0
        }
        None => Errno::BadCap as isize,
    }
}
