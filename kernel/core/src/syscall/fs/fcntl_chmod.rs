//! `FsChmod` and POSIX-compatible `fcntl()` over capability descriptors.

use super::cache_flush::sync_write_cache_mount;
use super::fs_io::with_fs_blk;
use super::memfd_ops::{memfd_dup_ro, memfd_fcntl_seals};
use super::write_cache::FILE_WRITE_CACHE;
use super::{
    F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL, FD_CLOEXEC, O_CLOEXEC,
    O_NONBLOCK, read_user_path,
};
use crate::cap::{CapObject, MAX_CAP_PATH_LEN};
use crate::net_runtime::set_inet_socket_nonblocking;
use crate::state::{SYSCALL_STATE, current_caller_pid_registered, resolve_rel_path_string};
use crate::syscall::ipc::{
    current_pid_and_tid, register_cap_for_pid, release_cap_object, retain_cap_object,
    set_eventfd_nonblocking, unix_set_nonblocking,
};
use crate::syscall::pty::{PTY_TABLE, is_dev_ptmx_path, parse_dev_pts_index};
use crate::syscall::sec_perm::try_auto_consent_path;
use alloc::string::String;
use kernel_hal::{HalError, PlatformDevices};
use runtime_abi::syscall::{
    CapId, DF_F_DUPFD_CLOEXEC_RO, Errno, F_ADD_SEALS, F_GET_SEALS,
};

/// `SyscallNr::FsChmod` (`133`): updates POSIX permission bits (`0o7777`) on a file or directory.
/// - `a1 == 0`: `a0` is an open `CapId` (`fchmod`).
/// - `a1 > 0`: `(a0, a1)` is a user path (`chmod`).
/// - `a2`: `mode & 0o7777`.
pub(crate) fn handle_fs_chmod<P: PlatformDevices>(a0: u64, a1: u64, a2: u64) -> isize {
    let mode = (a2 & 0o7777) as u32;
    let caller_pid = current_caller_pid_registered();

    if a1 == 0 {
        let cap_id = CapId(a0 as u32);
        let (path_owned, dev_ptr) = {
            let mut st = SYSCALL_STATE.lock();
            let Some(entry) = st.caps.get_any(cap_id) else {
                return Errno::BadCap as isize;
            };
            let path_owned = match entry.object {
                CapObject::File { name, name_len, .. } => {
                    let s =
                        core::str::from_utf8(&name[..(name_len as usize).min(MAX_CAP_PATH_LEN)])
                            .unwrap_or("");
                    String::from(s)
                }
                CapObject::PipeRead { .. }
                | CapObject::PipeWrite { .. }
                | CapObject::UnixSocket { .. }
                | CapObject::Socket { .. }
                | CapObject::EventFd { .. }
                | CapObject::EpollFd { .. }
                | CapObject::Channel { .. }
                | CapObject::PtyMaster { .. }
                | CapObject::PtySlave { .. }
                | CapObject::Memfd { .. } => return 0,
                _ => return Errno::BadCap as isize,
            };
            if !st.sandbox_for(caller_pid).allows_path(&path_owned, true)
                && let Err(e) = try_auto_consent_path::<P>(&mut st, caller_pid, &path_owned, true)
            {
                return e as isize;
            }
            (path_owned, st.devices_ptr)
        };
        sync_write_cache_mount();
        let in_cache = FILE_WRITE_CACHE.lock().contains(&path_owned);
        let persisted = match with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
            let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
                return Ok(false);
            };
            match fs.chmod(blk, &path_owned, mode) {
                Ok(()) => Ok(true),
                Err(HalError::Unsupported) if in_cache => Ok(false),
                Err(HalError::Unsupported) => Err(Errno::NoEnt as isize),
                Err(HalError::OutOfMemory) => Err(Errno::NoMem as isize),
                Err(_) if in_cache => Ok(false),
                Err(_) => Err(Errno::NoEnt as isize),
            }
        }) {
            Ok(p) => p,
            Err(errno) => return errno,
        };
        let _ = FILE_WRITE_CACHE
            .lock()
            .set_mode(&path_owned, mode, !persisted);
        return if persisted || in_cache {
            0
        } else {
            Errno::NoEnt as isize
        };
    }

    let Some(raw_str) = read_user_path(a0, a1) else {
        return Errno::Inval as isize;
    };
    let (name, dev_ptr) = {
        let mut st = SYSCALL_STATE.lock();
        let Some(name) = resolve_rel_path_string(st.cwd_str_for(caller_pid), &raw_str) else {
            return Errno::Inval as isize;
        };
        if !st.sandbox_for(caller_pid).allows_path(&name, true)
            && let Err(e) = try_auto_consent_path::<P>(&mut st, caller_pid, &name, true)
        {
            return e as isize;
        }
        (name, st.devices_ptr)
    };
    if is_dev_ptmx_path(&name)
        || parse_dev_pts_index(&name).is_some_and(|idx| PTY_TABLE.lock().is_pts_active(idx))
    {
        return 0;
    }
    sync_write_cache_mount();
    let in_cache = FILE_WRITE_CACHE.lock().contains(&name);
    let persisted = match with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return Ok(false);
        };
        match fs.chmod(blk, &name, mode) {
            Ok(()) => Ok(true),
            Err(HalError::Unsupported) if in_cache => Ok(false),
            Err(HalError::Unsupported) => Err(Errno::NoEnt as isize),
            Err(HalError::OutOfMemory) => Err(Errno::NoMem as isize),
            Err(_) if in_cache => Ok(false),
            Err(_) => Err(Errno::NoEnt as isize),
        }
    }) {
        Ok(p) => p,
        Err(errno) => return errno,
    };
    let _ = FILE_WRITE_CACHE.lock().set_mode(&name, mode, !persisted);
    if persisted || in_cache {
        0
    } else {
        Errno::NoEnt as isize
    }
}

/// POSIX-compatible `fcntl()` over capability descriptors (`F_DUPFD`, `F_DUPFD_CLOEXEC`,
/// `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`).
pub fn fcntl_fd(cap_id: CapId, cmd: u32, arg: u64) -> isize {
    let (pid, _) = current_pid_and_tid();
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let cloexec = if cmd == F_DUPFD_CLOEXEC { O_CLOEXEC } else { 0 };
            let (obj, rights, fd_flags, sock_idx_opt) = {
                let st = SYSCALL_STATE.lock();
                let Some(entry) = st.caps.get_any(cap_id) else {
                    return Errno::BadCap as isize;
                };
                let sock_idx_opt = if matches!(entry.object, CapObject::Socket { .. }) {
                    st.find_socket_slot(cap_id)
                } else {
                    None
                };
                (entry.object, entry.rights, cloexec, sock_idx_opt)
            };
            if !matches!(obj, CapObject::Socket { .. }) {
                retain_cap_object(&obj);
            }
            let new_cid = {
                let mut st = SYSCALL_STATE.lock();
                let Some(cid) = st.caps.insert_with_flags(obj, rights, fd_flags) else {
                    drop(st);
                    if !matches!(obj, CapObject::Socket { .. }) {
                        release_cap_object(&obj);
                    }
                    return Errno::NoMem as isize;
                };
                if let Some(sock_idx) = sock_idx_opt {
                    st.retain_socket_alias(sock_idx, cid);
                }
                cid
            };
            register_cap_for_pid(pid, new_cid, obj, rights, fd_flags);
            new_cid.0 as isize
        }
        F_GETFD => {
            let st = SYSCALL_STATE.lock();
            let Some(entry) = st.caps.get_any(cap_id) else {
                return Errno::BadCap as isize;
            };
            if (entry.fd_flags & O_CLOEXEC) != 0 {
                FD_CLOEXEC as isize
            } else {
                0
            }
        }
        F_SETFD => {
            let mut st = SYSCALL_STATE.lock();
            let Some(entry) = st.caps.get_any_mut(cap_id) else {
                return Errno::BadCap as isize;
            };
            if (arg as u32 & FD_CLOEXEC) != 0 {
                entry.fd_flags |= O_CLOEXEC;
            } else {
                entry.fd_flags &= !O_CLOEXEC;
            }
            0
        }
        F_GETFL => {
            let st = SYSCALL_STATE.lock();
            let Some(entry) = st.caps.get_any(cap_id) else {
                return Errno::BadCap as isize;
            };
            let base_flags = match entry.object {
                CapObject::File { flags, .. }
                | CapObject::UnixSocket { flags, .. }
                | CapObject::Memfd { flags, .. } => flags,
                _ => 0,
            };
            (base_flags | (entry.fd_flags & O_NONBLOCK)) as isize
        }
        F_SETFL => {
            let nb = (arg as u32 & O_NONBLOCK) != 0;
            let (obj, sock_idx_opt) = {
                let mut st = SYSCALL_STATE.lock();
                let sock_idx_opt = st.find_socket_slot(cap_id);
                let Some(entry) = st.caps.get_any_mut(cap_id) else {
                    return Errno::BadCap as isize;
                };
                if nb {
                    entry.fd_flags |= O_NONBLOCK;
                } else {
                    entry.fd_flags &= !O_NONBLOCK;
                }
                match entry.object {
                    CapObject::File { ref mut flags, .. }
                    | CapObject::UnixSocket { ref mut flags, .. }
                    | CapObject::Memfd { ref mut flags, .. } => {
                        if nb {
                            *flags |= O_NONBLOCK;
                        } else {
                            *flags &= !O_NONBLOCK;
                        }
                    }
                    _ => {}
                }
                (entry.object, sock_idx_opt)
            };
            match obj {
                CapObject::UnixSocket { sock_id, .. } => unix_set_nonblocking(sock_id, nb),
                CapObject::Socket { .. } => {
                    if let Some(sock_idx) = sock_idx_opt {
                        set_inet_socket_nonblocking(sock_idx, nb);
                    }
                }
                CapObject::EventFd { efd_id } => set_eventfd_nonblocking(efd_id, nb),
                _ => {}
            }
            0
        }
        F_ADD_SEALS | F_GET_SEALS => memfd_fcntl_seals(cap_id, cmd, arg),
        DF_F_DUPFD_CLOEXEC_RO => memfd_dup_ro(cap_id),
        _ => Errno::Inval as isize,
    }
}

/// `SyscallNr::FsFcntl` (`141`): `(cap_id, cmd, arg) -> value_or_cap / -errno`.
pub(crate) fn handle_fs_fcntl(a0: u64, a1: u64, a2: u64) -> isize {
    fcntl_fd(CapId(a0 as u32), a1 as u32, a2)
}
