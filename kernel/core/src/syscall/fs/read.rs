//! Unified `FsRead` (DinoFS + write cache + pipes + PTYs + sockets + channels) and `FsSeek`.

use super::cache_flush::sync_write_cache_mount;
use super::fs_io::{fs_read_file_range, fs_stat_file};
use super::memfd_ops::{memfd_read, memfd_seek};
use super::write_cache::FILE_WRITE_CACHE;
use super::{O_NONBLOCK, fs_io_chunk_limit};
use crate::cap::{CapObject, MAX_CAP_PATH_LEN};
use crate::net_runtime::net_socket_recv_bytes;
use crate::state::{CHANNELS, PIPES, SYSCALL_STATE, valid_user_range};
use crate::syscall::ipc::{
    notify_epoll_channel_ready, notify_epoll_pipe_ready, notify_epoll_pty_ready, read_eventfd,
    unix_recv_bytes,
};
use crate::syscall::pty::PTY_TABLE;
use alloc::string::String;
use kernel_hal::{HalError, PlatformDevices};
use runtime_abi::syscall::{CapId, CapRights, Errno, SEEK_CUR, SEEK_END, SEEK_SET};

use super::zc_blk::{try_zc_fs_read_mapped_io, zc_blk_io_active};

fn advance_read_cursor(cap_id: CapId, cur_offset: u64, n: usize) {
    let mut st = SYSCALL_STATE.lock();
    if let Some(entry) = st.caps.get_mut(cap_id, CapRights::READ)
        && let CapObject::File { ref mut offset, .. } = entry.object
    {
        *offset = cur_offset.saturating_add(n as u64);
    }
}

pub(crate) fn handle_fs_read<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    if !valid_user_range(a1, a2, fs_io_chunk_limit()) {
        return Errno::Inval as isize;
    }
    let user_out = unsafe { core::slice::from_raw_parts_mut(a1 as *mut u8, a2 as usize) };
    let cap_id = CapId(a0 as u32);
    let (name_owned, cur_offset, dev_ptr, alloc_ptr) = {
        let st = SYSCALL_STATE.lock();
        let (name_arr, name_len, cur_offset) = match st.caps.get(cap_id, CapRights::READ) {
            Some(entry) => match entry.object {
                CapObject::PipeRead { pipe_id } => {
                    drop(st);
                    let read_res = PIPES.lock().read(pipe_id, user_out);
                    return match read_res {
                        Ok(n) => {
                            notify_epoll_pipe_ready(pipe_id);
                            n as isize
                        }
                        Err(e) => e.to_errno() as isize,
                    };
                }
                CapObject::PtyMaster { pty_id } => {
                    drop(st);
                    let read_res = PTY_TABLE.lock().master_read(pty_id, user_out);
                    return match read_res {
                        Ok(n) => {
                            notify_epoll_pty_ready(pty_id);
                            n as isize
                        }
                        Err(e) => e as isize,
                    };
                }
                CapObject::PtySlave { pty_id } => {
                    drop(st);
                    let read_res = PTY_TABLE.lock().slave_read(pty_id, user_out);
                    return match read_res {
                        Ok(n) => {
                            notify_epoll_pty_ready(pty_id);
                            n as isize
                        }
                        Err(e) => e as isize,
                    };
                }
                CapObject::EventFd { efd_id } => {
                    let nb = (entry.fd_flags & O_NONBLOCK) != 0;
                    drop(st);
                    if user_out.len() < 8 {
                        return Errno::Inval as isize;
                    }
                    return match read_eventfd(efd_id, nb) {
                        Ok(v) => {
                            user_out[..8].copy_from_slice(&v.to_le_bytes());
                            8
                        }
                        Err(e) => e as isize,
                    };
                }
                CapObject::UnixSocket { sock_id, flags } => {
                    let nb = ((flags | entry.fd_flags) & O_NONBLOCK) != 0;
                    drop(st);
                    return match unix_recv_bytes(sock_id, user_out, nb, 0) {
                        Ok(n) => n as isize,
                        Err(e) => e as isize,
                    };
                }
                CapObject::Socket { .. } => {
                    let Some(sock_idx) = st.find_socket_slot(cap_id) else {
                        return Errno::BadCap as isize;
                    };
                    drop(st);
                    return match net_socket_recv_bytes(sock_idx, user_out) {
                        Ok(n) => n as isize,
                        Err(e) => e as isize,
                    };
                }
                CapObject::Channel { channel_id } => {
                    drop(st);
                    let recv_res = CHANNELS.lock().recv(channel_id, user_out, &mut []);
                    return match recv_res {
                        Ok((n, _)) => {
                            notify_epoll_channel_ready(channel_id);
                            n as isize
                        }
                        Err(e) => e.to_errno() as isize,
                    };
                }
                CapObject::File {
                    name,
                    name_len,
                    offset,
                    ..
                } => (name, name_len as usize, offset),
                CapObject::Memfd {
                    vmo_key, offset, ..
                } => {
                    drop(st);
                    return memfd_read(cap_id, vmo_key, offset, a3, user_out);
                }
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        };
        let name = match core::str::from_utf8(&name_arr[..name_len.min(MAX_CAP_PATH_LEN)]) {
            Ok(n) => String::from(n),
            Err(_) => return Errno::Inval as isize,
        };
        (name, cur_offset, st.devices_ptr, st.alloc_ptr)
    };

    let use_cursor = a3 == 0 || a3 == u64::MAX;
    let read_offset = if use_cursor {
        cur_offset as usize
    } else {
        a3 as usize
    };
    if name_owned == "proc/bootdiag" || name_owned == "proc/bootlog" {
        let mut snap = if name_owned == "proc/bootdiag" {
            alloc::vec![0u8; kernel_hal::KERNEL_BOOT_DIAG_CAPACITY]
        } else {
            alloc::vec![0u8; kernel_hal::KERNEL_BOOT_LOG_CAPACITY]
        };
        let total = if name_owned == "proc/bootdiag" {
            kernel_hal::boot_log::snapshot_diag(&mut snap)
        } else {
            kernel_hal::boot_log::snapshot(&mut snap).0
        };
        let n = if read_offset < total {
            let take = (total - read_offset).min(user_out.len());
            user_out[..take].copy_from_slice(&snap[read_offset..read_offset + take]);
            take
        } else {
            0
        };
        if use_cursor {
            advance_read_cursor(cap_id, cur_offset, n);
        }
        return n as isize;
    }
    sync_write_cache_mount();
    let cached_read = FILE_WRITE_CACHE
        .lock()
        .read_range(&name_owned, read_offset, user_out);
    if let Some(n) = cached_read {
        if use_cursor {
            advance_read_cursor(cap_id, cur_offset, n);
        }
        return n as isize;
    }

    if zc_blk_io_active()
        && let Some(zc_done) =
            try_zc_fs_read_mapped_io(&name_owned, read_offset, a1, user_out.len(), alloc_ptr)
    {
        let mut total_read = zc_done;
        let fsize = fs_stat_file(&name_owned).map(|(s, _, _)| s as usize).unwrap_or(0);
        if total_read < user_out.len()
            && read_offset + total_read < fsize
            && let Ok(tail_n) = fs_read_file_range::<P>(
                dev_ptr,
                &name_owned,
                read_offset + total_read,
                &mut user_out[total_read..],
            )
        {
            total_read += tail_n;
        }
        if use_cursor {
            advance_read_cursor(cap_id, cur_offset, total_read);
        }
        return total_read as isize;
    }

    match fs_read_file_range::<P>(dev_ptr, &name_owned, read_offset, user_out) {
        Ok(n) => {
            if use_cursor {
                advance_read_cursor(cap_id, cur_offset, n);
            }
            n as isize
        }
        Err(HalError::Unsupported) => Errno::Perm as isize,
        Err(_) => Errno::NoEnt as isize,
    }
}

pub(crate) fn handle_fs_seek(a0: u64, a1: u64, a2: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    let delta = a1 as i64;
    let whence = a2 as u32;
    let (name_owned, cur_offset) = {
        let st = SYSCALL_STATE.lock();
        let (name_arr, name_len, cur_offset) = match st.caps.get(cap_id, CapRights::NONE) {
            Some(entry) => match entry.object {
                CapObject::File {
                    name,
                    name_len,
                    offset,
                    ..
                } => (name, name_len as usize, offset),
                CapObject::Memfd {
                    vmo_key, offset, ..
                } => {
                    drop(st);
                    return memfd_seek(cap_id, vmo_key, offset, delta, whence);
                }
                CapObject::PipeRead { .. }
                | CapObject::PipeWrite { .. }
                | CapObject::EventFd { .. }
                | CapObject::UnixSocket { .. }
                | CapObject::Socket { .. }
                | CapObject::EpollFd { .. } => {
                    return Errno::Inval as isize;
                }
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        };
        let name = match core::str::from_utf8(&name_arr[..name_len.min(MAX_CAP_PATH_LEN)]) {
            Ok(n) => String::from(n),
            Err(_) => return Errno::Inval as isize,
        };
        (name, cur_offset)
    };
    sync_write_cache_mount();
    let cached_size = FILE_WRITE_CACHE
        .lock()
        .stat(&name_owned)
        .map(|(sz, _, _)| sz);
    let file_size = cached_size
        .unwrap_or_else(|| fs_stat_file(&name_owned).map(|(sz, _, _)| sz).unwrap_or(0));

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
    let mut st = SYSCALL_STATE.lock();
    if let Some(entry) = st.caps.get_mut(cap_id, CapRights::NONE)
        && let CapObject::File { ref mut offset, .. } = entry.object
    {
        *offset = new_off;
    }
    new_off as isize
}
