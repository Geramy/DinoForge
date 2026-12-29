//! `DF_SYS_SENDFILE` (`SyscallNr::FsSendFile = 136`) dispatcher across DinoFS files,
//! TCP/UDP sockets, pipes, and Unix sockets.

use alloc::string::String;
use alloc::vec;
use kernel_dino_fs::INODE_FILE;
use kernel_hal::{Arch, HalError, PlatformDevices};
use runtime_abi::syscall::{CapId, CapRights, Errno};

use super::cache_flush::{flush_path_from_cache, make_cache_room, sync_write_cache_mount};
use super::fs_io::{fs_explicit_mode, fs_read_file, fs_stat_file, fs_stat_file_ex, with_fs_blk};
use super::write_cache::{FILE_WRITE_CACHE, WRITE_CACHE_MAX_FILE_BYTES};
use super::{fs_io_chunk_limit, read_chunk_for_sendfile, try_zc_file_to_file};
use crate::cap::{CapObject, MAX_CAP_PATH_LEN};
use crate::net_runtime::{net_socket_sendfile_bytes, net_socket_tx_free, zc_net_io_chunk_limit};
use crate::state::{PIPES, SYSCALL_STATE, valid_user_range};
use crate::syscall::ipc::{notify_epoll_pipe_ready, unix_send_bytes};

enum SendfileDest {
    File { name: String, offset: u64, nlink: u32 },
    InetSocket { slot_idx: usize },
    Pipe { pipe_id: u32 },
    UnixSocket { sock_id: u32, nonblock: bool },
}

fn write_chunk_to_file<P: PlatformDevices>(
    dev_ptr: usize,
    out_name: &str,
    out_pos: usize,
    nlink: u32,
    data: &[u8],
) -> Result<usize, Errno> {
    sync_write_cache_mount();
    let end = out_pos.checked_add(data.len()).ok_or(Errno::Inval)?;
    if nlink <= 1 && end <= WRITE_CACHE_MAX_FILE_BYTES {
        let cached_len = FILE_WRITE_CACHE.lock().entry_len(out_name);
        if let Some(cur_len) = cached_len {
            let growth = end.saturating_sub(cur_len);
            if growth == 0 || make_cache_room::<P>(Some(out_name), growth, false).is_ok() {
                let wrote = FILE_WRITE_CACHE
                    .lock()
                    .write_into_existing(out_name, out_pos, data);
                if wrote {
                    return Ok(data.len());
                }
            }
        } else {
            let old_size = fs_stat_file(out_name).map(|(sz, _, _)| sz as usize).unwrap_or(0);
            let new_size = old_size.max(end);
            if new_size <= WRITE_CACHE_MAX_FILE_BYTES
                && make_cache_room::<P>(None, new_size, true).is_ok()
            {
                let mut buf = vec![0u8; new_size];
                if old_size > 0 {
                    fs_read_file::<P>(dev_ptr, out_name, &mut buf[..old_size]).map_err(|e| match e {
                        HalError::Unsupported => Errno::Perm,
                        _ => Errno::NoEnt,
                    })?;
                }
                buf[out_pos..end].copy_from_slice(data);
                let cur_mode = fs_explicit_mode(out_name);
                FILE_WRITE_CACHE.lock().insert_new(out_name, buf, true, cur_mode);
                return Ok(data.len());
            }
        }
    }

    flush_path_from_cache::<P>(out_name, true).map_err(|e| match e {
        HalError::Unsupported => Errno::Perm,
        HalError::OutOfMemory => Errno::NoMem,
        _ => Errno::NoEnt,
    })?;
    let res = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return Err(HalError::NotMapped);
        };
        let old_size = fs.stat_file(out_name).map(|(sz, _, _)| sz as usize).unwrap_or(0);
        if out_pos == 0 && end >= old_size {
            fs.write_file(blk, out_name, data, 0)
        } else {
            fs.write_range_with_mode(blk, out_name, out_pos, data, 0, None)
        }
    });
    res.map(|()| data.len()).map_err(|e| match e {
        HalError::NotMapped => Errno::NoEnt,
        HalError::Unsupported => Errno::Perm,
        _ => Errno::NoMem,
    })
}

pub(crate) fn handle_fs_sendfile<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
) -> isize {
    let explicit_ofs = if a2 != 0 {
        if !valid_user_range(a2, 8, 8) {
            return Errno::Inval as isize;
        }
        let v = unsafe { core::ptr::read_unaligned(a2 as *const i64) };
        if v < 0 {
            return Errno::Inval as isize;
        }
        Some(v as u64)
    } else {
        None
    };

    let out_cap = CapId(a0 as u32);
    let in_cap = CapId(a1 as u32);

    let (in_name, in_cursor, mut dest, dev_ptr) = {
        let st = SYSCALL_STATE.lock();
        let (in_arr, in_len, in_cursor) = match st.caps.get(in_cap, CapRights::READ) {
            Some(e) => match e.object {
                CapObject::File {
                    name,
                    name_len,
                    offset,
                    ..
                } => (name, name_len as usize, offset),
                _ => {
                    return if explicit_ofs.is_some() {
                        Errno::Inval as isize
                    } else {
                        Errno::BadCap as isize
                    };
                }
            },
            None => return Errno::BadCap as isize,
        };
        let Ok(in_str) = core::str::from_utf8(&in_arr[..in_len.min(MAX_CAP_PATH_LEN)]) else {
            return Errno::Inval as isize;
        };
        let in_name = String::from(in_str);

        let dest = match st.caps.get(out_cap, CapRights::WRITE) {
            Some(e) => match e.object {
                CapObject::File {
                    name,
                    name_len,
                    offset,
                    ..
                } => {
                    let Ok(s) =
                        core::str::from_utf8(&name[..(name_len as usize).min(MAX_CAP_PATH_LEN)])
                    else {
                        return Errno::Inval as isize;
                    };
                    SendfileDest::File {
                        name: String::from(s),
                        offset,
                        nlink: 1,
                    }
                }
                CapObject::Socket { .. } => {
                    let Some(slot_idx) = st.find_socket_slot(out_cap) else {
                        return Errno::BadCap as isize;
                    };
                    SendfileDest::InetSocket { slot_idx }
                }
                CapObject::PipeWrite { pipe_id } => SendfileDest::Pipe { pipe_id },
                CapObject::UnixSocket { sock_id, flags } => SendfileDest::UnixSocket {
                    sock_id,
                    nonblock: ((flags | e.fd_flags) & super::O_NONBLOCK) != 0,
                },
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        };
        (in_name, in_cursor, dest, st.devices_ptr)
    };

    sync_write_cache_mount();
    if let SendfileDest::File {
        ref name,
        ref mut nlink,
        ..
    } = dest
        && let Some((_, _, kind, nl, _)) = fs_stat_file_ex(name)
    {
        if kind != INODE_FILE {
            return Errno::Inval as isize;
        }
        *nlink = nl as u32;
    }

    let cached_in_len = FILE_WRITE_CACHE.lock().entry_len(&in_name);
    let in_size = if let Some(sz) = cached_in_len {
        sz
    } else if let Some((sz, _, kind, _, _)) = fs_stat_file_ex(&in_name) {
        if kind != INODE_FILE {
            return Errno::Inval as isize;
        }
        sz as usize
    } else {
        return Errno::NoEnt as isize;
    };

    if a3 == 0 {
        return 0;
    }
    let read_pos = explicit_ofs.unwrap_or(in_cursor) as usize;
    if read_pos >= in_size {
        return 0;
    }
    let cap_limit = match dest {
        SendfileDest::InetSocket { .. } => zc_net_io_chunk_limit() as usize,
        _ => fs_io_chunk_limit() as usize,
    };
    let want = (a3 as usize).min(in_size - read_pos).min(cap_limit);
    if want == 0 {
        return 0;
    }

    let sent = match dest {
        SendfileDest::File {
            ref name,
            offset: out_pos,
            nlink,
        } => {
            let zc_done = match try_zc_file_to_file::<A, P>(&in_name, read_pos, name, want) {
                Ok(done) => done,
                Err(e) => return e as isize,
            };
            if zc_done {
                want
            } else {
                let data = match read_chunk_for_sendfile::<A, P>(&in_name, read_pos, want) {
                    Ok(buf) => buf,
                    Err(e) => return e as isize,
                };
                if data.is_empty() {
                    return 0;
                }
                match write_chunk_to_file::<P>(dev_ptr, name, out_pos as usize, nlink, &data) {
                    Ok(n) => n,
                    Err(e) => return e as isize,
                }
            }
        }
        SendfileDest::InetSocket { slot_idx } => {
            let free = match net_socket_tx_free(slot_idx) {
                Ok(f) => f,
                Err(e) => return e as isize,
            };
            let send_want = want.min(free);
            let data = match read_chunk_for_sendfile::<A, P>(&in_name, read_pos, send_want) {
                Ok(buf) => buf,
                Err(e) => return e as isize,
            };
            if data.is_empty() {
                return 0;
            }
            match net_socket_sendfile_bytes::<A, P>(slot_idx, &data) {
                Ok(n) => n,
                Err(e) => return e as isize,
            }
        }
        SendfileDest::Pipe { pipe_id } => {
            let data = match read_chunk_for_sendfile::<A, P>(&in_name, read_pos, want.min(65_536)) {
                Ok(buf) => buf,
                Err(e) => return e as isize,
            };
            if data.is_empty() {
                return 0;
            }
            let pipe_res = PIPES.lock().write(pipe_id, &data);
            match pipe_res {
                Ok(n) => {
                    notify_epoll_pipe_ready(pipe_id);
                    n
                }
                Err(e) => return e.to_errno() as isize,
            }
        }
        SendfileDest::UnixSocket { sock_id, nonblock } => {
            let data = match read_chunk_for_sendfile::<A, P>(&in_name, read_pos, want.min(65_536)) {
                Ok(buf) => buf,
                Err(e) => return e as isize,
            };
            if data.is_empty() {
                return 0;
            }
            match unix_send_bytes(sock_id, &data, nonblock) {
                Ok(n) => n,
                Err(e) => return e as isize,
            }
        }
    };

    if let Some(ofs) = explicit_ofs {
        let next_ofs = ofs.saturating_add(sent as u64) as i64;
        unsafe { core::ptr::write_unaligned(a2 as *mut i64, next_ofs) };
    } else {
        let mut st = SYSCALL_STATE.lock();
        if let Some(entry) = st.caps.get_mut(in_cap, CapRights::READ)
            && let CapObject::File { ref mut offset, .. } = entry.object
        {
            *offset = in_cursor.saturating_add(sent as u64);
        }
    }

    if let SendfileDest::File { offset: out_pos, .. } = dest {
        let mut st = SYSCALL_STATE.lock();
        if let Some(entry) = st.caps.get_mut(out_cap, CapRights::WRITE)
            && let CapObject::File { ref mut offset, .. } = entry.object
        {
            *offset = out_pos.saturating_add(sent as u64);
        }
    }

    sent as isize
}
