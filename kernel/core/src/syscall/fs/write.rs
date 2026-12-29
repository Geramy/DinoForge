//! Unified `FsWrite` and `FsTruncate` handlers with write-back cache integration.

use super::cache_flush::{flush_path_from_cache, make_cache_room, sync_write_cache_mount};
use super::fs_io::{fs_explicit_mode, fs_read_file, fs_stat_file_ex, with_fs_blk, with_fs_mut};
use super::memfd_ops::memfd_write;
use super::write_cache::{FILE_WRITE_CACHE, WRITE_CACHE_MAX_FILE_BYTES};
use super::zc_blk::{try_zc_write_plan, zc_blk_io_active};
use super::{O_NONBLOCK, deliver_pty_signal, fs_io_chunk_limit};
use crate::cap::{CapObject, MAX_CAP_PATH_LEN};
use crate::mm::frame::{BitmapFrameAllocator, LockedFrameAllocator};
use crate::net_runtime::net_socket_send_bytes;
use crate::sched::MAX_CORES;
use crate::state::{CHANNELS, PIPES, SCHEDULER, SYSCALL_STATE, valid_user_range};
use crate::syscall::ipc::{
    notify_epoll_channel_ready, notify_epoll_pipe_ready, notify_epoll_pty_ready, unix_send_bytes,
    write_eventfd,
};
use crate::syscall::pty::PTY_TABLE;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use kernel_dino_fs::{BLOCK_SIZE, INODE_FILE};
use kernel_hal::{Arch, HalError, PlatformDevices};
use runtime_abi::syscall::{CapId, CapRights, Errno};

fn advance_file_cap_offset(cap_id: CapId, rights: CapRights, new_offset: u64) {
    let mut st = SYSCALL_STATE.lock();
    if let Some(entry) = st.caps.get_mut(cap_id, rights)
        && let CapObject::File { ref mut offset, .. } = entry.object
    {
        *offset = new_offset;
    }
}

pub(crate) fn handle_fs_write<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
) -> isize {
    if !valid_user_range(a1, a2, fs_io_chunk_limit()) {
        return Errno::Inval as isize;
    }
    let data = unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
    let cap_id = CapId(a0 as u32);
    let (name_owned, cur_offset, dev_ptr, alloc_ptr, active_pid) = {
        let st = SYSCALL_STATE.lock();
        let (name_arr, name_len, cur_offset) = match st.caps.get(cap_id, CapRights::WRITE) {
            Some(entry) => match entry.object {
                CapObject::PipeWrite { pipe_id } => {
                    drop(st);
                    let write_res = PIPES.lock().write(pipe_id, data);
                    return match write_res {
                        Ok(n) => {
                            notify_epoll_pipe_ready(pipe_id);
                            n as isize
                        }
                        Err(e) => e.to_errno() as isize,
                    };
                }
                CapObject::PtyMaster { pty_id } => {
                    drop(st);
                    let res = PTY_TABLE.lock().master_write(pty_id, data);
                    return match res {
                        Ok(w) => {
                            if w.changed {
                                notify_epoll_pty_ready(pty_id);
                            }
                            if let Some(sig_ev) = w.signal {
                                deliver_pty_signal::<A>(sig_ev);
                            }
                            w.written as isize
                        }
                        Err(e) => e as isize,
                    };
                }
                CapObject::PtySlave { pty_id } => {
                    drop(st);
                    let res = PTY_TABLE.lock().slave_write(pty_id, data);
                    return match res {
                        Ok(n) => {
                            if n > 0 {
                                notify_epoll_pty_ready(pty_id);
                            }
                            n as isize
                        }
                        Err(e) => e as isize,
                    };
                }
                CapObject::EventFd { efd_id } => {
                    let nb = (entry.fd_flags & O_NONBLOCK) != 0;
                    drop(st);
                    if data.len() < 8 {
                        return Errno::Inval as isize;
                    }
                    let val = u64::from_le_bytes([
                        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                    ]);
                    return match write_eventfd(efd_id, val, nb) {
                        Ok(()) => 8,
                        Err(e) => e as isize,
                    };
                }
                CapObject::UnixSocket { sock_id, flags } => {
                    let nb = ((flags | entry.fd_flags) & O_NONBLOCK) != 0;
                    drop(st);
                    return match unix_send_bytes(sock_id, data, nb) {
                        Ok(n) => n as isize,
                        Err(e) => e as isize,
                    };
                }
                CapObject::Socket { .. } => {
                    let Some(sock_idx) = st.find_socket_slot(cap_id) else {
                        return Errno::BadCap as isize;
                    };
                    drop(st);
                    return match net_socket_send_bytes(sock_idx, data) {
                        Ok(n) => n as isize,
                        Err(e) => e as isize,
                    };
                }
                CapObject::Channel { channel_id } => {
                    drop(st);
                    let send_res = CHANNELS.lock().send(channel_id, data, &[]);
                    return match send_res {
                        Ok(()) => {
                            let _ = SCHEDULER.lock().wake_ipc_waiters(channel_id, 1);
                            notify_epoll_channel_ready(channel_id);
                            data.len() as isize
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
                    return memfd_write(cap_id, vmo_key, offset, data);
                }
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        };
        let name = match core::str::from_utf8(&name_arr[..name_len.min(MAX_CAP_PATH_LEN)]) {
            Ok(n) => String::from(n),
            Err(_) => return Errno::Inval as isize,
        };
        (name, cur_offset, st.devices_ptr, st.alloc_ptr, st.active_pid)
    };
    if data.is_empty() {
        return 0;
    }
    let pos = cur_offset as usize;
    let Some(end) = pos.checked_add(data.len()) else {
        return Errno::Inval as isize;
    };

    sync_write_cache_mount();
    let fs_meta = fs_stat_file_ex(&name_owned);
    if fs_meta.is_some_and(|(_, _, kind, _, _)| kind != INODE_FILE) {
        return Errno::Perm as isize;
    }
    let nlink = fs_meta.map(|(_, _, _, nl, _)| nl).unwrap_or(1);

    let bypass_cache_for_zc = zc_blk_io_active()
        && pos == 0
        && data.len() >= BLOCK_SIZE
        && (data.len() & 0xFFF) == 0
        && (a1 & 0xFFF) == 0;
    if !bypass_cache_for_zc && nlink <= 1 && end <= WRITE_CACHE_MAX_FILE_BYTES {
        let cached_len = FILE_WRITE_CACHE.lock().entry_len(&name_owned);
        if let Some(cur_len) = cached_len {
            let growth = end.saturating_sub(cur_len);
            if growth == 0 || make_cache_room::<P>(Some(&name_owned), growth, false).is_ok() {
                let wrote = FILE_WRITE_CACHE
                    .lock()
                    .write_into_existing(&name_owned, pos, data);
                if wrote {
                    advance_file_cap_offset(cap_id, CapRights::WRITE, end as u64);
                    return data.len() as isize;
                }
            }
        } else {
            let old_size = fs_meta.map(|(sz, _, _, _, _)| sz as usize).unwrap_or(0);
            let new_size = old_size.max(end);
            if new_size <= WRITE_CACHE_MAX_FILE_BYTES
                && make_cache_room::<P>(None, new_size, true).is_ok()
            {
                let mut buf = vec![0u8; new_size];
                if old_size > 0
                    && let Err(e) = fs_read_file::<P>(dev_ptr, &name_owned, &mut buf[..old_size])
                {
                    return match e {
                        HalError::Unsupported => Errno::Perm as isize,
                        _ => Errno::NoEnt as isize,
                    };
                }
                buf[pos..end].copy_from_slice(data);
                let cur_mode = fs_explicit_mode(&name_owned);
                FILE_WRITE_CACHE
                    .lock()
                    .insert_new(&name_owned, buf, true, cur_mode);
                advance_file_cap_offset(cap_id, CapRights::WRITE, end as u64);
                return data.len() as isize;
            }
        }
    }

    if let Err(e) = flush_path_from_cache::<P>(&name_owned, true) {
        return match e {
            HalError::Unsupported => Errno::Perm as isize,
            HalError::OutOfMemory => Errno::NoMem as isize,
            _ => Errno::NoEnt as isize,
        };
    }

    if pos == 0
        && data.len() >= BLOCK_SIZE
        && (data.len() & 0xFFF) == 0
        && (a1 & 0xFFF) == 0
        && alloc_ptr != 0
        && zc_blk_io_active()
        && let Ok(size_u32) = u32::try_from(data.len())
        && let Some((plan, inode_id)) =
            with_fs_mut(|fs_opt| fs_opt.and_then(|fs| fs.prepare_zc_write_plan(&name_owned, size_u32).ok()))
    {
        let (sched_pid, task_mm) = {
            let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
            let sched = SCHEDULER.lock();
            if let Some(idx) = sched.current_task(cpu_id)
                && let Some(tcb) = sched.task(idx)
            {
                (tcb.pid.0, tcb.mm.as_ref().map(Arc::clone))
            } else {
                (0, None)
            }
        };
        let caller_pid = if sched_pid != 0 { sched_pid } else { active_pid };
        let zc_res = {
            let (eff_alloc, proc_mm) = {
                let st = SYSCALL_STATE.lock();
                (st.alloc_ptr, task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone)))
            };
            if eff_alloc == 0 {
                Ok(None)
            } else {
                let mut pt = A::active_page_table();
                let mut alloc =
                    LockedFrameAllocator(unsafe { &*(eff_alloc as *const BitmapFrameAllocator) });
                let r = try_zc_write_plan::<A, _, _>(
                    caller_pid,
                    &plan,
                    a1,
                    &mut pt,
                    &mut alloc,
                    proc_mm.as_deref(),
                );
                if r.is_ok() {
                    A::flush_tlb_shootdown_ipi();
                }
                r
            }
        };
        if let Ok(Some((whole_crc, aead_tag))) = zc_res {
            let committed = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| match (fs_opt, blk_opt) {
                (Some(fs), Some(blk)) => fs
                    .commit_zc_write_plan(
                        blk,
                        &name_owned,
                        &plan,
                        inode_id,
                        whole_crc,
                        aead_tag,
                        None,
                    )
                    .is_ok(),
                _ => false,
            });
            if committed {
                sync_write_cache_mount();
                advance_file_cap_offset(cap_id, CapRights::WRITE, end as u64);
                return data.len() as isize;
            }
        } else if let Err(e) = zc_res {
            return match e {
                HalError::Unsupported => Errno::Perm as isize,
                _ => Errno::NoMem as isize,
            };
        }
    }

    let write_res = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let Some(fs) = fs_opt else {
            return Err(HalError::NotMapped);
        };
        let Some(blk) = blk_opt else {
            return Err(HalError::NotMapped);
        };
        let old_size = fs
            .stat_file(&name_owned)
            .map(|(sz, _, _)| sz as usize)
            .unwrap_or(0);
        if pos == 0 && end >= old_size {
            fs.write_file(blk, &name_owned, data, 0)
        } else {
            fs.write_range_with_mode(blk, &name_owned, pos, data, 0, None)
        }
    });

    sync_write_cache_mount();
    match write_res {
        Ok(()) => {
            advance_file_cap_offset(cap_id, CapRights::WRITE, end as u64);
            data.len() as isize
        }
        Err(HalError::NotMapped) => Errno::NoEnt as isize,
        Err(HalError::Unsupported) => Errno::Perm as isize,
        Err(_) => Errno::NoMem as isize,
    }
}
