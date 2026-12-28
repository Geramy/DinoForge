//! DinoFS filesystem & kernel ring-buffer pipe syscall handlers
//! (open/read/write/close/stat/list/mkdir/unlink/rename/clone/snapshot/seek/truncate/getcwd/chdir/pipe).

use crate::cap::CapObject;
use crate::state::{
    CHANNELS, PIPES, SYSCALL_STATE, resolve_abs_cwd, resolve_rel_path, valid_user_range,
};
use alloc::vec;
use kernel_dino_fs::INODE_DIR;
use kernel_hal::{HalError, PlatformDevices};
use runtime_abi::syscall::{
    CapId, CapRights, Errno, FS_OPEN_CREATE, FS_OPEN_READ, FS_OPEN_TRUNC, FS_OPEN_WRITE, FileStat,
    SEEK_CUR, SEEK_END, SEEK_SET,
};

const MAX_IO_CHUNK: u64 = 65536;

fn resolve_path_for_state(cwd: &[u8; 64], cwd_len: usize, raw: &str, out: &mut [u8; 48]) -> Option<usize> {
    let cwd_str = core::str::from_utf8(&cwd[..cwd_len]).unwrap_or("/");
    resolve_rel_path(cwd_str, raw, out)
}

pub(crate) fn handle_pipe_create(a0: u64) -> isize {
    if !valid_user_range(a0, 8, 8) {
        return Errno::Inval as isize;
    }
    let pipe_id = match PIPES.lock().create_pipe() {
        Ok(id) => id,
        Err(e) => return e.to_errno() as isize,
    };
    let mut st = SYSCALL_STATE.lock();
    let Some(read_cap) = st
        .caps
        .insert(CapObject::PipeRead { pipe_id }, CapRights::READ)
    else {
        let mut pipes = PIPES.lock();
        let _ = pipes.close_read(pipe_id);
        let _ = pipes.close_write(pipe_id);
        return Errno::NoMem as isize;
    };
    let Some(write_cap) = st
        .caps
        .insert(CapObject::PipeWrite { pipe_id }, CapRights::WRITE)
    else {
        let _ = st.caps.remove(read_cap);
        let mut pipes = PIPES.lock();
        let _ = pipes.close_read(pipe_id);
        let _ = pipes.close_write(pipe_id);
        return Errno::NoMem as isize;
    };
    let pair = [read_cap.0, write_cap.0];
    unsafe { core::ptr::write_unaligned(a0 as *mut [u32; 2], pair) };
    0
}

pub(crate) fn handle_fs_open<P: PlatformDevices>(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a0, a1, 64) {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(raw_str) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let flags = a2;
    let write_req = (flags & (FS_OPEN_WRITE | FS_OPEN_CREATE | FS_OPEN_TRUNC)) != 0;
    let mut st = SYSCALL_STATE.lock();
    let mut name_arr = [0u8; 48];
    let Some(name_len) = resolve_path_for_state(&st.cwd, st.cwd_len, raw_str, &mut name_arr) else {
        return Errno::Inval as isize;
    };
    let Ok(name) = core::str::from_utf8(&name_arr[..name_len]) else {
        return Errno::Inval as isize;
    };
    if !st.active_sandbox.allows_path(name, write_req) {
        return Errno::Perm as isize;
    }
    let exists = match st.dinofs.as_ref() {
        Some(fs) => fs.stat_file(name).is_some(),
        None => return Errno::NoEnt as isize,
    };
    if (flags & FS_OPEN_CREATE) == 0 && !exists {
        return Errno::NoEnt as isize;
    }
    if (flags & FS_OPEN_TRUNC) != 0 && write_req && exists && st.devices_ptr != 0 {
        let dev_ptr = st.devices_ptr;
        if let Some(ref mut fs) = st.dinofs {
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            if let Some(blk) = devs.boot_block_mut() {
                let _ = fs.truncate_file(blk, name, 0);
            }
        }
    }
    let mut rights = 0u32;
    if (flags & FS_OPEN_READ) != 0 {
        rights |= CapRights::READ.0;
    }
    if (flags & FS_OPEN_WRITE) != 0 || (flags & FS_OPEN_CREATE) != 0 {
        rights |= CapRights::WRITE.0;
    }
    match st.caps.insert(
        CapObject::File {
            name: name_arr,
            name_len: name_len as u8,
            flags: flags as u32,
            offset: 0,
        },
        CapRights(rights),
    ) {
        Some(cid) => cid.0 as isize,
        None => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_fs_write<P: PlatformDevices>(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a1, a2, MAX_IO_CHUNK) {
        return Errno::Inval as isize;
    }
    let data = unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
    let cap_id = CapId(a0 as u32);
    let mut st = SYSCALL_STATE.lock();
    let (name_arr, name_len, cur_offset) = match st.caps.get(cap_id, CapRights::WRITE) {
        Some(entry) => match entry.object {
            CapObject::PipeWrite { pipe_id } => {
                drop(st);
                return match PIPES.lock().write(pipe_id, data) {
                    Ok(n) => n as isize,
                    Err(e) => e.to_errno() as isize,
                };
            }
            CapObject::File {
                name,
                name_len,
                offset,
                ..
            } => (name, name_len as usize, offset),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let name = match core::str::from_utf8(&name_arr[..name_len]) {
        Ok(n) => n,
        Err(_) => return Errno::Inval as isize,
    };
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let Some(ref mut fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(blk) = devs.boot_block_mut() else {
        return Errno::NoEnt as isize;
    };

    let old_size = fs
        .stat_file(name)
        .map(|(sz, _, _)| sz as usize)
        .unwrap_or(0);
    let pos = cur_offset as usize;
    let Some(end) = pos.checked_add(data.len()) else {
        return Errno::Inval as isize;
    };

    let write_res = if pos == 0 && end >= old_size {
        fs.write_file(blk, name, data, 0)
    } else {
        let new_size = old_size.max(end);
        let mut buf = vec![0u8; new_size];
        if old_size > 0
            && let Err(e) = fs.read_file(blk, name, &mut buf[..old_size])
        {
            return match e {
                HalError::Unsupported => Errno::Perm as isize,
                _ => Errno::NoEnt as isize,
            };
        }
        buf[pos..end].copy_from_slice(data);
        fs.write_file(blk, name, &buf, 0)
    };

    match write_res {
        Ok(()) => {
            if let Some(entry) = st.caps.get_mut(cap_id, CapRights::WRITE)
                && let CapObject::File { ref mut offset, .. } = entry.object
            {
                *offset = end as u64;
            }
            data.len() as isize
        }
        Err(HalError::Unsupported) => Errno::Perm as isize,
        Err(_) => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_fs_read<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    if !valid_user_range(a1, a2, MAX_IO_CHUNK) {
        return Errno::Inval as isize;
    }
    let user_out = unsafe { core::slice::from_raw_parts_mut(a1 as *mut u8, a2 as usize) };
    let cap_id = CapId(a0 as u32);
    let mut st = SYSCALL_STATE.lock();
    let (name_arr, name_len, cur_offset) = match st.caps.get(cap_id, CapRights::READ) {
        Some(entry) => match entry.object {
            CapObject::PipeRead { pipe_id } => {
                drop(st);
                return match PIPES.lock().read(pipe_id, user_out) {
                    Ok(n) => n as isize,
                    Err(e) => e.to_errno() as isize,
                };
            }
            CapObject::File {
                name,
                name_len,
                offset,
                ..
            } => (name, name_len as usize, offset),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let name = match core::str::from_utf8(&name_arr[..name_len]) {
        Ok(n) => n,
        Err(_) => return Errno::Inval as isize,
    };
    let use_cursor = a3 == 0 || a3 == u64::MAX;
    let read_offset = if use_cursor {
        cur_offset as usize
    } else {
        a3 as usize
    };
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let Some(ref fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(blk) = devs.boot_block_mut() else {
        return Errno::NoEnt as isize;
    };
    match fs.read_file_range(blk, name, read_offset, user_out) {
        Ok(n) => {
            if use_cursor
                && let Some(entry) = st.caps.get_mut(cap_id, CapRights::READ)
                && let CapObject::File { ref mut offset, .. } = entry.object
            {
                *offset = cur_offset.saturating_add(n as u64);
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
    let mut st = SYSCALL_STATE.lock();
    let (name_arr, name_len, cur_offset) = match st.caps.get(cap_id, CapRights::NONE) {
        Some(entry) => match entry.object {
            CapObject::File {
                name,
                name_len,
                offset,
                ..
            } => (name, name_len as usize, offset),
            CapObject::PipeRead { .. } | CapObject::PipeWrite { .. } => {
                return Errno::Inval as isize;
            }
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let name = match core::str::from_utf8(&name_arr[..name_len]) {
        Ok(n) => n,
        Err(_) => return Errno::Inval as isize,
    };
    let file_size = st
        .dinofs
        .as_ref()
        .and_then(|fs| fs.stat_file(name))
        .map(|(sz, _, _)| sz)
        .unwrap_or(0);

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
        && let CapObject::File { ref mut offset, .. } = entry.object
    {
        *offset = new_off;
    }
    new_off as isize
}

pub(crate) fn handle_fs_truncate<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    let new_len = a1 as usize;
    let mut st = SYSCALL_STATE.lock();
    let (name_arr, name_len) = match st.caps.get(cap_id, CapRights::WRITE) {
        Some(entry) => match entry.object {
            CapObject::File { name, name_len, .. } => (name, name_len as usize),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let name = match core::str::from_utf8(&name_arr[..name_len]) {
        Ok(n) => n,
        Err(_) => return Errno::Inval as isize,
    };
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let Some(ref mut fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(blk) = devs.boot_block_mut() else {
        return Errno::NoEnt as isize;
    };
    if fs.stat_file(name).is_none() {
        let zeros = vec![0u8; new_len];
        return match fs.write_file(blk, name, &zeros, 0) {
            Ok(()) => 0,
            Err(HalError::Unsupported) => Errno::Perm as isize,
            Err(_) => Errno::NoMem as isize,
        };
    }
    match fs.truncate_file(blk, name, new_len) {
        Ok(()) => 0,
        Err(HalError::Unsupported) => Errno::Perm as isize,
        Err(HalError::NotMapped) => Errno::NoEnt as isize,
        Err(_) => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_fs_get_cwd(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 256) || a1 == 0 {
        return Errno::Inval as isize;
    }
    let st = SYSCALL_STATE.lock();
    if (a1 as usize) < st.cwd_len {
        return Errno::Inval as isize;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(st.cwd.as_ptr(), a0 as *mut u8, st.cwd_len);
    }
    st.cwd_len as isize
}

pub(crate) fn handle_fs_chdir(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 64) || a1 == 0 {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(raw_str) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
    let mut next_cwd = [0u8; 64];
    let cur_cwd = core::str::from_utf8(&st.cwd[..st.cwd_len]).unwrap_or("/");
    let Some(next_len) = resolve_abs_cwd(cur_cwd, raw_str, &mut next_cwd) else {
        return Errno::Inval as isize;
    };
    if next_len > 1 {
        let Ok(rel) = core::str::from_utf8(&next_cwd[1..next_len]) else {
            return Errno::Inval as isize;
        };
        if rel.len() > 48 {
            return Errno::Inval as isize;
        }
        if !st.active_sandbox.allows_path(rel, false) {
            return Errno::Perm as isize;
        }
        if let Some(ref fs) = st.dinofs {
            match fs.stat_file(rel) {
                Some((_, _, kind)) if kind == INODE_DIR => {}
                Some(_) => return Errno::Inval as isize,
                None => {
                    // Allow implicit directory prefixes if child entries exist under `rel/`
                    let has_child = fs.inodes.iter().any(|ino| {
                        if ino.in_use == 0 {
                            return false;
                        }
                        let n = ino.name_str();
                        n.len() > rel.len()
                            && n.starts_with(rel)
                            && n.as_bytes()[rel.len()] == b'/'
                    });
                    if !has_child {
                        return Errno::NoEnt as isize;
                    }
                }
            }
        }
    }
    st.cwd = next_cwd;
    st.cwd_len = next_len;
    0
}

pub(crate) fn handle_fs_close(a0: u64) -> isize {
    let removed = SYSCALL_STATE.lock().caps.remove(CapId(a0 as u32));
    match removed {
        Some(entry) => {
            match entry.object {
                CapObject::Channel { channel_id } => {
                    let _ = CHANNELS.lock().close(channel_id);
                }
                CapObject::PipeRead { pipe_id } => {
                    let _ = PIPES.lock().close_read(pipe_id);
                }
                CapObject::PipeWrite { pipe_id } => {
                    let _ = PIPES.lock().close_write(pipe_id);
                }
                _ => {}
            }
            0
        }
        None => Errno::BadCap as isize,
    }
}

pub(crate) fn handle_fs_stat(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a0, a1, 64)
        || !valid_user_range(a2, core::mem::size_of::<FileStat>() as u64, 64)
    {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(raw_str) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let st = SYSCALL_STATE.lock();
    let mut name_arr = [0u8; 48];
    let Some(name_len) = resolve_path_for_state(&st.cwd, st.cwd_len, raw_str, &mut name_arr) else {
        return Errno::Inval as isize;
    };
    let Ok(name) = core::str::from_utf8(&name_arr[..name_len]) else {
        return Errno::Inval as isize;
    };
    if !st.active_sandbox.allows_path(name, false) {
        return Errno::Perm as isize;
    }
    let Some(ref fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    match fs.stat_file(name) {
        Some((size_bytes, crc32c, kind)) => {
            let stat = FileStat {
                size_bytes,
                crc32c,
                kind: kind as u32,
            };
            unsafe { core::ptr::write_unaligned(a2 as *mut FileStat, stat) };
            0
        }
        None => Errno::NoEnt as isize,
    }
}

pub(crate) fn handle_fs_list(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    if !valid_user_range(a0, a1, 4096) {
        return Errno::Inval as isize;
    }
    let dir_path = if a2 != 0 && a3 > 0 {
        if !valid_user_range(a2, a3, 64) {
            return Errno::Inval as isize;
        }
        let raw = unsafe { core::slice::from_raw_parts(a2 as *const u8, a3 as usize) };
        match core::str::from_utf8(raw) {
            Ok(s) => s,
            Err(_) => return Errno::Inval as isize,
        }
    } else {
        "/"
    };
    let out = unsafe { core::slice::from_raw_parts_mut(a0 as *mut u8, a1 as usize) };
    let st = SYSCALL_STATE.lock();
    if !st.active_sandbox.check_list_allowed(dir_path) {
        return Errno::Perm as isize;
    }
    let Some(ref fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    if dir_path == "/" {
        fs.list_files(out) as isize
    } else {
        let norm = dir_path.trim().trim_start_matches('/');
        match fs.list_dir(norm, out) {
            Ok(n) => n as isize,
            Err(_) => Errno::NoEnt as isize,
        }
    }
}

pub(crate) fn handle_fs_mkdir<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 64) {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(raw_str) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
    let mut name_arr = [0u8; 48];
    let Some(name_len) = resolve_path_for_state(&st.cwd, st.cwd_len, raw_str, &mut name_arr) else {
        return Errno::Inval as isize;
    };
    let Ok(name) = core::str::from_utf8(&name_arr[..name_len]) else {
        return Errno::Inval as isize;
    };
    if !st.active_sandbox.allows_path(name, true) {
        return Errno::Perm as isize;
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let Some(ref mut fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(blk) = devs.boot_block_mut() else {
        return Errno::NoEnt as isize;
    };
    match fs.mkdir(blk, name) {
        Ok(()) => 0,
        Err(HalError::AlreadyMapped) => 0,
        Err(_) => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_fs_unlink<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 64) {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(raw_str) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
    let mut name_arr = [0u8; 48];
    let Some(name_len) = resolve_path_for_state(&st.cwd, st.cwd_len, raw_str, &mut name_arr) else {
        return Errno::Inval as isize;
    };
    let Ok(name) = core::str::from_utf8(&name_arr[..name_len]) else {
        return Errno::Inval as isize;
    };
    if !st.active_sandbox.allows_path(name, true) {
        return Errno::Perm as isize;
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let Some(ref mut fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(blk) = devs.boot_block_mut() else {
        return Errno::NoEnt as isize;
    };
    match fs.unlink(blk, name) {
        Ok(()) => 0,
        Err(HalError::NotMapped) => Errno::NoEnt as isize,
        Err(_) => Errno::Busy as isize,
    }
}

pub(crate) fn handle_fs_rename<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    if !valid_user_range(a0, a1, 64) || !valid_user_range(a2, a3, 64) {
        return Errno::Inval as isize;
    }
    let raw_old = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let raw_new = unsafe { core::slice::from_raw_parts(a2 as *const u8, a3 as usize) };
    let Ok(old_str) = core::str::from_utf8(raw_old) else {
        return Errno::Inval as isize;
    };
    let Ok(new_str) = core::str::from_utf8(raw_new) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
    let mut old_arr = [0u8; 48];
    let mut new_arr = [0u8; 48];
    let Some(old_len) = resolve_path_for_state(&st.cwd, st.cwd_len, old_str, &mut old_arr) else {
        return Errno::Inval as isize;
    };
    let Some(new_len) = resolve_path_for_state(&st.cwd, st.cwd_len, new_str, &mut new_arr) else {
        return Errno::Inval as isize;
    };
    let Ok(old_name) = core::str::from_utf8(&old_arr[..old_len]) else {
        return Errno::Inval as isize;
    };
    let Ok(new_name) = core::str::from_utf8(&new_arr[..new_len]) else {
        return Errno::Inval as isize;
    };
    if !st.active_sandbox.allows_path(old_name, true)
        || !st.active_sandbox.allows_path(new_name, true)
    {
        return Errno::Perm as isize;
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let Some(ref mut fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(blk) = devs.boot_block_mut() else {
        return Errno::NoEnt as isize;
    };
    match fs.rename(blk, old_name, new_name) {
        Ok(()) => 0,
        Err(HalError::NotMapped) => Errno::NoEnt as isize,
        Err(_) => Errno::Inval as isize,
    }
}

pub(crate) fn handle_fs_clone<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    if !valid_user_range(a0, a1, 64) || !valid_user_range(a2, a3, 64) {
        return Errno::Inval as isize;
    }
    let raw_src = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let raw_dst = unsafe { core::slice::from_raw_parts(a2 as *const u8, a3 as usize) };
    let Ok(src_str) = core::str::from_utf8(raw_src) else {
        return Errno::Inval as isize;
    };
    let Ok(dst_str) = core::str::from_utf8(raw_dst) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
    let mut src_arr = [0u8; 48];
    let mut dst_arr = [0u8; 48];
    let Some(src_len) = resolve_path_for_state(&st.cwd, st.cwd_len, src_str, &mut src_arr) else {
        return Errno::Inval as isize;
    };
    let Some(dst_len) = resolve_path_for_state(&st.cwd, st.cwd_len, dst_str, &mut dst_arr) else {
        return Errno::Inval as isize;
    };
    let Ok(src) = core::str::from_utf8(&src_arr[..src_len]) else {
        return Errno::Inval as isize;
    };
    let Ok(dst) = core::str::from_utf8(&dst_arr[..dst_len]) else {
        return Errno::Inval as isize;
    };
    if !st.active_sandbox.allows_path(src, false) || !st.active_sandbox.allows_path(dst, true) {
        return Errno::Perm as isize;
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let Some(ref mut fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(blk) = devs.boot_block_mut() else {
        return Errno::NoEnt as isize;
    };
    match fs.clone_file(blk, src, dst) {
        Ok(()) => 0,
        Err(HalError::NotMapped) => Errno::NoEnt as isize,
        Err(_) => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_fs_snapshot<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 32) {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(snap_name) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.check_snapshot_allowed() {
        return Errno::Perm as isize;
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let Some(ref mut fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(blk) = devs.boot_block_mut() else {
        return Errno::NoEnt as isize;
    };
    match fs.create_snapshot(blk, snap_name) {
        Ok(snap_gen) => snap_gen as isize,
        Err(HalError::AlreadyMapped) => fs.sb.generation as isize,
        Err(_) => Errno::NoMem as isize,
    }
}
