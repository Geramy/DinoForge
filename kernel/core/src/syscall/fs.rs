//! DinoFS filesystem syscall handlers (open/read/write/close/stat/list/mkdir/unlink/rename/clone/snapshot).

use crate::cap::CapObject;
use crate::state::{CHANNELS, SYSCALL_STATE, normalize_path, valid_user_range};
use kernel_hal::{HalError, PlatformDevices};
use runtime_abi::syscall::{
    CapId, CapRights, Errno, FS_OPEN_CREATE, FS_OPEN_READ, FS_OPEN_WRITE, FileStat,
};

pub(crate) fn handle_fs_open(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a0, a1, 64) {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let name = match core::str::from_utf8(raw).ok().and_then(normalize_path) {
        Some(n) => n,
        None => return Errno::Inval as isize,
    };
    let flags = a2;
    let write_req = (flags & (FS_OPEN_WRITE | FS_OPEN_CREATE)) != 0;
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_path(name, write_req) {
        return Errno::Perm as isize;
    }
    let Some(ref fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    if (flags & FS_OPEN_CREATE) == 0 && fs.stat_file(name).is_none() {
        return Errno::NoEnt as isize;
    }
    let mut name_arr = [0u8; 48];
    name_arr[..name.len()].copy_from_slice(name.as_bytes());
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
            name_len: name.len() as u8,
            flags: flags as u32,
        },
        CapRights(rights),
    ) {
        Some(cid) => cid.0 as isize,
        None => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_fs_write<P: PlatformDevices>(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a1, a2, 4096) {
        return Errno::Inval as isize;
    }
    let data = unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
    let mut st = SYSCALL_STATE.lock();
    let (name_arr, name_len) = match st.caps.get(CapId(a0 as u32), CapRights::WRITE) {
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
    match fs.write_file(blk, name, data, 0) {
        Ok(()) => data.len() as isize,
        Err(HalError::Unsupported) => Errno::Perm as isize,
        Err(_) => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_fs_read<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    if !valid_user_range(a1, a2, 4096) {
        return Errno::Inval as isize;
    }
    let offset = a3 as usize;
    let user_out = unsafe { core::slice::from_raw_parts_mut(a1 as *mut u8, a2 as usize) };
    let st = SYSCALL_STATE.lock();
    let (name_arr, name_len) = match st.caps.get(CapId(a0 as u32), CapRights::READ) {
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
    let Some(ref fs) = st.dinofs else {
        return Errno::NoEnt as isize;
    };
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let Some(blk) = devs.boot_block_mut() else {
        return Errno::NoEnt as isize;
    };
    match fs.read_file_range(blk, name, offset, user_out) {
        Ok(n) => n as isize,
        Err(HalError::Unsupported) => Errno::Perm as isize,
        Err(_) => Errno::NoEnt as isize,
    }
}

pub(crate) fn handle_fs_close(a0: u64) -> isize {
    let removed = SYSCALL_STATE.lock().caps.remove(CapId(a0 as u32));
    match removed {
        Some(entry) => {
            if let CapObject::Channel { channel_id } = entry.object {
                let _ = CHANNELS.lock().close(channel_id);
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
    let name = match core::str::from_utf8(raw).ok().and_then(normalize_path) {
        Some(n) => n,
        None => return Errno::Inval as isize,
    };
    let st = SYSCALL_STATE.lock();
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
    let Some(name) = core::str::from_utf8(raw).ok().and_then(normalize_path) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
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
    let Some(name) = core::str::from_utf8(raw).ok().and_then(normalize_path) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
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
    let Some(old_name) = core::str::from_utf8(raw_old).ok().and_then(normalize_path) else {
        return Errno::Inval as isize;
    };
    let Some(new_name) = core::str::from_utf8(raw_new).ok().and_then(normalize_path) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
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
    let Some(src) = core::str::from_utf8(raw_src).ok().and_then(normalize_path) else {
        return Errno::Inval as isize;
    };
    let Some(dst) = core::str::from_utf8(raw_dst).ok().and_then(normalize_path) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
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
