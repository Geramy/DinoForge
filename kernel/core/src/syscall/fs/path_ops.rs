//! Namespace mutation syscalls: `mkdir`, `unlink`, `rename`, `clone`, `link`, and `snapshot`.

use super::cache_flush::{
    flush_all_dirty_from_cache, flush_path_from_cache, flush_prefix_from_cache,
    sync_write_cache_mount,
};
use super::fs_io::with_fs_blk;
use super::read_user_path;
use super::write_cache::FILE_WRITE_CACHE;
use crate::cap::MAX_CAP_PATH_LEN;
use crate::state::{SYSCALL_STATE, current_caller_pid_registered, resolve_rel_path_string};
use crate::syscall::sec_perm::try_auto_consent_path;
use kernel_dino_fs::INODE_DIR;
use kernel_hal::{HalError, PlatformDevices};
use runtime_abi::syscall::Errno;

pub(crate) fn handle_fs_mkdir<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    let Some(raw_str) = read_user_path(a0, a1) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid_registered();
    let (name, dev_ptr) = {
        let st = SYSCALL_STATE.lock();
        let Some(name) = resolve_rel_path_string(st.cwd_str_for(caller_pid), &raw_str) else {
            return Errno::Inval as isize;
        };
        if name.len() > MAX_CAP_PATH_LEN {
            return Errno::Inval as isize;
        }
        if !st.sandbox_for(caller_pid).allows_path(&name, true) {
            return Errno::Perm as isize;
        }
        (name, st.devices_ptr)
    };
    with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return Errno::NoEnt as isize;
        };
        match fs.mkdir(blk, &name) {
            Ok(()) | Err(HalError::AlreadyMapped) => 0,
            Err(_) => Errno::NoMem as isize,
        }
    })
}

pub(crate) fn handle_fs_unlink<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    let Some(raw_str) = read_user_path(a0, a1) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid_registered();
    let (name, dev_ptr) = {
        let st = SYSCALL_STATE.lock();
        let Some(name) = resolve_rel_path_string(st.cwd_str_for(caller_pid), &raw_str) else {
            return Errno::Inval as isize;
        };
        if name.len() > MAX_CAP_PATH_LEN {
            return Errno::Inval as isize;
        }
        if !st.sandbox_for(caller_pid).allows_path(&name, true) {
            return Errno::Perm as isize;
        }
        (name, st.devices_ptr)
    };
    sync_write_cache_mount();
    let had_cached = FILE_WRITE_CACHE.lock().remove(&name).is_some();
    let res = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return if had_cached { 0 } else { Errno::NoEnt as isize };
        };
        match fs.unlink(blk, &name) {
            Ok(()) => 0,
            Err(HalError::NotMapped) => {
                if had_cached {
                    0
                } else {
                    Errno::NoEnt as isize
                }
            }
            Err(_) => Errno::Busy as isize,
        }
    });
    sync_write_cache_mount();
    res
}

pub(crate) fn handle_fs_rename<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let (Some(old_str), Some(new_str)) = (read_user_path(a0, a1), read_user_path(a2, a3)) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid_registered();
    let (old_name, new_name, dev_ptr) = {
        let st = SYSCALL_STATE.lock();
        let (Some(old_name), Some(new_name)) = (
            resolve_rel_path_string(st.cwd_str_for(caller_pid), &old_str),
            resolve_rel_path_string(st.cwd_str_for(caller_pid), &new_str),
        ) else {
            return Errno::Inval as isize;
        };
        if old_name.len() > MAX_CAP_PATH_LEN || new_name.len() > MAX_CAP_PATH_LEN {
            return Errno::Inval as isize;
        }
        if !st.sandbox_for(caller_pid).allows_path(&old_name, true)
            || !st.sandbox_for(caller_pid).allows_path(&new_name, true)
        {
            return Errno::Perm as isize;
        }
        (old_name, new_name, st.devices_ptr)
    };
    let _ = flush_prefix_from_cache::<P>(&old_name);
    FILE_WRITE_CACHE.lock().remove(&new_name);
    let res = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return Errno::NoEnt as isize;
        };
        match fs.rename(blk, &old_name, &new_name) {
            Ok(()) => 0,
            Err(HalError::NotMapped) => Errno::NoEnt as isize,
            Err(_) => Errno::Inval as isize,
        }
    });
    sync_write_cache_mount();
    res
}

pub(crate) fn handle_fs_clone<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let (Some(src_str), Some(dst_str)) = (read_user_path(a0, a1), read_user_path(a2, a3)) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid_registered();
    let (src, dst, dev_ptr) = {
        let st = SYSCALL_STATE.lock();
        let (Some(src), Some(dst)) = (
            resolve_rel_path_string(st.cwd_str_for(caller_pid), &src_str),
            resolve_rel_path_string(st.cwd_str_for(caller_pid), &dst_str),
        ) else {
            return Errno::Inval as isize;
        };
        if src.len() > MAX_CAP_PATH_LEN || dst.len() > MAX_CAP_PATH_LEN {
            return Errno::Inval as isize;
        }
        if !st.sandbox_for(caller_pid).allows_path(&src, false)
            || !st.sandbox_for(caller_pid).allows_path(&dst, true)
        {
            return Errno::Perm as isize;
        }
        (src, dst, st.devices_ptr)
    };
    let _ = flush_path_from_cache::<P>(&src, true);
    FILE_WRITE_CACHE.lock().remove(&dst);
    let res = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return Errno::NoEnt as isize;
        };
        match fs.clone_file(blk, &src, &dst) {
            Ok(()) => 0,
            Err(HalError::NotMapped) => Errno::NoEnt as isize,
            Err(_) => Errno::NoMem as isize,
        }
    });
    sync_write_cache_mount();
    res
}

/// `SyscallNr::FsLink` (`129`): `(old_ptr, old_len, new_ptr, new_len) -> 0 / -errno`.
///
/// Creates a POSIX hard link (`DinoFs::link`) sharing the same `inode_id` and data extents.
pub(crate) fn handle_fs_link<P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
) -> isize {
    let (Some(old_str), Some(new_str)) = (read_user_path(a0, a1), read_user_path(a2, a3)) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid_registered();
    let (old_name, new_name, dev_ptr) = {
        let mut st = SYSCALL_STATE.lock();
        if st.is_revoked_for(caller_pid) {
            return Errno::Perm as isize;
        }
        let (Some(old_name), Some(new_name)) = (
            resolve_rel_path_string(st.cwd_str_for(caller_pid), &old_str),
            resolve_rel_path_string(st.cwd_str_for(caller_pid), &new_str),
        ) else {
            return Errno::Inval as isize;
        };
        if old_name.len() > MAX_CAP_PATH_LEN || new_name.len() > MAX_CAP_PATH_LEN {
            return Errno::Inval as isize;
        }
        if !st.sandbox_for(caller_pid).allows_path(&old_name, false)
            && let Err(e) = try_auto_consent_path::<P>(&mut st, caller_pid, &old_name, false)
        {
            return e as isize;
        }
        if !st.sandbox_for(caller_pid).allows_path(&new_name, true)
            && let Err(e) = try_auto_consent_path::<P>(&mut st, caller_pid, &new_name, true)
        {
            return e as isize;
        }
        (old_name, new_name, st.devices_ptr)
    };
    let _ = flush_path_from_cache::<P>(&old_name, true);
    let res = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return Errno::NoEnt as isize;
        };
        let src_is_dir = fs.stat_file(&old_name).is_some_and(|(_, _, k)| k == INODE_DIR);
        match fs.link(blk, &old_name, &new_name) {
            Ok(()) => 0,
            Err(HalError::AlreadyMapped) => Errno::Exist as isize,
            Err(HalError::NotMapped) => Errno::NoEnt as isize,
            Err(HalError::Unsupported) => {
                if src_is_dir {
                    Errno::IsDir as isize
                } else {
                    Errno::Inval as isize
                }
            }
            Err(HalError::InvalidAlignment) => Errno::Inval as isize,
            Err(HalError::Exhausted | HalError::OutOfMemory) => Errno::NoMem as isize,
        }
    });
    sync_write_cache_mount();
    res
}

pub(crate) fn handle_fs_snapshot<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    let Some(snap_name) = read_user_path(a0, a1) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid_registered();
    let dev_ptr = {
        let st = SYSCALL_STATE.lock();
        if !st.sandbox_for(caller_pid).check_snapshot_allowed() {
            return Errno::Perm as isize;
        }
        st.devices_ptr
    };
    let _ = flush_all_dirty_from_cache::<P>();
    let res = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return Errno::NoEnt as isize;
        };
        match fs.create_snapshot(blk, &snap_name) {
            Ok(snap_gen) => snap_gen as isize,
            Err(HalError::AlreadyMapped) => fs.sb.generation as isize,
            Err(_) => Errno::NoMem as isize,
        }
    });
    sync_write_cache_mount();
    res
}
