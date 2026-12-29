//! `FsTruncate` handler for `CapObject::File` (write-cache + DinoFS) and `CapObject::Memfd`.

use super::cache_flush::{flush_path_from_cache, make_cache_room, sync_write_cache_mount};
use super::fs_io::{fs_explicit_mode, fs_stat_file_ex, with_fs_blk};
use super::memfd_ops::memfd_truncate;
use super::write_cache::{FILE_WRITE_CACHE, WRITE_CACHE_MAX_FILE_BYTES};
use crate::cap::{CapObject, MAX_CAP_PATH_LEN};
use crate::state::SYSCALL_STATE;
use alloc::string::String;
use alloc::vec::Vec;
use kernel_dino_fs::INODE_FILE;
use kernel_hal::{HalError, PlatformDevices};
use runtime_abi::syscall::{CapId, CapRights, Errno};

pub(crate) fn handle_fs_truncate<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    let new_len = a1 as usize;
    let (name_owned, dev_ptr) = {
        let st = SYSCALL_STATE.lock();
        let (name_arr, name_len) = match st.caps.get(cap_id, CapRights::WRITE) {
            Some(entry) => match entry.object {
                CapObject::File { name, name_len, .. } => (name, name_len as usize),
                CapObject::Memfd { vmo_key, .. } => {
                    drop(st);
                    return memfd_truncate(cap_id, vmo_key, new_len);
                }
                _ => return Errno::BadCap as isize,
            },
            None => match st.caps.get_any(cap_id) {
                Some(entry) if matches!(entry.object, CapObject::Memfd { .. }) => {
                    return Errno::Perm as isize;
                }
                _ => return Errno::BadCap as isize,
            },
        };
        let name = match core::str::from_utf8(&name_arr[..name_len.min(MAX_CAP_PATH_LEN)]) {
            Ok(n) => String::from(n),
            Err(_) => return Errno::Inval as isize,
        };
        (name, st.devices_ptr)
    };
    sync_write_cache_mount();
    let fs_meta = fs_stat_file_ex(&name_owned);
    if fs_meta.is_some_and(|(_, _, kind, _, _)| kind != INODE_FILE) {
        return Errno::Perm as isize;
    }
    let nlink = fs_meta.map(|(_, _, _, nl, _)| nl).unwrap_or(1);
    if nlink <= 1 && new_len <= WRITE_CACHE_MAX_FILE_BYTES {
        let cached_len = FILE_WRITE_CACHE.lock().entry_len(&name_owned);
        if let Some(old_len) = cached_len {
            let growth = new_len.saturating_sub(old_len);
            if growth == 0 || make_cache_room::<P>(Some(&name_owned), growth, false).is_ok() {
                let truncated = FILE_WRITE_CACHE
                    .lock()
                    .truncate_existing(&name_owned, new_len, false);
                if truncated {
                    return 0;
                }
            }
        } else if new_len == 0
            && let Some((old_sz, _, _, _, _)) = fs_meta
        {
            if old_sz == 0 {
                return 0;
            }
            if make_cache_room::<P>(None, 0, true).is_ok() {
                let cur_mode = fs_explicit_mode(&name_owned);
                FILE_WRITE_CACHE
                    .lock()
                    .insert_new(&name_owned, Vec::new(), true, cur_mode);
                return 0;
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

    let res = with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        let (Some(fs), Some(blk)) = (fs_opt, blk_opt) else {
            return Errno::NoEnt as isize;
        };
        if fs.stat_file(&name_owned).is_none() {
            let r = if new_len == 0 {
                fs.write_file(blk, &name_owned, &[], 0)
            } else {
                fs.write_range_with_mode(blk, &name_owned, new_len - 1, &[0], 0, None)
            };
            return match r {
                Ok(()) => 0,
                Err(HalError::Unsupported) => Errno::Perm as isize,
                Err(_) => Errno::NoMem as isize,
            };
        }
        match fs.truncate_file(blk, &name_owned, new_len) {
            Ok(()) => 0,
            Err(HalError::Unsupported) => Errno::Perm as isize,
            Err(HalError::NotMapped) => Errno::NoEnt as isize,
            Err(_) => Errno::NoMem as isize,
        }
    });
    sync_write_cache_mount();
    res
}
