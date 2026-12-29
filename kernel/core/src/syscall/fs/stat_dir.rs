//! `FsStat` (path + `fstat` capability) and `FsList` directory listing syscalls.

use super::cache_flush::sync_write_cache_mount;
use super::fs_io::{fs_explicit_mode, with_fs_ref};
use super::memfd_ops::memfd_stat;
use super::read_user_path;
use super::write_cache::FILE_WRITE_CACHE;
use crate::cap::{CapObject, MAX_CAP_PATH_LEN};
use crate::state::{
    PIPES, SYSCALL_STATE, current_caller_pid_registered, resolve_abs_cwd_string,
    resolve_rel_path_string, valid_user_range,
};
use crate::syscall::pty::{PTY_TABLE, is_dev_ptmx_path, parse_dev_pts_index};
use alloc::string::String;
use alloc::vec;
use kernel_dino_fs::{INODE_DIR, INODE_FILE};
use runtime_abi::syscall::{CapId, Errno, FileStat};

#[inline]
fn encode_stat_kind(base_kind: u32, explicit_mode: Option<u32>) -> u32 {
    match explicit_mode {
        Some(m) => (((m & 0o7777) | 0x8000) << 16) | (base_kind & 0xFFFF),
        None => base_kind,
    }
}

#[inline]
fn effective_stat_mode(explicit_mode: Option<u32>) -> u32 {
    explicit_mode.map(|m| m & 0o7777).unwrap_or(0o755)
}

pub(crate) fn handle_fs_stat(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    if !valid_user_range(a2, core::mem::size_of::<FileStat>() as u64, 64) {
        return Errno::Inval as isize;
    }
    if a3 != 0 && !valid_user_range(a3, 4, 8) {
        return Errno::Inval as isize;
    }
    // fstat convention: when path_len (a1) == 0, a0 is an open capability FD (`CapId`).
    if a1 == 0 {
        let cap_id = CapId(a0 as u32);
        let obj = {
            let st = SYSCALL_STATE.lock();
            let Some(entry) = st.caps.get_any(cap_id) else {
                return Errno::BadCap as isize;
            };
            entry.object
        };
        let (stat, eff_mode) = match obj {
            CapObject::File { name, name_len, .. } => {
                let fname = core::str::from_utf8(&name[..(name_len as usize).min(MAX_CAP_PATH_LEN)])
                    .unwrap_or("");
                sync_write_cache_mount();
                let cached_stat = FILE_WRITE_CACHE.lock().stat(fname);
                if let Some((size_bytes, crc32c, cached_mode)) = cached_stat
                {
                    let explicit_mode = cached_mode.or_else(|| fs_explicit_mode(fname));
                    (
                        FileStat {
                            size_bytes,
                            crc32c,
                            kind: encode_stat_kind(INODE_FILE as u32, explicit_mode),
                        },
                        effective_stat_mode(explicit_mode),
                    )
                } else {
                    match with_fs_ref(|fs_opt| {
                        let fs = fs_opt?;
                        let (size_bytes, crc32c, kind) = fs.stat_file(fname)?;
                        let explicit_mode = fs.explicit_mode(fname);
                        Some((size_bytes, crc32c, kind, explicit_mode))
                    }) {
                        Some((size_bytes, crc32c, kind, explicit_mode)) => (
                            FileStat {
                                size_bytes,
                                crc32c,
                                kind: encode_stat_kind(kind as u32, explicit_mode),
                            },
                            effective_stat_mode(explicit_mode),
                        ),
                        None => return Errno::NoEnt as isize,
                    }
                }
            }
            CapObject::PipeRead { pipe_id } | CapObject::PipeWrite { pipe_id } => {
                let avail = PIPES.lock().available_bytes(pipe_id) as u64;
                (
                    FileStat {
                        size_bytes: avail,
                        crc32c: 0,
                        kind: 3, // pipe / FIFO
                    },
                    0o600,
                )
            }
            CapObject::UnixSocket { .. }
            | CapObject::Socket { .. }
            | CapObject::EventFd { .. }
            | CapObject::EpollFd { .. }
            | CapObject::Channel { .. } => (
                FileStat {
                    size_bytes: 0,
                    crc32c: 0,
                    kind: 4, // socket / IPC descriptor
                },
                0o755,
            ),
            CapObject::PtyMaster { .. } | CapObject::PtySlave { .. } => (
                FileStat {
                    size_bytes: 0,
                    crc32c: 0,
                    kind: 5, // PTY character device
                },
                0o620,
            ),
            CapObject::Memfd { vmo_key, .. } => match memfd_stat(vmo_key) {
                Some(res) => res,
                None => return Errno::BadCap as isize,
            },
            _ => return Errno::BadCap as isize,
        };
        unsafe { core::ptr::write_unaligned(a2 as *mut FileStat, stat) };
        if a3 != 0 {
            unsafe { core::ptr::write_unaligned(a3 as *mut u32, eff_mode) };
        }
        return 0;
    }

    let Some(raw_str) = read_user_path(a0, a1) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid_registered();
    let name = {
        let st = SYSCALL_STATE.lock();
        let Some(name) = resolve_rel_path_string(st.cwd_str_for(caller_pid), &raw_str) else {
            return Errno::Inval as isize;
        };
        if !st.sandbox_for(caller_pid).allows_path(&name, false) {
            return Errno::Perm as isize;
        }
        name
    };
    if is_dev_ptmx_path(&name)
        || parse_dev_pts_index(&name).is_some_and(|idx| PTY_TABLE.lock().is_pts_active(idx))
    {
        let stat = FileStat {
            size_bytes: 0,
            crc32c: 0,
            kind: 5,
        };
        unsafe { core::ptr::write_unaligned(a2 as *mut FileStat, stat) };
        if a3 != 0 {
            unsafe { core::ptr::write_unaligned(a3 as *mut u32, 0o620) };
        }
        return 0;
    }
    sync_write_cache_mount();
    let cached_stat = FILE_WRITE_CACHE.lock().stat(&name);
    if let Some((size_bytes, crc32c, cached_mode)) = cached_stat {
        let explicit_mode = cached_mode.or_else(|| fs_explicit_mode(&name));
        let stat = FileStat {
            size_bytes,
            crc32c,
            kind: encode_stat_kind(INODE_FILE as u32, explicit_mode),
        };
        unsafe { core::ptr::write_unaligned(a2 as *mut FileStat, stat) };
        if a3 != 0 {
            unsafe {
                core::ptr::write_unaligned(a3 as *mut u32, effective_stat_mode(explicit_mode))
            };
        }
        return 0;
    }
    match with_fs_ref(|fs_opt| {
        let fs = fs_opt?;
        let (size_bytes, crc32c, kind) = fs.stat_file(&name)?;
        let explicit_mode = fs.explicit_mode(&name);
        Some((size_bytes, crc32c, kind, explicit_mode))
    }) {
        Some((size_bytes, crc32c, kind, explicit_mode)) => {
            let stat = FileStat {
                size_bytes,
                crc32c,
                kind: encode_stat_kind(kind as u32, explicit_mode),
            };
            unsafe { core::ptr::write_unaligned(a2 as *mut FileStat, stat) };
            if a3 != 0 {
                unsafe {
                    core::ptr::write_unaligned(a3 as *mut u32, effective_stat_mode(explicit_mode))
                };
            }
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
        let Some(p) = read_user_path(a2, a3) else {
            return Errno::Inval as isize;
        };
        p
    } else {
        String::from("/")
    };
    let out = unsafe { core::slice::from_raw_parts_mut(a0 as *mut u8, a1 as usize) };
    let caller_pid = current_caller_pid_registered();
    let resolved_dir = {
        let st = SYSCALL_STATE.lock();
        let resolved_dir = if dir_path == "/" {
            String::from("/")
        } else {
            resolve_abs_cwd_string(st.cwd_str_for(caller_pid), &dir_path).unwrap_or(dir_path)
        };
        if !st.sandbox_for(caller_pid).check_list_allowed(&resolved_dir) {
            return Errno::Perm as isize;
        }
        resolved_dir
    };
    with_fs_ref(|fs_opt| {
        let Some(fs) = fs_opt else {
            return Errno::NoEnt as isize;
        };
        if resolved_dir == "/" {
            let mut pos = 0usize;
            for ino in fs.inodes.iter().filter(|i| i.in_use != 0) {
                let name = ino.name_str();
                let nb = name.as_bytes();
                let is_dir = ino.kind == INODE_DIR;
                let extra = usize::from(is_dir);
                if pos + nb.len() + extra + 1 > out.len() {
                    break;
                }
                out[pos..pos + nb.len()].copy_from_slice(nb);
                pos += nb.len();
                if is_dir {
                    out[pos] = b'/';
                    pos += 1;
                }
                out[pos] = b'\n';
                pos += 1;
            }
            pos as isize
        } else {
            let norm = resolved_dir.trim().trim_start_matches('/');
            let mut raw_buf = vec![0u8; out.len()];
            let Ok(raw_len) = fs.list_dir(norm, &mut raw_buf) else {
                return Errno::NoEnt as isize;
            };
            let norm_trimmed = norm.trim_matches('/');
            let listing = core::str::from_utf8(&raw_buf[..raw_len]).unwrap_or("");
            let mut pos = 0usize;
            for child in listing.split('\n') {
                if child.is_empty() {
                    continue;
                }
                let full_child = if norm_trimmed.is_empty() {
                    String::from(child)
                } else {
                    let mut s = String::with_capacity(norm_trimmed.len() + 1 + child.len());
                    s.push_str(norm_trimmed);
                    s.push('/');
                    s.push_str(child);
                    s
                };
                let is_dir = fs
                    .stat_file_ex(&full_child)
                    .is_some_and(|(_, _, kind, _, _)| kind == INODE_DIR)
                    || fs.inodes.iter().any(|i| {
                        if i.in_use == 0 {
                            return false;
                        }
                        let n = i.name_str();
                        n.len() > full_child.len()
                            && n.starts_with(full_child.as_str())
                            && n.as_bytes()[full_child.len()] == b'/'
                    });
                let cb = child.as_bytes();
                let extra = usize::from(is_dir);
                if pos + cb.len() + extra + 1 > out.len() {
                    break;
                }
                out[pos..pos + cb.len()].copy_from_slice(cb);
                pos += cb.len();
                if is_dir {
                    out[pos] = b'/';
                    pos += 1;
                }
                out[pos] = b'\n';
                pos += 1;
            }
            pos as isize
        }
    })
}
