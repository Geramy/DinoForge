//! DinoFS filesystem, unified kernel FD multiplexing, `fstat`/`fcntl`/`flock`,
//! and 256-byte path syscall handlers.

mod cache_flush;
mod fcntl_chmod;
mod flock_ioctl;
mod fs_io;
mod memfd_ops;
mod open_close;
mod path_ops;
mod read;
mod sendfile;
mod stat_dir;
mod truncate;
mod write;
mod write_cache;
mod zc_blk;

pub(crate) use cache_flush::flush_path_for_external;
pub(crate) use fs_io::{
    clear_fs_mount, fs_extent_plan, fs_is_mounted, fs_read_file, fs_read_file_range, fs_stat_file,
    lock_fs_io, set_fs_mount, try_lock_fs_io, with_fs_blk, with_fs_mut, with_fs_ref,
};
pub use fcntl_chmod::fcntl_fd;
pub(crate) use fcntl_chmod::{handle_fs_chmod, handle_fs_fcntl};
pub use flock_ioctl::flock_fd;
pub(crate) use flock_ioctl::{handle_fs_flock, handle_fs_ioctl};
pub(crate) use open_close::{handle_fs_chdir, handle_fs_close, handle_fs_get_cwd, handle_fs_open};
pub(crate) use path_ops::{
    handle_fs_clone, handle_fs_link, handle_fs_mkdir, handle_fs_rename, handle_fs_snapshot,
    handle_fs_unlink,
};
pub(crate) use read::{handle_fs_read, handle_fs_seek};
pub(crate) use sendfile::handle_fs_sendfile;
pub(crate) use stat_dir::{handle_fs_list, handle_fs_stat};
pub(crate) use truncate::handle_fs_truncate;
pub(crate) use write::handle_fs_write;
pub use write_cache::clear_write_cache_for_test;
pub use zc_blk::{
    ZC_BLK_RUNTIME, ZcBlkRuntime, ZcBlkRuntimeStats, init_nvme_zc_channel,
    init_virtio_blk_zc_channel, on_storage_zc_irq, register_zc_arch_ops,
    reset_zc_blk_runtime_for_test, test_zc_read_page_from_plan_for_arch,
    try_zc_fs_read_mapped_io, zc_blk_stats,
};
pub(crate) use zc_blk::{
    read_chunk_for_sendfile, record_zc_vmo_read_hit, try_handle_blk_tx_cow_fault,
    try_zc_demand_fault_map, try_zc_file_to_file, try_zc_read_page_from_plan, zc_blk_io_active,
};

use alloc::string::String;
use crate::cap::{CapObject, MAX_CAP_PATH_LEN};
use crate::state::{PIPES, SYSCALL_STATE, valid_user_range};
use crate::syscall::ipc::{current_pid_and_tid, register_cap_for_pid};
use crate::syscall::pty::{PTY_TABLE, PtySignalEvent, SIGINT, SIGQUIT, SIGTERM};
use kernel_hal::Arch;
use runtime_abi::syscall::{CapRights, Errno};

pub const ZC_FS_MAX_IO_CHUNK: u64 = 4 * 1024 * 1024;

/// Returns the per-syscall filesystem I/O chunk ceiling (4 MiB baseline, scaling up to 16 MiB
/// under active `SysConfig` for multi-page zero-copy DMA transfers).
pub fn fs_io_chunk_limit() -> u64 {
    if crate::sysconfig_rt::live_slabs_active() {
        let hooks = crate::sysconfig_rt::live_hooks();
        let rx = hooks
            .tcp_rx_buf_bytes
            .load(core::sync::atomic::Ordering::Acquire) as u64;
        let tx = hooks
            .tcp_tx_buf_bytes
            .load(core::sync::atomic::Ordering::Acquire) as u64;
        rx.max(tx).clamp(ZC_FS_MAX_IO_CHUNK, 16 * 1024 * 1024)
    } else {
        ZC_FS_MAX_IO_CHUNK
    }
}

pub const O_NONBLOCK: u32 = 0x800;
pub const O_CLOEXEC: u32 = 0x80000;

pub const F_DUPFD: u32 = 0;
pub const F_GETFD: u32 = 1;
pub const F_SETFD: u32 = 2;
pub const F_GETFL: u32 = 3;
pub const F_SETFL: u32 = 4;
pub const F_DUPFD_CLOEXEC: u32 = 1030;
pub const FD_CLOEXEC: u32 = 1;

pub const LOCK_SH: u32 = 1;
pub const LOCK_EX: u32 = 2;
pub const LOCK_NB: u32 = 4;
pub const LOCK_UN: u32 = 8;

pub(super) fn read_user_path(ptr: u64, len: u64) -> Option<String> {
    if !valid_user_range(ptr, len, MAX_CAP_PATH_LEN as u64) {
        return None;
    }
    let raw = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let s = core::str::from_utf8(raw).ok()?;
    Some(String::from(s))
}

pub(super) fn copy_path_into_256(name: &str) -> Option<([u8; MAX_CAP_PATH_LEN], u16)> {
    if name.is_empty() || name.len() > MAX_CAP_PATH_LEN {
        return None;
    }
    let mut arr = [0u8; MAX_CAP_PATH_LEN];
    arr[..name.len()].copy_from_slice(name.as_bytes());
    Some((arr, name.len() as u16))
}

#[inline]
pub(super) fn deliver_pty_signal<A: Arch>(sig_ev: PtySignalEvent) {
    let _ = &PTY_TABLE;
    if matches!(sig_ev.signal, SIGINT | SIGQUIT | SIGTERM) && sig_ev.target_pid != 0 {
        let _ = crate::syscall::proc::handle_kill_signal::<A>(
            sig_ev.target_pid as u64,
            0,
            sig_ev.signal as u64,
        );
    }
}

pub(crate) fn handle_pipe_create(a0: u64) -> isize {
    if !valid_user_range(a0, 8, 8) {
        return Errno::Inval as isize;
    }
    let pipe_res = PIPES.lock().create_pipe();
    let pipe_id = match pipe_res {
        Ok(id) => id,
        Err(e) => return e.to_errno() as isize,
    };
    let (pid, _) = current_pid_and_tid();
    let obj_r = CapObject::PipeRead { pipe_id };
    let obj_w = CapObject::PipeWrite { pipe_id };
    let (read_cap, write_cap) = {
        let mut st = SYSCALL_STATE.lock();
        let Some(rc) = st.caps.insert(obj_r, CapRights::READ) else {
            let mut pipes = PIPES.lock();
            let _ = pipes.close_read(pipe_id);
            let _ = pipes.close_write(pipe_id);
            return Errno::NoMem as isize;
        };
        let Some(wc) = st.caps.insert(obj_w, CapRights::WRITE) else {
            let _ = st.caps.remove(rc);
            let mut pipes = PIPES.lock();
            let _ = pipes.close_read(pipe_id);
            let _ = pipes.close_write(pipe_id);
            return Errno::NoMem as isize;
        };
        (rc, wc)
    };
    register_cap_for_pid(pid, read_cap, obj_r, CapRights::READ, 0);
    register_cap_for_pid(pid, write_cap, obj_w, CapRights::WRITE, 0);
    let pair = [read_cap.0, write_cap.0];
    unsafe { core::ptr::write_unaligned(a0 as *mut [u32; 2], pair) };
    0
}
