//! Dedicated `DinoFs` + boot block-device I/O state decoupled from `SYSCALL_STATE`.
//!
//! Global lock ordering invariant (strict DAG, zero deadlocks):
//! `SYSCALL_STATE` -> `FILE_WRITE_CACHE` -> `FS_IO_STATE`
//! Code holding `FS_IO_STATE` MUST NEVER acquire `SYSCALL_STATE` or `FILE_WRITE_CACHE`.

use crate::sync::SpinLock;
use kernel_dino_fs::{DinoExtentPlan, DinoFs};
use kernel_hal::{HalError, PlatformDevices};

pub(crate) struct FsIoState {
    pub(crate) dinofs: Option<DinoFs>,
    pub(crate) devices_ptr: usize,
}

impl FsIoState {
    pub(crate) const fn new() -> Self {
        Self {
            dinofs: None,
            devices_ptr: 0,
        }
    }
}

pub(crate) static FS_IO_STATE: SpinLock<FsIoState> = SpinLock::new(FsIoState::new());

#[inline]
pub(crate) fn try_lock_fs_io<'a>() -> Option<crate::sync::SpinLockGuard<'a, FsIoState>> {
    FS_IO_STATE.try_lock()
}

#[inline]
pub(crate) fn lock_fs_io<'a>() -> crate::sync::SpinLockGuard<'a, FsIoState> {
    FS_IO_STATE.lock()
}

pub(crate) fn set_fs_mount(dinofs: Option<DinoFs>, devices_ptr: usize) {
    let mut fs_io = FS_IO_STATE.lock();
    fs_io.dinofs = dinofs;
    fs_io.devices_ptr = devices_ptr;
}

pub(crate) fn clear_fs_mount() {
    let mut fs_io = FS_IO_STATE.lock();
    fs_io.dinofs = None;
    fs_io.devices_ptr = 0;
}

#[inline]
pub(crate) fn fs_mount_tag() -> (usize, u64) {
    let fs_io = FS_IO_STATE.lock();
    match fs_io.dinofs.as_ref() {
        Some(fs) => (fs.inodes.as_ptr() as usize, fs.sb.generation),
        None => (0, 0),
    }
}

#[inline]
pub(crate) fn with_fs_ref<R>(f: impl FnOnce(Option<&DinoFs>) -> R) -> R {
    let fs_io = FS_IO_STATE.lock();
    f(fs_io.dinofs.as_ref())
}

#[inline]
pub(crate) fn with_fs_mut<R>(f: impl FnOnce(Option<&mut DinoFs>) -> R) -> R {
    let mut fs_io = FS_IO_STATE.lock();
    f(fs_io.dinofs.as_mut())
}

#[inline]
pub(crate) fn with_fs_blk<P: PlatformDevices, R>(
    fallback_dev_ptr: usize,
    f: impl FnOnce(Option<&mut DinoFs>, Option<&mut P::BootBlock>) -> R,
) -> R {
    let mut fs_io = FS_IO_STATE.lock();
    let dev_ptr = if fs_io.devices_ptr != 0 {
        fs_io.devices_ptr
    } else {
        fallback_dev_ptr
    };
    if dev_ptr == 0 {
        return f(fs_io.dinofs.as_mut(), None);
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let blk = devs.boot_block_mut();
    f(fs_io.dinofs.as_mut(), blk)
}

#[inline]
pub(crate) fn fs_is_mounted() -> bool {
    let fs_io = FS_IO_STATE.lock();
    fs_io.dinofs.is_some()
}

#[inline]
pub(crate) fn fs_stat_file(path: &str) -> Option<(u64, u32, u8)> {
    with_fs_ref(|fs| fs.and_then(|f| f.stat_file(path)))
}

#[inline]
pub(crate) fn fs_stat_file_ex(path: &str) -> Option<(u64, u32, u8, u16, u32)> {
    with_fs_ref(|fs| fs.and_then(|f| f.stat_file_ex(path)))
}

#[inline]
pub(crate) fn fs_explicit_mode(path: &str) -> Option<u32> {
    with_fs_ref(|fs| fs.and_then(|f| f.explicit_mode(path)))
}

#[inline]
pub(crate) fn fs_extent_plan(path: &str) -> Result<DinoExtentPlan, HalError> {
    with_fs_ref(|fs| match fs {
        Some(f) => f.file_extent_plan(path),
        None => Err(HalError::NotMapped),
    })
}

pub(crate) fn fs_read_file_range<P: PlatformDevices>(
    fallback_dev_ptr: usize,
    path: &str,
    offset: usize,
    dst: &mut [u8],
) -> Result<usize, HalError> {
    with_fs_blk::<P, _>(fallback_dev_ptr, |fs_opt, blk_opt| match (fs_opt, blk_opt) {
        (Some(fs), Some(blk)) => fs.read_file_range(blk, path, offset, dst),
        _ => Err(HalError::NotMapped),
    })
}

pub(crate) fn fs_read_file<P: PlatformDevices>(
    fallback_dev_ptr: usize,
    path: &str,
    dst: &mut [u8],
) -> Result<usize, HalError> {
    with_fs_blk::<P, _>(fallback_dev_ptr, |fs_opt, blk_opt| match (fs_opt, blk_opt) {
        (Some(fs), Some(blk)) => fs.read_file(blk, path, dst),
        _ => Err(HalError::NotMapped),
    })
}
