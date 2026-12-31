//! Persistent boot-log import (`DFBLOG01` handoff ring) and DinoFS `/var/log/boot.log`
//! + optional FAT32 `EFI/DINOFORGE/BOOT.LOG` mirror flush.

use alloc::vec;
use core::fmt::{self, Write};
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    BlockDevice, BootLogStats, HalError, KERNEL_BOOT_LOG_CAPACITY, PlatformConsole,
    PlatformDevices, boot_log as hal_boot_log,
};
use runtime_abi::{BOOT_LOG_HANDOFF_VADDR, BootInfo, read_raw_boot_log_ring};

struct BootDiagWriter;
impl fmt::Write for BootDiagWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        hal_boot_log::append_diag(s.as_bytes());
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_diag_dinofs(
    ok: bool,
    pre_populated: bool,
    generation: u64,
    sectors: u64,
    diag: u64,
    mount_err: Option<HalError>,
    final_err: Option<HalError>,
    blk_detail: &str,
) {
    let mut w = BootDiagWriter;
    let _ = writeln!(
        w,
        "[bootdiag] dinofs ok={} pre_pop={} gen={} sectors={} diag=0x{:x} merr={:?} ferr={:?}",
        ok, pre_populated, generation, sectors, diag, mount_err, final_err
    );
    if !blk_detail.is_empty() {
        let _ = writeln!(w, "[bootdiag] {}", blk_detail);
    }
}

/// Attempts the safe in-place FAT32 `EFI/DINOFORGE/BOOT.LOG` mirror even when DinoFS failed to mount.
pub(super) fn mirror_boot_log_only<B: BlockDevice>(blk: &mut B) -> bool {
    let mut snap = vec![0u8; KERNEL_BOOT_LOG_CAPACITY];
    let (len, _) = hal_boot_log::snapshot(&mut snap);
    len > 0 && blk.write_boot_log_mirror(&snap[..len])
}

/// Canonical DinoFS relative path for the active boot log (`/var/log/boot.log`).
pub const DINOFS_BOOT_LOG_PATH: &str = "var/log/boot.log";

/// Canonical DinoFS relative path for the rotated previous boot log (`/var/log/boot.prev.log`).
pub const DINOFS_BOOT_LOG_PREV_PATH: &str = "var/log/boot.prev.log";

/// Result of persisting the captured boot log to DinoFS (and optional FAT32 mirror).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootLogPersistReport {
    pub persisted: bool,
    pub bytes: usize,
    pub early_bytes: usize,
    pub kernel_bytes: usize,
    pub prev_rotated: bool,
    pub fat32_mirror: bool,
}

/// Imports BPMP Stage-0 / Stage-1 / UEFI early boot logs mapped at `BOOT_LOG_HANDOFF_VADDR`
/// when `BootInfo::has_boot_log_handoff()` is set.
pub(super) fn import_early_boot_log(boot_info: &BootInfo) {
    if !boot_info.has_boot_log_handoff() {
        return;
    }
    let ptr = BOOT_LOG_HANDOFF_VADDR as *const u8;
    if let Some((bytes, dropped)) = unsafe { read_raw_boot_log_ring(ptr) } {
        hal_boot_log::import_early(bytes, dropped);
    }
}

fn ensure_var_log_dirs<B: BlockDevice>(fs: &mut DinoFs, blk: &mut B) {
    if fs.stat_file("var").is_none() {
        let _ = fs.mkdir(blk, "var");
    }
    if fs.stat_file("var/log").is_none() {
        let _ = fs.mkdir(blk, "var/log");
    }
}

/// Rotates any previous `var/log/boot.log` to `var/log/boot.prev.log`, writes the captured
/// boot log to `var/log/boot.log`, and mirrors to `blk.write_boot_log_mirror()` if supported.
pub fn persist_boot_log_on_mount<B: BlockDevice>(
    fs: &mut DinoFs,
    blk: &mut B,
) -> BootLogPersistReport {
    ensure_var_log_dirs(fs, blk);

    let mut prev_rotated = false;
    if let Some((prev_size, _, _)) = fs.stat_file(DINOFS_BOOT_LOG_PATH)
        && prev_size > 0
        && prev_size <= KERNEL_BOOT_LOG_CAPACITY as u64
    {
        let mut prev_buf = vec![0u8; prev_size as usize];
        if let Ok(n) = fs.read_file(blk, DINOFS_BOOT_LOG_PATH, &mut prev_buf)
            && n > 0
            && fs
                .write_file(blk, DINOFS_BOOT_LOG_PREV_PATH, &prev_buf[..n], 0)
                .is_ok()
        {
            prev_rotated = true;
        }
    }

    let mut snap = vec![0u8; KERNEL_BOOT_LOG_CAPACITY];
    let (len, stats) = hal_boot_log::snapshot(&mut snap);
    if len == 0 {
        return BootLogPersistReport {
            persisted: false,
            bytes: 0,
            early_bytes: stats.early_bytes,
            kernel_bytes: stats.kernel_bytes,
            prev_rotated,
            fat32_mirror: false,
        };
    }

    let persisted = fs
        .write_file(blk, DINOFS_BOOT_LOG_PATH, &snap[..len], 0)
        .is_ok()
        && fs
            .stat_file(DINOFS_BOOT_LOG_PATH)
            .map(|(sz, _, _)| sz as usize == len)
            .unwrap_or(false);
    let fat32_mirror = blk.write_boot_log_mirror(&snap[..len]);

    BootLogPersistReport {
        persisted,
        bytes: len,
        early_bytes: stats.early_bytes,
        kernel_bytes: stats.kernel_bytes,
        prev_rotated,
        fat32_mirror,
    }
}

/// Logs the initial DinoFS boot-log persistence summary to the active console.
pub(super) fn emit_persist_report<P: PlatformDevices>(
    devices: &mut P,
    report: BootLogPersistReport,
) {
    let mut con = PlatformConsole(devices);
    if report.persisted {
        let _ = writeln!(
            con,
            "[bootlog]  persisted /var/log/boot.log bytes={} (early={}B kernel={}B) prev_rotated={} fat32_mirror={}",
            report.bytes,
            report.early_bytes,
            report.kernel_bytes,
            report.prev_rotated,
            report.fat32_mirror
        );
    } else {
        let _ = writeln!(
            con,
            "[bootlog]  WARN: /var/log/boot.log persist skipped/failed (bytes={} fat32_mirror={})",
            report.bytes, report.fat32_mirror
        );
    }
}

/// Flushes the latest boot log (including `[dinofs]`, `[netstack]`, `[user]`, `[smp]`)
/// into the mounted DinoFS rootfs and optional FAT32 `BOOT.LOG` right before entering Ring-3.
pub(super) fn flush_boot_log_mounted<P: PlatformDevices>(
    devices: &mut P,
) -> (BootLogStats, bool, bool, u64) {
    let mut snap = vec![0u8; KERNEL_BOOT_LOG_CAPACITY];
    let (len, stats) = hal_boot_log::snapshot(&mut snap);
    let mut fs_mounted = false;
    let (mut fs_ok, mut fat32_ok, mut diag) = (false, false, 0u64);
    let mut blk_detail = [0u8; 256];
    let mut blk_detail_len = 0usize;
    let dev_ptr = (devices as *mut P) as usize;
    crate::syscall::fs::with_fs_blk::<P, _>(dev_ptr, |fs_opt, blk_opt| {
        if let Some(blk) = blk_opt {
            diag = blk.diag_bits();
            if len > 0 {
                if let Some(fs) = fs_opt {
                    fs_mounted = true;
                    ensure_var_log_dirs(fs, blk);
                    fs_ok = fs.write_file(blk, DINOFS_BOOT_LOG_PATH, &snap[..len], 0).is_ok();
                }
                fat32_ok = blk.write_boot_log_mirror(&snap[..len]);
            }
            blk_detail_len = blk.format_diag(&mut blk_detail);
        }
    });
    let mut w = BootDiagWriter;
    let _ = writeln!(
        w,
        "[bootdiag] bootlog bytes={} early={} kern={} mnt={} fs={} fat32_mirror={} diag=0x{:x}",
        stats.total_bytes, stats.early_bytes, stats.kernel_bytes, fs_mounted, fs_ok, fat32_ok, diag
    );
    if blk_detail_len > 0
        && let Ok(detail) = core::str::from_utf8(&blk_detail[..blk_detail_len])
    {
        let _ = writeln!(w, "[bootdiag] post_flush {}", detail);
    }
    (stats, fs_ok, fat32_ok, diag)
}
