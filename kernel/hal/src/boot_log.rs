//! Static `#![no_std]` kernel boot-log capture buffer (zero heap allocation, zero `dyn`).
//!
//! Captures both imported early bootloader logs (BPMP Stage-0, AArch64 Stage-1, UEFI stub)
//! and every byte written through [`crate::PlatformConsole`] so `kernel/core` can persist
//! complete boot logs to `/var/log/boot.log` (and optionally FAT32 `EFI/DINOFORGE/BOOT.LOG`).

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

/// Total static capture capacity (`64 KiB`).
pub const KERNEL_BOOT_LOG_CAPACITY: usize = 64 * 1024;
/// Compact static diagnostic summary capacity (`1 KiB`) for `/proc/bootdiag`.
pub const KERNEL_BOOT_DIAG_CAPACITY: usize = 1024;

/// Snapshot metadata returned alongside copied boot-log bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootLogStats {
    pub total_bytes: usize,
    pub early_bytes: usize,
    pub kernel_bytes: usize,
    pub dropped_bytes: usize,
}

struct BootLogState {
    buf: [u8; KERNEL_BOOT_LOG_CAPACITY],
    len: usize,
    diag_buf: [u8; KERNEL_BOOT_DIAG_CAPACITY],
    diag_len: usize,
    early_bytes: usize,
    kernel_bytes: usize,
    dropped_bytes: usize,
    early_imported: bool,
}

impl BootLogState {
    const fn new() -> Self {
        Self {
            buf: [0u8; KERNEL_BOOT_LOG_CAPACITY],
            len: 0,
            diag_buf: [0u8; KERNEL_BOOT_DIAG_CAPACITY],
            diag_len: 0,
            early_bytes: 0,
            kernel_bytes: 0,
            dropped_bytes: 0,
            early_imported: false,
        }
    }

    fn append(&mut self, bytes: &[u8], is_early: bool) {
        if bytes.is_empty() {
            return;
        }
        let avail = KERNEL_BOOT_LOG_CAPACITY.saturating_sub(self.len);
        let take = bytes.len().min(avail);
        if take > 0 {
            self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
            self.len += take;
            if is_early {
                self.early_bytes += take;
            } else {
                self.kernel_bytes += take;
            }
        }
        let dropped = bytes.len().saturating_sub(take);
        if dropped > 0 {
            self.dropped_bytes = self.dropped_bytes.saturating_add(dropped);
        }
    }

    fn stats(&self) -> BootLogStats {
        BootLogStats {
            total_bytes: self.len,
            early_bytes: self.early_bytes,
            kernel_bytes: self.kernel_bytes,
            dropped_bytes: self.dropped_bytes,
        }
    }
}

struct BootLogLock {
    locked: AtomicBool,
    state: UnsafeCell<BootLogState>,
}

unsafe impl Sync for BootLogLock {}

impl BootLogLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            state: UnsafeCell::new(BootLogState::new()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut BootLogState) -> R) -> R {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let res = f(unsafe { &mut *self.state.get() });
        self.locked.store(false, Ordering::Release);
        res
    }
}

static KERNEL_BOOT_LOG: BootLogLock = BootLogLock::new();
static EARLY_FB_CONSOLE_ACTIVE: AtomicBool = AtomicBool::new(true);

/// Enables or disables early-kernel framebuffer console mirroring (silenced on first UI present).
pub fn set_early_fb_active(active: bool) {
    EARLY_FB_CONSOLE_ACTIVE.store(active, Ordering::Release);
}

/// Returns whether early-kernel framebuffer console mirroring is currently active.
#[inline]
pub fn is_early_fb_active() -> bool {
    EARLY_FB_CONSOLE_ACTIVE.load(Ordering::Acquire)
}

/// Imports early bootloader bytes (BPMP Stage-0 / Stage-1 / UEFI) once before kernel logs.
///
/// Any kernel lines already captured before import are preserved after the early prefix.
pub fn import_early(bytes: &[u8], early_dropped: u32) {
    if bytes.is_empty() && early_dropped == 0 {
        return;
    }
    KERNEL_BOOT_LOG.with_lock(|st| {
        if st.early_imported {
            return;
        }
        st.early_imported = true;
        st.dropped_bytes = st.dropped_bytes.saturating_add(early_dropped as usize);

        if st.len == 0 {
            st.append(bytes, true);
            return;
        }

        // Preserve any kernel bytes emitted before early import by shifting them after early prefix.
        let existing_len = st.len;
        let early_take = bytes.len().min(KERNEL_BOOT_LOG_CAPACITY);
        let keep_kernel = existing_len.min(KERNEL_BOOT_LOG_CAPACITY - early_take);
        if keep_kernel > 0 && early_take > 0 {
            st.buf.copy_within(0..keep_kernel, early_take);
        }
        if early_take > 0 {
            st.buf[..early_take].copy_from_slice(&bytes[..early_take]);
        }
        st.len = early_take + keep_kernel;
        st.early_bytes = early_take;
        st.kernel_bytes = keep_kernel;
        let dropped_early = bytes.len().saturating_sub(early_take);
        let dropped_kernel = existing_len.saturating_sub(keep_kernel);
        st.dropped_bytes = st
            .dropped_bytes
            .saturating_add(dropped_early)
            .saturating_add(dropped_kernel);
    });
}

/// Appends kernel console bytes into the static boot-log capture buffer.
#[inline]
pub fn append_kernel(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    KERNEL_BOOT_LOG.with_lock(|st| st.append(bytes, false));
}

/// Appends concise diagnostic lines into the dedicated `/proc/bootdiag` summary buffer.
#[inline]
pub fn append_diag(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    KERNEL_BOOT_LOG.with_lock(|st| {
        let avail = KERNEL_BOOT_DIAG_CAPACITY.saturating_sub(st.diag_len);
        let take = bytes.len().min(avail);
        if take > 0 {
            st.diag_buf[st.diag_len..st.diag_len + take].copy_from_slice(&bytes[..take]);
            st.diag_len += take;
        }
    });
}

/// Copies the compact `/proc/bootdiag` summary into `dst` and returns the byte count copied.
pub fn snapshot_diag(dst: &mut [u8]) -> usize {
    KERNEL_BOOT_LOG.with_lock(|st| {
        let take = st.diag_len.min(dst.len());
        if take > 0 {
            dst[..take].copy_from_slice(&st.diag_buf[..take]);
        }
        take
    })
}

/// Copies the current captured boot log into `dst` and returns `(copied_len, stats)`.
pub fn snapshot(dst: &mut [u8]) -> (usize, BootLogStats) {
    KERNEL_BOOT_LOG.with_lock(|st| {
        let take = st.len.min(dst.len());
        if take > 0 {
            dst[..take].copy_from_slice(&st.buf[..take]);
        }
        (take, st.stats())
    })
}

/// Returns current byte counts without copying the buffer.
pub fn stats() -> BootLogStats {
    KERNEL_BOOT_LOG.with_lock(|st| st.stats())
}

/// Clears the static boot-log buffer (for deterministic host unit tests).
pub fn reset_for_test() {
    KERNEL_BOOT_LOG.with_lock(|st| {
        st.len = 0;
        st.diag_len = 0;
        st.early_bytes = 0;
        st.kernel_bytes = 0;
        st.dropped_bytes = 0;
        st.early_imported = false;
    });
}
