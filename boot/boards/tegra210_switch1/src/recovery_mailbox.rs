//! Volatile, one-writer/one-reader DRAM mailbox for the Stage-1 boot interval.
//!
//! The BPMP owns initialization and reads; CCPLEX Stage-1 publishes progress, and the kernel
//! publishes its first PID-1 EL0 syscall. Stage-1 uses uncached DRAM; the kernel must clean its
//! cache line to the point of coherency after publishing through the mapped mailbox page.

use crate::recovery_contract::{FRAME_WORDS, RecoveryFrame};
use core::ptr::{read_volatile, write_volatile};
#[cfg(not(target_arch = "arm"))]
use core::sync::atomic::{Ordering, compiler_fence};

pub const MAILBOX_PHYS: u32 = 0x8001_0000;
pub const MAILBOX_BYTES: u32 = 0x40;
pub const MAILBOX_RESERVED_BYTES: u32 = 0x1000;
pub const STAGE1_LOAD_PHYS: u32 = 0x8008_0000;
pub const STAGE1_POOL_PHYS: u32 = 0x8400_0000;
const _: () = assert!(MAILBOX_PHYS + MAILBOX_RESERVED_BYTES <= STAGE1_LOAD_PHYS);
const _: () = assert!(MAILBOX_PHYS >= 0x8001_0000); // Past the resident EL3 64 KiB aperture.

const SESSION_WORD: usize = 0;
const SESSION_INVERSE_WORD: usize = 1;
const MONITOR_STATUS_WORD: usize = 2;
const MONITOR_DETAIL_WORD: usize = 3;
const FRAME_WORD: usize = 4;
const COMMIT_WORD: usize = FRAME_WORD + FRAME_WORDS - 1;

/// BPMP-owned terminal state. The monitor never resets or redirects CCPLEX.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MonitorStatus {
    Active = 1,
    InitEl0Observed = 2,
    FaultOrDeadline = 3,
    PollBudget = 4,
}

/// A mapped mailbox pointer. Callers are responsible for its physical mapping and ownership.
pub struct RecoveryMailbox {
    words: *mut u32,
}

impl RecoveryMailbox {
    /// # Safety
    /// `words` must point to a writable 64-byte region exclusively owned by this boot protocol.
    pub const unsafe fn from_ptr(words: *mut u32) -> Self {
        Self { words }
    }

    /// # Safety
    /// The fixed DRAM mailbox page must be mapped, uncached, and reserved from other components.
    pub unsafe fn physical() -> Self {
        Self {
            words: MAILBOX_PHYS as *mut u32,
        }
    }

    /// BPMP initialization must complete before CCPLEX is released.
    ///
    /// # Safety
    /// The caller must own the entire mailbox, and `session` must be nonzero.
    pub unsafe fn initialize(&self, session: u32) {
        unsafe {
            write_volatile(self.words.add(SESSION_INVERSE_WORD), 0);
            write_volatile(self.words.add(COMMIT_WORD), 0);
        }
        publish_barrier();
        for word in 0..(MAILBOX_BYTES as usize / 4) {
            unsafe { write_volatile(self.words.add(word), 0) };
        }
        publish_barrier();
        unsafe {
            write_volatile(
                self.words.add(MONITOR_STATUS_WORD),
                MonitorStatus::Active as u32,
            );
            write_volatile(self.words.add(SESSION_WORD), session);
            write_volatile(self.words.add(SESSION_INVERSE_WORD), !session);
        }
        publish_barrier();
    }

    /// BPMP publishes its monitor result without touching Stage-1's frame words.
    ///
    /// # Safety
    /// BPMP must be the sole writer of the monitor status and detail words.
    pub unsafe fn record_monitor_status(&self, status: MonitorStatus, detail: u32) {
        unsafe { write_volatile(self.words.add(MONITOR_DETAIL_WORD), detail) };
        publish_barrier();
        unsafe { write_volatile(self.words.add(MONITOR_STATUS_WORD), status as u32) };
        publish_barrier();
    }

    /// # Safety
    /// The mailbox must be mapped and initialized.
    pub unsafe fn monitor_status(&self) -> (u32, u32) {
        let status = unsafe { read_volatile(self.words.add(MONITOR_STATUS_WORD)) };
        publish_barrier();
        let detail = unsafe { read_volatile(self.words.add(MONITOR_DETAIL_WORD)) };
        (status, detail)
    }

    /// Returns the boot session only after its header pair is complete.
    ///
    /// # Safety
    /// The mailbox must be mapped and its BPMP initialization complete.
    pub unsafe fn session(&self) -> Option<u32> {
        let inverse = unsafe { read_volatile(self.words.add(SESSION_INVERSE_WORD)) };
        publish_barrier();
        let session = unsafe { read_volatile(self.words.add(SESSION_WORD)) };
        (session != 0 && inverse == !session).then_some(session)
    }

    /// CCPLEX publishes a frame, with the commit word written last.
    ///
    /// # Safety
    /// The caller must be the sole frame writer; BPMP may concurrently read the frame.
    pub unsafe fn publish(&self, frame: &RecoveryFrame) {
        let words = frame.words();
        unsafe { write_volatile(self.words.add(COMMIT_WORD), 0) };
        publish_barrier();
        for (index, word) in words.iter().enumerate().take(FRAME_WORDS - 1) {
            unsafe { write_volatile(self.words.add(FRAME_WORD + index), *word) };
        }
        publish_barrier();
        unsafe { write_volatile(self.words.add(COMMIT_WORD), words[FRAME_WORDS - 1]) };
        publish_barrier();
    }

    /// BPMP takes a snapshot and rejects a commit word that changed during the read.
    ///
    /// # Safety
    /// The mailbox must remain mapped and BPMP must be the sole reader.
    pub unsafe fn snapshot(&self) -> Option<RecoveryFrame> {
        let commit_before = unsafe { read_volatile(self.words.add(COMMIT_WORD)) };
        if commit_before == 0 {
            return None;
        }
        publish_barrier();
        let mut words = [0u32; FRAME_WORDS];
        for (index, word) in words.iter_mut().enumerate().take(FRAME_WORDS - 1) {
            *word = unsafe { read_volatile(self.words.add(FRAME_WORD + index)) };
        }
        publish_barrier();
        let commit_after = unsafe { read_volatile(self.words.add(COMMIT_WORD)) };
        if commit_before != commit_after {
            return None;
        }
        words[FRAME_WORDS - 1] = commit_after;
        Some(RecoveryFrame::from_words(words))
    }
}

#[inline(always)]
fn publish_barrier() {
    #[cfg(not(target_arch = "arm"))]
    compiler_fence(Ordering::SeqCst);
    #[cfg(target_arch = "arm")]
    unsafe {
        // ARM7TDMI has no DMB instruction; uncached DRAM plus in-order volatile stores are used.
        core::arch::asm!("", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
}
