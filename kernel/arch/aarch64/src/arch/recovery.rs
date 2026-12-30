//! Switch 1 boot acknowledgment from the first PID-1 EL0 syscall.

use boot_board_tegra210_switch1::recovery_contract::{BootPhase, FailureReason, RecoveryFrame};
use boot_board_tegra210_switch1::recovery_mailbox::{
    MAILBOX_PHYS, MAILBOX_RESERVED_BYTES, RecoveryMailbox,
};
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use runtime_abi::{BootInfo, MemoryKind, MemoryRegion};

static SESSION: AtomicU32 = AtomicU32::new(0);
static MAILBOX_VA: AtomicU64 = AtomicU64::new(0);
static ACK_STATE: AtomicU8 = AtomicU8::new(0);

fn has_reserved_mailbox(regions: &[MemoryRegion]) -> bool {
    regions.iter().any(|region| {
        region.base == u64::from(MAILBOX_PHYS)
            && region.len == u64::from(MAILBOX_RESERVED_BYTES)
            && region.kind == MemoryKind::Reserved
    })
}

pub(super) fn arm(machine_id: &str, boot_info: &BootInfo) {
    if machine_id != "nintendo-switch-1"
        || boot_info.page_size != 4096
        || boot_info.memory_map.ptr == 0
        || boot_info.memory_map.len == 0
        || boot_info.memory_map.len > 512
    {
        return;
    }

    let regions = unsafe { boot_info.memory_map.as_slice() };
    if !has_reserved_mailbox(regions) {
        return;
    }
    let Some(va) = boot_info.hhdm_offset.checked_add(u64::from(MAILBOX_PHYS)) else {
        return;
    };
    let mailbox = unsafe { RecoveryMailbox::from_ptr(va as *mut u32) };
    let Some(session) = (unsafe { mailbox.session() }) else {
        return;
    };
    let Some(frame) = (unsafe { mailbox.snapshot() }) else {
        return;
    };
    if frame.sequence < 2 || frame.validate(session, 0) != Some(BootPhase::KernelHandoff) {
        return;
    }
    MAILBOX_VA.store(va, Ordering::Release);
    SESSION.store(session, Ordering::Release);
}

pub(super) fn acknowledge() {
    let session = SESSION.load(Ordering::Acquire);
    let va = MAILBOX_VA.load(Ordering::Acquire);
    if session == 0
        || va == 0
        || ACK_STATE
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    let mailbox = unsafe { RecoveryMailbox::from_ptr(va as *mut u32) };
    if unsafe { mailbox.session() } != Some(session) {
        ACK_STATE.store(0, Ordering::Release);
        return;
    }
    let Some(previous) = (unsafe { mailbox.snapshot() }) else {
        ACK_STATE.store(0, Ordering::Release);
        return;
    };
    if previous.sequence < 2 || previous.validate(session, 0) != Some(BootPhase::KernelHandoff) {
        ACK_STATE.store(0, Ordering::Release);
        return;
    }
    let Some(sequence) = previous.sequence.checked_add(1) else {
        ACK_STATE.store(0, Ordering::Release);
        return;
    };
    let frame = RecoveryFrame::new(
        session,
        sequence,
        BootPhase::InitEl0Syscall,
        FailureReason::None,
        0,
    );
    unsafe { mailbox.publish(&frame) };
    clean_mailbox_to_poc(va);
    ACK_STATE.store(2, Ordering::Release);
}

#[inline]
fn clean_mailbox_to_poc(va: u64) {
    #[cfg(target_os = "none")]
    unsafe {
        core::arch::asm!("dc cvac, {addr}", "dsb sy", addr = in(reg) va, options(nostack, preserves_flags));
    }
    #[cfg(not(target_os = "none"))]
    let _ = va;
}
