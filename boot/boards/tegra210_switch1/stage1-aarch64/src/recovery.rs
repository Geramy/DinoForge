//! Stage-1 producer for the BPMP boot-interval mailbox.

use boot_board_tegra210_switch1::recovery_contract::{BootPhase, FailureReason, RecoveryFrame};
use boot_board_tegra210_switch1::recovery_mailbox::RecoveryMailbox;
use core::sync::atomic::{AtomicU32, Ordering};

static SESSION: AtomicU32 = AtomicU32::new(0);
static NEXT_SEQUENCE: AtomicU32 = AtomicU32::new(0);

pub fn stage1_online() {
    let mailbox = unsafe { RecoveryMailbox::physical() };
    if let Some(session) = unsafe { mailbox.session() } {
        SESSION.store(session, Ordering::Relaxed);
        publish(BootPhase::Stage1Online, FailureReason::None, 0);
    }
}

pub fn kernel_handoff() {
    publish(BootPhase::KernelHandoff, FailureReason::None, 0);
}

pub fn failure(reason: FailureReason, message: &str) {
    publish(BootPhase::Failure, reason, detail_code(message));
}

fn publish(phase: BootPhase, reason: FailureReason, detail: u32) {
    let session = SESSION.load(Ordering::Relaxed);
    if session == 0 {
        return;
    }
    let sequence = NEXT_SEQUENCE
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let frame = RecoveryFrame::new(session, sequence, phase, reason, detail);
    let mailbox = unsafe { RecoveryMailbox::physical() };
    unsafe { mailbox.publish(&frame) };
}

fn detail_code(message: &str) -> u32 {
    message.bytes().fold(0x811C_9DC5u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    })
}
