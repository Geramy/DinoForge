//! BPMP-side Stage-1 boot monitor. It observes only: no CPU reset, storage write, or chainload.

use crate::bringup::{halt_bpmp, mmio_read32, uart_put_hex32, uart_puts, usleep};
use crate::recovery_contract::{RecoveryAction, RecoverySupervisor};
use crate::recovery_mailbox::{MonitorStatus, RecoveryMailbox};

const TIMER_US: u32 = 0x6000_5010;
const BPMP_CACHE_CONTROL: u32 = 0x5004_0000;
const STAGE1_ONLINE_TIMEOUT_US: u32 = 30_000_000;
const KERNEL_HANDOFF_TIMEOUT_US: u32 = 120_000_000;
const MAX_POLL_ITERATIONS: u32 = 275_000;

pub fn initialize() -> u32 {
    // This protocol requires uncached mailbox access. Disable monitoring if the launcher
    // left the BPMP cache active; cache maintenance is not implemented here.
    if (mmio_read32(BPMP_CACHE_CONTROL) & 1) != 0 {
        uart_puts("[DINOBOOT-BPMP] recovery monitor disabled: BPMP cache active\r\n");
        return 0;
    }

    let timer = mmio_read32(TIMER_US);
    let mut session = timer.rotate_left(13) ^ 0xD17F_0001;
    if session == 0 {
        session = 1;
    }
    let mailbox = unsafe { RecoveryMailbox::physical() };
    unsafe { mailbox.initialize(session) };
    uart_puts("[DINOBOOT-BPMP] recovery monitor session=0x");
    uart_put_hex32(session);
    uart_puts("\r\n");
    session
}

pub fn monitor(session: u32) -> ! {
    if session == 0 {
        halt_bpmp();
    }
    let mailbox = unsafe { RecoveryMailbox::physical() };
    let Some(mut supervisor) = RecoverySupervisor::new(
        session,
        mmio_read32(TIMER_US),
        STAGE1_ONLINE_TIMEOUT_US,
        KERNEL_HANDOFF_TIMEOUT_US,
    ) else {
        halt_bpmp();
    };

    for _ in 0..MAX_POLL_ITERATIONS {
        let frame = unsafe { mailbox.snapshot() };
        match supervisor.observe(frame.as_ref(), mmio_read32(TIMER_US), false) {
            RecoveryAction::Continue => usleep(1_000),
            RecoveryAction::InitEl0Observed => {
                unsafe { mailbox.record_monitor_status(MonitorStatus::InitEl0Observed, 0) };
                halt_bpmp();
            }
            RecoveryAction::SafeHalt | RecoveryAction::TransferToVerifiedRecovery => {
                unsafe { mailbox.record_monitor_status(MonitorStatus::FaultOrDeadline, 0) };
                halt_bpmp();
            }
        }
    }
    unsafe { mailbox.record_monitor_status(MonitorStatus::PollBudget, MAX_POLL_ITERATIONS) };
    halt_bpmp()
}
