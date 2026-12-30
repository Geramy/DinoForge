use boot_board_tegra210_switch1::recovery_contract::{
    BootPhase, FailureReason, RecoveryAction, RecoveryFrame, RecoverySupervisor,
};

fn supervisor(now: u32) -> RecoverySupervisor {
    RecoverySupervisor::new(0xA15E_0001, now, 100, 200).unwrap()
}

fn frame(sequence: u32, phase: BootPhase, reason: FailureReason) -> RecoveryFrame {
    RecoveryFrame::new(0xA15E_0001, sequence, phase, reason, 0xFEED)
}

#[test]
fn frame_has_fixed_cross_cpu_layout_and_rejects_torn_commit() {
    assert_eq!(core::mem::size_of::<RecoveryFrame>(), 40);
    assert_eq!(core::mem::align_of::<RecoveryFrame>(), 4);
    let valid = frame(1, BootPhase::Stage1Online, FailureReason::None);
    assert_eq!(
        valid.validate(0xA15E_0001, 0),
        Some(BootPhase::Stage1Online)
    );

    let mut words = valid.words();
    words[9] = 0; // Producer has not published the commit word.
    assert_eq!(
        RecoveryFrame::from_words(words).validate(0xA15E_0001, 0),
        None
    );

    let mut words = valid.words();
    words[6] ^= 1; // Data changed after checksum was generated.
    assert_eq!(
        RecoveryFrame::from_words(words).validate(0xA15E_0001, 0),
        None
    );
}

#[test]
fn invalid_or_replayed_frames_never_advance_the_monitor() {
    let mut monitor = supervisor(0);
    let stale = RecoveryFrame::new(0xA15E_0002, 1, BootPhase::Failure, FailureReason::Panic, 0);
    assert_eq!(
        monitor.observe(Some(&stale), 20, true),
        RecoveryAction::Continue
    );

    let online = frame(1, BootPhase::Stage1Online, FailureReason::None);
    assert_eq!(
        monitor.observe(Some(&online), 30, true),
        RecoveryAction::Continue
    );
    assert_eq!(
        monitor.observe(Some(&online), 40, true),
        RecoveryAction::Continue
    );

    let handoff = frame(2, BootPhase::KernelHandoff, FailureReason::None);
    assert_eq!(
        monitor.observe(Some(&handoff), 50, true),
        RecoveryAction::Continue
    );
    let init_el0 = frame(3, BootPhase::InitEl0Syscall, FailureReason::None);
    assert_eq!(
        monitor.observe(Some(&init_el0), 60, true),
        RecoveryAction::InitEl0Observed
    );
    assert_eq!(
        monitor.observe(Some(&init_el0), 500, true),
        RecoveryAction::Continue
    );
}

#[test]
fn failure_or_deadline_requires_a_verified_recovery_image() {
    let fatal = frame(1, BootPhase::Failure, FailureReason::Silicon);
    let mut no_image = supervisor(0);
    assert_eq!(
        no_image.observe(Some(&fatal), 10, false),
        RecoveryAction::SafeHalt
    );
    assert_eq!(
        no_image.observe(Some(&fatal), 20, true),
        RecoveryAction::SafeHalt
    );

    let mut with_image = supervisor(0);
    assert_eq!(
        with_image.observe(Some(&fatal), 10, true),
        RecoveryAction::TransferToVerifiedRecovery
    );
    assert_eq!(
        with_image.observe(Some(&fatal), 20, true),
        RecoveryAction::SafeHalt
    );

    let mut timed_out = supervisor(0);
    assert_eq!(timed_out.observe(None, 99, true), RecoveryAction::Continue);
    assert_eq!(
        timed_out.observe(None, 100, true),
        RecoveryAction::TransferToVerifiedRecovery
    );

    let stage0_failure = frame(1, BootPhase::Failure, FailureReason::Stage0Sd);
    let mut early = supervisor(0);
    assert_eq!(
        early.observe(Some(&stage0_failure), 10, false),
        RecoveryAction::SafeHalt
    );
}

#[test]
fn second_deadline_starts_at_stage1_progress_and_handles_timer_wrap() {
    let mut monitor = supervisor(u32::MAX - 50);
    let online = frame(1, BootPhase::Stage1Online, FailureReason::None);
    assert_eq!(
        monitor.observe(Some(&online), u32::MAX - 10, false),
        RecoveryAction::Continue
    );
    assert_eq!(monitor.observe(None, 188, false), RecoveryAction::Continue);
    assert_eq!(monitor.observe(None, 189, false), RecoveryAction::SafeHalt);
}

#[test]
fn committed_handoff_survives_a_missed_online_poll() {
    let mut monitor = supervisor(0);
    let handoff = frame(2, BootPhase::KernelHandoff, FailureReason::None);
    assert_eq!(
        monitor.observe(Some(&handoff), 10, false),
        RecoveryAction::Continue
    );
    assert_eq!(monitor.observe(None, 209, false), RecoveryAction::Continue);
    assert_eq!(monitor.observe(None, 210, false), RecoveryAction::SafeHalt);
}

#[test]
fn kernel_handoff_is_not_success_until_init_executes_el0_syscall() {
    let mut monitor = supervisor(0);
    let handoff = frame(2, BootPhase::KernelHandoff, FailureReason::None);
    assert_eq!(
        monitor.observe(Some(&handoff), 10, false),
        RecoveryAction::Continue
    );
    let init_el0 = frame(3, BootPhase::InitEl0Syscall, FailureReason::None);
    assert_eq!(
        monitor.observe(Some(&init_el0), 11, false),
        RecoveryAction::InitEl0Observed
    );

    let mut missed_both = supervisor(0);
    assert_eq!(
        missed_both.observe(Some(&init_el0), 12, false),
        RecoveryAction::InitEl0Observed
    );
}

#[test]
fn malformed_state_and_unbounded_deadline_are_rejected() {
    assert!(RecoverySupervisor::new(0, 0, 100, 100).is_none());
    assert!(RecoverySupervisor::new(1, 0, 0, 100).is_none());
    assert!(RecoverySupervisor::new(1, 0, 100, 0x8000_0000).is_none());

    let invalid = frame(1, BootPhase::Failure, FailureReason::None);
    assert_eq!(invalid.validate(0xA15E_0001, 0), None);

    let premature_handoff = frame(1, BootPhase::KernelHandoff, FailureReason::None);
    let mut monitor = supervisor(0);
    assert_eq!(
        monitor.observe(Some(&premature_handoff), 10, true),
        RecoveryAction::Continue
    );
    assert_eq!(monitor.observe(None, 100, false), RecoveryAction::SafeHalt);
}
