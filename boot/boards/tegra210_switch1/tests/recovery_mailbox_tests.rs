use boot_board_tegra210_switch1::recovery_contract::{
    BootPhase, FailureReason, RecoveryAction, RecoveryFrame, RecoverySupervisor,
};
use boot_board_tegra210_switch1::recovery_mailbox::{
    MAILBOX_BYTES, MAILBOX_PHYS, MAILBOX_RESERVED_BYTES, MonitorStatus, RecoveryMailbox,
    STAGE1_LOAD_PHYS, STAGE1_POOL_PHYS,
};
use boot_board_tegra210_switch1::{Tegra210Board, TegraAuxMmio};
use boot_stage_core::board::{BoardMemoryRegion, PlatformBootBoard};
use boot_stage_core::config::{BootStageConfig, SocRevision};
use runtime_abi::MemoryKind;

#[test]
fn reserved_mailbox_does_not_overlap_stage1_image_or_page_pool() {
    assert_eq!(MAILBOX_PHYS, 0x8001_0000);
    assert_eq!(MAILBOX_BYTES, 64);
    assert_eq!(MAILBOX_RESERVED_BYTES, 4096);
    assert!(MAILBOX_PHYS + MAILBOX_RESERVED_BYTES <= STAGE1_LOAD_PHYS);
    assert!(MAILBOX_PHYS >= 0x8001_0000);
    assert!(STAGE1_LOAD_PHYS < STAGE1_POOL_PHYS);
}

#[test]
fn switch1_memory_map_excludes_mailbox_page_from_usable_ram() {
    let mut cfg = BootStageConfig::DEFAULT;
    cfg.soc_rev = SocRevision::T210;
    cfg.memory_training.dram_base = 0x8000_0000;
    cfg.memory_training.max_size_mib = 4096;
    let mut aux = TegraAuxMmio::empty();
    aux.pool_phys_base = u64::from(STAGE1_POOL_PHYS);
    aux.pool_bytes = 0x10_0000;
    let mut board = Tegra210Board::new(&cfg, aux);
    let mut regions = [BoardMemoryRegion::empty(); 32];
    let count = board.memory_map_snapshot(&mut regions).unwrap();
    let mailbox = u64::from(MAILBOX_PHYS);
    let mailbox_end = mailbox + u64::from(MAILBOX_RESERVED_BYTES);
    assert!(regions[..count].iter().any(|region| {
        region.base == mailbox
            && region.len == u64::from(MAILBOX_RESERVED_BYTES)
            && region.kind == MemoryKind::Reserved
    }));
    assert!(regions[..count].iter().any(|region| {
        region.base <= u64::from(STAGE1_LOAD_PHYS)
            && region.base + region.len > u64::from(STAGE1_LOAD_PHYS)
            && region.kind == MemoryKind::BootloaderReclaimable
    }));
    assert!(regions[..count].iter().any(|region| {
        region.base <= u64::from(STAGE1_POOL_PHYS)
            && region.base + region.len > u64::from(STAGE1_POOL_PHYS)
            && region.kind == MemoryKind::BootloaderReclaimable
    }));
    for region in &regions[..count] {
        if region.is_usable_ram {
            assert!(region.base >= mailbox_end || region.base + region.len <= mailbox);
        }
    }
}

#[test]
fn bpmp_initializes_session_and_stage1_publishes_commit_last() {
    let mut backing = [0xDEAD_BEEFu32; 16];
    let mailbox = unsafe { RecoveryMailbox::from_ptr(backing.as_mut_ptr()) };
    unsafe { mailbox.initialize(0x1234_5678) };
    assert_eq!(unsafe { mailbox.session() }, Some(0x1234_5678));
    assert!(unsafe { mailbox.snapshot() }.is_none());
    assert_eq!(
        unsafe { mailbox.monitor_status() },
        (MonitorStatus::Active as u32, 0)
    );

    let online = RecoveryFrame::new(
        0x1234_5678,
        1,
        BootPhase::Stage1Online,
        FailureReason::None,
        0,
    );
    unsafe { mailbox.publish(&online) };
    assert_eq!(unsafe { mailbox.snapshot() }, Some(online));

    let handoff = RecoveryFrame::new(
        0x1234_5678,
        2,
        BootPhase::KernelHandoff,
        FailureReason::None,
        0,
    );
    unsafe { mailbox.publish(&handoff) };
    let mut monitor = RecoverySupervisor::new(0x1234_5678, 0, 100, 200).unwrap();
    assert_eq!(
        monitor.observe(Some(&online), 1, false),
        RecoveryAction::Continue
    );
    assert_eq!(
        monitor.observe(unsafe { mailbox.snapshot() }.as_ref(), 2, false),
        RecoveryAction::Continue
    );
    let init_el0 = RecoveryFrame::new(
        0x1234_5678,
        3,
        BootPhase::InitEl0Syscall,
        FailureReason::None,
        0,
    );
    unsafe { mailbox.publish(&init_el0) };
    assert_eq!(
        monitor.observe(unsafe { mailbox.snapshot() }.as_ref(), 3, false),
        RecoveryAction::InitEl0Observed
    );
    unsafe { mailbox.record_monitor_status(MonitorStatus::InitEl0Observed, 0) };
    assert_eq!(
        unsafe { mailbox.monitor_status() },
        (MonitorStatus::InitEl0Observed as u32, 0)
    );
}

#[test]
fn damaged_header_and_uncommitted_frame_do_not_pass() {
    let mut backing = [0u32; 16];
    let mailbox = unsafe { RecoveryMailbox::from_ptr(backing.as_mut_ptr()) };
    unsafe { mailbox.initialize(0x1234_5678) };
    backing[1] = 0;
    assert_eq!(unsafe { mailbox.session() }, None);

    backing[1] = !backing[0];
    let failure = RecoveryFrame::new(
        0x1234_5678,
        1,
        BootPhase::Failure,
        FailureReason::StageCore,
        7,
    );
    unsafe { mailbox.publish(&failure) };
    unsafe { core::ptr::write_volatile(backing.as_mut_ptr().add(13), 0) }; // No commit yet.
    assert!(unsafe { mailbox.snapshot() }.is_none());
}

#[test]
fn new_boot_session_clears_the_previous_committed_frame() {
    let mut backing = [0u32; 16];
    let mailbox = unsafe { RecoveryMailbox::from_ptr(backing.as_mut_ptr()) };
    unsafe { mailbox.initialize(0x1111_1111) };
    let previous = RecoveryFrame::new(0x1111_1111, 1, BootPhase::Failure, FailureReason::Panic, 0);
    unsafe { mailbox.publish(&previous) };
    assert_eq!(unsafe { mailbox.snapshot() }, Some(previous));

    unsafe { mailbox.initialize(0x2222_2222) };
    assert_eq!(unsafe { mailbox.session() }, Some(0x2222_2222));
    assert!(unsafe { mailbox.snapshot() }.is_none());
}
