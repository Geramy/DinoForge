use boot_board_tegra210_switch1::recovery_contract::{BootPhase, FailureReason, RecoveryFrame};
use boot_board_tegra210_switch1::recovery_mailbox::{
    MAILBOX_PHYS, MAILBOX_RESERVED_BYTES, RecoveryMailbox,
};
use kernel_arch_aarch64::Aarch64Arch;
use kernel_hal::Arch;
use runtime_abi::{
    AbiSlice, BOOT_INFO_ABI_VERSION, BOOT_INFO_MAGIC, BootInfo, EarlyUartKind, FingerprintMode,
    FirmwareTableKind, FramebufferInfo, MemoryKind, MemoryRegion,
};

fn boot_info(regions: &[MemoryRegion], mailbox_va: u64) -> BootInfo {
    BootInfo {
        magic: BOOT_INFO_MAGIC,
        abi_version: BOOT_INFO_ABI_VERSION,
        struct_size: core::mem::size_of::<BootInfo>() as u32,
        hw_fingerprint: [0; 32],
        fingerprint_mode: FingerprintMode::Off,
        fingerprint_matched: 0,
        _pad0: [0; 3],
        page_size: 4096,
        hhdm_offset: mailbox_va - u64::from(MAILBOX_PHYS),
        kernel_phys_base: 0,
        kernel_virt_base: 0,
        kernel_size: 0,
        memory_map: AbiSlice::from_raw(regions.as_ptr() as u64, regions.len() as u64),
        firmware_table_kind: FirmwareTableKind::None,
        _pad1: 0,
        firmware_table_phys: 0,
        has_framebuffer: 0,
        _pad2: [0; 7],
        framebuffer: FramebufferInfo::empty(),
        boot_volume_guid: [0; 16],
        initrd_phys_base: 0,
        initrd_size: 0,
        binpack_phys_base: 0,
        binpack_size: 0,
        early_uart_base: 0,
        early_uart_kind: EarlyUartKind::None,
        _pad3: 0,
    }
}

#[test]
fn only_switch1_with_reserved_mailbox_and_valid_handoff_can_acknowledge_init() {
    const SESSION: u32 = 0xA15E_1701;
    let mut backing = [0u32; 16];
    let mailbox = unsafe { RecoveryMailbox::from_ptr(backing.as_mut_ptr()) };
    unsafe { mailbox.initialize(SESSION) };
    let reserved = MemoryRegion {
        base: u64::from(MAILBOX_PHYS),
        len: u64::from(MAILBOX_RESERVED_BYTES),
        kind: MemoryKind::Reserved,
        _pad: 0,
    };
    let info = boot_info(&[reserved], backing.as_mut_ptr() as u64);
    type SwitchArch = Aarch64Arch<4096>;

    SwitchArch::acknowledge_init_el0_syscall();
    assert!(unsafe { mailbox.snapshot() }.is_none());

    let handoff = RecoveryFrame::new(SESSION, 2, BootPhase::KernelHandoff, FailureReason::None, 0);
    unsafe { mailbox.publish(&handoff) };
    SwitchArch::arm_boot_recovery("other-machine", &info);
    SwitchArch::acknowledge_init_el0_syscall();
    assert_eq!(unsafe { mailbox.snapshot() }, Some(handoff));

    let mut unreserved = reserved;
    unreserved.kind = MemoryKind::Usable;
    SwitchArch::arm_boot_recovery(
        "nintendo-switch-1",
        &boot_info(&[unreserved], backing.as_mut_ptr() as u64),
    );
    SwitchArch::acknowledge_init_el0_syscall();
    assert_eq!(unsafe { mailbox.snapshot() }, Some(handoff));

    SwitchArch::arm_boot_recovery("nintendo-switch-1", &info);
    assert_eq!(unsafe { mailbox.snapshot() }, Some(handoff));
    SwitchArch::acknowledge_init_el0_syscall();
    let acknowledged = unsafe { mailbox.snapshot() }.unwrap();
    assert_eq!(acknowledged.sequence, 3);
    assert_eq!(
        acknowledged.validate(SESSION, 2),
        Some(BootPhase::InitEl0Syscall)
    );
    SwitchArch::acknowledge_init_el0_syscall();
    assert_eq!(unsafe { mailbox.snapshot() }, Some(acknowledged));
}
