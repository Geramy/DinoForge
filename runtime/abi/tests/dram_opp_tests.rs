use runtime_abi::{
    BOOT_INFO_ABI_VERSION, BOOT_INFO_FLAG_BOOT_LOG, BOOT_INFO_FLAG_DRAM_OPP, BOOT_INFO_MAGIC,
    BootInfo, DRAM_OPP_FLAG_BOOT_ACTIVE, DRAM_OPP_FLAG_DOCKED_ONLY, DRAM_OPP_FLAG_TRAINED,
    DRAM_OPP_FLAG_VERIFIED_CANARY, DRAM_OPP_HANDOFF_VADDR, DRAM_OPP_MAGIC, DRAM_STEP_KHZ_133MHZ,
    DramOppEntry, DramOppTable, DramPlatformKind, EarlyUartKind, FingerprintMode,
    FirmwareTableKind, FramebufferInfo, SWITCH1_DRAM_OPP_PHYS_BASE, read_raw_dram_opp_table,
    write_raw_dram_opp_table,
};

#[test]
fn dram_opp_table_seal_validate_and_select_133mhz_ladder() {
    assert_eq!(DRAM_OPP_HANDOFF_VADDR, 0xFFFF_D000_0003_0000);
    assert_eq!(SWITCH1_DRAM_OPP_PHYS_BASE, 0x8006_0000);
    assert_eq!(core::mem::size_of::<DramOppEntry>(), 128);

    let mut table = DramOppTable::new(
        DramPlatformKind::Tegra210Erista,
        0x03,
        4096,
        DRAM_STEP_KHZ_133MHZ,
    );
    let freqs: &[(u32, u16, u32)] = &[
        (204_000, 950, DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_BOOT_ACTIVE),
        (408_000, 975, DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_VERIFIED_CANARY),
        (665_600, 1000, DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_VERIFIED_CANARY),
        (800_000, 1025, DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_VERIFIED_CANARY),
        (1_331_200, 1100, DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_VERIFIED_CANARY),
        (
            1_600_000,
            1125,
            DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_VERIFIED_CANARY | DRAM_OPP_FLAG_DOCKED_ONLY,
        ),
        (1_733_120, 1150, 0), // untrained -> must never be selected
    ];
    for &(freq_khz, vdd_core_mv, flags) in freqs {
        let mut e = DramOppEntry::zeroed();
        e.freq_khz = freq_khz;
        e.vdd_core_mv = vdd_core_mv;
        e.flags = flags;
        assert!(table.push_opp(e));
    }
    table.seal();
    assert_eq!(table.magic, DRAM_OPP_MAGIC);
    assert!(table.is_valid());
    assert_eq!(table.usable_count(), 6);

    // Handheld mode excludes DOCKED_ONLY 1600 MHz and untrained 1733 MHz
    assert_eq!(
        table.select_for_target(1_600_000, false).map(|(_, e)| e.freq_khz),
        Some(1_331_200)
    );
    // Docked mode selects 1600 MHz and still rejects untrained 1733 MHz
    assert_eq!(
        table.select_for_target(2_000_000, true).map(|(_, e)| e.freq_khz),
        Some(1_600_000)
    );
    assert_eq!(
        table.select_for_target(500_000, false).map(|(_, e)| e.freq_khz),
        Some(665_600)
    );

    // Round-trip via raw handoff pointer + corruption detection
    let mut raw = [0u8; 4096];
    unsafe { write_raw_dram_opp_table(raw.as_mut_ptr(), &table) };
    let decoded = unsafe { read_raw_dram_opp_table(raw.as_ptr()) }.expect("valid CRC");
    assert_eq!(decoded, table);
    raw[64] ^= 0x55;
    assert!(unsafe { read_raw_dram_opp_table(raw.as_ptr()) }.is_none());
}

#[test]
fn boot_info_dram_opp_flag_does_not_clobber_boot_log_flag() {
    let mut bi = BootInfo {
        magic: BOOT_INFO_MAGIC,
        abi_version: BOOT_INFO_ABI_VERSION,
        struct_size: core::mem::size_of::<BootInfo>() as u32,
        hw_fingerprint: [0; 32],
        fingerprint_mode: FingerprintMode::Relaxed,
        fingerprint_matched: 0,
        _pad0: [0; 3],
        page_size: 4096,
        hhdm_offset: 0,
        kernel_phys_base: 0,
        kernel_virt_base: 0,
        kernel_size: 0,
        memory_map: runtime_abi::AbiSlice::empty(),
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
    };
    assert!(!bi.has_boot_log_handoff());
    assert!(!bi.has_dram_opp_handoff());
    bi.set_boot_log_handoff();
    bi.set_dram_opp_handoff();
    assert_eq!(bi._pad3, BOOT_INFO_FLAG_BOOT_LOG | BOOT_INFO_FLAG_DRAM_OPP);
    assert!(bi.has_boot_log_handoff());
    assert!(bi.has_dram_opp_handoff());
}
