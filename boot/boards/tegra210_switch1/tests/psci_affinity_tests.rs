use boot_board_tegra210_switch1::el3_psci::{
    PSCI_AFFINITY_INFO_64, PSCI_RET_INVALID_PARAMETERS, PsciController, psci_affinity_core_id,
    psci_core_id,
};

#[test]
fn core_affinity_accepts_only_switch1_cores() {
    for core in 0..4 {
        assert_eq!(psci_core_id(core), Some(core as usize));
        assert_eq!(psci_affinity_core_id(core, 0), Some(core as usize));
    }
    assert_eq!(psci_core_id(4), None);
    assert_eq!(psci_core_id(0x100), None);
    assert_eq!(psci_core_id(0x1_0000_0000), None);
}

#[test]
fn affinity_info_rejects_unimplemented_higher_levels() {
    let mut controller = PsciController::new(None);
    assert_eq!(
        controller.handle_smc(PSCI_AFFINITY_INFO_64, 0, 0, 0, None),
        0
    );
    assert_eq!(
        controller.handle_smc(PSCI_AFFINITY_INFO_64, 1, 0, 0, None),
        1
    );
    for level in 1..=4 {
        assert_eq!(psci_affinity_core_id(1, level), None);
        assert_eq!(
            controller.handle_smc(PSCI_AFFINITY_INFO_64, 1, level, 0, None),
            PSCI_RET_INVALID_PARAMETERS,
        );
    }
    assert_eq!(
        controller.handle_smc(PSCI_AFFINITY_INFO_64, 0x100, 0, 0, None),
        PSCI_RET_INVALID_PARAMETERS,
    );
}
