use boot_board_tegra210_switch1::devices::display::{
    DC_CMD_STATE_CONTROL, DC_WIN_LINE_STRIDE, DC_WIN_SIZE, DC_WINBUF_START_ADDR, DSI_RD_DATA,
    LM36922_I2C_ADDR, SwitchPanelId, TPS65132_I2C_ADDR,
};
use boot_board_tegra210_switch1::devices::regs::PMC_CNTRL;
use boot_board_tegra210_switch1::el3_psci::{
    PSCI_AFFINITY_INFO_64, PSCI_CPU_OFF, PSCI_CPU_ON_64, PSCI_CPU_SUSPEND_64, PSCI_FEATURES,
    PSCI_RET_ALREADY_ON, PSCI_RET_INVALID_PARAMETERS, PSCI_RET_NOT_SUPPORTED, PSCI_RET_SUCCESS,
    PSCI_SYSTEM_OFF, PSCI_SYSTEM_RESET, PSCI_VERSION, RESIDENT_EL3_MAILBOX_BASE,
    RESIDENT_EL3_MONITOR_BASE, RESIDENT_EL3_RESERVED_SIZE, RESIDENT_EL3_STACK_TOP,
};
use boot_board_tegra210_switch1::{
    CarPmcController, CarPmcMmioConfig, PsciController, PsciCoreState, Tegra210Board, TegraAuxMmio,
    TegraDisplay,
};
use boot_stage_core::board::{BoardMemoryRegion, PlatformBootBoard};
use boot_stage_core::config::{
    BootDisplayConfig, BootMemoryTrainingConfig, BootPmicConfig, BootStageConfig,
    BootStorageConfig, BootStorageKind, SocRevision,
};
use runtime_abi::{EarlyUartKind, MemoryKind, PixelFormat};

#[test]
fn psci_controller_handles_all_psci_1_0_fids_and_errors() {
    let mut pmc = vec![0u32; 0x100 / 4];
    let mut psci = PsciController::new(Some(pmc.as_mut_ptr() as u64));
    let mut car_pmc = CarPmcController::new(CarPmcMmioConfig::detached(SocRevision::T210));

    // Version v1.0
    assert_eq!(psci.handle_smc(PSCI_VERSION, 0, 0, 0, None), 0x0001_0000);

    // Features discovery
    for supported in [
        PSCI_VERSION,
        PSCI_CPU_OFF,
        PSCI_CPU_ON_64,
        PSCI_AFFINITY_INFO_64,
        PSCI_SYSTEM_OFF,
        PSCI_SYSTEM_RESET,
        PSCI_FEATURES,
    ] {
        assert_eq!(
            psci.handle_smc(PSCI_FEATURES, supported as u64, 0, 0, None),
            PSCI_RET_SUCCESS
        );
    }
    assert_eq!(
        psci.handle_smc(PSCI_FEATURES, PSCI_CPU_SUSPEND_64 as u64, 0, 0, None),
        PSCI_RET_NOT_SUPPORTED
    );

    // Initial affinity states: Core 0 ON, Cores 1..3 OFF
    assert_eq!(psci.handle_smc(PSCI_AFFINITY_INFO_64, 0, 0, 0, None), 0);
    assert_eq!(psci.handle_smc(PSCI_AFFINITY_INFO_64, 1, 0, 0, None), 1);
    assert_eq!(
        psci.handle_smc(PSCI_AFFINITY_INFO_64, 4, 0, 0, None),
        PSCI_RET_INVALID_PARAMETERS
    );
    assert_eq!(
        psci.handle_smc(PSCI_AFFINITY_INFO_64, 0x101, 0, 0, None),
        PSCI_RET_INVALID_PARAMETERS
    );
    assert_eq!(
        psci.handle_smc(PSCI_AFFINITY_INFO_64, 1, 1, 0, None),
        PSCI_RET_INVALID_PARAMETERS
    );

    // CPU_ON_64 validation errors: unaligned entry, zero entry, invalid core/cluster, core 0 already on
    assert_eq!(
        psci.handle_smc(PSCI_CPU_ON_64, 1, 0, 0x10, Some(&mut car_pmc)),
        PSCI_RET_INVALID_PARAMETERS
    );
    assert_eq!(
        psci.handle_smc(PSCI_CPU_ON_64, 1, 0x8008_1002, 0x10, Some(&mut car_pmc)),
        PSCI_RET_INVALID_PARAMETERS
    );
    assert_eq!(
        psci.handle_smc(PSCI_CPU_ON_64, 4, 0x8008_1000, 0x10, Some(&mut car_pmc)),
        PSCI_RET_INVALID_PARAMETERS
    );
    assert_eq!(
        psci.handle_smc(PSCI_CPU_ON_64, 0x101, 0x8008_1000, 0x10, Some(&mut car_pmc)),
        PSCI_RET_INVALID_PARAMETERS
    );
    assert_eq!(
        psci.handle_smc(PSCI_CPU_ON_64, 0, 0x8008_1000, 0x10, Some(&mut car_pmc)),
        PSCI_RET_ALREADY_ON
    );

    // Boot cores 1..=3 and verify ALREADY_ON on duplicate CPU_ON
    for core in 1u64..=3 {
        let entry = 0x8010_0000 + core * 0x1000;
        let ctx = 0x8400_0000 + core * 0x100;
        assert_eq!(
            psci.handle_smc(PSCI_CPU_ON_64, core, entry, ctx, Some(&mut car_pmc)),
            PSCI_RET_SUCCESS
        );
        let mb = psci.core_state(core as usize).unwrap();
        assert_eq!(mb.state, PsciCoreState::On);
        assert_eq!(mb.entry_phys, entry);
        assert_eq!(mb.context_id, ctx);
        assert_eq!(psci.handle_smc(PSCI_AFFINITY_INFO_64, core, 0, 0, None), 0);
        assert_eq!(
            psci.handle_smc(PSCI_CPU_ON_64, core, entry, ctx, Some(&mut car_pmc)),
            PSCI_RET_ALREADY_ON
        );
    }

    // CPU_OFF, SYSTEM_OFF, SYSTEM_RESET, and unknown FID
    assert_eq!(
        psci.handle_smc(PSCI_CPU_OFF, 0, 0, 0, None),
        PSCI_RET_SUCCESS
    );
    assert_eq!(
        psci.handle_smc(PSCI_SYSTEM_OFF, 0, 0, 0, None),
        PSCI_RET_SUCCESS
    );
    assert_eq!(psci.last_system_action(), Some(PSCI_SYSTEM_OFF));
    assert_ne!(pmc[(PMC_CNTRL / 4) as usize] & (1 << 8), 0);

    assert_eq!(
        psci.handle_smc(PSCI_SYSTEM_RESET, 0, 0, 0, None),
        PSCI_RET_SUCCESS
    );
    assert_eq!(psci.last_system_action(), Some(PSCI_SYSTEM_RESET));
    assert_ne!(pmc[(PMC_CNTRL / 4) as usize] & (1 << 4), 0);

    assert_eq!(
        psci.handle_smc(0x8400_9999, 0, 0, 0, None),
        PSCI_RET_NOT_SUPPORTED
    );

    // Sanity-check resident monitor physical constants
    assert_eq!(RESIDENT_EL3_MONITOR_BASE, 0x8000_0000);
    assert_eq!(RESIDENT_EL3_RESERVED_SIZE, 0x0008_0000);
    assert_eq!(RESIDENT_EL3_MAILBOX_BASE, 0x8000_E000);
    assert_eq!(RESIDENT_EL3_STACK_TOP, 0x8000_FF00);
}

#[test]
fn memory_map_reserves_el3_monitor_and_stage1_pool_and_reports_uart_kind() {
    let tegra_cfg = BootStageConfig {
        profile_id: "nintendo-switch-1",
        soc_rev: SocRevision::T210,
        car_base: 0x6000_6000,
        pmc_base: 0x7000_E400,
        emc_base: 0x7001_B000,
        mc_base: 0x7001_9000,
        sdmmc_base: 0x700B_0000,
        dc_base: 0x5420_0000,
        dsi_base: 0x5430_0000,
        pmic_i2c_base: 0,
        pmic_addr: 0x3C,
        memory_training: BootMemoryTrainingConfig {
            enabled: true,
            dram_base: 0x8000_0000,
            max_size_mib: 4096,
            strap_gpio_base: 0,
            strap_mask: 0x0F,
            init_khz: 204_000,
            target_khz: 1_600_000,
        },
        ram_profiles: &[],
        display: BootDisplayConfig {
            enabled: true,
            width: 1280,
            height: 720,
            stride_pixels: 1280,
            bpp: 32,
            framebuffer_base: 0xC000_0000,
            backlight_pwm_base: 0,
            backlight_duty: 180,
            dsi_lanes: 4,
        },
        pmic: BootPmicConfig::disabled(),
        storage: BootStorageConfig {
            kind: BootStorageKind::Sdmmc,
            bus_width: 4,
            max_khz: 50_000,
            partition_index: 0,
            esp_subdir: "EFI/DINOFORGE",
        },
    };
    let mut detached_aux = TegraAuxMmio::empty();
    detached_aux.uart_base = 0x7000_6000;
    // Detached bringup (with zeroed MMIO bases) to establish active framebuffer at 0xC000_0000
    let mut detached_cfg = tegra_cfg;
    detached_cfg.car_base = 0;
    detached_cfg.pmc_base = 0;
    detached_cfg.mc_base = 0;
    detached_cfg.emc_base = 0;
    detached_cfg.sdmmc_base = 0;
    detached_cfg.dc_base = 0;
    detached_cfg.dsi_base = 0;
    let mut board = Tegra210Board::new(&detached_cfg, detached_aux);
    board.attach_from_dram().unwrap();
    assert_eq!(
        board.early_uart(),
        (0x7000_6000, EarlyUartKind::Ns16550Mmio)
    );

    let mut aux = detached_aux;
    aux.gicd_base = 0x5004_1000;
    aux.gicc_base = 0x5004_2000;

    let mut regions = [BoardMemoryRegion::empty(); 32];
    let n = board.memory_map_snapshot(&mut regions).unwrap();
    let snap = &regions[..n];

    // 0. Every region must be strictly sorted and non-overlapping!
    for pair in snap.windows(2) {
        let prev_end = pair[0].base.checked_add(pair[0].len).unwrap();
        assert!(
            prev_end <= pair[1].base,
            "overlapping/unsorted regions: {:?} and {:?}",
            pair[0],
            pair[1]
        );
    }

    // The resident EL3 range remains reserved, with a separate recovery mailbox page.
    for (base, len) in [
        (0x8000_0000, 0x0001_0000),
        (0x8001_0000, 0x0000_1000),
        (0x8001_1000, 0x0006_F000),
    ] {
        let region = snap
            .iter()
            .find(|r| r.base == base && r.len == len)
            .expect("missing EL3 or recovery reserved segment");
        assert_eq!(region.kind, MemoryKind::Reserved);
        assert!(!region.is_usable_ram);
        assert!(region.is_ram_backed);
    }

    // 2. 0x8008_0000..0x8800_0000 must be BootloaderReclaimable (NOT usable)
    let stage1 = snap
        .iter()
        .find(|r| r.base == 0x8008_0000 && r.len == 0x07F8_0000)
        .expect("missing 0x8008_0000..0x8800_0000 Stage-1 pool reservation");
    assert_eq!(stage1.kind, MemoryKind::BootloaderReclaimable);
    assert!(!stage1.is_usable_ram);
    assert!(stage1.is_ram_backed);

    // 3. Framebuffer at 0xC000_0000..0xC040_0000 must be carved out of Usable DRAM!
    let fb_reg = snap
        .iter()
        .find(|r| r.kind == MemoryKind::Framebuffer)
        .expect("missing Framebuffer region");
    assert_eq!(fb_reg.base, 0xC000_0000);
    assert_eq!(fb_reg.len, 0x0040_0000);
    assert!(!fb_reg.is_usable_ram);
    for r in snap
        .iter()
        .filter(|r| r.kind == MemoryKind::Usable || r.is_usable_ram)
    {
        let end = r.base + r.len;
        assert!(end <= 0x8000_0000 || r.base >= 0x8800_0000);
        assert!(end <= fb_reg.base || r.base >= fb_reg.base + fb_reg.len);
    }

    // Also verify MMIO coalescing with full Tegra physical bases produces sorted disjoint map
    let mut full_board = Tegra210Board::new(&tegra_cfg, aux);
    let fn_cnt = full_board.memory_map_snapshot(&mut regions).unwrap();
    for pair in regions[..fn_cnt].windows(2) {
        assert!(pair[0].base + pair[0].len <= pair[1].base);
    }

    // 4. Verify attach_from_dram reads/validates MC_EMEM_CFG and NEVER writes MC/EMC/PMIC!
    let mut mc_zero = vec![0u32; 0x100 / 4];
    let mut emc_ro = vec![0xA5A5_A5A5u32; 0x100 / 4];
    let mut i2c5_ro = vec![0x5A5A_5A5Au32; 0x100 / 4];
    let mut attach_cfg = detached_cfg;
    attach_cfg.mc_base = mc_zero.as_mut_ptr() as u64;
    attach_cfg.emc_base = emc_ro.as_mut_ptr() as u64;
    attach_cfg.pmic_i2c_base = i2c5_ro.as_mut_ptr() as u64;
    attach_cfg.pmic.enabled = true;
    let mut bad_board = Tegra210Board::new(&attach_cfg, TegraAuxMmio::empty());
    assert!(
        bad_board.attach_from_dram().is_err(),
        "zero MC_EMEM_CFG must be rejected"
    );

    mc_zero[(0x050 / 4) as usize] = 4096; // Valid 4 GiB DRAM established by BPMP Stage-0
    let mut ok_board = Tegra210Board::new(&attach_cfg, TegraAuxMmio::empty());
    let rep = ok_board.attach_from_dram().unwrap();
    assert_eq!(rep.dram.dram_size_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(rep.dram.mc_writes, 0);
    assert_eq!(rep.dram.emc_writes, 0);
    assert_eq!(rep.pmic.writes_applied, 0);
    assert!(
        emc_ro.iter().all(|&w| w == 0xA5A5_A5A5),
        "EMC must not be written from DRAM"
    );
    assert!(
        i2c5_ro.iter().all(|&w| w == 0x5A5A_5A5A),
        "DRAM PMIC must not be written from DRAM"
    );

    // Small/mock DRAM + QEMU virt PL011 detection
    let mut qemu_cfg = BootStageConfig::DEFAULT;
    qemu_cfg.memory_training.dram_base = 0x4000_0000;
    qemu_cfg.memory_training.max_size_mib = 16;
    let mut qemu_aux = TegraAuxMmio::empty();
    qemu_aux.uart_base = 0x0900_0000;
    let mut qemu_board = Tegra210Board::new(&qemu_cfg, qemu_aux);
    assert_eq!(
        qemu_board.early_uart(),
        (0x0900_0000, EarlyUartKind::Pl011Mmio)
    );
    let qn = qemu_board.memory_map_snapshot(&mut regions).unwrap();
    assert!(qn >= 3);
    for pair in regions[..qn].windows(2) {
        assert!(pair[0].base + pair[0].len <= pair[1].base);
    }
    assert_eq!(regions[0].base, 0x0900_0000);
    assert_eq!(regions[0].kind, MemoryKind::Mmio);
    assert_eq!(regions[1].base, 0x4000_0000);
    assert_eq!(regions[1].len, 0x0001_0000);
    assert_eq!(regions[1].kind, MemoryKind::Reserved);
    assert_eq!(regions[2].base, 0x4001_0000);
    assert_eq!(regions[2].kind, MemoryKind::Usable);
}

#[test]
fn tegra_display_runs_tps65132_dcs_lm36922_pwm_and_dc0_in_detached_and_mock_mmio() {
    let mut cfg = BootStageConfig::DEFAULT;
    cfg.display = BootDisplayConfig {
        enabled: true,
        width: 1280,
        height: 720,
        stride_pixels: 1280,
        bpp: 32,
        framebuffer_base: 0xC000_0000,
        backlight_pwm_base: 0,
        backlight_duty: 180,
        dsi_lanes: 4,
    };

    // 1. Detached mode: records full TPS65132 + GPIO + DCS + LM36922 + PWM + DC0 sequence
    let mut detached = TegraDisplay::from_config(&cfg);
    let fb = detached
        .init_from_config(
            &cfg.display,
            0xffff_8000_0000_0000,
            PixelFormat::Bgr888,
            &[],
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(fb.width, 1280);
    assert_eq!(fb.height, 720);
    assert_eq!(fb.phys_base, 0xC000_0000);
    let t = detached.telemetry();
    assert_eq!(t.tps65132_writes, 3);
    assert!(t.gpio_writes >= 11);
    assert!(t.dcs_commands >= 5);
    assert_eq!(t.lm36922_writes, 4);
    assert_eq!(t.pwm_writes, 1);
    assert!(t.dc_writes >= 13);
    assert!(t.dsi_writes >= 20);

    // 2. Mock MMIO mode: verify panel ID detection for JDI, Innolux, and AUO + I2C1/PWM/DC0 writes
    for (vendor_byte, expected_panel, expected_dcs) in [
        (0x10u32, SwitchPanelId::JdiLpm062m326a, 7u32),
        (0x20u32, SwitchPanelId::InnoluxP062ccaAz1, 6u32),
        (0x30u32, SwitchPanelId::AuoA062tan01, 6u32),
    ] {
        let mut dc = vec![0u32; 0x2400 / 4];
        let mut dsi = vec![0u32; 0x200 / 4];
        let mut i2c1 = vec![0u32; 0x100 / 4];
        let mut gpio = vec![0u32; 0x600 / 4];
        let mut pwm = vec![0u32; 0x40 / 4];
        dsi[(DSI_RD_DATA / 4) as usize] = vendor_byte;

        let mut mock_cfg = cfg;
        mock_cfg.dc_base = dc.as_mut_ptr() as u64;
        mock_cfg.dsi_base = dsi.as_mut_ptr() as u64;
        mock_cfg.display.backlight_pwm_base = pwm.as_mut_ptr() as u64;

        let mut disp = TegraDisplay::from_config(&mock_cfg)
            .with_i2c1_base(i2c1.as_mut_ptr() as u64)
            .with_gpio_base(gpio.as_mut_ptr() as u64);
        disp.init_from_config(
            &mock_cfg.display,
            0xffff_8000_0000_0000,
            PixelFormat::Bgr888,
            &[],
            &[],
        )
        .unwrap()
        .unwrap();

        let mt = disp.telemetry();
        assert_eq!(mt.panel_id, expected_panel);
        assert_eq!(mt.dcs_commands, expected_dcs);
        assert_eq!(mt.tps65132_writes, 3);
        assert_eq!(mt.lm36922_writes, 4);
        // Last I2C1 slave address written is LM36922 (0x36 << 1); TPS65132 was 0x3E
        assert_eq!(i2c1[1], (LM36922_I2C_ADDR as u32) << 1);
        assert_ne!(TPS65132_I2C_ADDR, LM36922_I2C_ADDR);
        // PWM0 enabled with duty 180
        assert_eq!(pwm[0], (1 << 31) | (180 << 16) | 1);
        // DC0 Window A active 1280x720 BGRA32 at 0xC000_0000
        assert_eq!(dc[(DC_WIN_SIZE / 4) as usize], (720 << 16) | 1280);
        assert_eq!(dc[(DC_WIN_LINE_STRIDE / 4) as usize], 1280 * 4);
        assert_eq!(dc[(DC_WINBUF_START_ADDR / 4) as usize], 0xC000_0000);
        assert_eq!(dc[(DC_CMD_STATE_CONTROL / 4) as usize], 0x03);
    }
}
