use boot_board_tegra210_switch1::devices::display::DC_WIN_SIZE;
use boot_board_tegra210_switch1::devices::emc_mc::MC_EMEM_CFG;
use boot_board_tegra210_switch1::devices::regs::{
    APB_MISC_GP_HIDREV, CAR_CLK_ENB_H_SET, CAR_CLK_ENB_L_SET, CAR_CLK_SOURCE_DISP1,
    CAR_DEV_H_DSI, CAR_DEV_H_EMC, CAR_DEV_H_MC, CAR_DEV_L_DISP1, CAR_RST_DEV_H_CLR,
    CAR_RST_DEV_H_SET, CAR_RST_DEV_L_CLR, CAR_RST_DEV_L_SET, FUSE_SKU_INFO,
    FUSE_SKU_T210B01_MARIKO, PMC_PWRGATE_STATUS, PMC_STRAPPING_OPT_A,
};
use boot_board_tegra210_switch1::{Tegra210Board, TegraAuxMmio};
use boot_stage_core::config::{
    BootDisplayConfig, BootMemoryTrainingConfig, BootPmicConfig, BootStageConfig,
    BootStorageConfig, BootStorageKind, DramType, DramVendor, RamProfile, SocRevision,
};

static RAM_PROFILES: &[RamProfile] = &[RamProfile {
    strap_id: 6,
    soc_rev: SocRevision::T210B01,
    vendor: DramVendor::Micron,
    dram_type: DramType::Lpddr4x,
    init_khz: 204_000,
    target_khz: 1_600_000,
    size_mib: 4096,
    mc_timings: &[],
    emc_timings: &[],
}];

#[test]
fn stage1_attach_keeps_stage0_clock_reset_pmic_and_dram_registers_untouched() {
    let mut car = vec![0xA5A5_5A5Au32; 0x500 / 4];
    let mut pmc = vec![0x5A5A_A5A5u32; 0x500 / 4];
    let mut mc = vec![0x1357_9BDFu32; 0x200 / 4];
    let mut emc = vec![0x2468_ACE0u32; 0x200 / 4];
    let mut i2c = vec![0x89AB_CDEFu32; 0x100 / 4];
    let mut apb = vec![0u32; 0x900 / 4];
    let mut fuse = vec![0u32; 0x200 / 4];
    let mut dc = vec![0u32; 0x2400 / 4];
    let mut dsi = vec![0u32; 0x200 / 4];
    let mut gicd = vec![0u32; 0x1000 / 4];
    let mut gicc = vec![0u32; 0x100 / 4];

    pmc[(PMC_STRAPPING_OPT_A / 4) as usize] = 6 << 4;
    pmc[(PMC_PWRGATE_STATUS / 4) as usize] = u32::MAX;
    mc[(MC_EMEM_CFG / 4) as usize] = 4096;
    apb[(APB_MISC_GP_HIDREV / 4) as usize] = (0x21 << 8) | (0x2 << 4);
    fuse[(FUSE_SKU_INFO / 4) as usize] = FUSE_SKU_T210B01_MARIKO;

    let mut car_expected = car.clone();
    for (offset, value) in [
        (CAR_RST_DEV_L_SET, CAR_DEV_L_DISP1),
        (CAR_RST_DEV_H_SET, CAR_DEV_H_DSI),
        (CAR_CLK_ENB_L_SET, CAR_DEV_L_DISP1),
        (CAR_CLK_ENB_H_SET, CAR_DEV_H_DSI),
        (CAR_CLK_SOURCE_DISP1, 0),
        (CAR_RST_DEV_L_CLR, CAR_DEV_L_DISP1),
        (CAR_RST_DEV_H_CLR, CAR_DEV_H_DSI),
    ] {
        car_expected[(offset / 4) as usize] = value;
    }
    let pmc_before = pmc.clone();
    let mc_before = mc.clone();
    let emc_before = emc.clone();
    let i2c_before = i2c.clone();

    let cfg = BootStageConfig {
        profile_id: "stage1-attach-test",
        soc_rev: SocRevision::T210,
        car_base: car.as_mut_ptr() as u64,
        pmc_base: pmc.as_mut_ptr() as u64,
        mc_base: mc.as_mut_ptr() as u64,
        emc_base: emc.as_mut_ptr() as u64,
        pmic_i2c_base: i2c.as_mut_ptr() as u64,
        pmic_addr: 0x3C,
        dc_base: dc.as_mut_ptr() as u64,
        dsi_base: dsi.as_mut_ptr() as u64,
        memory_training: BootMemoryTrainingConfig {
            enabled: true,
            dram_base: 0x8000_0000,
            max_size_mib: 4096,
            strap_gpio_base: 0,
            strap_mask: 0x0F,
            init_khz: 204_000,
            target_khz: 1_600_000,
        },
        ram_profiles: RAM_PROFILES,
        display: BootDisplayConfig {
            enabled: true,
            width: 1280,
            height: 720,
            stride_pixels: 1280,
            bpp: 32,
            framebuffer_base: 0xC000_0000,
            backlight_pwm_base: 0,
            backlight_duty: 0,
            dsi_lanes: 4,
        },
        pmic: BootPmicConfig {
            enabled: true,
            i2c_bus_khz: 400,
            vdd_core_mv: 1125,
            vdd_mem_mv: 1100,
            vddq_mv: 600,
            init_writes: &[],
        },
        storage: BootStorageConfig {
            kind: BootStorageKind::Sdmmc,
            bus_width: 4,
            max_khz: 50_000,
            partition_index: 0,
            esp_subdir: "EFI/DINOFORGE",
        },
        ..BootStageConfig::empty()
    };
    let mut aux = TegraAuxMmio::empty();
    aux.apb_misc_base = apb.as_mut_ptr() as u64;
    aux.fuse_base = fuse.as_mut_ptr() as u64;
    aux.gicd_base = gicd.as_mut_ptr() as u64;
    aux.gicc_base = gicc.as_mut_ptr() as u64;

    let mut board = Tegra210Board::new(&cfg, aux);
    let report = board.attach_initialized_silicon().unwrap();

    assert_eq!(report.soc_rev, SocRevision::T210B01);
    assert_eq!(report.strap_id, 6);
    assert_eq!(report.dram.profile.vendor, DramVendor::Micron);
    assert_eq!(report.dram.dram_base, 0x8000_0000);
    assert_eq!(report.dram.dram_size_bytes, 4096 * 1024 * 1024);
    assert_eq!((report.dram.mc_writes, report.dram.emc_writes), (0, 0));
    assert!(!report.pmic.initialized);
    assert_eq!(report.pmic.writes_applied, 0);
    assert!(report.sdmmc_ready);
    assert_eq!(report.framebuffer.unwrap().width, 1280);
    assert_eq!(dc[(DC_WIN_SIZE / 4) as usize], (720 << 16) | 1280);
    assert!(report.gic_irqs >= 32);

    // The only CAR writes enable the display. MC/EMC reset bits stay clear; full
    // windows catch other reset, PLL, MC aperture, timing, latch, and PMIC writes.
    assert_eq!(car[(CAR_RST_DEV_H_SET / 4) as usize] & (CAR_DEV_H_MC | CAR_DEV_H_EMC), 0);
    assert_eq!(car[(CAR_RST_DEV_H_CLR / 4) as usize] & (CAR_DEV_H_MC | CAR_DEV_H_EMC), 0);
    assert_eq!(car, car_expected);
    assert_eq!(pmc, pmc_before);
    assert_eq!(mc, mc_before);
    assert_eq!(emc, emc_before);
    assert_eq!(i2c, i2c_before);
}

#[test]
fn stage1_attach_rejects_missing_bpmp_dram_aperture_without_retraining() {
    let mut mc = vec![0u32; 0x200 / 4];
    let cfg = BootStageConfig {
        mc_base: mc.as_mut_ptr() as u64,
        memory_training: BootMemoryTrainingConfig {
            enabled: true,
            dram_base: 0x8000_0000,
            max_size_mib: 4096,
            strap_gpio_base: 0,
            strap_mask: 0x0F,
            init_khz: 204_000,
            target_khz: 1_600_000,
        },
        ..BootStageConfig::empty()
    };
    let mut board = Tegra210Board::new(&cfg, TegraAuxMmio::empty());
    assert!(matches!(
        board.attach_initialized_silicon(),
        Err("initialized DRAM aperture is zero or exceeds board limit")
    ));
    assert!(mc.iter().all(|&word| word == 0));
}
