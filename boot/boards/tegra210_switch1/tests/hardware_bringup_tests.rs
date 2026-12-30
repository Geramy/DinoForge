use boot_board_tegra210_switch1::devices::car_pmc::opt_mmio;
use boot_board_tegra210_switch1::devices::display::{
    DC_CMD_STATE_CONTROL, DC_WIN_LINE_STRIDE, DC_WIN_SIZE, DC_WINBUF_START_ADDR,
};
use boot_board_tegra210_switch1::devices::emc_mc::{MC_EMEM_CFG, MC_TIMING_CONTROL, EMC_TIMING_CONTROL};
use boot_board_tegra210_switch1::devices::pmic::{
    I2C_CMD_ADDR0, I2C_CMD_DATA1, I2C_CNFG, I2C_CNFG_SEND, I2C_CONFIG_LOAD, I2C_CONFIG_LOAD_MSTR,
    MAX77620_REG_SD0, MAX77620_REG_SD1, encode_ldo_mv, encode_sd_mv,
};
use boot_board_tegra210_switch1::TegraI2cController;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

static MMIO_LOCK: Mutex<()> = Mutex::new(());
static I2C_AUTOCLEAR_ADDR: AtomicU64 = AtomicU64::new(0);

unsafe fn mock_rd8(a: u64) -> u8 { unsafe { core::ptr::read_volatile(a as *const u8) } }
unsafe fn mock_wr8(a: u64, v: u8) { unsafe { core::ptr::write_volatile(a as *mut u8, v) } }
unsafe fn mock_rd16(a: u64) -> u16 { unsafe { core::ptr::read_volatile(a as *const u16) } }
unsafe fn mock_wr16(a: u64, v: u16) { unsafe { core::ptr::write_volatile(a as *mut u16, v) } }
unsafe fn mock_rd32(a: u64) -> u32 { unsafe { core::ptr::read_volatile(a as *const u32) } }
unsafe fn mock_wr32(a: u64, v: u32) {
    let target = I2C_AUTOCLEAR_ADDR.load(Ordering::Acquire);
    let eff = if target != 0 && a == target { v & !I2C_CONFIG_LOAD_MSTR } else { v };
    unsafe { core::ptr::write_volatile(a as *mut u32, eff) };
}
unsafe fn mock_rd64(a: u64) -> u64 { unsafe { core::ptr::read_volatile(a as *const u64) } }
unsafe fn mock_wr64(a: u64, v: u64) { unsafe { core::ptr::write_volatile(a as *mut u64, v) } }

struct ScopedI2cAutoClear;
impl ScopedI2cAutoClear {
    fn new(cfg_load_addr: u64) -> (std::sync::MutexGuard<'static, ()>, Self) {
        let g = MMIO_LOCK.lock().unwrap();
        I2C_AUTOCLEAR_ADDR.store(cfg_load_addr, Ordering::Release);
        kernel_hal::register_mmio_ops(kernel_hal::MmioOps {
            read8: mock_rd8, write8: mock_wr8, read16: mock_rd16, write16: mock_wr16,
            read32: mock_rd32, write32: mock_wr32, read64: mock_rd64, write64: mock_wr64,
        });
        (g, Self)
    }
}
impl Drop for ScopedI2cAutoClear {
    fn drop(&mut self) {
        I2C_AUTOCLEAR_ADDR.store(0, Ordering::Release);
        kernel_hal::clear_mmio_ops();
    }
}
use boot_board_tegra210_switch1::devices::regs::*;
use boot_board_tegra210_switch1::devices::sdmmc::{
    SDHCI_BUF_DATA_PORT, SDHCI_BUFFER_READ_READY, SDHCI_HOST_4BIT, SDHCI_HOST_CTRL,
    SDHCI_INT_CMD_COMPLETE, SDHCI_INT_STATUS, SDHCI_INT_XFER_COMPLETE, SDHCI_RESPONSE_0,
};
use boot_board_tegra210_switch1::{
    CarPmcController, CarPmcMmioConfig, EmcMcController, Gicv2Init, Max77620Pmic,
    PsciController, PsciCoreState, TEGRA210_CNTFRQ_HZ, TegraDisplay, TegraSdmmc1,
    compute_el3_sysregs,
};
use boot_stage_core::config::{
    BootDisplayConfig, BootMemoryTrainingConfig, BootPmicConfig, BootStageConfig,
    BootStorageConfig, BootStorageKind, DramType, DramVendor, PmicRegWrite, RamProfile,
    RegWrite32, SocRevision,
};
use boot_stage_core::fat32::BlockSource;
use runtime_abi::PixelFormat;

static TEST_MC_TIMINGS: &[RegWrite32] = &[
    RegWrite32 { offset: 0x010, value: 0x0000_0000 },
    RegWrite32 { offset: 0x054, value: 0x0000_0001 },
];
static TEST_EMC_TIMINGS_SAMSUNG: &[RegWrite32] = &[
    RegWrite32 { offset: 0x00C, value: 0xF320_0000 },
    RegWrite32 { offset: 0x0E8, value: 0xC003_0031 },
];
static TEST_EMC_TIMINGS_MICRON: &[RegWrite32] = &[
    RegWrite32 { offset: 0x00C, value: 0xF320_0001 },
    RegWrite32 { offset: 0x0E8, value: 0xC016_0023 },
];
static TEST_RAM_PROFILES: &[RamProfile] = &[
    RamProfile {
        strap_id: 0x00,
        soc_rev: SocRevision::T210,
        vendor: DramVendor::Samsung,
        dram_type: DramType::Lpddr4,
        init_khz: 204_000,
        target_khz: 1_600_000,
        size_mib: 4096,
        emc_timings: TEST_EMC_TIMINGS_SAMSUNG,
        mc_timings: TEST_MC_TIMINGS,
    },
    RamProfile {
        strap_id: 0x06,
        soc_rev: SocRevision::T210B01,
        vendor: DramVendor::Micron,
        dram_type: DramType::Lpddr4x,
        init_khz: 204_000,
        target_khz: 1_600_000,
        size_mib: 4096,
        emc_timings: TEST_EMC_TIMINGS_MICRON,
        mc_timings: TEST_MC_TIMINGS,
    },
];
static TEST_PMIC_WRITES: &[PmicRegWrite] = &[
    PmicRegWrite { reg: 0x00, value: 0x01, delay_us: 10 },
    PmicRegWrite { reg: 0x23, value: encode_ldo_mv(1200, true), delay_us: 5 },
    PmicRegWrite { reg: 0x27, value: encode_ldo_mv(3300, true), delay_us: 5 },
];

#[test]
fn car_pmc_erista_and_mariko_probe_and_ccplex_reset() {
    let mut car = vec![0u32; 0x500 / 4];
    let mut pmc = vec![0u32; 0x500 / 4];
    let mut flow = vec![0u32; 0x100 / 4];
    let mut sb = vec![0u32; 0x100 / 4];
    let mut apb = vec![0u32; 0x900 / 4];
    let mut fuse = vec![0u32; 0x200 / 4];

    // Mariko T210B01 HIDREV + Micron strap 0x06 + CRAIL/CE0/DISA/SOR already powered
    apb[(APB_MISC_GP_HIDREV / 4) as usize] = (0x21 << 8) | (0x2 << 4);
    fuse[(FUSE_SKU_INFO / 4) as usize] = FUSE_SKU_T210B01_MARIKO;
    pmc[(PMC_STRAPPING_OPT_A / 4) as usize] = 0x06 << 4;
    pmc[(PMC_PWRGATE_STATUS / 4) as usize] = 0xFFFF_FFFF;

    let mmio = CarPmcMmioConfig {
        car: opt_mmio(car.as_mut_ptr() as u64),
        pmc: opt_mmio(pmc.as_mut_ptr() as u64),
        flow: opt_mmio(flow.as_mut_ptr() as u64),
        sb: opt_mmio(sb.as_mut_ptr() as u64),
        apb_misc: opt_mmio(apb.as_mut_ptr() as u64),
        fuse: opt_mmio(fuse.as_mut_ptr() as u64),
        strap_gpio: None,
        strap_mask: 0x0F,
        configured_soc: SocRevision::Generic,
    };
    let mut ctrl = CarPmcController::new(mmio);
    assert_eq!(ctrl.soc_rev(), SocRevision::T210B01);
    assert_eq!(ctrl.strap_id(), 0x06);

    ctrl.enable_peripheral_clocks();
    assert_ne!(car[(CAR_CLK_ENB_L_SET / 4) as usize] & CAR_DEV_L_SDMMC1, 0);
    assert_ne!(car[(CAR_CLK_ENB_H_SET / 4) as usize] & CAR_DEV_H_EMC, 0);

    ctrl.reset_and_launch_ccplex(0x8008_0000).unwrap();
    assert_eq!(sb[(SB_AA64_RESET_LOW / 4) as usize], 0x8008_0001);
    assert_eq!(sb[(SB_AA64_RESET_HIGH / 4) as usize], 0);
    assert_eq!(car[(CAR_RST_CPUG_CMPLX_CLR / 4) as usize], 0x2000_0001);
    assert_eq!(flow[(FLOW_CTLR_HALT_CPU0_EVENTS / 4) as usize], 0);

    // Detached mode must also operate deterministically
    let mut detached = CarPmcController::new(CarPmcMmioConfig::detached(SocRevision::T210));
    assert_eq!(detached.soc_rev(), SocRevision::T210);
    detached.enable_peripheral_clocks();
    detached.reset_and_launch_ccplex(0x8008_0000).unwrap();
    detached.launch_secondary_core(1).unwrap();
    assert!(detached.reg_writes() > 10);
}

#[test]
fn pmic_emc_display_and_sdmmc_profile_driven_bringup() {
    let mut i2c = vec![0u32; 0x100 / 4];
    let mut mc = vec![0u32; 0x200 / 4];
    let mut emc = vec![0u32; 0x200 / 4];
    let mut dc = vec![0u32; 0x2400 / 4];
    let mut dsi = vec![0u32; 0x200 / 4];

    let cfg = BootStageConfig {
        profile_id: "test-switch1",
        soc_rev: SocRevision::T210B01,
        car_base: 0,
        pmc_base: 0,
        emc_base: emc.as_mut_ptr() as u64,
        mc_base: mc.as_mut_ptr() as u64,
        sdmmc_base: 0,
        dc_base: dc.as_mut_ptr() as u64,
        dsi_base: dsi.as_mut_ptr() as u64,
        pinmux_base: 0,
        gpio_base: 0,
        pmic_i2c_base: i2c.as_mut_ptr() as u64,
        pmic_addr: 0x3C,
        pins: &[],
        gpios: &[],
        memory_training: BootMemoryTrainingConfig {
            enabled: true,
            dram_base: 0x8000_0000,
            max_size_mib: 4096,
            strap_gpio_base: 0,
            strap_mask: 0x0F,
            init_khz: 204_000,
            target_khz: 1_600_000,
        },
        ram_profiles: TEST_RAM_PROFILES,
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
            cpu_pmic_addr: 0x1B,
            vdd_core_mv: 1000,
            vdd_mem_mv: 1100,
            vddq_mv: 600,
            init_writes: TEST_PMIC_WRITES,
        },
        storage: BootStorageConfig {
            kind: BootStorageKind::Sdmmc,
            bus_width: 4,
            max_khz: 50_000,
            partition_index: 0,
            esp_subdir: "EFI/DINOFORGE",
        },
    };

    // PMIC (simulate hardware auto-clearing I2C_CONFIG_LOAD_MSTR on write)
    let _i2c_mock = ScopedI2cAutoClear::new(i2c.as_mut_ptr() as u64 + I2C_CONFIG_LOAD);
    let mut pmic = Max77620Pmic::from_config(&cfg);
    let rails = pmic.bringup_rails(&cfg.pmic).unwrap();
    drop(_i2c_mock);
    assert!(rails.initialized);
    assert_eq!(rails.writes_applied, 7);
    assert_eq!(i2c[(I2C_CMD_ADDR0 / 4) as usize], 0x3C << 1);
    assert_eq!(encode_sd_mv(1000), 32);
    assert_eq!(encode_sd_mv(1100), 40);
    assert_ne!(MAX77620_REG_SD0, MAX77620_REG_SD1);
    assert_ne!(i2c[(I2C_CMD_DATA1 / 4) as usize], 0);

    // EMC + MC using strap 0x06 (Micron Mariko LPDDR4X)
    let mut emc_mc = EmcMcController::from_config(&cfg);
    let dram = emc_mc.init_from_config(&cfg, 0x06, SocRevision::T210B01).unwrap();
    assert_eq!(dram.profile.vendor, DramVendor::Micron);
    assert_eq!(dram.dram_size_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(mc[(MC_EMEM_CFG / 4) as usize], 4096);
    assert_eq!(mc[(MC_TIMING_CONTROL / 4) as usize], 1);
    assert_eq!(emc[(EMC_TIMING_CONTROL / 4) as usize], 1);
    assert_eq!(emc[(0x0E8 / 4) as usize], 0xC016_0023);

    // DC0 + MIPI-DSI 1280x720
    let mut disp = TegraDisplay::from_config(&cfg);
    let fb = disp
        .init_from_config(&cfg.display, 0xffff_8000_0000_0000, PixelFormat::Bgr888, &[], &[])
        .unwrap()
        .unwrap();
    assert_eq!(fb.width, 1280);
    assert_eq!(fb.height, 720);
    assert_eq!(fb.phys_base, 0xC000_0000);
    assert_eq!(dc[(DC_WIN_SIZE / 4) as usize], (720 << 16) | 1280);
    assert_eq!(dc[(DC_WIN_LINE_STRIDE / 4) as usize], 1280 * 4);
    assert_eq!(dc[(DC_WINBUF_START_ADDR / 4) as usize], 0xC000_0000);
    assert_eq!(dc[(DC_CMD_STATE_CONTROL / 4) as usize], 0x03);

    // SDMMC1 detached + mock MMIO read_sector
    let mut sd_detached = TegraSdmmc1::new(0);
    sd_detached.init_card(&cfg.storage).unwrap();
    assert!(sd_detached.is_initialized());
    let mut sec = [0xAAu8; 512];
    sd_detached.read_sector(0, &mut sec).unwrap();
    assert_eq!(sec, [0u8; 512]);

    let mut sd_mmio = vec![0u32; 0x200 / 4];
    sd_mmio[(SDHCI_INT_STATUS / 4) as usize] =
        SDHCI_INT_CMD_COMPLETE | SDHCI_BUFFER_READ_READY | SDHCI_INT_XFER_COMPLETE;
    sd_mmio[(SDHCI_RESPONSE_0 / 4) as usize] = 0xC0FF_81AA;
    sd_mmio[(SDHCI_BUF_DATA_PORT / 4) as usize] = 0xDEAD_BEEF;
    let mut sd_live = TegraSdmmc1::new(sd_mmio.as_mut_ptr() as u64);
    sd_live.init_card(&cfg.storage).unwrap();
    // Static RAM mock does not negotiate CMD6 High-Speed -> must remain 4-bit Default Speed
    assert_eq!(
        (sd_mmio[(SDHCI_HOST_CTRL / 4) as usize] & 0xFF) as u8,
        SDHCI_HOST_4BIT
    );
    sd_mmio[(SDHCI_INT_STATUS / 4) as usize] =
        SDHCI_INT_CMD_COMPLETE | SDHCI_BUFFER_READ_READY | SDHCI_INT_XFER_COMPLETE;
    sd_live.read_sector(1, &mut sec).unwrap();
    assert_eq!(&sec[0..4], &0xDEAD_BEEFu32.to_le_bytes());
}

#[test]
fn gicv2_el3_and_psci_cpu_on_reset() {
    let mut gicd = vec![0u32; 0x1000 / 4];
    let mut gicc = vec![0u32; 0x100 / 4];
    let mut pmc = vec![0u32; 0x100 / 4];
    gicd[(GICD_TYPER / 4) as usize] = 4; // 5 * 32 = 160 IRQs

    let mut gic = Gicv2Init::new(
        Some(gicd.as_mut_ptr() as u64),
        Some(gicc.as_mut_ptr() as u64),
    );
    let irqs = gic.init_distributor();
    gic.init_cpu_interface();
    assert_eq!(irqs, 160);
    assert_eq!(gicd[(GICD_CTLR / 4) as usize], 0x3);
    assert_eq!(gicd[(GICD_IGROUPR0 / 4) as usize], 0xFFFF_FFFF);
    assert_eq!(gicc[(GICC_CTLR / 4) as usize], 0x3);
    assert_eq!(gicc[(GICC_PMR / 4) as usize], 0xF0);

    let sysregs = compute_el3_sysregs(TEGRA210_CNTFRQ_HZ);
    assert_eq!(sysregs.cntfrq_el0, 19_200_000);
    assert_eq!(sysregs.spsr_el3_el1h, 0x3C5);

    let mut psci = PsciController::new(Some(pmc.as_mut_ptr() as u64));
    assert_eq!(psci.handle_smc(0x8400_0000, 0, 0, 0, None), 0x0001_0000);
    assert_eq!(psci.handle_smc(0xC400_0003, 1, 0x8008_1000, 0x42, None), 0);
    let c1 = psci.core_state(1).unwrap();
    assert_eq!(c1.state, PsciCoreState::On);
    assert_eq!(c1.entry_phys, 0x8008_1000);
    assert_eq!(c1.context_id, 0x42);

    assert_eq!(psci.handle_smc(0x8400_0009, 0, 0, 0, None), 0);
    assert_eq!(pmc[(PMC_CNTRL / 4) as usize] & (1 << 4), 1 << 4);
}

#[test]
fn tegra_i2c_controller_aborts_before_send_when_config_load_times_out() {
    let _lock = MMIO_LOCK.lock().unwrap();
    kernel_hal::clear_mmio_ops();
    // Plain RAM buffer leaves I2C_CONFIG_LOAD_MSTR (bit 0) stuck at 1 after write.
    let mut i2c = vec![0u32; 0x100 / 4];
    let mut ctrl = TegraI2cController::new(i2c.as_mut_ptr() as u64);

    assert_eq!(ctrl.init(400), Err("Tegra I2C config load timeout"));
    assert_ne!(i2c[(I2C_CONFIG_LOAD / 4) as usize] & I2C_CONFIG_LOAD_MSTR, 0);

    assert_eq!(ctrl.write_reg(0x3C, 0x27, 0xF2), Err("Tegra I2C config load timeout"));
    assert_eq!(
        i2c[(I2C_CNFG / 4) as usize] & I2C_CNFG_SEND,
        0,
        "I2C_CNFG_SEND must never be asserted when I2C_CONFIG_LOAD times out"
    );
}
