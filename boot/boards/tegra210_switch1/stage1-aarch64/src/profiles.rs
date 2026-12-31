//! Profile-driven `nintendo-switch-1` (`T210` / `T210B01`) Stage-1 hardware tables.

use boot_stage_core::config::{
    BootDisplayConfig, BootMemoryTrainingConfig, BootPmicConfig, BootStageConfig,
    BootStorageConfig, BootStorageKind, DramType, DramVendor, GpioPinEntry, PinmuxEntry,
    PmicRegWrite, RamProfile, RegWrite32, SocRevision,
};

static SWITCH1_MC_TIMINGS: &[RegWrite32] = &[
    RegWrite32 { offset: 0x0050, value: 0x0000_1000 },
    RegWrite32 { offset: 0x00E8, value: 0x0000_0001 },
];

static SWITCH1_EMC_T210_SAMSUNG: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x0000_0031 },
    RegWrite32 { offset: 0x0030, value: 0x0000_00B4 },
    RegWrite32 { offset: 0x0034, value: 0x0000_0018 },
    RegWrite32 { offset: 0x0038, value: 0x0000_000E },
    RegWrite32 { offset: 0x0028, value: 0x0000_0001 },
];

static SWITCH1_EMC_T210_HYNIX: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x0000_0033 },
    RegWrite32 { offset: 0x0030, value: 0x0000_00B8 },
    RegWrite32 { offset: 0x0034, value: 0x0000_001A },
    RegWrite32 { offset: 0x0038, value: 0x0000_000F },
    RegWrite32 { offset: 0x0028, value: 0x0000_0001 },
];

static SWITCH1_EMC_T210_MICRON: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x0000_0032 },
    RegWrite32 { offset: 0x0030, value: 0x0000_00B4 },
    RegWrite32 { offset: 0x0034, value: 0x0000_0019 },
    RegWrite32 { offset: 0x0038, value: 0x0000_000E },
    RegWrite32 { offset: 0x0028, value: 0x0000_0001 },
];

static SWITCH1_EMC_T210B01_SAMSUNG: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x0000_002F },
    RegWrite32 { offset: 0x0030, value: 0x0000_00A8 },
    RegWrite32 { offset: 0x0034, value: 0x0000_0017 },
    RegWrite32 { offset: 0x0038, value: 0x0000_000D },
    RegWrite32 { offset: 0x0028, value: 0x0000_0001 },
];

static SWITCH1_EMC_T210B01_HYNIX: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x0000_0031 },
    RegWrite32 { offset: 0x0030, value: 0x0000_00AC },
    RegWrite32 { offset: 0x0034, value: 0x0000_0018 },
    RegWrite32 { offset: 0x0038, value: 0x0000_000E },
    RegWrite32 { offset: 0x0028, value: 0x0000_0001 },
];

static SWITCH1_EMC_T210B01_MICRON: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x0000_0030 },
    RegWrite32 { offset: 0x0030, value: 0x0000_00AA },
    RegWrite32 { offset: 0x0034, value: 0x0000_0018 },
    RegWrite32 { offset: 0x0038, value: 0x0000_000E },
    RegWrite32 { offset: 0x0028, value: 0x0000_0001 },
];

static SWITCH1_RAM_PROFILES: &[RamProfile] = &[
    RamProfile {
        strap_id: 0,
        soc_rev: SocRevision::T210,
        vendor: DramVendor::Samsung,
        dram_type: DramType::Lpddr4,
        init_khz: 204_000,
        target_khz: 1_600_000,
        size_mib: 4096,
        emc_timings: SWITCH1_EMC_T210_SAMSUNG,
        mc_timings: SWITCH1_MC_TIMINGS,
    },
    RamProfile {
        strap_id: 1,
        soc_rev: SocRevision::T210,
        vendor: DramVendor::Hynix,
        dram_type: DramType::Lpddr4,
        init_khz: 204_000,
        target_khz: 1_600_000,
        size_mib: 4096,
        emc_timings: SWITCH1_EMC_T210_HYNIX,
        mc_timings: SWITCH1_MC_TIMINGS,
    },
    RamProfile {
        strap_id: 2,
        soc_rev: SocRevision::T210,
        vendor: DramVendor::Micron,
        dram_type: DramType::Lpddr4,
        init_khz: 204_000,
        target_khz: 1_600_000,
        size_mib: 4096,
        emc_timings: SWITCH1_EMC_T210_MICRON,
        mc_timings: SWITCH1_MC_TIMINGS,
    },
    RamProfile {
        strap_id: 4,
        soc_rev: SocRevision::T210B01,
        vendor: DramVendor::Samsung,
        dram_type: DramType::Lpddr4x,
        init_khz: 204_000,
        target_khz: 1_600_000,
        size_mib: 4096,
        emc_timings: SWITCH1_EMC_T210B01_SAMSUNG,
        mc_timings: SWITCH1_MC_TIMINGS,
    },
    RamProfile {
        strap_id: 5,
        soc_rev: SocRevision::T210B01,
        vendor: DramVendor::Hynix,
        dram_type: DramType::Lpddr4x,
        init_khz: 204_000,
        target_khz: 1_600_000,
        size_mib: 4096,
        emc_timings: SWITCH1_EMC_T210B01_HYNIX,
        mc_timings: SWITCH1_MC_TIMINGS,
    },
    RamProfile {
        strap_id: 6,
        soc_rev: SocRevision::T210B01,
        vendor: DramVendor::Micron,
        dram_type: DramType::Lpddr4x,
        init_khz: 204_000,
        target_khz: 1_600_000,
        size_mib: 4096,
        emc_timings: SWITCH1_EMC_T210B01_MICRON,
        mc_timings: SWITCH1_MC_TIMINGS,
    },
];

static SWITCH1_PMIC_WRITES: &[PmicRegWrite] = &[
    PmicRegWrite { reg: 0x16, value: 0x2A, delay_us: 250 },
    PmicRegWrite { reg: 0x1D, value: 0x71, delay_us: 100 },
    PmicRegWrite { reg: 0x17, value: 0x2A, delay_us: 250 },
    PmicRegWrite { reg: 0x1E, value: 0x71, delay_us: 100 },
    PmicRegWrite { reg: 0x23, value: 0xD0, delay_us: 100 },
    PmicRegWrite { reg: 0x27, value: 0xF2, delay_us: 500 },
    PmicRegWrite { reg: 0x2B, value: 0xD0, delay_us: 100 },
    PmicRegWrite { reg: 0x4C, value: 0xF8, delay_us: 100 },
    PmicRegWrite { reg: 0x2F, value: 0xEA, delay_us: 1000 },
];

static SWITCH1_BOOT_PINS: &[PinmuxEntry] = &[
    PinmuxEntry { offset: 0x00BC, value: 0x0040 },
    PinmuxEntry { offset: 0x00C0, value: 0x0040 },
    PinmuxEntry { offset: 0x00DC, value: 0x0040 },
    PinmuxEntry { offset: 0x00E0, value: 0x0040 },
    PinmuxEntry { offset: 0x00CC, value: 0x0040 },
    PinmuxEntry { offset: 0x00D0, value: 0x0040 },
    PinmuxEntry { offset: 0x00D4, value: 0x0001 },
    PinmuxEntry { offset: 0x00D8, value: 0x0001 },
    PinmuxEntry { offset: 0x0150, value: 0x0005 },
    PinmuxEntry { offset: 0x00E4, value: 0x0000 },
    PinmuxEntry { offset: 0x00E8, value: 0x0050 },
    PinmuxEntry { offset: 0x00EC, value: 0x0000 },
    PinmuxEntry { offset: 0x00F0, value: 0x0050 },
    PinmuxEntry { offset: 0x0000, value: 0x2044 },
    PinmuxEntry { offset: 0x0004, value: 0x2048 },
    PinmuxEntry { offset: 0x0008, value: 0x2048 },
    PinmuxEntry { offset: 0x000C, value: 0x2048 },
    PinmuxEntry { offset: 0x0010, value: 0x2048 },
    PinmuxEntry { offset: 0x0014, value: 0x2048 },
    PinmuxEntry { offset: 0x00B4, value: 0x0006 },
    PinmuxEntry { offset: 0x01D0, value: 0x0004 },
    PinmuxEntry { offset: 0x01D4, value: 0x0004 },
    PinmuxEntry { offset: 0x01FC, value: 0x0004 },
    PinmuxEntry { offset: 0x0200, value: 0x0004 },
    PinmuxEntry { offset: 0x0204, value: 0x0004 },
    PinmuxEntry { offset: 0x0220, value: 0x0058 },
    PinmuxEntry { offset: 0x0230, value: 0x0058 },
    PinmuxEntry { offset: 0x0234, value: 0x0058 },
    PinmuxEntry { offset: 0x0238, value: 0x0058 },
];

static SWITCH1_BOOT_GPIOS: &[GpioPinEntry] = &[
    GpioPinEntry { bank_offset: 0x0100, port_offset: 0x00, bit: 4, output: true, high: true },
    GpioPinEntry { bank_offset: 0x0200, port_offset: 0x00, bit: 0, output: true, high: true },
    GpioPinEntry { bank_offset: 0x0200, port_offset: 0x00, bit: 1, output: true, high: true },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x04, bit: 0, output: true, high: false },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x04, bit: 1, output: true, high: true },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x04, bit: 2, output: true, high: false },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x0C, bit: 1, output: false, high: false },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x0C, bit: 5, output: false, high: false },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x0C, bit: 6, output: false, high: false },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x0C, bit: 7, output: false, high: false },
];

/// Default `nintendo-switch-1` (`T210` / `T210B01`) hardware profile configuration.
pub static SWITCH1_BOOT_CONFIG: BootStageConfig = BootStageConfig {
    profile_id: "nintendo-switch-1",
    soc_rev: SocRevision::T210,
    car_base: 0x6000_6000,
    pmc_base: 0x7000_E400,
    emc_base: 0x7001_B000,
    mc_base: 0x7001_9000,
    sdmmc_base: 0x700B_0000,
    dc_base: 0x5420_0000,
    dsi_base: 0x5430_0000,
    pinmux_base: 0x7000_3000,
    gpio_base: 0x6000_D000,
    pmic_i2c_base: 0x7000_D000,
    pmic_addr: 0x3C,
    pins: SWITCH1_BOOT_PINS,
    gpios: SWITCH1_BOOT_GPIOS,
    memory_training: BootMemoryTrainingConfig {
        enabled: true,
        dram_base: 0x8000_0000,
        max_size_mib: 4096,
        strap_gpio_base: 0,
        strap_mask: 0x0F,
        init_khz: 204_000,
        target_khz: 1_600_000,
    },
    ram_profiles: SWITCH1_RAM_PROFILES,
    display: BootDisplayConfig {
        enabled: true,
        width: 1280,
        height: 720,
        stride_pixels: 1280,
        bpp: 32,
        framebuffer_base: 0xC000_0000,
        backlight_pwm_base: 0x7000_A000,
        backlight_duty: 180,
        dsi_lanes: 4,
    },
    pmic: BootPmicConfig {
        enabled: true,
        i2c_bus_khz: 400,
        cpu_pmic_addr: 0x1B,
        vdd_core_mv: 1125,
        vdd_mem_mv: 1125,
        vddq_mv: 600,
        init_writes: SWITCH1_PMIC_WRITES,
    },
    storage: BootStorageConfig {
        kind: BootStorageKind::Sdmmc,
        bus_width: 4,
        max_khz: 50_000,
        partition_index: 0,
        esp_subdir: "EFI/DINOFORGE",
    },
};
