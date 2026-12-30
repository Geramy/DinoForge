use std::env;
use std::fs;
use std::path::PathBuf;

const BOOT_CFG_SCHEMA_HEADER: &str = r#"
#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RegWrite32 { pub offset: u32, pub value: u32 }

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PinmuxEntry { pub offset: u32, pub value: u32 }

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GpioPinEntry {
    pub bank_offset: u32,
    pub port_offset: u32,
    pub bit: u8,
    pub output: bool,
    pub high: bool,
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SocRevision {
    T210,
    T210B01,
    Generic,
}

impl SocRevision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::T210 => "T210",
            Self::T210B01 => "T210B01",
            Self::Generic => "GENERIC",
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DramVendor {
    Samsung,
    Micron,
    Hynix,
    Unknown,
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DramType {
    Lpddr4,
    Lpddr4x,
    Auto,
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct RamProfile {
    pub strap_id: u8,
    pub soc_rev: SocRevision,
    pub vendor: DramVendor,
    pub dram_type: DramType,
    pub init_khz: u32,
    pub target_khz: u32,
    pub size_mib: u32,
    pub emc_timings: &'static [RegWrite32],
    pub mc_timings: &'static [RegWrite32],
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct BootMemoryTrainingConfig {
    pub enabled: bool,
    pub dram_base: u64,
    pub max_size_mib: u32,
    pub strap_gpio_base: u64,
    pub strap_mask: u8,
    pub init_khz: u32,
    pub target_khz: u32,
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct BootDisplayConfig {
    pub enabled: bool,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub bpp: u8,
    pub framebuffer_base: u64,
    pub backlight_pwm_base: u64,
    pub backlight_duty: u16,
    pub dsi_lanes: u8,
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct PmicRegWrite {
    pub reg: u8,
    pub value: u8,
    pub delay_us: u16,
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct BootPmicConfig {
    pub enabled: bool,
    pub i2c_bus_khz: u32,
    pub cpu_pmic_addr: u8,
    pub vdd_core_mv: u16,
    pub vdd_mem_mv: u16,
    pub vddq_mv: u16,
    pub init_writes: &'static [PmicRegWrite],
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BootStorageKind {
    UefiEsp,
    Sdmmc,
    Nvme,
    Ramdisk,
    None,
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct BootStorageConfig {
    pub kind: BootStorageKind,
    pub bus_width: u8,
    pub max_khz: u32,
    pub partition_index: u8,
    pub esp_subdir: &'static str,
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct BootStageConfig {
    pub profile_id: &'static str,
    pub soc_rev: SocRevision,
    pub car_base: u64,
    pub pmc_base: u64,
    pub emc_base: u64,
    pub mc_base: u64,
    pub sdmmc_base: u64,
    pub dc_base: u64,
    pub dsi_base: u64,
    pub pinmux_base: u64,
    pub gpio_base: u64,
    pub pmic_i2c_base: u64,
    pub pmic_addr: u8,
    pub pins: &'static [PinmuxEntry],
    pub gpios: &'static [GpioPinEntry],
    pub memory_training: BootMemoryTrainingConfig,
    pub ram_profiles: &'static [RamProfile],
    pub display: BootDisplayConfig,
    pub pmic: BootPmicConfig,
    pub storage: BootStorageConfig,
}
"#;

const DEFAULT_SWITCH1_BOOT_CFG: &str = r#"
const RAM_PROFILE_0_EMC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x00000031 },
    RegWrite32 { offset: 0x0030, value: 0x000000B4 },
    RegWrite32 { offset: 0x0034, value: 0x00000018 },
    RegWrite32 { offset: 0x0038, value: 0x0000000E },
    RegWrite32 { offset: 0x0028, value: 0x00000001 },
];
const RAM_PROFILE_0_MC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x0050, value: 0x00001000 },
    RegWrite32 { offset: 0x00E8, value: 0x00000001 },
];
const RAM_PROFILE_1_EMC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x00000033 },
    RegWrite32 { offset: 0x0030, value: 0x000000B8 },
    RegWrite32 { offset: 0x0034, value: 0x0000001A },
    RegWrite32 { offset: 0x0038, value: 0x0000000F },
    RegWrite32 { offset: 0x0028, value: 0x00000001 },
];
const RAM_PROFILE_1_MC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x0050, value: 0x00001000 },
    RegWrite32 { offset: 0x00E8, value: 0x00000001 },
];
const RAM_PROFILE_2_EMC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x00000032 },
    RegWrite32 { offset: 0x0030, value: 0x000000B4 },
    RegWrite32 { offset: 0x0034, value: 0x00000019 },
    RegWrite32 { offset: 0x0038, value: 0x0000000E },
    RegWrite32 { offset: 0x0028, value: 0x00000001 },
];
const RAM_PROFILE_2_MC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x0050, value: 0x00001000 },
    RegWrite32 { offset: 0x00E8, value: 0x00000001 },
];
const RAM_PROFILE_3_EMC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x0000002F },
    RegWrite32 { offset: 0x0030, value: 0x000000A8 },
    RegWrite32 { offset: 0x0034, value: 0x00000017 },
    RegWrite32 { offset: 0x0038, value: 0x0000000D },
    RegWrite32 { offset: 0x0028, value: 0x00000001 },
];
const RAM_PROFILE_3_MC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x0050, value: 0x00001000 },
    RegWrite32 { offset: 0x00E8, value: 0x00000001 },
];
const RAM_PROFILE_4_EMC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x00000031 },
    RegWrite32 { offset: 0x0030, value: 0x000000AC },
    RegWrite32 { offset: 0x0034, value: 0x00000018 },
    RegWrite32 { offset: 0x0038, value: 0x0000000E },
    RegWrite32 { offset: 0x0028, value: 0x00000001 },
];
const RAM_PROFILE_4_MC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x0050, value: 0x00001000 },
    RegWrite32 { offset: 0x00E8, value: 0x00000001 },
];
const RAM_PROFILE_5_EMC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x002C, value: 0x00000030 },
    RegWrite32 { offset: 0x0030, value: 0x000000AA },
    RegWrite32 { offset: 0x0034, value: 0x00000018 },
    RegWrite32 { offset: 0x0038, value: 0x0000000E },
    RegWrite32 { offset: 0x0028, value: 0x00000001 },
];
const RAM_PROFILE_5_MC: &[RegWrite32] = &[
    RegWrite32 { offset: 0x0050, value: 0x00001000 },
    RegWrite32 { offset: 0x00E8, value: 0x00000001 },
];

pub const RAM_PROFILES: &[RamProfile] = &[
    RamProfile {
        strap_id: 0, soc_rev: SocRevision::T210, vendor: DramVendor::Samsung, dram_type: DramType::Lpddr4,
        init_khz: 204000, target_khz: 1600000, size_mib: 4096, emc_timings: RAM_PROFILE_0_EMC, mc_timings: RAM_PROFILE_0_MC,
    },
    RamProfile {
        strap_id: 1, soc_rev: SocRevision::T210, vendor: DramVendor::Hynix, dram_type: DramType::Lpddr4,
        init_khz: 204000, target_khz: 1600000, size_mib: 4096, emc_timings: RAM_PROFILE_1_EMC, mc_timings: RAM_PROFILE_1_MC,
    },
    RamProfile {
        strap_id: 2, soc_rev: SocRevision::T210, vendor: DramVendor::Micron, dram_type: DramType::Lpddr4,
        init_khz: 204000, target_khz: 1600000, size_mib: 4096, emc_timings: RAM_PROFILE_2_EMC, mc_timings: RAM_PROFILE_2_MC,
    },
    RamProfile {
        strap_id: 4, soc_rev: SocRevision::T210B01, vendor: DramVendor::Samsung, dram_type: DramType::Lpddr4x,
        init_khz: 204000, target_khz: 1600000, size_mib: 4096, emc_timings: RAM_PROFILE_3_EMC, mc_timings: RAM_PROFILE_3_MC,
    },
    RamProfile {
        strap_id: 5, soc_rev: SocRevision::T210B01, vendor: DramVendor::Hynix, dram_type: DramType::Lpddr4x,
        init_khz: 204000, target_khz: 1600000, size_mib: 4096, emc_timings: RAM_PROFILE_4_EMC, mc_timings: RAM_PROFILE_4_MC,
    },
    RamProfile {
        strap_id: 6, soc_rev: SocRevision::T210B01, vendor: DramVendor::Micron, dram_type: DramType::Lpddr4x,
        init_khz: 204000, target_khz: 1600000, size_mib: 4096, emc_timings: RAM_PROFILE_5_EMC, mc_timings: RAM_PROFILE_5_MC,
    },
];

const PMIC_INIT_WRITES: &[PmicRegWrite] = &[
    PmicRegWrite { reg: 0x16, value: 0x2A, delay_us: 250 },
    PmicRegWrite { reg: 0x1D, value: 0x71, delay_us: 100 },
    PmicRegWrite { reg: 0x17, value: 0x2A, delay_us: 250 },
    PmicRegWrite { reg: 0x1E, value: 0x71, delay_us: 100 },
    PmicRegWrite { reg: 0x23, value: 0xD0, delay_us: 100 },
    PmicRegWrite { reg: 0x27, value: 0xF2, delay_us: 500 },
    PmicRegWrite { reg: 0x2B, value: 0xD0, delay_us: 100 },
];
const BOOT_PINS: &[PinmuxEntry] = &[
    PinmuxEntry { offset: 0x00BC, value: 0x0040 }, PinmuxEntry { offset: 0x00C0, value: 0x0040 },
    PinmuxEntry { offset: 0x00DC, value: 0x0040 }, PinmuxEntry { offset: 0x00E0, value: 0x0040 },
    PinmuxEntry { offset: 0x00E4, value: 0x0000 }, PinmuxEntry { offset: 0x00E8, value: 0x0050 },
    PinmuxEntry { offset: 0x00EC, value: 0x0000 }, PinmuxEntry { offset: 0x00F0, value: 0x0050 },
    PinmuxEntry { offset: 0x0000, value: 0x2044 }, PinmuxEntry { offset: 0x0004, value: 0x2048 },
    PinmuxEntry { offset: 0x0008, value: 0x2048 }, PinmuxEntry { offset: 0x000C, value: 0x2048 },
    PinmuxEntry { offset: 0x0010, value: 0x2048 }, PinmuxEntry { offset: 0x0014, value: 0x2048 },
    PinmuxEntry { offset: 0x00B4, value: 0x0006 }, PinmuxEntry { offset: 0x01D0, value: 0x0004 },
    PinmuxEntry { offset: 0x01D4, value: 0x0004 }, PinmuxEntry { offset: 0x01FC, value: 0x0004 },
    PinmuxEntry { offset: 0x0200, value: 0x0004 }, PinmuxEntry { offset: 0x0204, value: 0x0004 },
];
const BOOT_GPIOS: &[GpioPinEntry] = &[
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x0C, bit: 6, output: false, high: false },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x0C, bit: 7, output: false, high: false },
    GpioPinEntry { bank_offset: 0x0100, port_offset: 0x00, bit: 4, output: true, high: true },
    GpioPinEntry { bank_offset: 0x0200, port_offset: 0x00, bit: 0, output: true, high: true },
    GpioPinEntry { bank_offset: 0x0200, port_offset: 0x00, bit: 1, output: true, high: true },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x04, bit: 0, output: true, high: false },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x04, bit: 1, output: true, high: true },
    GpioPinEntry { bank_offset: 0x0500, port_offset: 0x04, bit: 2, output: true, high: false },
];

pub const BOOT_CFG: BootStageConfig = BootStageConfig {
    profile_id: "nintendo-switch-1",
    soc_rev: SocRevision::T210,
    car_base: 0x60006000, pmc_base: 0x7000E400, emc_base: 0x7001B000, mc_base: 0x70019000,
    sdmmc_base: 0x700B0000, dc_base: 0x54200000, dsi_base: 0x54300000,
    pinmux_base: 0x70003000, gpio_base: 0x6000D000, pmic_i2c_base: 0x7000D000, pmic_addr: 0x3C,
    pins: BOOT_PINS, gpios: BOOT_GPIOS,
    memory_training: BootMemoryTrainingConfig {
        enabled: true, dram_base: 0x80000000, max_size_mib: 4096, strap_gpio_base: 0x7000E400,
        strap_mask: 0x0F, init_khz: 204000, target_khz: 1600000,
    },
    ram_profiles: RAM_PROFILES,
    display: BootDisplayConfig {
        enabled: true, width: 1280, height: 720, stride_pixels: 1280, bpp: 32,
        framebuffer_base: 0xC0000000, backlight_pwm_base: 0x7000A000, backlight_duty: 180, dsi_lanes: 4,
    },
    pmic: BootPmicConfig {
        enabled: true, i2c_bus_khz: 400, cpu_pmic_addr: 0x1B, vdd_core_mv: 1125, vdd_mem_mv: 1125,
        vddq_mv: 600, init_writes: PMIC_INIT_WRITES,
    },
    storage: BootStorageConfig {
        kind: BootStorageKind::Sdmmc, bus_width: 4, max_khz: 50000, partition_index: 0,
        esp_subdir: "EFI/DINOFORGE",
    },
};
"#;

fn sanitize_boot_cfg_source(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut skip_import = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("#![") || trimmed.starts_with("//!") || trimmed == "#[allow(unused_imports)]" {
            continue;
        }
        if trimmed.starts_with("use boot_stage_core::config::") {
            skip_import = !trimmed.ends_with(';');
            continue;
        }
        if skip_import {
            if trimmed.ends_with(';') {
                skip_import = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let linker_ld = manifest_dir.join("linker.ld");

    println!("cargo:rerun-if-changed={}", linker_ld.display());
    println!("cargo:rerun-if-env-changed=DINOFORGE_BOOT_CFG_RS");
    println!("cargo:rustc-link-arg=-T{}", linker_ld.display());

    let body = match env::var("DINOFORGE_BOOT_CFG_RS") {
        Ok(path) if !path.trim().is_empty() => {
            println!("cargo:rerun-if-changed={path}");
            let raw = fs::read_to_string(&path).expect("failed to read DINOFORGE_BOOT_CFG_RS");
            sanitize_boot_cfg_source(&raw)
        }
        _ => DEFAULT_SWITCH1_BOOT_CFG.to_owned(),
    };

    let mut full = String::with_capacity(BOOT_CFG_SCHEMA_HEADER.len() + body.len() + 2);
    full.push_str(BOOT_CFG_SCHEMA_HEADER);
    full.push('\n');
    full.push_str(&body);
    fs::write(out_dir.join("boot_cfg_gen.rs"), full)
        .expect("failed to write generated boot_cfg_gen.rs");
}
