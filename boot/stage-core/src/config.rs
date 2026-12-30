//! 100% profile/manifest-driven `#![no_std]` POD boot configuration types.
//!
//! Designed to be generated as `const` / `static` items by `forge/codegen` from
//! `dinoforge/forge/profiles/*.toml` without hardcoded board tables in bootloader crates.

/// Single 32-bit MMIO register write `(byte_offset, value)` in a timing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegWrite32 {
    pub offset: u32,
    pub value: u32,
}

/// Declarative pinmux pad configuration entry `(byte_offset_from_pinmux_base, value)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinmuxEntry {
    pub offset: u32,
    pub value: u32,
}

/// Declarative SoC GPIO pin configuration entry relative to `gpio_base`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpioPinEntry {
    pub bank_offset: u32,
    pub port_offset: u32,
    pub bit: u8,
    pub output: bool,
    pub high: bool,
}

/// SoC silicon revision selector used by RAM / clock / timing profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocRevision {
    T210,
    T210B01,
    Generic,
}

/// DRAM silicon vendor identifier (decoded from board strap / SPD / LPDDR4 MR5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DramVendor {
    Samsung,
    Micron,
    Hynix,
    Unknown,
}

/// DRAM technology type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DramType {
    Lpddr4,
    Lpddr4x,
    Auto,
}

/// Profile-driven SDRAM / EMC / MC configuration entry selected by strap ID & SoC revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl RamProfile {
    pub const fn empty() -> Self {
        Self {
            strap_id: 0,
            soc_rev: SocRevision::Generic,
            vendor: DramVendor::Unknown,
            dram_type: DramType::Auto,
            init_khz: 0,
            target_khz: 0,
            size_mib: 0,
            emc_timings: &[],
            mc_timings: &[],
        }
    }
}

/// Memory controller initialization and DRAM training parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootMemoryTrainingConfig {
    pub enabled: bool,
    pub dram_base: u64,
    pub max_size_mib: u32,
    pub strap_gpio_base: u64,
    pub strap_mask: u8,
    pub init_khz: u32,
    pub target_khz: u32,
}

impl BootMemoryTrainingConfig {
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            dram_base: 0,
            max_size_mib: 0,
            strap_gpio_base: 0,
            strap_mask: 0,
            init_khz: 0,
            target_khz: 0,
        }
    }
}

/// Bootloader early display / panel configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl BootDisplayConfig {
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            width: 0,
            height: 0,
            stride_pixels: 0,
            bpp: 32,
            framebuffer_base: 0,
            backlight_pwm_base: 0,
            backlight_duty: 0,
            dsi_lanes: 0,
        }
    }
}

/// Single I2C PMIC register write during early power-rail bring-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PmicRegWrite {
    pub reg: u8,
    pub value: u8,
    pub delay_us: u16,
}

/// PMIC voltage rail & I2C bring-up configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootPmicConfig {
    pub enabled: bool,
    pub i2c_bus_khz: u32,
    pub cpu_pmic_addr: u8,
    pub vdd_core_mv: u16,
    pub vdd_mem_mv: u16,
    pub vddq_mv: u16,
    pub init_writes: &'static [PmicRegWrite],
}

impl BootPmicConfig {
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            i2c_bus_khz: 400,
            cpu_pmic_addr: 0,
            vdd_core_mv: 0,
            vdd_mem_mv: 0,
            vddq_mv: 0,
            init_writes: &[],
        }
    }
}

/// Boot media transport kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootStorageKind {
    UefiEsp,
    Sdmmc,
    Nvme,
    Ramdisk,
    None,
}

/// Boot media controller & partition configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootStorageConfig {
    pub kind: BootStorageKind,
    pub bus_width: u8,
    pub max_khz: u32,
    pub partition_index: u8,
    pub esp_subdir: &'static str,
}

impl BootStorageConfig {
    pub const fn uefi_default() -> Self {
        Self {
            kind: BootStorageKind::UefiEsp,
            bus_width: 0,
            max_khz: 0,
            partition_index: 0,
            esp_subdir: "EFI/DINOFORGE",
        }
    }
}

/// Complete profile-driven board hardware & boot-stage configuration emitted by `forge/codegen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl BootStageConfig {
    /// Default empty configuration suitable for UEFI or virtual boards without SoC register bases.
    pub const DEFAULT: Self = Self::empty();

    pub const fn empty() -> Self {
        Self {
            profile_id: "generic",
            soc_rev: SocRevision::Generic,
            car_base: 0,
            pmc_base: 0,
            emc_base: 0,
            mc_base: 0,
            sdmmc_base: 0,
            dc_base: 0,
            dsi_base: 0,
            pinmux_base: 0,
            gpio_base: 0,
            pmic_i2c_base: 0,
            pmic_addr: 0,
            pins: &[],
            gpios: &[],
            memory_training: BootMemoryTrainingConfig::disabled(),
            ram_profiles: &[],
            display: BootDisplayConfig::disabled(),
            pmic: BootPmicConfig::disabled(),
            storage: BootStorageConfig::uefi_default(),
        }
    }

    /// Selects the matching [`RamProfile`] by hardware strap ID and SoC revision, falling back
    /// to a `SocRevision::Generic` entry with matching `strap_id` if present.
    pub fn select_ram_profile(&self, strap_id: u8, soc_rev: SocRevision) -> Option<&'static RamProfile> {
        self.ram_profiles
            .iter()
            .find(|p| p.strap_id == strap_id && p.soc_rev == soc_rev)
            .or_else(|| {
                self.ram_profiles
                    .iter()
                    .find(|p| p.strap_id == strap_id && p.soc_rev == SocRevision::Generic)
            })
    }
}
