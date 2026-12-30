use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootSection {
    pub protocol: String,
    pub firmware_table: String,
    #[serde(default)]
    pub console: Vec<String>,
    /// Platform toggle: mirror early kernel boot logs to the active framebuffer (`gop0`) until
    /// userspace/compositor handoff. Defaults to `true` when `console` includes `"gop"` or `"fb"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early_fb_log: Option<bool>,
    #[serde(default)]
    pub soc_rev: String,
    #[serde(default)]
    pub memory_training: BootMemoryTrainingCfg,
    #[serde(default)]
    pub ram_profiles: Vec<RamProfileCfg>,
    #[serde(default)]
    pub display: BootDisplayCfg,
    #[serde(default)]
    pub pmic: BootPmicCfg,
    #[serde(default)]
    pub storage: BootStorageCfg,
    #[serde(default)]
    pub pins: Vec<BootPinCfg>,
    #[serde(default)]
    pub gpios: Vec<BootGpioCfg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub car_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pmc_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emc_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mc_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dc_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsi_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinmux_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpio_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uart_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timer_base: Option<u64>,
}

pub type BootConfig = BootSection;

impl BootSection {
    /// Returns whether early kernel boot logging should mirror to the framebuffer console.
    pub fn early_fb_log_enabled(&self) -> bool {
        self.early_fb_log.unwrap_or_else(|| {
            self.console
                .iter()
                .any(|c| matches!(c.as_str(), "gop" | "fb" | "framebuffer"))
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegWriteCfg {
    pub offset: u32,
    pub value: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPinCfg {
    #[serde(default)]
    pub name: String,
    pub offset: u32,
    pub value: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootGpioCfg {
    #[serde(default)]
    pub name: String,
    pub bank_offset: u32,
    pub port_offset: u32,
    pub bit: u8,
    #[serde(default)]
    pub output: bool,
    #[serde(default)]
    pub high: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootMemoryTrainingCfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_auto_str")]
    pub mode: String,
    #[serde(default)]
    pub dram_base: u64,
    #[serde(default)]
    pub max_size_mib: u32,
    #[serde(default)]
    pub strap_gpio_base: u64,
    #[serde(default)]
    pub strap_mask: u8,
    #[serde(default)]
    pub init_khz: u32,
    #[serde(default)]
    pub target_khz: u32,
}

impl Default for BootMemoryTrainingCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: default_auto_str(),
            dram_base: 0,
            max_size_mib: 0,
            strap_gpio_base: 0,
            strap_mask: 0,
            init_khz: 0,
            target_khz: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamProfileCfg {
    pub strap_id: u8,
    pub soc_rev: String,
    pub vendor: String,
    pub dram_type: String,
    pub init_khz: u32,
    pub target_khz: u32,
    pub size_mib: u32,
    #[serde(default)]
    pub emc_timings: Vec<RegWriteCfg>,
    #[serde(default)]
    pub mc_timings: Vec<RegWriteCfg>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootDisplayCfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub stride_pixels: u32,
    #[serde(default = "default_bpp")]
    pub bpp: u8,
    #[serde(default)]
    pub controller: String,
    #[serde(default)]
    pub panel: String,
    #[serde(default)]
    pub refresh_hz: u32,
    #[serde(default)]
    pub dsi_lanes: u8,
    #[serde(default)]
    pub pixel_clock_khz: u32,
    #[serde(default)]
    pub framebuffer_base: u64,
    #[serde(default)]
    pub backlight_pwm_base: u64,
    #[serde(default)]
    pub backlight_duty: u16,
    /// Clockwise/CCW panel rotation in degrees (`0`, `90`, `180`, `270`). Switch 1 uses `270`
    /// to render upright `1280x720` landscape text onto its `720x1280` portrait MIPI-DSI panel.
    #[serde(default)]
    pub rotation_deg: u16,
}

impl Default for BootDisplayCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            width: 0,
            height: 0,
            stride_pixels: 0,
            bpp: default_bpp(),
            controller: String::new(),
            panel: String::new(),
            refresh_hz: 0,
            dsi_lanes: 0,
            pixel_clock_khz: 0,
            framebuffer_base: 0,
            backlight_pwm_base: 0,
            backlight_duty: 0,
            rotation_deg: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPmicCfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2c_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_pmic_addr: Option<u8>,
    #[serde(default = "default_i2c_khz")]
    pub i2c_bus_khz: u32,
    #[serde(default)]
    pub vdd_core_mv: u16,
    #[serde(default)]
    pub vdd_mem_mv: u16,
    #[serde(default)]
    pub vddq_mv: u16,
    #[serde(default)]
    pub rails: Vec<BootPmicRailCfg>,
}

impl Default for BootPmicCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            model: String::new(),
            i2c_base: None,
            addr: None,
            cpu_pmic_addr: None,
            i2c_bus_khz: default_i2c_khz(),
            vdd_core_mv: 0,
            vdd_mem_mv: 0,
            vddq_mv: 0,
            rails: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPmicRailCfg {
    pub name: String,
    pub reg: u8,
    pub mv: u16,
    pub enable_val: u8,
    #[serde(default)]
    pub delay_us: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootStorageCfg {
    #[serde(default = "default_storage_kind")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdmmc_base: Option<u64>,
    #[serde(default)]
    pub bus_width: u8,
    #[serde(default)]
    pub max_khz: u32,
    #[serde(default)]
    pub partition_index: u8,
    #[serde(default = "default_esp_subdir")]
    pub esp_subdir: String,
}

impl Default for BootStorageCfg {
    fn default() -> Self {
        Self {
            kind: default_storage_kind(),
            sdmmc_base: None,
            bus_width: 0,
            max_khz: 0,
            partition_index: 0,
            esp_subdir: default_esp_subdir(),
        }
    }
}

fn default_auto_str() -> String {
    "auto".to_string()
}

fn default_bpp() -> u8 {
    32
}

fn default_i2c_khz() -> u32 {
    400
}

fn default_storage_kind() -> String {
    "uefi_esp".to_string()
}

fn default_esp_subdir() -> String {
    "EFI/DINOFORGE".to_string()
}
