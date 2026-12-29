
use crate::glink::{
    BatteryStatus,
    OLED_BRIGHTNESS_MAX,
    
    
    
    
    
    UsbCPdStatus,
    UsbCPowerRole, 
};

/// Motorola 68W TurboPower charger (`soc:mmi,charger`) capability limits.
pub const TURBOPOWER_MAX_WATTS: u32 = 68;
pub const TURBOPOWER_MAX_CURRENT_MA: u32 = 6200; // ~11V PPS x 6.2A = 68.2W
pub const TURBOPOWER_PPS_VOLTAGE_MV: u32 = 11_000;

/// PMIC System Power Mode & DVFS policy MMIO register offsets (SM7635 RPMh/OSPM bridge).
pub const PMIC_PWRMODE_ACTIVE: u64 = 0x0500;
pub const PMIC_PWRMODE_LITTLE_KHZ: u64 = 0x0504;
pub const PMIC_PWRMODE_BIG_KHZ: u64 = 0x0508;
pub const PMIC_PWRMODE_GPU_MHZ: u64 = 0x050C;
pub const PMIC_PWRMODE_FLAGS: u64 = 0x0510;
pub const PMIC_PWRMODE_FLAG_PARK_BIG: u32 = 1 << 0;
pub const PMIC_PWRMODE_FLAG_TICKLESS: u32 = 1 << 1;

/// Auto power-mode thresholds (low battery <= 15%, high thermal >= 42.0 C).
pub const AUTO_LOW_BATTERY_PCT: u8 = 15;
pub const AUTO_CRITICAL_BATTERY_PCT: u8 = 5;
pub const AUTO_HIGH_THERMAL_DECI_C: i16 = 420;
pub const AUTO_CRITICAL_THERMAL_DECI_C: i16 = 450;

/// Motorola 68W TurboPower fast-charge tier classification (`soc:mmi,charger`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastChargeTier {
    None,
    Standard5W,
    Fast15W,
    TurboPower30W,
    TurboPower68W,
}

/// Active Motorola 68W TurboPower charger control state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurboPowerStatus {
    pub user_limit_ma: u32,
    pub thermal_limit_ma: u32,
    pub effective_current_ma: u32,
    pub effective_power_mw: u32,
    pub thermal_throttled: bool,
    pub charge_pump_active: bool,
    pub tier: FastChargeTier,
}

/// JEITA + thermal throttling current limit curve (in mA) for Motorola 68W TurboPower charging.
/// Input `temp_deci_c` is battery temperature in tenths of degree Celsius (e.g. `380` = `38.0 C`).
pub const fn thermal_throttle_current_ma(temp_deci_c: i16) -> u32 {
    if temp_deci_c < 0 {
        0 // JEITA cold cutoff (< 0.0 C)
    } else if temp_deci_c < 100 {
        1500 // JEITA cool step (0.0 .. 9.9 C)
    } else if temp_deci_c <= 380 {
        TURBOPOWER_MAX_CURRENT_MA // Optimal 68W TurboPower window (10.0 .. 38.0 C)
    } else if temp_deci_c <= 420 {
        4500 // Warm step 1 (38.1 .. 42.0 C)
    } else if temp_deci_c <= 450 {
        2500 // Warm step 2 (42.1 .. 45.0 C)
    } else if temp_deci_c <= 480 {
        1000 // Hot step 3 (45.1 .. 48.0 C)
    } else {
        0 // JEITA hot safety cutoff (> 48.0 C)
    }
}

/// Evaluates effective Motorola 68W TurboPower charge current, charge pump enable, and tier.
pub fn evaluate_turbopower(
    user_limit_ma: u32,
    battery: BatteryStatus,
    pd: UsbCPdStatus,
) -> TurboPowerStatus {
    let thermal_limit_ma = thermal_throttle_current_ma(battery.temp_deci_c);
    let clamped_user = user_limit_ma.min(TURBOPOWER_MAX_CURRENT_MA);

    if !pd.connected || pd.power_role != UsbCPowerRole::Sink {
        return TurboPowerStatus {
            user_limit_ma: clamped_user,
            thermal_limit_ma,
            effective_current_ma: 0,
            effective_power_mw: 0,
            thermal_throttled: thermal_limit_ma < TURBOPOWER_MAX_CURRENT_MA,
            charge_pump_active: false,
            tier: FastChargeTier::None,
        };
    }

    let supply_ma = pd.current_ma.min(TURBOPOWER_MAX_CURRENT_MA);
    let effective_current_ma = clamped_user.min(thermal_limit_ma).min(supply_ma);
    let effective_power_mw = ((pd.voltage_mv as u64 * effective_current_ma as u64) / 1000) as u32;
    let thermal_throttled = thermal_limit_ma < clamped_user.min(supply_ma);
    let charge_pump_active = pd.pps_active && pd.voltage_mv >= 9_000 && effective_current_ma >= 3_000;

    let tier = if effective_power_mw == 0 {
        FastChargeTier::None
    } else if effective_power_mw >= 55_000 {
        FastChargeTier::TurboPower68W
    } else if effective_power_mw >= 25_000 {
        FastChargeTier::TurboPower30W
    } else if effective_power_mw >= 12_000 {
        FastChargeTier::Fast15W
    } else {
        FastChargeTier::Standard5W
    };

    TurboPowerStatus {
        user_limit_ma: clamped_user,
        thermal_limit_ma,
        effective_current_ma,
        effective_power_mw,
        thermal_throttled,
        charge_pump_active,
        tier,
    }
}

/// System Power Modes targeting Qualcomm SM7635 (4x Cortex-A520 + 4x Cortex-A720 +
/// Adreno 810 + 144 Hz pOLED + 68W TurboPower).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerMode {
    UltraSaver = 0,
    PowerSaver = 1,
    Balanced = 2,
    Performance = 3,
    MaxTurbo = 4,
}

/// Concrete hardware policy knobs for each `PowerMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerProfile {
    pub mode: PowerMode,
    /// Little cluster (4x Cortex-A520) frequency ceiling in kHz.
    pub little_cpu_max_khz: u32,
    /// Big cluster (4x Cortex-A720) frequency ceiling in kHz (`0` when parked).
    pub big_cpu_max_khz: u32,
    /// True to power-gate / offline the 4x Cortex-A720 big cluster cores.
    pub park_big_cluster: bool,
    /// Adreno 810 GPU clock ceiling in MHz (`300..=1050` MHz).
    pub gpu_max_mhz: u32,
    /// pOLED display refresh ceiling in Hz (`30 / 60 / 90 / 120 / 144` Hz).
    pub display_max_hz: u16,
    /// 12-bit OLED DBV brightness ceiling (`0..=4095`).
    pub brightness_cap: u16,
    /// Maximum allowed charging current in mA for this power mode.
    pub charge_max_ma: u32,
    /// Enables tickless idle (`NOHZ_FULL` / deep LPM C-states).
    pub idle_tickless: bool,
}

impl PowerMode {
    pub const fn profile(self) -> PowerProfile {
        match self {
            Self::UltraSaver => PowerProfile {
                mode: Self::UltraSaver,
                little_cpu_max_khz: 1_200_000,
                big_cpu_max_khz: 0,
                park_big_cluster: true,
                gpu_max_mhz: 300,
                display_max_hz: 30,
                brightness_cap: 1024,
                charge_max_ma: 2000,
                idle_tickless: true,
            },
            Self::PowerSaver => PowerProfile {
                mode: Self::PowerSaver,
                little_cpu_max_khz: 1_500_000,
                big_cpu_max_khz: 1_600_000,
                park_big_cluster: false,
                gpu_max_mhz: 450,
                display_max_hz: 60,
                brightness_cap: 2048,
                charge_max_ma: 3000,
                idle_tickless: true,
            },
            Self::Balanced => PowerProfile {
                mode: Self::Balanced,
                little_cpu_max_khz: 1_800_000,
                big_cpu_max_khz: 2_200_000,
                park_big_cluster: false,
                gpu_max_mhz: 700,
                display_max_hz: 90,
                brightness_cap: 3200,
                charge_max_ma: 4500,
                idle_tickless: true,
            },
            Self::Performance => PowerProfile {
                mode: Self::Performance,
                little_cpu_max_khz: 1_950_000,
                big_cpu_max_khz: 2_400_000,
                park_big_cluster: false,
                gpu_max_mhz: 900,
                display_max_hz: 120,
                brightness_cap: 3800,
                charge_max_ma: TURBOPOWER_MAX_CURRENT_MA,
                idle_tickless: false,
            },
            Self::MaxTurbo => PowerProfile {
                mode: Self::MaxTurbo,
                little_cpu_max_khz: 2_000_000,
                big_cpu_max_khz: 2_500_000,
                park_big_cluster: false,
                gpu_max_mhz: 1050,
                display_max_hz: 144,
                brightness_cap: OLED_BRIGHTNESS_MAX,
                charge_max_ma: TURBOPOWER_MAX_CURRENT_MA,
                idle_tickless: false,
            },
        }
    }
}

