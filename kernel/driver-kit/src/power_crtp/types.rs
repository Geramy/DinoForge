/// Maximum 12-bit display backlight level (`0..=4095`).
pub const BACKLIGHT_MAX: u16 = 4095;

/// Hardware power-management transport topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerTransport {
    QcomPmicGlink,
    AmdAcpiEcSmu,
    AppleSmcRtkit,
}

/// System-wide power / performance policy profile.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemPowerMode {
    UltraSaver = 0,
    BatterySaver = 1,
    Balanced = 2,
    Performance = 3,
    Turbo = 4,
}

impl SystemPowerMode {
    #[inline]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::UltraSaver,
            1 => Self::BatterySaver,
            2 => Self::Balanced,
            3 => Self::Performance,
            4 => Self::Turbo,
            _ => Self::Balanced,
        }
    }

    /// Target CPU/GPU performance budget percentage for this power mode.
    #[inline]
    pub const fn perf_budget_pct(self) -> u8 {
        match self {
            Self::UltraSaver => 25,
            Self::BatterySaver => 50,
            Self::Balanced => 75,
            Self::Performance => 95,
            Self::Turbo => 100,
        }
    }
}

/// Live battery gauge and charger telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatteryTelemetry {
    pub soc_pct: u8,
    pub voltage_mv: u32,
    pub current_ma: i32,
    pub temp_decideg_c: i16,
    pub charging: bool,
    pub fast_charge_watts: u16,
    pub cycle_count: u32,
}

/// Thermal sensor zone reading and throttle threshold (in tenths of degree Celsius).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThermalZone {
    pub name: &'static str,
    pub temp_decideg_c: i16,
    pub throttle_decideg_c: i16,
    pub fan_rpm: u32,
}

impl ThermalZone {
    #[inline]
    pub const fn is_throttling(&self) -> bool {
        self.temp_decideg_c >= self.throttle_decideg_c
    }
}

/// Static hardware descriptor supplied by a PMIC / EC / SMC leaf driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerChipDescriptor {
    pub name: &'static str,
    pub vendor: &'static str,
    pub transport: PowerTransport,
    pub mmio_base: u64,
    pub max_charge_watts: u16,
    pub supports_fan: bool,
    pub supports_haptics: bool,
    pub supports_usb_pd: bool,
    pub firmware_path: &'static str,
}

/// JEITA battery charging temperature zone classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JeitaZone {
    ColdCutoff,
    Cool,
    Optimal,
    Warm,
    HotStep,
    HotCutoff,
}

/// Result of evaluating the JEITA thermal battery-charging curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JeitaChargePolicy {
    pub zone: JeitaZone,
    pub limit_pct: u8,
    pub effective_watts: u16,
    pub charging_allowed: bool,
}

/// Haptic actuator waveform pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HapticEffect {
    Tick,
    Click,
    DoubleClick,
    HeavyThud,
    Ring,
    Error,
}

/// Piecewise-linear thermal fan curve anchor point (`temp_decideg_c -> duty_pct`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FanCurvePoint {
    pub temp_decideg_c: i16,
    pub duty_pct: u8,
}

/// Default 4-point desktop/laptop fan curve (`40 C = 0%`, `55 C = 35%`, `75 C = 75%`, `90 C = 100%`).
pub const DEFAULT_FAN_CURVE: [FanCurvePoint; 4] = [
    FanCurvePoint {
        temp_decideg_c: 400,
        duty_pct: 0,
    },
    FanCurvePoint {
        temp_decideg_c: 550,
        duty_pct: 35,
    },
    FanCurvePoint {
        temp_decideg_c: 750,
        duty_pct: 75,
    },
    FanCurvePoint {
        temp_decideg_c: 900,
        duty_pct: 100,
    },
];
