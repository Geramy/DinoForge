//! Shared Power / PMIC / Thermal / Charger CRTP Base Core (`PowerEngine<H: PowerHw>`).
//!
//! Unifies system power mode policy, JEITA battery thermal throttling, fast-charger control,
//! 12-bit OLED/LCD backlight (`0..=4095`), LRA haptics, and thermal fan curves across:
//! - Qualcomm PMIC GLink (`QcomPmicGlink`), AMD ACPI EC / SMU (`AmdAcpiEcSmu`), and
//!   Apple Silicon SMC over RTKit (`AppleSmcRtkit`).
//!
//! Zero `alloc`, zero `dyn` vtables, arch-neutral (`#![no_std]`).

use crate::DriverMeta;
use kernel_hal::HalError;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemPowerMode {
    UltraSaver,
    BatterySaver,
    Balanced,
    Performance,
    Turbo,
}

impl SystemPowerMode {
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

/// Evaluates the JEITA lithium-ion battery charging thermal curve from battery temperature
/// in tenths of a degree Celsius (`temp_decideg_c`, e.g. `350` = `35.0 C`).
pub const fn compute_jeita_policy(
    temp_decideg_c: i16,
    max_charge_watts: u16,
    user_limit_watts: u16,
) -> JeitaChargePolicy {
    let base_cap = if user_limit_watts < max_charge_watts {
        user_limit_watts
    } else {
        max_charge_watts
    };

    let (zone, limit_pct, charging_allowed) = if temp_decideg_c < 0 {
        (JeitaZone::ColdCutoff, 0, false)
    } else if temp_decideg_c < 100 {
        (JeitaZone::Cool, 25, true)
    } else if temp_decideg_c <= 380 {
        (JeitaZone::Optimal, 100, true)
    } else if temp_decideg_c <= 420 {
        (JeitaZone::Warm, 65, true)
    } else if temp_decideg_c <= 480 {
        (JeitaZone::HotStep, 25, true)
    } else {
        (JeitaZone::HotCutoff, 0, false)
    };

    let effective_watts = if charging_allowed {
        ((base_cap as u32 * limit_pct as u32) / 100) as u16
    } else {
        0
    };

    JeitaChargePolicy {
        zone,
        limit_pct,
        effective_watts,
        charging_allowed,
    }
}

/// Evaluates a monotonically sorted piecewise-linear fan curve returning duty cycle in `0..=100`.
pub fn evaluate_fan_curve(temp_decideg_c: i16, curve: &[FanCurvePoint]) -> u8 {
    if curve.is_empty() {
        return 0;
    }
    if temp_decideg_c <= curve[0].temp_decideg_c {
        return curve[0].duty_pct.min(100);
    }
    let last = curve[curve.len() - 1];
    if temp_decideg_c >= last.temp_decideg_c {
        return last.duty_pct.min(100);
    }
    for pair in curve.windows(2) {
        let p0 = pair[0];
        let p1 = pair[1];
        if temp_decideg_c >= p0.temp_decideg_c && temp_decideg_c <= p1.temp_decideg_c {
            let dt = (p1.temp_decideg_c as i32 - p0.temp_decideg_c as i32).max(1);
            let pos = temp_decideg_c as i32 - p0.temp_decideg_c as i32;
            let dd = p1.duty_pct as i32 - p0.duty_pct as i32;
            let duty = p0.duty_pct as i32 + (dd * pos) / dt;
            return duty.clamp(0, 100) as u8;
        }
    }
    last.duty_pct.min(100)
}

/// Silicon-specific CRTP leaf trait for PMIC / EC / SMC power controllers.
pub trait PowerHw: DriverMeta {
    fn hw_descriptor(&self) -> PowerChipDescriptor;

    fn hw_read_battery(&mut self) -> Result<BatteryTelemetry, HalError>;

    fn hw_read_thermal_zones(&mut self, out: &mut [ThermalZone]) -> Result<usize, HalError>;

    fn hw_set_power_mode(&mut self, mode: SystemPowerMode) -> Result<(), HalError>;

    fn hw_set_charge_limit_watts(&mut self, watts: u16, enabled: bool) -> Result<(), HalError>;

    fn hw_set_backlight(&mut self, level_12bit: u16) -> Result<(), HalError>;

    fn hw_trigger_haptics(
        &mut self,
        _effect: HapticEffect,
        _intensity_pct: u8,
    ) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }

    fn hw_set_fan_duty(&mut self, _duty_pct: u8) -> Result<u32, HalError> {
        Err(HalError::Unsupported)
    }
}

/// Zero-cost CRTP Power / PMIC / Thermal / Charger Engine (`PowerEngine<H>`).
pub struct PowerEngine<H: PowerHw> {
    pub hw: H,
    mode: SystemPowerMode,
    backlight: u16,
    charger_enabled: bool,
    user_charge_limit_watts: u16,
    last_battery: BatteryTelemetry,
    last_jeita: JeitaChargePolicy,
    thermal_zones: [Option<ThermalZone>; 8],
    zone_count: usize,
    fan_curve: [FanCurvePoint; 4],
    fan_duty_pct: u8,
    fan_rpm: u32,
    haptics_triggered: u64,
}

impl<H: PowerHw> PowerEngine<H> {
    pub fn new(hw: H) -> Self {
        let max_w = hw.hw_descriptor().max_charge_watts;
        Self {
            hw,
            mode: SystemPowerMode::Balanced,
            backlight: 2048,
            charger_enabled: true,
            user_charge_limit_watts: max_w,
            last_battery: BatteryTelemetry {
                soc_pct: 50,
                voltage_mv: 3850,
                current_ma: 0,
                temp_decideg_c: 250,
                charging: false,
                fast_charge_watts: 0,
                cycle_count: 0,
            },
            last_jeita: compute_jeita_policy(250, max_w, max_w),
            thermal_zones: [None; 8],
            zone_count: 0,
            fan_curve: DEFAULT_FAN_CURVE,
            fan_duty_pct: 0,
            fan_rpm: 0,
            haptics_triggered: 0,
        }
    }

    pub fn descriptor(&self) -> PowerChipDescriptor {
        self.hw.hw_descriptor()
    }

    pub const fn power_mode(&self) -> SystemPowerMode {
        self.mode
    }

    pub const fn backlight(&self) -> u16 {
        self.backlight
    }

    pub const fn is_charger_enabled(&self) -> bool {
        self.charger_enabled
    }

    pub const fn last_battery(&self) -> BatteryTelemetry {
        self.last_battery
    }

    pub const fn last_jeita_policy(&self) -> JeitaChargePolicy {
        self.last_jeita
    }

    pub const fn fan_duty_pct(&self) -> u8 {
        self.fan_duty_pct
    }

    pub const fn fan_rpm(&self) -> u32 {
        self.fan_rpm
    }

    pub const fn haptics_triggered(&self) -> u64 {
        self.haptics_triggered
    }

    pub const fn zone_count(&self) -> usize {
        self.zone_count
    }

    pub const fn thermal_zones(&self) -> &[Option<ThermalZone>; 8] {
        &self.thermal_zones
    }

    pub fn set_power_mode(&mut self, mode: SystemPowerMode) -> Result<(), HalError> {
        self.hw.hw_set_power_mode(mode)?;
        self.mode = mode;
        Ok(())
    }

    /// Reads fresh battery telemetry from hardware and updates the JEITA charge policy.
    pub fn poll_battery(&mut self) -> Result<BatteryTelemetry, HalError> {
        let batt = self.hw.hw_read_battery()?;
        self.last_battery = batt;
        let desc = self.hw.hw_descriptor();
        self.last_jeita = compute_jeita_policy(
            batt.temp_decideg_c,
            desc.max_charge_watts,
            self.user_charge_limit_watts,
        );
        Ok(batt)
    }

    /// Evaluates JEITA thermal throttling against the latest battery reading and applies the
    /// safe charge wattage cap to the hardware charger.
    pub fn apply_jeita_charger_control(&mut self) -> Result<JeitaChargePolicy, HalError> {
        let batt = self.hw.hw_read_battery()?;
        self.last_battery = batt;
        let desc = self.hw.hw_descriptor();
        let policy = compute_jeita_policy(
            batt.temp_decideg_c,
            desc.max_charge_watts,
            self.user_charge_limit_watts,
        );
        let allow = self.charger_enabled && policy.charging_allowed;
        let watts = if allow { policy.effective_watts } else { 0 };
        self.hw.hw_set_charge_limit_watts(watts, allow)?;
        self.last_jeita = policy;
        Ok(policy)
    }

    pub fn set_charger_enabled(&mut self, enabled: bool) -> Result<JeitaChargePolicy, HalError> {
        self.charger_enabled = enabled;
        self.apply_jeita_charger_control()
    }

    pub fn set_user_charge_limit_watts(
        &mut self,
        watts: u16,
    ) -> Result<JeitaChargePolicy, HalError> {
        let max_w = self.hw.hw_descriptor().max_charge_watts;
        self.user_charge_limit_watts = watts.min(max_w);
        self.apply_jeita_charger_control()
    }

    /// Sets 12-bit display backlight level clamped to `0..=4095`.
    pub fn set_backlight(&mut self, level_12bit: u16) -> Result<u16, HalError> {
        let clamped = level_12bit.min(BACKLIGHT_MAX);
        self.hw.hw_set_backlight(clamped)?;
        self.backlight = clamped;
        Ok(clamped)
    }

    /// Triggers an LRA/ERM haptic waveform if the chip supports haptics.
    pub fn trigger_haptics(
        &mut self,
        effect: HapticEffect,
        intensity_pct: u8,
    ) -> Result<(), HalError> {
        if !self.hw.hw_descriptor().supports_haptics {
            return Err(HalError::Unsupported);
        }
        let clamped = intensity_pct.min(100);
        self.hw.hw_trigger_haptics(effect, clamped)?;
        self.haptics_triggered = self.haptics_triggered.saturating_add(1);
        Ok(())
    }

    pub fn set_fan_curve(&mut self, curve: [FanCurvePoint; 4]) {
        self.fan_curve = curve;
    }

    /// Polls all thermal zones, updates the active fan duty cycle via the fan curve (when
    /// supported), and returns `(hottest_temp_decideg_c, fan_duty_pct, fan_rpm)`.
    pub fn poll_thermal_and_fan(&mut self) -> Result<(i16, u8, u32), HalError> {
        let mut scratch = [ThermalZone {
            name: "",
            temp_decideg_c: 0,
            throttle_decideg_c: 1000,
            fan_rpm: 0,
        }; 8];
        let count = self.hw.hw_read_thermal_zones(&mut scratch)?.min(8);
        self.zone_count = count;
        let mut max_temp = i16::MIN;
        for i in 0..8 {
            if i < count {
                self.thermal_zones[i] = Some(scratch[i]);
                if scratch[i].temp_decideg_c > max_temp {
                    max_temp = scratch[i].temp_decideg_c;
                }
            } else {
                self.thermal_zones[i] = None;
            }
        }
        if count == 0 {
            max_temp = self.last_battery.temp_decideg_c;
        }

        if self.hw.hw_descriptor().supports_fan {
            let duty = evaluate_fan_curve(max_temp, &self.fan_curve);
            let rpm = self.hw.hw_set_fan_duty(duty)?;
            self.fan_duty_pct = duty;
            self.fan_rpm = rpm;
        }
        Ok((max_temp, self.fan_duty_pct, self.fan_rpm))
    }

    /// Returns `true` if any active thermal zone is at or above its throttle threshold.
    pub fn is_thermally_throttled(&self) -> bool {
        self.thermal_zones[..self.zone_count]
            .iter()
            .flatten()
            .any(ThermalZone::is_throttling)
    }
}
