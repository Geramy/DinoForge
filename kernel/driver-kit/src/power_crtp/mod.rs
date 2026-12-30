//! Shared Power / PMIC / Thermal / Charger CRTP Base Core (`PowerEngine<H: PowerHw>`).
//!
//! Unifies system power mode policy, JEITA battery thermal throttling, fast-charger control,
//! 12-bit OLED/LCD backlight (`0..=4095`), LRA haptics, and thermal fan curves across Qualcomm
//! PMIC GLink, AMD ACPI EC/SMU, and Apple Silicon SMC over RTKit.
//!
//! Zero `alloc`, zero `dyn` vtables, arch-neutral (`#![no_std]`).

pub mod dvfs;
pub mod governor;
pub mod interceptor;
pub mod policy;
pub mod types;

pub use dvfs::*;
pub use governor::*;
pub use interceptor::*;
pub use policy::*;
pub use types::*;

use crate::DriverMeta;
use kernel_hal::HalError;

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

    /// Requests a live hardware clock frequency (in kHz) for `domain`, returning the actual
    /// frequency applied in kHz.
    fn hw_set_domain_freq_khz(
        &mut self,
        _domain: ClockDomain,
        target_khz: u32,
    ) -> Result<u32, HalError> {
        Ok(target_khz)
    }

    /// Loads the bootloader-trained `DramOppTable` (`DFEMC001`) into the power/EMC leaf.
    fn hw_load_dram_opp_table(&mut self, _table: &runtime_abi::DramOppTable) {}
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
        DEFAULT_DVFS_BUS.set_power_mode(mode);
        Ok(())
    }

    /// Applies a live frequency target (in kHz) to `domain` via the CRTP power leaf and updates
    /// the global DVFS telemetry bus.
    pub fn set_domain_freq_khz(
        &mut self,
        domain: ClockDomain,
        target_khz: u32,
    ) -> Result<u32, HalError> {
        let actual = self.hw.hw_set_domain_freq_khz(domain, target_khz)?;
        DEFAULT_DVFS_BUS.record_applied_freq(domain, target_khz, actual);
        Ok(actual)
    }

    /// Installs the bootloader-verified `DramOppTable` (`DFEMC001`) into the power/EMC leaf.
    pub fn load_dram_opp_table(&mut self, table: &runtime_abi::DramOppTable) {
        self.hw.hw_load_dram_opp_table(table);
        DEFAULT_DVFS_BUS.record_dram_table_meta(table);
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
