use super::*;
use crate::profiles::{
    POWER_REG_BACKLIGHT_12B, POWER_REG_CHARGE_ENABLE,
    POWER_REG_CHARGE_LIMIT_W, POWER_REG_CTDP_WATTS, POWER_REG_FAN_DUTY, POWER_REG_FAN_RPM,
    POWER_REG_HAPTICS_EFFECT, POWER_REG_HAPTICS_INTENSITY, POWER_REG_MODE, 
    SMC_KEY_BACKLIGHT, SMC_KEY_CHARGE_LIMIT, SMC_KEY_FAN0_TARGET, SMC_KEY_FAN1_TARGET,
    SMC_KEY_POWER_MODE, amd_strix_halo_ctdp_watts, default_fan_curve_for, lookup_by_name,
    
};
use kernel_driver_kit::power_crtp::{
    BACKLIGHT_MAX, BatteryTelemetry, HapticEffect, PowerChipDescriptor, PowerEngine, PowerHw,
    PowerTransport, SystemPowerMode, ThermalZone,
};
use kernel_hal::HalError;


impl PowerHw for UniversalPowerHw {
    fn hw_descriptor(&self) -> PowerChipDescriptor {
        *self.descriptor
    }

    fn hw_read_battery(&mut self) -> Result<BatteryTelemetry, HalError> {
        Ok(self.battery)
    }

    fn hw_read_thermal_zones(&mut self, out: &mut [ThermalZone]) -> Result<usize, HalError> {
        let count = self.zone_count.min(out.len());
        let mut i = 0;
        while i < count {
            if let Some(mut z) = self.zones[i] {
                z.fan_rpm = self.fan_rpm;
                out[i] = z;
            }
            i += 1;
        }
        Ok(count)
    }

    fn hw_set_power_mode(&mut self, mode: SystemPowerMode) -> Result<(), HalError> {
        self.active_mode = mode;
        match self.descriptor.transport {
            PowerTransport::AmdAcpiEcSmu => {
                let ctdp = amd_strix_halo_ctdp_watts(mode);
                self.active_ctdp_watts = ctdp;
                self.write_reg(POWER_REG_MODE, Self::mode_code(mode));
                self.write_reg(POWER_REG_CTDP_WATTS, ctdp as u32);
            }
            PowerTransport::AppleSmcRtkit => {
                self.active_ctdp_watts = ((140u32 * mode.perf_budget_pct() as u32) / 100) as u16;
                self.send_smc_key(
                    SMC_KEY_POWER_MODE,
                    (Self::mode_code(mode) << 16) | (mode.perf_budget_pct() as u32),
                )?;
            }
            PowerTransport::QcomPmicGlink => {
                self.write_reg(POWER_REG_MODE, Self::mode_code(mode));
            }
        }
        Ok(())
    }

    fn hw_set_charge_limit_watts(&mut self, watts: u16, enabled: bool) -> Result<(), HalError> {
        let clamped = watts.min(self.descriptor.max_charge_watts);
        self.active_charge_limit_watts = if enabled { clamped } else { 0 };
        self.charger_enabled = enabled;
        self.battery.charging = enabled && clamped > 0;
        self.battery.fast_charge_watts = self.active_charge_limit_watts;

        match self.descriptor.transport {
            PowerTransport::AppleSmcRtkit => {
                let val = ((enabled as u32) << 16) | (self.active_charge_limit_watts as u32);
                self.send_smc_key(SMC_KEY_CHARGE_LIMIT, val)?;
            }
            PowerTransport::AmdAcpiEcSmu | PowerTransport::QcomPmicGlink => {
                self.write_reg(POWER_REG_CHARGE_LIMIT_W, self.active_charge_limit_watts as u32);
                self.write_reg(POWER_REG_CHARGE_ENABLE, enabled as u32);
            }
        }
        Ok(())
    }

    fn hw_set_backlight(&mut self, level_12bit: u16) -> Result<(), HalError> {
        let clamped = level_12bit.min(BACKLIGHT_MAX);
        self.active_backlight = clamped;
        match self.descriptor.transport {
            PowerTransport::AppleSmcRtkit => {
                self.send_smc_key(SMC_KEY_BACKLIGHT, clamped as u32)?;
            }
            PowerTransport::AmdAcpiEcSmu | PowerTransport::QcomPmicGlink => {
                self.write_reg(POWER_REG_BACKLIGHT_12B, clamped as u32);
            }
        }
        Ok(())
    }

    fn hw_trigger_haptics(
        &mut self,
        effect: HapticEffect,
        intensity_pct: u8,
    ) -> Result<(), HalError> {
        if !self.descriptor.supports_haptics {
            return Err(HalError::Unsupported);
        }
        let clamped = intensity_pct.min(100);
        self.last_haptic_effect = Some(effect);
        self.last_haptic_intensity = clamped;
        self.write_reg(POWER_REG_HAPTICS_EFFECT, Self::haptic_code(effect));
        self.write_reg(POWER_REG_HAPTICS_INTENSITY, clamped as u32);
        Ok(())
    }

    fn hw_set_fan_duty(&mut self, duty_pct: u8) -> Result<u32, HalError> {
        if !self.descriptor.supports_fan {
            return Err(HalError::Unsupported);
        }
        let clamped = duty_pct.min(100);
        self.fan_duty_pct = clamped;
        match self.descriptor.transport {
            PowerTransport::AmdAcpiEcSmu => {
                let rpm = if clamped == 0 {
                    0
                } else {
                    1200 + (clamped as u32) * 46
                };
                self.fan_rpm = rpm;
                self.secondary_fan_rpm = 0;
                self.write_reg(POWER_REG_FAN_DUTY, clamped as u32);
                self.write_reg(POWER_REG_FAN_RPM, rpm);
                Ok(rpm)
            }
            PowerTransport::AppleSmcRtkit => {
                // Dual-fan curve (left fan F0Tg + right fan F1Tg with subtle offset for acoustics)
                let rpm_left = if clamped == 0 {
                    0
                } else {
                    1400 + (clamped as u32) * 44
                };
                let rpm_right = if clamped == 0 {
                    0
                } else {
                    1500 + (clamped as u32) * 45
                };
                self.fan_rpm = rpm_left;
                self.secondary_fan_rpm = rpm_right;
                self.send_smc_key(SMC_KEY_FAN0_TARGET, rpm_left)?;
                self.send_smc_key(SMC_KEY_FAN1_TARGET, rpm_right)?;
                Ok(rpm_left)
            }
            PowerTransport::QcomPmicGlink => Err(HalError::Unsupported),
        }
    }
}

/// Instantiates a `UniversalPowerDevice` from a static `PowerChipDescriptor` with its tuned fan curve.
pub fn open_power_device(
    descriptor: &'static PowerChipDescriptor,
    mmio_virt: Option<u64>,
) -> UniversalPowerDevice {
    let mut engine = PowerEngine::new(UniversalPowerHw::new(descriptor, mmio_virt));
    engine.set_fan_curve(default_fan_curve_for(descriptor));
    engine
}

/// Looks up a power chip descriptor by profile name and instantiates a `UniversalPowerDevice`.
pub fn open_power_by_name(name: &str, mmio_virt: Option<u64>) -> Option<UniversalPowerDevice> {
    let desc = lookup_by_name(name)?;
    Some(open_power_device(desc, mmio_virt))
}
