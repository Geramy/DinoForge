//! Universal Descriptor-Driven CRTP Power Hardware Leaf (`UniversalPowerHw`) & Device Engine.

use crate::profiles::{
    APPLE_SMC_RTKIT_ENDPOINT, POWER_REG_BACKLIGHT_12B, POWER_REG_CHARGE_ENABLE,
    POWER_REG_CHARGE_LIMIT_W, POWER_REG_CTDP_WATTS, POWER_REG_FAN_DUTY, POWER_REG_FAN_RPM,
    POWER_REG_HAPTICS_EFFECT, POWER_REG_HAPTICS_INTENSITY, POWER_REG_MODE, POWER_REG_WIRELESS_QI2_W,
    SMC_KEY_BACKLIGHT, SMC_KEY_CHARGE_LIMIT, SMC_KEY_FAN0_TARGET, SMC_KEY_FAN1_TARGET,
    SMC_KEY_POWER_MODE, amd_strix_halo_ctdp_watts, default_fan_curve_for, lookup_by_name,
    supports_qi2_wireless,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::power_crtp::{
    BACKLIGHT_MAX, BatteryTelemetry, HapticEffect, PowerChipDescriptor, PowerEngine, PowerHw,
    PowerTransport, SystemPowerMode, ThermalZone,
};
use kernel_driver_kit::rtkit_crtp::{RtkitMailbox, RtkitMsg};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Maximum thermal zones tracked by `UniversalPowerHw`.
pub const MAX_THERMAL_ZONES: usize = 8;

/// Concrete universal CRTP power / thermal / charger device engine.
pub type UniversalPowerDevice = PowerEngine<UniversalPowerHw>;

/// Descriptor-driven universal power/PMIC/EC/SMC hardware leaf (`impl PowerHw`).
///
/// Transport behavior:
/// - `PowerTransport::AmdAcpiEcSmu`: programs ACPI-EC / SMU / CPPC cTDP (`45W..=120W`), fan duty,
///   USB4 PD charge limit (140W), and backlight registers over MMIO (or safe detached mode).
/// - `PowerTransport::AppleSmcRtkit`: sends FourCC SMC write frames over `rtkit_crtp::RtkitMailbox`
///   for power mode, 140W MagSafe/USB-C PD charge limit, backlight, and dual-fan (`F0Tg`/`F1Tg`) targets.
/// - `PowerTransport::QcomPmicGlink`: programs Qualcomm PMIC GLink charger limits (45W SFC 2.0 /
///   68W TurboPower), optional Qi2 wireless power (SM8750), 12-bit OLED backlight, and LRA haptics.
pub struct UniversalPowerHw {
    descriptor: &'static PowerChipDescriptor,
    mmio: Option<MmioRegion>,
    rtkit: Option<RtkitMailbox>,
    reg_writes: u64,
    active_mode: SystemPowerMode,
    active_ctdp_watts: u16,
    active_charge_limit_watts: u16,
    charger_enabled: bool,
    qi2_wireless_watts: u16,
    active_backlight: u16,
    fan_duty_pct: u8,
    fan_rpm: u32,
    secondary_fan_rpm: u32,
    last_haptic_effect: Option<HapticEffect>,
    last_haptic_intensity: u8,
    battery: BatteryTelemetry,
    zones: [Option<ThermalZone>; MAX_THERMAL_ZONES],
    zone_count: usize,
}

impl DriverMeta for UniversalPowerHw {
    const NAME: &'static str = "power-universal";
    const KIND: DriverKind = DriverKind::Power;
}

impl UniversalPowerHw {
    /// Creates a new `UniversalPowerHw` driven by `descriptor` and optional mapped MMIO/mailbox base.
    pub fn new(descriptor: &'static PowerChipDescriptor, mmio_virt: Option<u64>) -> Self {
        let (mmio, rtkit) = match descriptor.transport {
            PowerTransport::AppleSmcRtkit => (None, Some(RtkitMailbox::from_optional_mmio(mmio_virt))),
            PowerTransport::AmdAcpiEcSmu | PowerTransport::QcomPmicGlink => (
                mmio_virt.map(MmioRegion::new),
                None,
            ),
        };

        let mut zones = [None; MAX_THERMAL_ZONES];
        let zone_count = match descriptor.transport {
            PowerTransport::AmdAcpiEcSmu => {
                zones[0] = Some(ThermalZone {
                    name: "apu-tctl",
                    temp_decideg_c: 480,
                    throttle_decideg_c: 950,
                    fan_rpm: 1800,
                });
                zones[1] = Some(ThermalZone {
                    name: "vrm-soc",
                    temp_decideg_c: 440,
                    throttle_decideg_c: 1050,
                    fan_rpm: 1800,
                });
                2
            }
            PowerTransport::AppleSmcRtkit => {
                zones[0] = Some(ThermalZone {
                    name: "soc-die-pcore",
                    temp_decideg_c: 450,
                    throttle_decideg_c: 1000,
                    fan_rpm: 0,
                });
                zones[1] = Some(ThermalZone {
                    name: "soc-die-gpu",
                    temp_decideg_c: 430,
                    throttle_decideg_c: 1000,
                    fan_rpm: 0,
                });
                zones[2] = Some(ThermalZone {
                    name: "battery-pack",
                    temp_decideg_c: 300,
                    throttle_decideg_c: 480,
                    fan_rpm: 0,
                });
                3
            }
            PowerTransport::QcomPmicGlink => {
                zones[0] = Some(ThermalZone {
                    name: "pmic-die",
                    temp_decideg_c: 340,
                    throttle_decideg_c: 850,
                    fan_rpm: 0,
                });
                zones[1] = Some(ThermalZone {
                    name: "battery-skin",
                    temp_decideg_c: 310,
                    throttle_decideg_c: 450,
                    fan_rpm: 0,
                });
                2
            }
        };

        let active_ctdp_watts = match descriptor.transport {
            PowerTransport::AmdAcpiEcSmu => amd_strix_halo_ctdp_watts(SystemPowerMode::Balanced),
            PowerTransport::AppleSmcRtkit => 90,
            PowerTransport::QcomPmicGlink => 10,
        };

        Self {
            descriptor,
            mmio,
            rtkit,
            reg_writes: 0,
            active_mode: SystemPowerMode::Balanced,
            active_ctdp_watts,
            active_charge_limit_watts: descriptor.max_charge_watts,
            charger_enabled: true,
            qi2_wireless_watts: 0,
            active_backlight: 2048,
            fan_duty_pct: 0,
            fan_rpm: 0,
            secondary_fan_rpm: 0,
            last_haptic_effect: None,
            last_haptic_intensity: 0,
            battery: BatteryTelemetry {
                soc_pct: 72,
                voltage_mv: match descriptor.transport {
                    PowerTransport::QcomPmicGlink => 4150,
                    PowerTransport::AmdAcpiEcSmu | PowerTransport::AppleSmcRtkit => 15_400,
                },
                current_ma: 1500,
                temp_decideg_c: 300,
                charging: true,
                fast_charge_watts: descriptor.max_charge_watts,
                cycle_count: 12,
            },
            zones,
            zone_count,
        }
    }

    /// Creates a detached instance safe for unit tests and pre-MMIO bring-up.
    pub fn new_detached(descriptor: &'static PowerChipDescriptor) -> Self {
        Self::new(descriptor, None)
    }

    /// Creates a live MMIO/mailbox-attached instance targeting `mmio_virt`.
    pub fn new_mmio(descriptor: &'static PowerChipDescriptor, mmio_virt: u64) -> Self {
        Self::new(descriptor, Some(mmio_virt))
    }

    pub const fn descriptor_ref(&self) -> &'static PowerChipDescriptor {
        self.descriptor
    }

    pub const fn is_mmio_attached(&self) -> bool {
        match self.rtkit {
            Some(ref mbox) => mbox.is_live_mmio(),
            None => self.mmio.is_some(),
        }
    }

    pub const fn rtkit_mailbox(&self) -> Option<&RtkitMailbox> {
        self.rtkit.as_ref()
    }

    pub fn rtkit_mailbox_mut(&mut self) -> Option<&mut RtkitMailbox> {
        self.rtkit.as_mut()
    }

    pub const fn reg_writes(&self) -> u64 {
        self.reg_writes
    }

    pub const fn active_mode(&self) -> SystemPowerMode {
        self.active_mode
    }

    pub const fn active_ctdp_watts(&self) -> u16 {
        self.active_ctdp_watts
    }

    pub const fn active_charge_limit_watts(&self) -> u16 {
        self.active_charge_limit_watts
    }

    pub const fn charger_enabled(&self) -> bool {
        self.charger_enabled
    }

    pub const fn qi2_wireless_watts(&self) -> u16 {
        self.qi2_wireless_watts
    }

    pub const fn active_backlight(&self) -> u16 {
        self.active_backlight
    }

    pub const fn fan_duty_pct(&self) -> u8 {
        self.fan_duty_pct
    }

    pub const fn fan_rpm(&self) -> u32 {
        self.fan_rpm
    }

    pub const fn secondary_fan_rpm(&self) -> u32 {
        self.secondary_fan_rpm
    }

    pub const fn last_haptic_effect(&self) -> Option<HapticEffect> {
        self.last_haptic_effect
    }

    pub const fn last_haptic_intensity(&self) -> u8 {
        self.last_haptic_intensity
    }

    /// Updates the cached/synthetic battery telemetry (used by sensor polling & tests).
    pub fn set_battery_telemetry(&mut self, battery: BatteryTelemetry) {
        self.battery = battery;
    }

    /// Updates a thermal zone's temperature (in tenths of degree Celsius).
    pub fn set_thermal_zone_temp(&mut self, idx: usize, temp_decideg_c: i16) -> Result<(), HalError> {
        if idx >= self.zone_count {
            return Err(HalError::InvalidAlignment);
        }
        if let Some(ref mut z) = self.zones[idx] {
            z.temp_decideg_c = temp_decideg_c;
        }
        Ok(())
    }

    /// Enables or updates Qi2 wireless charging wattage (up to 15W) on supported platforms (`QCOM_SM8750_PMIC`).
    pub fn set_qi2_wireless_watts(&mut self, watts: u16) -> Result<u16, HalError> {
        if !supports_qi2_wireless(self.descriptor) {
            return Err(HalError::Unsupported);
        }
        let clamped = watts.min(15);
        self.qi2_wireless_watts = clamped;
        self.write_reg(POWER_REG_WIRELESS_QI2_W, clamped as u32);
        Ok(clamped)
    }

    #[inline]
    fn write_reg(&mut self, offset: u64, val: u32) {
        if let Some(m) = self.mmio {
            m.write32(offset, val);
        }
        self.reg_writes = self.reg_writes.saturating_add(1);
    }

    #[inline]
    fn send_smc_key(&mut self, key_fourcc: u32, val: u32) -> Result<(), HalError> {
        if let Some(ref mut mbox) = self.rtkit {
            let msg0 = ((key_fourcc as u64) << 32) | (val as u64);
            mbox.send(RtkitMsg::new(APPLE_SMC_RTKIT_ENDPOINT, msg0), 10_000)?;
        }
        self.reg_writes = self.reg_writes.saturating_add(1);
        Ok(())
    }

    #[inline]
    const fn mode_code(mode: SystemPowerMode) -> u32 {
        match mode {
            SystemPowerMode::UltraSaver => 0,
            SystemPowerMode::BatterySaver => 1,
            SystemPowerMode::Balanced => 2,
            SystemPowerMode::Performance => 3,
            SystemPowerMode::Turbo => 4,
        }
    }

    #[inline]
    const fn haptic_code(effect: HapticEffect) -> u32 {
        match effect {
            HapticEffect::Tick => 1,
            HapticEffect::Click => 2,
            HapticEffect::DoubleClick => 3,
            HapticEffect::HeavyThud => 4,
            HapticEffect::Ring => 5,
            HapticEffect::Error => 6,
        }
    }
}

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
