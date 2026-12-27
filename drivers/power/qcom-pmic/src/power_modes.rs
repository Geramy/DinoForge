//! Motorola 68W TurboPower charger policy, SM7635 System Power Modes & DVFS profiles,
//! CRTP `PmicHw` hardware leaf (`QcomPmicHw`), and `PmicEngine<H>`.

use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

use crate::glink::{
    ALTMODE_PAN_ACK, BATTMGR_BAT_CHARGE_CTRL_REQ, BATTMGR_BAT_STATUS_REQ, BatteryStatus,
    ButtonEvent, HapticPattern, HapticWaveform, HardwareButtonDecoder, OLED_BRIGHTNESS_MAX,
    OledBrightnessState, PMIC_CHARGER_CP_CTRL, PMIC_CHARGER_ICL_MA, PMIC_GLINK_MSG_TYPE_REQ_RESP,
    PMIC_GLINK_OWNER_ALTMODE, PMIC_GLINK_OWNER_BATTMGR, PMIC_GLINK_TX_DOORBELL,
    PMIC_GLINK_TX_OPCODE, PMIC_GLINK_TX_OWNER, PMIC_GLINK_TX_TYPE, PMIC_HAP_AUTO_RES_CFG,
    PMIC_HAP_CFG1, PMIC_HAP_PLAY, PMIC_HAP_PLAY_DURATION, PMIC_HAP_PLAY_PULSES,
    PMIC_HAP_PLAY_RATE_CFG, PMIC_HAP_VMAX_CFG, PMIC_OLED_DBV_CTRL, PMIC_OLED_DCS_PAYLOAD,
    PMIC_PON_INT_RT_STS, PmicGlinkHdr, PmicGlinkMessage, UsbCAltModeStatus, UsbCPdStatus,
    UsbCPowerRole, decode_pmic_glink_message,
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

/// Silicon-specific CRTP leaf trait for PMIC power/charger/haptics/backlight/button hardware.
pub trait PmicHw: DriverMeta {
    fn hw_is_present(&self) -> bool;
    fn hw_send_glink_req(&mut self, hdr: PmicGlinkHdr) -> Result<(), HalError>;
    fn hw_apply_charger_limit(&mut self, current_ma: u32, charge_pump_en: bool) -> Result<(), HalError>;
    fn hw_apply_power_profile(&mut self, profile: PowerProfile) -> Result<(), HalError>;
    fn hw_trigger_haptic(&mut self, wave: HapticWaveform) -> Result<(), HalError>;
    fn hw_set_oled_brightness(&mut self, state: OledBrightnessState) -> Result<(), HalError>;
    fn hw_read_pon_status(&self) -> u32;
    fn hw_read_gpio_keys(&self) -> u32;
}

/// Qualcomm SM7635 PMIC GLink + SPMI + Motorola 68W TurboPower hardware leaf driver.
pub struct QcomPmicHw {
    pmic_regs: Option<MmioRegion>,
    gpio_regs: Option<MmioRegion>,
    last_haptic: Option<HapticWaveform>,
    last_brightness: OledBrightnessState,
    last_charger_ma: u32,
    glink_tx_count: u64,
}

impl DriverMeta for QcomPmicHw {
    const NAME: &'static str = "qcom-pmic-glink-sm7635";
    const KIND: DriverKind = DriverKind::Bus;
}

impl QcomPmicHw {
    pub const fn new(pmic_mmio_virt: Option<u64>, gpio_mmio_virt: Option<u64>) -> Self {
        Self {
            pmic_regs: match pmic_mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            gpio_regs: match gpio_mmio_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            last_haptic: None,
            last_brightness: OledBrightnessState {
                level: 2048,
                hbm_active: false,
                dcs_wrdisbv: [0x51, 0x08, 0x00],
            },
            last_charger_ma: 0,
            glink_tx_count: 0,
        }
    }

    pub const fn last_haptic(&self) -> Option<HapticWaveform> {
        self.last_haptic
    }

    pub const fn last_brightness(&self) -> OledBrightnessState {
        self.last_brightness
    }

    pub const fn last_charger_ma(&self) -> u32 {
        self.last_charger_ma
    }

    pub const fn glink_tx_count(&self) -> u64 {
        self.glink_tx_count
    }
}

impl PmicHw for QcomPmicHw {
    fn hw_is_present(&self) -> bool {
        self.pmic_regs.is_some()
    }

    fn hw_send_glink_req(&mut self, hdr: PmicGlinkHdr) -> Result<(), HalError> {
        if let Some(r) = self.pmic_regs {
            r.write32(PMIC_GLINK_TX_OWNER, hdr.owner);
            r.write32(PMIC_GLINK_TX_TYPE, hdr.msg_type);
            r.write32(PMIC_GLINK_TX_OPCODE, hdr.opcode);
            r.write32(PMIC_GLINK_TX_DOORBELL, 1);
        }
        self.glink_tx_count = self.glink_tx_count.saturating_add(1);
        Ok(())
    }

    fn hw_apply_charger_limit(
        &mut self,
        current_ma: u32,
        charge_pump_en: bool,
    ) -> Result<(), HalError> {
        self.last_charger_ma = current_ma;
        if let Some(r) = self.pmic_regs {
            r.write32(PMIC_CHARGER_ICL_MA, current_ma);
            r.write32(PMIC_CHARGER_CP_CTRL, if charge_pump_en { 1 } else { 0 });
        }
        Ok(())
    }

    fn hw_apply_power_profile(&mut self, profile: PowerProfile) -> Result<(), HalError> {
        if let Some(r) = self.pmic_regs {
            r.write32(PMIC_PWRMODE_ACTIVE, profile.mode as u32);
            r.write32(PMIC_PWRMODE_LITTLE_KHZ, profile.little_cpu_max_khz);
            r.write32(PMIC_PWRMODE_BIG_KHZ, profile.big_cpu_max_khz);
            r.write32(PMIC_PWRMODE_GPU_MHZ, profile.gpu_max_mhz);
            let mut flags = 0u32;
            if profile.park_big_cluster {
                flags |= PMIC_PWRMODE_FLAG_PARK_BIG;
            }
            if profile.idle_tickless {
                flags |= PMIC_PWRMODE_FLAG_TICKLESS;
            }
            r.write32(PMIC_PWRMODE_FLAGS, flags);
        }
        Ok(())
    }

    fn hw_trigger_haptic(&mut self, wave: HapticWaveform) -> Result<(), HalError> {
        self.last_haptic = Some(wave);
        if let Some(r) = self.pmic_regs {
            // Configure LRA actuator mode + auto-resonance + VMAX + period rate + trigger play
            r.write32(PMIC_HAP_CFG1, 0x01); // LRA mode
            r.write32(PMIC_HAP_AUTO_RES_CFG, 0x05); // Auto-resonance ZXD enabled
            r.write32(PMIC_HAP_VMAX_CFG, wave.vmax_mv as u32);
            let period_us = 1_000_000u32 / (wave.resonant_hz as u32).max(1);
            r.write32(PMIC_HAP_PLAY_RATE_CFG, period_us);
            r.write32(PMIC_HAP_PLAY_DURATION, wave.duration_ms as u32);
            r.write32(PMIC_HAP_PLAY_PULSES, wave.pulses as u32);
            r.write32(PMIC_HAP_PLAY, 1);
        }
        Ok(())
    }

    fn hw_set_oled_brightness(&mut self, state: OledBrightnessState) -> Result<(), HalError> {
        self.last_brightness = state;
        if let Some(r) = self.pmic_regs {
            let ctrl = (state.level as u32) | if state.hbm_active { 1 << 16 } else { 0 };
            r.write32(PMIC_OLED_DBV_CTRL, ctrl);
            let dcs = (state.dcs_wrdisbv[0] as u32)
                | ((state.dcs_wrdisbv[1] as u32) << 8)
                | ((state.dcs_wrdisbv[2] as u32) << 16);
            r.write32(PMIC_OLED_DCS_PAYLOAD, dcs);
        }
        Ok(())
    }

    fn hw_read_pon_status(&self) -> u32 {
        let Some(r) = self.pmic_regs else {
            return 0;
        };
        r.read32(PMIC_PON_INT_RT_STS)
    }

    fn hw_read_gpio_keys(&self) -> u32 {
        let Some(r) = self.gpio_regs else {
            return 0;
        };
        r.read32(0x04)
    }
}

/// CRTP PMIC Power, 68W TurboPower Charger, System Power Modes, Haptics, OLED Brightness,
/// and Button Engine.
pub struct PmicEngine<H: PmicHw> {
    pub hw: H,
    battery: BatteryStatus,
    usb_pd: UsbCPdStatus,
    alt_mode: UsbCAltModeStatus,
    user_charge_limit_ma: u32,
    turbopower: TurboPowerStatus,
    power_mode: PowerMode,
    power_profile: PowerProfile,
    brightness: OledBrightnessState,
    pub buttons: HardwareButtonDecoder,
}

impl<H: PmicHw> PmicEngine<H> {
    pub fn new(hw: H) -> Self {
        let battery = BatteryStatus::default_healthy();
        let usb_pd = UsbCPdStatus::disconnected();
        let power_mode = PowerMode::Balanced;
        let power_profile = power_mode.profile();
        let turbopower = evaluate_turbopower(TURBOPOWER_MAX_CURRENT_MA, battery, usb_pd);
        Self {
            hw,
            battery,
            usb_pd,
            alt_mode: UsbCAltModeStatus::none(),
            user_charge_limit_ma: TURBOPOWER_MAX_CURRENT_MA,
            turbopower,
            power_mode,
            power_profile,
            brightness: OledBrightnessState {
                level: 2048,
                hbm_active: false,
                dcs_wrdisbv: [0x51, 0x08, 0x00],
            },
            buttons: HardwareButtonDecoder::new(750),
        }
    }

    pub const fn active_power_mode(&self) -> PowerMode {
        self.power_mode
    }

    pub const fn active_power_profile(&self) -> PowerProfile {
        self.power_profile
    }

    /// Switches the system to `mode`, applying CPU/GPU/display/tickless knobs to hardware,
    /// clamping OLED brightness to `brightness_cap`, and re-evaluating charger current limits.
    pub fn set_power_mode(&mut self, mode: PowerMode) -> Result<PowerProfile, HalError> {
        let profile = mode.profile();
        self.power_mode = mode;
        self.power_profile = profile;
        self.hw.hw_apply_power_profile(profile)?;

        if self.brightness.level > profile.brightness_cap {
            let capped = OledBrightnessState::from_level(profile.brightness_cap)?;
            self.brightness = capped;
            self.hw.hw_set_oled_brightness(capped)?;
        }

        // Only enforce mode charge cap if current user limit exceeds it during Saver modes
        let effective_limit = self.user_charge_limit_ma.min(profile.charge_max_ma);
        self.turbopower = evaluate_turbopower(effective_limit, self.battery, self.usb_pd);
        self.hw.hw_apply_charger_limit(
            self.turbopower.effective_current_ma,
            self.turbopower.charge_pump_active,
        )?;
        Ok(profile)
    }

    /// Automatically selects and applies the optimal `PowerMode` based on battery SoC,
    /// battery thermal telemetry, and 68W TurboPower PD charger status:
    /// - Battery <= 5% or thermal >= 45.0 C -> `UltraSaver` (parks big cluster)
    /// - Battery <= 15% or thermal >= 42.0 C -> `PowerSaver`
    /// - Plugged into 68W TurboPower (`TurboPower68W`) and thermally nominal (< 42.0 C) -> `Performance`
    /// - Otherwise -> `Balanced`
    pub fn auto_select_power_mode(&mut self) -> Result<PowerMode, HalError> {
        // Evaluate raw 68W PD availability independent of any previous saver charge cap
        let pd_eval = evaluate_turbopower(self.user_charge_limit_ma, self.battery, self.usb_pd);
        let selected = if self.battery.temp_deci_c >= AUTO_CRITICAL_THERMAL_DECI_C
            || (self.battery.soc_pct <= AUTO_CRITICAL_BATTERY_PCT && !self.usb_pd.connected)
        {
            PowerMode::UltraSaver
        } else if self.battery.temp_deci_c >= AUTO_HIGH_THERMAL_DECI_C
            || (self.battery.soc_pct <= AUTO_LOW_BATTERY_PCT && !self.usb_pd.connected)
        {
            PowerMode::PowerSaver
        } else if pd_eval.tier == FastChargeTier::TurboPower68W {
            PowerMode::Performance
        } else {
            PowerMode::Balanced
        };
        self.set_power_mode(selected)?;
        Ok(selected)
    }

    pub const fn battery(&self) -> BatteryStatus {
        self.battery
    }

    pub const fn usb_pd(&self) -> UsbCPdStatus {
        self.usb_pd
    }

    pub const fn alt_mode(&self) -> UsbCAltModeStatus {
        self.alt_mode
    }

    pub const fn turbopower(&self) -> TurboPowerStatus {
        self.turbopower
    }

    pub const fn brightness(&self) -> OledBrightnessState {
        self.brightness
    }

    /// Requests fresh battery telemetry from the ADSP/RPM `BATTMGR` service over PMIC GLink.
    pub fn request_battery_status(&mut self) -> Result<(), HalError> {
        self.hw.hw_send_glink_req(PmicGlinkHdr::new(
            PMIC_GLINK_OWNER_BATTMGR,
            PMIC_GLINK_MSG_TYPE_REQ_RESP,
            BATTMGR_BAT_STATUS_REQ,
        ))
    }

    /// Processes an inbound PMIC GLink wire packet (`BATTMGR`, `UCSI`, or `ALTMODE`) and
    /// dynamically recomputes the Motorola 68W TurboPower thermal throttling & charge current.
    pub fn handle_glink_rx(&mut self, raw: &[u8]) -> Result<PmicGlinkMessage, HalError> {
        let msg = decode_pmic_glink_message(raw)?;
        match msg {
            PmicGlinkMessage::Battery(b) => {
                self.battery = b;
                self.recompute_charger()?;
            }
            PmicGlinkMessage::Ucsi(pd) => {
                self.usb_pd = pd;
                self.recompute_charger()?;
            }
            PmicGlinkMessage::AltMode(am) => {
                self.alt_mode = am;
                // Send ALTMODE PAN ACK back over PMIC GLink
                self.hw.hw_send_glink_req(PmicGlinkHdr::new(
                    PMIC_GLINK_OWNER_ALTMODE,
                    PMIC_GLINK_MSG_TYPE_REQ_RESP,
                    ALTMODE_PAN_ACK,
                ))?;
            }
        }
        Ok(msg)
    }

    /// Sets the system/user charge current ceiling (in mA) and re-evaluates thermal limits.
    pub fn set_charge_current_limit_ma(&mut self, limit_ma: u32) -> Result<TurboPowerStatus, HalError> {
        self.user_charge_limit_ma = limit_ma.min(TURBOPOWER_MAX_CURRENT_MA);
        self.recompute_charger()?;
        Ok(self.turbopower)
    }

    fn recompute_charger(&mut self) -> Result<(), HalError> {
        self.turbopower =
            evaluate_turbopower(self.user_charge_limit_ma, self.battery, self.usb_pd);
        self.hw.hw_apply_charger_limit(
            self.turbopower.effective_current_ma,
            self.turbopower.charge_pump_active,
        )?;
        self.hw.hw_send_glink_req(PmicGlinkHdr::new(
            PMIC_GLINK_OWNER_BATTMGR,
            PMIC_GLINK_MSG_TYPE_REQ_RESP,
            BATTMGR_BAT_CHARGE_CTRL_REQ,
        ))
    }

    /// Triggers an LRA haptics motor pattern (`Tap`, `Click`, `DoubleClick`, `Ring`, `Error`).
    pub fn trigger_haptic(&mut self, pattern: HapticPattern) -> Result<HapticWaveform, HalError> {
        let wave = pattern.waveform();
        self.hw.hw_trigger_haptic(wave)?;
        Ok(wave)
    }

    /// Sets 12-bit OLED display brightness (`0..=4095`).
    pub fn set_brightness(&mut self, level: u16) -> Result<OledBrightnessState, HalError> {
        let state = OledBrightnessState::from_level(level)?;
        self.brightness = state;
        self.hw.hw_set_oled_brightness(state)?;
        Ok(state)
    }

    /// Polls PMIC PON (`pmic_pwrkey`, `pmic_resin`) and `gpio-keys` registers and decodes events.
    pub fn poll_hardware_buttons(&mut self, now_ms: u64, out: &mut [ButtonEvent]) -> usize {
        let pon = self.hw.hw_read_pon_status();
        let gpio = self.hw.hw_read_gpio_keys();
        self.buttons.decode_state(pon, gpio, now_ms, out)
    }
}

/// Convenience constructor for the Motorola Edge 70 Fusion (`SM7635`) PMIC engine.
pub fn new_sm7635_pmic_engine(
    pmic_mmio_virt: Option<u64>,
    gpio_mmio_virt: Option<u64>,
) -> PmicEngine<QcomPmicHw> {
    PmicEngine::new(QcomPmicHw::new(pmic_mmio_virt, gpio_mmio_virt))
}
