//! Motorola 68W TurboPower charger policy, SM7635 System Power Modes & DVFS profiles,
//! CRTP `PmicHw` hardware leaf (`QcomPmicHw`), and `PmicEngine<H>`.


mod modes;
pub use modes::*;

use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

use crate::glink::{
    ALTMODE_PAN_ACK, BATTMGR_BAT_CHARGE_CTRL_REQ, BATTMGR_BAT_STATUS_REQ, BatteryStatus,
    ButtonEvent, HapticPattern, HapticWaveform, HardwareButtonDecoder, 
    OledBrightnessState, PMIC_CHARGER_CP_CTRL, PMIC_CHARGER_ICL_MA, PMIC_GLINK_MSG_TYPE_REQ_RESP,
    PMIC_GLINK_OWNER_ALTMODE, PMIC_GLINK_OWNER_BATTMGR, PMIC_GLINK_TX_DOORBELL,
    PMIC_GLINK_TX_OPCODE, PMIC_GLINK_TX_OWNER, PMIC_GLINK_TX_TYPE, PMIC_HAP_AUTO_RES_CFG,
    PMIC_HAP_CFG1, PMIC_HAP_PLAY, PMIC_HAP_PLAY_DURATION, PMIC_HAP_PLAY_PULSES,
    PMIC_HAP_PLAY_RATE_CFG, PMIC_HAP_VMAX_CFG, PMIC_OLED_DBV_CTRL, PMIC_OLED_DCS_PAYLOAD,
    PMIC_PON_INT_RT_STS, PmicGlinkHdr, PmicGlinkMessage, UsbCAltModeStatus, UsbCPdStatus,
    decode_pmic_glink_message,
};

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
