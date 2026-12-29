//! Qualcomm SM7635 PMIC GLink wire protocol (`BATTMGR`, `UCSI`, `ALTMODE`) and
//! PMIC SPMI/PON/Haptics/OLED/Hardware-Key register definitions and decoders.


mod types;
pub use types::*;

use kernel_hal::HalError;
use runtime_abi::syscall::InputEventAbi;

/// Decoded inbound PMIC GLink packet union.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmicGlinkMessage {
    Battery(BatteryStatus),
    Ucsi(UsbCPdStatus),
    AltMode(UsbCAltModeStatus),
}

/// Decodes any PMIC GLink message (`BATTMGR`, `UCSI`, or `ALTMODE`) from raw wire bytes.
pub fn decode_pmic_glink_message(raw: &[u8]) -> Result<PmicGlinkMessage, HalError> {
    let hdr = PmicGlinkHdr::decode(raw)?;
    match hdr.owner {
        PMIC_GLINK_OWNER_BATTMGR => Ok(PmicGlinkMessage::Battery(BatteryStatus::decode_glink_msg(raw)?)),
        PMIC_GLINK_OWNER_UCSI => Ok(PmicGlinkMessage::Ucsi(UsbCPdStatus::decode_glink_msg(raw)?)),
        PMIC_GLINK_OWNER_ALTMODE => Ok(PmicGlinkMessage::AltMode(UsbCAltModeStatus::decode_glink_msg(raw)?)),
        _ => Err(HalError::Unsupported),
    }
}

/// LRA Haptics motor waveform presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HapticPattern {
    Tap,
    Click,
    DoubleClick,
    Ring,
    Error,
}

/// Hardware parameters programmed into the Qualcomm PMIC LRA Haptics peripheral.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HapticWaveform {
    pub pattern: HapticPattern,
    pub vmax_mv: u16,
    pub duration_ms: u16,
    pub pulses: u8,
    pub resonant_hz: u16,
}

impl HapticPattern {
    pub const fn waveform(self) -> HapticWaveform {
        match self {
            Self::Tap => HapticWaveform {
                pattern: self,
                vmax_mv: 1800,
                duration_ms: 12,
                pulses: 1,
                resonant_hz: 170,
            },
            Self::Click => HapticWaveform {
                pattern: self,
                vmax_mv: 2400,
                duration_ms: 20,
                pulses: 1,
                resonant_hz: 170,
            },
            Self::DoubleClick => HapticWaveform {
                pattern: self,
                vmax_mv: 2400,
                duration_ms: 18,
                pulses: 2,
                resonant_hz: 170,
            },
            Self::Ring => HapticWaveform {
                pattern: self,
                vmax_mv: 3000,
                duration_ms: 250,
                pulses: 4,
                resonant_hz: 170,
            },
            Self::Error => HapticWaveform {
                pattern: self,
                vmax_mv: 2800,
                duration_ms: 45,
                pulses: 3,
                resonant_hz: 155,
            },
        }
    }
}

/// 12-bit pOLED Display Brightness (`0..=4095`) and MIPI DCS `0x51` WRDISBV payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OledBrightnessState {
    pub level: u16,
    pub hbm_active: bool,
    pub dcs_wrdisbv: [u8; 3],
}

impl OledBrightnessState {
    pub const fn from_level(level: u16) -> Result<Self, HalError> {
        if level > OLED_BRIGHTNESS_MAX {
            return Err(HalError::InvalidAlignment);
        }
        Ok(Self {
            level,
            hbm_active: level >= OLED_HBM_THRESHOLD,
            dcs_wrdisbv: [0x51, (level >> 8) as u8, (level & 0xFF) as u8],
        })
    }
}

/// Hardware phone side keys (`pmic_pwrkey`, `pmic_resin`, `gpio-keys`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareKey {
    Power = 116,
    VolumeUp = 115,
    VolumeDown = 114,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    Release = 0,
    Press = 1,
    LongPress = 2,
}

/// Multi-key hardware chord detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareKeyCombo {
    None,
    Screenshot,
    ForceReboot,
}

/// Decoded hardware button event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ButtonEvent {
    pub key: HardwareKey,
    pub action: KeyAction,
    pub timestamp_ms: u64,
    pub combo: HardwareKeyCombo,
}

impl ButtonEvent {
    pub const fn to_input_event_abi(&self) -> InputEventAbi {
        InputEventAbi {
            kind: INPUT_KIND_HW_BUTTON,
            a: self.key as u32,
            b: self.action as u32,
            _pad: 0,
        }
    }
}

/// Stateful debounced decoder for `pmic_pwrkey`, `pmic_resin`, and TLMM `gpio-keys`.
pub struct HardwareButtonDecoder {
    pwr_down: bool,
    vol_down_down: bool,
    vol_up_down: bool,
    pwr_press_ms: u64,
    pwr_long_emitted: bool,
    long_press_threshold_ms: u64,
}

impl HardwareButtonDecoder {
    pub const fn new(long_press_threshold_ms: u64) -> Self {
        Self {
            pwr_down: false,
            vol_down_down: false,
            vol_up_down: false,
            pwr_press_ms: 0,
            pwr_long_emitted: false,
            long_press_threshold_ms,
        }
    }

    pub const fn is_power_pressed(&self) -> bool {
        self.pwr_down
    }

    pub const fn is_vol_down_pressed(&self) -> bool {
        self.vol_down_down
    }

    pub const fn is_vol_up_pressed(&self) -> bool {
        self.vol_up_down
    }

    /// Decodes current PMIC PON (`pmic_pwrkey`/`pmic_resin`) and `gpio-keys` (`VolumeUp`)
    /// bitmasks into up to `out.len()` button transition/long-press events.
    pub fn decode_state(
        &mut self,
        pon_rt_sts: u32,
        gpio_keys_sts: u32,
        now_ms: u64,
        out: &mut [ButtonEvent],
    ) -> usize {
        let pwr = (pon_rt_sts & PMIC_PON_KPDPWR_N_BIT) != 0;
        let vol_down = (pon_rt_sts & PMIC_PON_RESIN_N_BIT) != 0;
        let vol_up = (gpio_keys_sts & GPIO_KEYS_VOL_UP_BIT) != 0;

        let mut n = 0usize;
        let active_combo = if pwr && vol_down {
            if self.pwr_down && now_ms.saturating_sub(self.pwr_press_ms) >= 5_000 {
                HardwareKeyCombo::ForceReboot
            } else {
                HardwareKeyCombo::Screenshot
            }
        } else {
            HardwareKeyCombo::None
        };

        if pwr != self.pwr_down {
            self.pwr_down = pwr;
            if pwr {
                self.pwr_press_ms = now_ms;
                self.pwr_long_emitted = false;
            }
            if n < out.len() {
                out[n] = ButtonEvent {
                    key: HardwareKey::Power,
                    action: if pwr { KeyAction::Press } else { KeyAction::Release },
                    timestamp_ms: now_ms,
                    combo: active_combo,
                };
                n += 1;
            }
        } else if pwr
            && !self.pwr_long_emitted
            && now_ms.saturating_sub(self.pwr_press_ms) >= self.long_press_threshold_ms
        {
            self.pwr_long_emitted = true;
            if n < out.len() {
                out[n] = ButtonEvent {
                    key: HardwareKey::Power,
                    action: KeyAction::LongPress,
                    timestamp_ms: now_ms,
                    combo: active_combo,
                };
                n += 1;
            }
        }

        if vol_down != self.vol_down_down {
            self.vol_down_down = vol_down;
            if n < out.len() {
                out[n] = ButtonEvent {
                    key: HardwareKey::VolumeDown,
                    action: if vol_down {
                        KeyAction::Press
                    } else {
                        KeyAction::Release
                    },
                    timestamp_ms: now_ms,
                    combo: active_combo,
                };
                n += 1;
            }
        }

        if vol_up != self.vol_up_down {
            self.vol_up_down = vol_up;
            if n < out.len() {
                out[n] = ButtonEvent {
                    key: HardwareKey::VolumeUp,
                    action: if vol_up {
                        KeyAction::Press
                    } else {
                        KeyAction::Release
                    },
                    timestamp_ms: now_ms,
                    combo: HardwareKeyCombo::None,
                };
                n += 1;
            }
        }

        n
    }
}
