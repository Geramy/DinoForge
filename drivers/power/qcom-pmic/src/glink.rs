//! Qualcomm SM7635 PMIC GLink wire protocol (`BATTMGR`, `UCSI`, `ALTMODE`) and
//! PMIC SPMI/PON/Haptics/OLED/Hardware-Key register definitions and decoders.

use kernel_hal::HalError;
use runtime_abi::syscall::InputEventAbi;

/// Probed Qualcomm SM7635 PMIC / SPMI / GLink / TLMM hardware bases.
pub const SM7635_SPMI_ARB_BASE: u64 = 0x0C40_0000;
pub const SM7635_PMIC_GLINK_MBOX_BASE: u64 = 0x1799_0000;
pub const SM7635_TLMM_GPIO_BASE: u64 = 0x0F00_0000;

/// Qualcomm PMIC GLink protocol owner IDs (matching `drivers/soc/qcom/pmic_glink.c`).
pub const PMIC_GLINK_HDR_BYTES: usize = 12;
pub const PMIC_GLINK_OWNER_BATTMGR: u32 = 32778; // 0x800A
pub const PMIC_GLINK_OWNER_UCSI: u32 = 32779; // 0x800B
pub const PMIC_GLINK_OWNER_ALTMODE: u32 = 32780; // 0x800C

/// Qualcomm PMIC GLink message types.
pub const PMIC_GLINK_MSG_TYPE_REQ_RESP: u32 = 1;
pub const PMIC_GLINK_MSG_TYPE_NOTIFICATION: u32 = 2;

/// `BATTMGR` opcodes.
pub const BATTMGR_BAT_STATUS_REQ: u32 = 0x0001;
pub const BATTMGR_BAT_INFO_REQ: u32 = 0x0002;
pub const BATTMGR_BAT_CHARGE_CTRL_REQ: u32 = 0x0007;
pub const BATTMGR_NOTIFICATION: u32 = 0x000B;

/// `UCSI` opcodes.
pub const UCSI_READ_BUFFER_REQ: u32 = 0x0011;
pub const UCSI_WRITE_BUFFER_REQ: u32 = 0x0012;
pub const UCSI_NOTIFY_IND: u32 = 0x0013;

/// `ALTMODE` opcodes.
pub const ALTMODE_NOTIFY: u32 = 0x0010;
pub const ALTMODE_PAN_ACK: u32 = 0x0011;
pub const USB_SVID_DISPLAYPORT: u16 = 0xFF01;

/// PMIC SPMI/MMIO peripheral register offsets (PON, Haptics LRA, OLED Backlight, Charger).
pub const PMIC_PON_INT_RT_STS: u64 = 0x0010;
pub const PMIC_PON_INT_LATCHED_STS: u64 = 0x0018;
pub const PMIC_PON_INT_LATCHED_CLR: u64 = 0x001C;
pub const PMIC_PON_KPDPWR_N_BIT: u32 = 1 << 0; // pmic_pwrkey
pub const PMIC_PON_RESIN_N_BIT: u32 = 1 << 1; // pmic_resin (Volume Down)
pub const GPIO_KEYS_VOL_UP_BIT: u32 = 1 << 0; // gpio-keys (Volume Up)

pub const PMIC_HAP_CFG1: u64 = 0x0100;
pub const PMIC_HAP_AUTO_RES_CFG: u64 = 0x0104;
pub const PMIC_HAP_VMAX_CFG: u64 = 0x0108;
pub const PMIC_HAP_PLAY_RATE_CFG: u64 = 0x010C;
pub const PMIC_HAP_PLAY_DURATION: u64 = 0x0110;
pub const PMIC_HAP_PLAY_PULSES: u64 = 0x0114;
pub const PMIC_HAP_PLAY: u64 = 0x0118;

pub const PMIC_OLED_DBV_CTRL: u64 = 0x0200;
pub const PMIC_OLED_DCS_PAYLOAD: u64 = 0x0204;
pub const PMIC_CHARGER_ICL_MA: u64 = 0x0300;
pub const PMIC_CHARGER_CP_CTRL: u64 = 0x0304;
pub const PMIC_GLINK_TX_OWNER: u64 = 0x0400;
pub const PMIC_GLINK_TX_TYPE: u64 = 0x0404;
pub const PMIC_GLINK_TX_OPCODE: u64 = 0x0408;
pub const PMIC_GLINK_TX_DOORBELL: u64 = 0x040C;

/// Maximum 12-bit OLED Display Brightness Value (`0..=4095`).
pub const OLED_BRIGHTNESS_MAX: u16 = 4095;
pub const OLED_HBM_THRESHOLD: u16 = 3500;

/// Extended `InputEventAbi` kind for phone hardware side keys (`Power`, `VolUp`, `VolDown`).
pub const INPUT_KIND_HW_BUTTON: u32 = 10;

/// Qualcomm PMIC GLink 12-byte wire header (`struct pmic_glink_hdr`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PmicGlinkHdr {
    pub owner: u32,
    pub msg_type: u32,
    pub opcode: u32,
}

const _: () = assert!(core::mem::size_of::<PmicGlinkHdr>() == PMIC_GLINK_HDR_BYTES);

impl PmicGlinkHdr {
    pub const fn new(owner: u32, msg_type: u32, opcode: u32) -> Self {
        Self {
            owner,
            msg_type,
            opcode,
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, HalError> {
        if out.len() < PMIC_GLINK_HDR_BYTES {
            return Err(HalError::OutOfMemory);
        }
        out[0..4].copy_from_slice(&self.owner.to_le_bytes());
        out[4..8].copy_from_slice(&self.msg_type.to_le_bytes());
        out[8..12].copy_from_slice(&self.opcode.to_le_bytes());
        Ok(PMIC_GLINK_HDR_BYTES)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, HalError> {
        if raw.len() < PMIC_GLINK_HDR_BYTES {
            return Err(HalError::InvalidAlignment);
        }
        Ok(Self {
            owner: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            msg_type: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            opcode: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        })
    }
}

/// High-level charging state reported by `BATTMGR` / `soc:mmi,charger`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargingState {
    Discharging = 0,
    Charging = 1,
    Full = 2,
    ThermalThrottled = 3,
    Fault = 4,
}

impl ChargingState {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Charging,
            2 => Self::Full,
            3 => Self::ThermalThrottled,
            4 => Self::Fault,
            _ => Self::Discharging,
        }
    }
}

/// Decoded `BATTMGR` battery telemetry message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatteryStatus {
    /// State of charge (`0..=100` %).
    pub soc_pct: u8,
    /// Battery terminal voltage in millivolts (e.g. `4280` mV).
    pub voltage_mv: u32,
    /// Battery current in milliamps (positive = charging, negative = discharging).
    pub current_ma: i32,
    /// Battery temperature in tenths of degree Celsius (e.g. `315` = `31.5 C`).
    pub temp_deci_c: i16,
    pub state: ChargingState,
}

impl BatteryStatus {
    pub const fn default_healthy() -> Self {
        Self {
            soc_pct: 80,
            voltage_mv: 4120,
            current_ma: -350,
            temp_deci_c: 290, // 29.0 C
            state: ChargingState::Discharging,
        }
    }

    /// Encodes a `BATTMGR` status response frame (`12B hdr + 20B payload = 32B`).
    pub fn encode_glink_resp(&self, out: &mut [u8]) -> Result<usize, HalError> {
        const TOTAL: usize = PMIC_GLINK_HDR_BYTES + 20;
        if out.len() < TOTAL {
            return Err(HalError::OutOfMemory);
        }
        let hdr = PmicGlinkHdr::new(
            PMIC_GLINK_OWNER_BATTMGR,
            PMIC_GLINK_MSG_TYPE_REQ_RESP,
            BATTMGR_BAT_STATUS_REQ,
        );
        hdr.encode(&mut out[..PMIC_GLINK_HDR_BYTES])?;
        out[12..16].copy_from_slice(&(self.state as u32).to_le_bytes());
        out[16..20].copy_from_slice(&(self.soc_pct.min(100) as u32).to_le_bytes());
        out[20..24].copy_from_slice(&self.voltage_mv.to_le_bytes());
        out[24..28].copy_from_slice(&self.current_ma.to_le_bytes());
        // Qualcomm BATTMGR wire temp is in 0.01 K (centi-Kelvin) or 0.1 C; encode 0.1 C signed i32
        out[28..32].copy_from_slice(&(self.temp_deci_c as i32).to_le_bytes());
        Ok(TOTAL)
    }

    /// Decodes a `BATTMGR` PMIC GLink response/notification frame.
    pub fn decode_glink_msg(raw: &[u8]) -> Result<Self, HalError> {
        let hdr = PmicGlinkHdr::decode(raw)?;
        if hdr.owner != PMIC_GLINK_OWNER_BATTMGR || raw.len() < PMIC_GLINK_HDR_BYTES + 20 {
            return Err(HalError::Unsupported);
        }
        let state = ChargingState::from_u32(u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]));
        let soc = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]).min(100) as u8;
        let voltage_mv = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
        let current_ma = i32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
        let temp_raw = i32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        let temp_deci_c = temp_raw.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        Ok(Self {
            soc_pct: soc,
            voltage_mv,
            current_ma,
            temp_deci_c,
            state,
        })
    }
}

/// USB-C Power Delivery power role.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbCPowerRole {
    None = 0,
    Sink = 1,
    Source = 2,
    DualRole = 3,
}

/// USB-C Power Delivery data role.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbCDataRole {
    None = 0,
    Ufp = 1,
    Dfp = 2,
}

/// Decoded `UCSI` USB-C PD connection & negotiated contract status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbCPdStatus {
    pub connected: bool,
    pub power_role: UsbCPowerRole,
    pub data_role: UsbCDataRole,
    pub voltage_mv: u32,
    pub current_ma: u32,
    pub pps_active: bool,
}

impl UsbCPdStatus {
    pub const fn disconnected() -> Self {
        Self {
            connected: false,
            power_role: UsbCPowerRole::None,
            data_role: UsbCDataRole::None,
            voltage_mv: 0,
            current_ma: 0,
            pps_active: false,
        }
    }

    pub const fn negotiated_power_mw(&self) -> u32 {
        ((self.voltage_mv as u64 * self.current_ma as u64) / 1000) as u32
    }

    /// Encodes a `UCSI` PD status message (`12B hdr + 12B payload = 24B`).
    pub fn encode_glink_msg(&self, out: &mut [u8]) -> Result<usize, HalError> {
        const TOTAL: usize = PMIC_GLINK_HDR_BYTES + 12;
        if out.len() < TOTAL {
            return Err(HalError::OutOfMemory);
        }
        let hdr = PmicGlinkHdr::new(
            PMIC_GLINK_OWNER_UCSI,
            PMIC_GLINK_MSG_TYPE_NOTIFICATION,
            UCSI_NOTIFY_IND,
        );
        hdr.encode(&mut out[..PMIC_GLINK_HDR_BYTES])?;
        let flags: u32 = (self.connected as u32)
            | ((self.power_role as u32) << 1)
            | ((self.data_role as u32) << 3)
            | ((self.pps_active as u32) << 5);
        out[12..16].copy_from_slice(&flags.to_le_bytes());
        out[16..20].copy_from_slice(&self.voltage_mv.to_le_bytes());
        out[20..24].copy_from_slice(&self.current_ma.to_le_bytes());
        Ok(TOTAL)
    }

    pub fn decode_glink_msg(raw: &[u8]) -> Result<Self, HalError> {
        let hdr = PmicGlinkHdr::decode(raw)?;
        if hdr.owner != PMIC_GLINK_OWNER_UCSI || raw.len() < PMIC_GLINK_HDR_BYTES + 12 {
            return Err(HalError::Unsupported);
        }
        let flags = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let connected = (flags & 1) != 0;
        let power_role = match (flags >> 1) & 0x03 {
            1 => UsbCPowerRole::Sink,
            2 => UsbCPowerRole::Source,
            3 => UsbCPowerRole::DualRole,
            _ => UsbCPowerRole::None,
        };
        let data_role = match (flags >> 3) & 0x03 {
            1 => UsbCDataRole::Ufp,
            2 => UsbCDataRole::Dfp,
            _ => UsbCDataRole::None,
        };
        let pps_active = ((flags >> 5) & 1) != 0;
        let voltage_mv = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let current_ma = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
        Ok(Self {
            connected,
            power_role,
            data_role,
            voltage_mv,
            current_ma,
            pps_active,
        })
    }
}

/// USB-C Alternate Mode state (DisplayPort over USB-C).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AltModeKind {
    None = 0,
    Usb3Only = 1,
    DisplayPort2Lane = 2,
    DisplayPort4Lane = 3,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CableOrientation {
    Normal = 0,
    Flipped = 1,
}

/// Decoded `ALTMODE` DisplayPort-over-USB-C PMIC GLink status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbCAltModeStatus {
    pub svid: u16,
    pub mode: AltModeKind,
    pub orientation: CableOrientation,
    pub hpd_state: bool,
    pub hpd_irq: bool,
}

impl UsbCAltModeStatus {
    pub const fn none() -> Self {
        Self {
            svid: 0,
            mode: AltModeKind::None,
            orientation: CableOrientation::Normal,
            hpd_state: false,
            hpd_irq: false,
        }
    }

    pub fn encode_glink_msg(&self, out: &mut [u8]) -> Result<usize, HalError> {
        const TOTAL: usize = PMIC_GLINK_HDR_BYTES + 8;
        if out.len() < TOTAL {
            return Err(HalError::OutOfMemory);
        }
        let hdr = PmicGlinkHdr::new(
            PMIC_GLINK_OWNER_ALTMODE,
            PMIC_GLINK_MSG_TYPE_NOTIFICATION,
            ALTMODE_NOTIFY,
        );
        hdr.encode(&mut out[..PMIC_GLINK_HDR_BYTES])?;
        let word0 = (self.svid as u32) | ((self.mode as u32) << 16);
        let word1 = (self.orientation as u32)
            | ((self.hpd_state as u32) << 1)
            | ((self.hpd_irq as u32) << 2);
        out[12..16].copy_from_slice(&word0.to_le_bytes());
        out[16..20].copy_from_slice(&word1.to_le_bytes());
        Ok(TOTAL)
    }

    pub fn decode_glink_msg(raw: &[u8]) -> Result<Self, HalError> {
        let hdr = PmicGlinkHdr::decode(raw)?;
        if hdr.owner != PMIC_GLINK_OWNER_ALTMODE || raw.len() < PMIC_GLINK_HDR_BYTES + 8 {
            return Err(HalError::Unsupported);
        }
        let word0 = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let word1 = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let svid = (word0 & 0xFFFF) as u16;
        let mode = match (word0 >> 16) & 0xFF {
            1 => AltModeKind::Usb3Only,
            2 => AltModeKind::DisplayPort2Lane,
            3 => AltModeKind::DisplayPort4Lane,
            _ => AltModeKind::None,
        };
        let orientation = if (word1 & 1) != 0 {
            CableOrientation::Flipped
        } else {
            CableOrientation::Normal
        };
        Ok(Self {
            svid,
            mode,
            orientation,
            hpd_state: ((word1 >> 1) & 1) != 0,
            hpd_irq: ((word1 >> 2) & 1) != 0,
        })
    }
}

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
