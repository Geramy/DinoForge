use crate::cci::{CciMaster};
use crate::csiphy::{
    CsiPhyIndex, MipiPhyMode, RawPixelFormat,
    TfeCsidIndex,
};
use crate::isp::{BayerPattern};
use kernel_hal::HalError;

/// Physical cameras present on Motorola Edge 70 Fusion (`marvel`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraId {
    /// Sony LYT-710 50 MP main wide camera (OIS + VCM AF + `camera-flash0`)
    RearMain = 0,
    /// 13 MP 120° Ultrawide + 3 cm Macro camera (AF Macro + `camera-flash2`)
    RearUltrawide = 1,
    /// 32 MP Front Selfie camera (`camera-flash3`)
    FrontSelfie = 2,
}

/// Resolution & binning operating modes for camera sensors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorModeId {
    /// Full native sensor readout (50 MP / 13 MP / 32 MP)
    Full,
    /// 4-in-1 pixel binning (Sony LYT-710 12.5 MP `4096×3072`)
    Binned4In1,
    /// High-framerate 1080p live viewfinder preview (`1920×1080`)
    Preview1080p,
    /// Macro close-focus mode on Rear Ultrawide (`4160×3120` with close VCM bias)
    Macro,
}

/// Physical flash / fill-light LEDs probed on `marvel`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashLedId {
    /// `camera-flash0`: Rear Main high-power LED
    Flash0RearMain = 0,
    /// `camera-flash2`: Rear Dual-Tone / Macro LED
    Flash2RearDualToneMacro = 1,
    /// `camera-flash3`: Front Screen / Fill-light Flash
    Flash3FrontScreen = 2,
}

impl FlashLedId {
    pub const fn dt_name(self) -> &'static str {
        match self {
            FlashLedId::Flash0RearMain => "camera-flash0",
            FlashLedId::Flash2RearDualToneMacro => "camera-flash2",
            FlashLedId::Flash3FrontScreen => "camera-flash3",
        }
    }

    pub const fn max_current_ma(self) -> u16 {
        match self {
            FlashLedId::Flash0RearMain => 1500,
            FlashLedId::Flash2RearDualToneMacro => 1000,
            FlashLedId::Flash3FrontScreen => 500,
        }
    }
}

/// Operating mode for each flash LED channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashMode {
    Off,
    Torch,
    FlashStrobe,
}

/// Active state of a single flash LED channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashChannelState {
    pub led: FlashLedId,
    pub mode: FlashMode,
    pub current_ma: u16,
    pub warm_ratio_pct: u8,
}

/// Multi-channel flash LED controller for `camera-flash0`, `camera-flash2`, and `camera-flash3`.
#[derive(Debug, Clone, Copy)]
pub struct FlashController {
    channels: [FlashChannelState; 3],
}

impl FlashController {
    pub const fn new() -> Self {
        Self {
            channels: [
                FlashChannelState {
                    led: FlashLedId::Flash0RearMain,
                    mode: FlashMode::Off,
                    current_ma: 0,
                    warm_ratio_pct: 50,
                },
                FlashChannelState {
                    led: FlashLedId::Flash2RearDualToneMacro,
                    mode: FlashMode::Off,
                    current_ma: 0,
                    warm_ratio_pct: 50,
                },
                FlashChannelState {
                    led: FlashLedId::Flash3FrontScreen,
                    mode: FlashMode::Off,
                    current_ma: 0,
                    warm_ratio_pct: 50,
                },
            ],
        }
    }

    pub fn set_led(
        &mut self,
        led: FlashLedId,
        mode: FlashMode,
        current_ma: u16,
    ) -> Result<FlashChannelState, HalError> {
        let max_ma = led.max_current_ma();
        if current_ma > max_ma {
            return Err(HalError::InvalidAlignment);
        }
        let eff_ma = match mode {
            FlashMode::Off => 0,
            FlashMode::Torch => current_ma.min(max_ma / 2),
            FlashMode::FlashStrobe => current_ma,
        };
        let slot = &mut self.channels[led as usize];
        slot.mode = mode;
        slot.current_ma = eff_ma;
        Ok(*slot)
    }

    /// Sets warm/cool dual-tone balance (0..=100% warm) for `camera-flash2`.
    pub fn set_dual_tone_warm_ratio(&mut self, warm_pct: u8) -> Result<(), HalError> {
        if warm_pct > 100 {
            return Err(HalError::InvalidAlignment);
        }
        self.channels[FlashLedId::Flash2RearDualToneMacro as usize].warm_ratio_pct = warm_pct;
        Ok(())
    }

    pub const fn state(&self, led: FlashLedId) -> FlashChannelState {
        self.channels[led as usize]
    }
}

/// Optical Image Stabilization (OIS) operating modes (Sony LYT-710 Rear Main).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OisMode {
    Off = 0x00,
    Centering = 0x01,
    Still = 0x02,
    Video = 0x03,
    ManualShift = 0x04,
}

/// Declarative 16-bit register address / 8-bit value pair for sensor bring-up sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegWrite16 {
    pub reg: u16,
    pub val: u8,
}

/// Declarative operating mode entry inside a `SensorDescriptor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensorModeDesc {
    pub mode_id: SensorModeId,
    pub width: u16,
    pub height: u16,
    pub fps: u8,
    pub data_rate_mbps: u32,
    pub format: RawPixelFormat,
    pub line_length_pck: u16,
    pub frame_length_lines: u16,
    pub pixel_clock_khz: u32,
    pub reg_seq: &'static [RegWrite16],
}

/// Complete declarative hardware descriptor for a MIPI CSI-2 camera sensor module.
#[derive(Debug, Clone, Copy)]
pub struct SensorDescriptor {
    pub camera_id: CameraId,
    pub name: &'static str,
    pub cci_bus_idx: u8,
    pub cci_master: CciMaster,
    pub i2c_addr_7bit: u8,
    pub chip_id_reg: u16,
    pub expected_chip_id: u16,
    pub vcm_i2c_addr_7bit: Option<u8>,
    pub ois_i2c_addr_7bit: Option<u8>,
    pub flash_led: FlashLedId,
    pub csiphy_idx: CsiPhyIndex,
    pub tfe_csid_idx: TfeCsidIndex,
    pub phy_mode: MipiPhyMode,
    pub lane_mask: u8,
    pub num_lanes: u8,
    pub bayer_pattern: BayerPattern,
    /// 35 mm equivalent focal length × 100 (e.g., 2400 = 24.0 mm, 1300 = 13.0 mm)
    pub focal_length_mm_x100: u16,
    /// Aperture f-number × 100 (e.g., 180 = f/1.8, 220 = f/2.2)
    pub aperture_f_x100: u16,
    /// Minimum focus distance in millimeters (30 mm for Ultrawide Macro)
    pub min_focus_mm: u16,
    // Standard SMIA/CCS control registers
    pub stream_ctrl_reg: u16,
    pub group_hold_reg: u16,
    pub coarse_integ_reg: u16,
    pub analog_gain_reg: u16,
    pub digital_gain_reg: u16,
    pub frame_length_reg: u16,
    pub init_seq: &'static [RegWrite16],
    pub modes: &'static [SensorModeDesc],
}

impl SensorDescriptor {
    pub fn find_mode(&self, mode: SensorModeId) -> Option<SensorModeDesc> {
        self.modes.iter().copied().find(|m| m.mode_id == mode)
    }
}

/// Applied exposure and ISO gain values returned after updating a sensor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExposureApplied {
    pub coarse_integ_lines: u16,
    pub frame_length_lines: u16,
    pub analog_gain_reg: u16,
    pub digital_gain_reg: u16,
}

// ============================================================================
// Declarative Register Sequences & Descriptors for Edge 70 Fusion (`marvel`)
// ============================================================================

