//! Declarative Sensor Descriptors, Actuator/OIS/Flash Controls & Dual-Back Fusion Session
//! for Motorola Edge 70 Fusion (`marvel`, Qualcomm `SM7635`):
//!
//! 1. `CameraId::RearMain`: **Sony LYT-710 50 MP** (`8192×6144` full / `4096×3072` 4-in-1 binned /
//!    `1920×1080` preview, 2-axis OIS actuator + 10-bit VCM autofocus + `camera-flash0`, `CCI0/M0`, `CSIPHY0`, `TFE_CSID0`)
//! 2. `CameraId::RearUltrawide`: **13 MP 120° Ultrawide + Macro** (`4160×3120` full / `1920×1080`
//!    preview, 3 cm AF macro focus + `camera-flash2`, `CCI0/M1`, `CSIPHY1`, `TFE_CSID1`)
//! 3. `CameraId::FrontSelfie`: **32 MP Front Selfie** (`6560×4920` full / `1920×1080` preview,
//!    `camera-flash3`, `CCI1/M0`, `CSIPHY2`, `TFE_CSID2`)
//! 4. `DualBackCameraSession`: Synchronized double back camera mode configuring `csiphy0`+`tfe_csid0`
//!    AND `csiphy1`+`tfe_csid1` simultaneously on `cci0` with hardware timestamp alignment for
//!    seamless zoom handoff, stereo depth map, and dual-view PiP capture.

use crate::cci::{CciController, CciMaster, CciQueue};
use crate::csiphy::{
    CamCpas, CompletedFrame, CsiPhy, CsiPhyConfig, CsiPhyIndex, MipiPhyMode, RawPixelFormat,
    TfeCsid, TfeCsidConfig, TfeCsidIndex,
};
use crate::isp::{BayerPattern, PipCorner};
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

const LYT710_INIT_SEQ: &[RegWrite16] = &[
    RegWrite16 { reg: 0x0103, val: 0x01 }, // SW reset
    RegWrite16 { reg: 0x0136, val: 0x18 }, // EXCLK = 24 MHz
    RegWrite16 { reg: 0x0137, val: 0x00 },
    RegWrite16 { reg: 0x0114, val: 0x03 }, // CSI-2 4-lane
    RegWrite16 { reg: 0x0112, val: 0x0A }, // 10-bit default
    RegWrite16 { reg: 0x0113, val: 0x0A },
];

const LYT710_MODE_50MP_SEQ: &[RegWrite16] = &[
    RegWrite16 { reg: 0x0112, val: 0x0C }, // RAW12 full-res HDR capable
    RegWrite16 { reg: 0x0113, val: 0x0C },
    RegWrite16 { reg: 0x034C, val: 0x20 }, // X_OUTPUT_SIZE = 8192 (0x2000)
    RegWrite16 { reg: 0x034D, val: 0x00 },
    RegWrite16 { reg: 0x034E, val: 0x18 }, // Y_OUTPUT_SIZE = 6144 (0x1800)
    RegWrite16 { reg: 0x034F, val: 0x00 },
    RegWrite16 { reg: 0x0900, val: 0x00 }, // Binning OFF (full 50 MP)
];

const LYT710_MODE_BINNED_SEQ: &[RegWrite16] = &[
    RegWrite16 { reg: 0x0112, val: 0x0A }, // RAW10
    RegWrite16 { reg: 0x0113, val: 0x0A },
    RegWrite16 { reg: 0x034C, val: 0x10 }, // X_OUTPUT_SIZE = 4096 (0x1000)
    RegWrite16 { reg: 0x034D, val: 0x00 },
    RegWrite16 { reg: 0x034E, val: 0x0C }, // Y_OUTPUT_SIZE = 3072 (0x0C00)
    RegWrite16 { reg: 0x034F, val: 0x00 },
    RegWrite16 { reg: 0x0900, val: 0x01 }, // 2×2 (4-in-1) Quad-Bayer binning ON
    RegWrite16 { reg: 0x0901, val: 0x22 },
];

const LYT710_MODE_1080P_SEQ: &[RegWrite16] = &[
    RegWrite16 { reg: 0x0112, val: 0x0A },
    RegWrite16 { reg: 0x0113, val: 0x0A },
    RegWrite16 { reg: 0x034C, val: 0x07 }, // X_OUTPUT_SIZE = 1920 (0x0780)
    RegWrite16 { reg: 0x034D, val: 0x80 },
    RegWrite16 { reg: 0x034E, val: 0x04 }, // Y_OUTPUT_SIZE = 1080 (0x0438)
    RegWrite16 { reg: 0x034F, val: 0x38 },
    RegWrite16 { reg: 0x0900, val: 0x01 },
    RegWrite16 { reg: 0x0901, val: 0x22 },
];

const LYT710_MODES: &[SensorModeDesc] = &[
    SensorModeDesc {
        mode_id: SensorModeId::Full,
        width: 8192,
        height: 6144,
        fps: 15,
        data_rate_mbps: 2500,
        format: RawPixelFormat::Raw12MipiPacked,
        line_length_pck: 9200,
        frame_length_lines: 6300,
        pixel_clock_khz: 869_400,
        reg_seq: LYT710_MODE_50MP_SEQ,
    },
    SensorModeDesc {
        mode_id: SensorModeId::Binned4In1,
        width: 4096,
        height: 3072,
        fps: 30,
        data_rate_mbps: 2000,
        format: RawPixelFormat::Raw10MipiPacked,
        line_length_pck: 4800,
        frame_length_lines: 3300,
        pixel_clock_khz: 475_200,
        reg_seq: LYT710_MODE_BINNED_SEQ,
    },
    SensorModeDesc {
        mode_id: SensorModeId::Preview1080p,
        width: 1920,
        height: 1080,
        fps: 60,
        data_rate_mbps: 1500,
        format: RawPixelFormat::Raw10MipiPacked,
        line_length_pck: 2400,
        frame_length_lines: 1200,
        pixel_clock_khz: 172_800,
        reg_seq: LYT710_MODE_1080P_SEQ,
    },
];

/// Declarative descriptor for Rear Main **Sony LYT-710 50 MP** on `marvel`.
pub const SONY_LYT710_DESC: SensorDescriptor = SensorDescriptor {
    camera_id: CameraId::RearMain,
    name: "sony-lyt710-50mp",
    cci_bus_idx: 0,
    cci_master: CciMaster::Master0,
    i2c_addr_7bit: 0x1A,
    chip_id_reg: 0x0016,
    expected_chip_id: 0x0710,
    vcm_i2c_addr_7bit: Some(0x0C),
    ois_i2c_addr_7bit: Some(0x3E),
    flash_led: FlashLedId::Flash0RearMain,
    csiphy_idx: CsiPhyIndex::Phy0,
    tfe_csid_idx: TfeCsidIndex::Csid0,
    phy_mode: MipiPhyMode::DPhy4Lane,
    lane_mask: 0x1F,
    num_lanes: 4,
    bayer_pattern: BayerPattern::Rggb,
    focal_length_mm_x100: 2400,
    aperture_f_x100: 180,
    min_focus_mm: 100,
    stream_ctrl_reg: 0x0100,
    group_hold_reg: 0x0104,
    coarse_integ_reg: 0x0202,
    analog_gain_reg: 0x0204,
    digital_gain_reg: 0x020E,
    frame_length_reg: 0x0340,
    init_seq: LYT710_INIT_SEQ,
    modes: LYT710_MODES,
};

const UW13MP_INIT_SEQ: &[RegWrite16] = &[
    RegWrite16 { reg: 0x0103, val: 0x01 },
    RegWrite16 { reg: 0x0114, val: 0x03 }, // 4-lane CSI-2
    RegWrite16 { reg: 0x0112, val: 0x0A }, // RAW10
];

const UW13MP_FULL_SEQ: &[RegWrite16] = &[
    RegWrite16 { reg: 0x034C, val: 0x10 }, // 4160 (0x1040)
    RegWrite16 { reg: 0x034D, val: 0x40 },
    RegWrite16 { reg: 0x034E, val: 0x0C }, // 3120 (0x0C30)
    RegWrite16 { reg: 0x034F, val: 0x30 },
];

const UW13MP_1080P_SEQ: &[RegWrite16] = &[
    RegWrite16 { reg: 0x034C, val: 0x07 }, // 1920 (0x0780)
    RegWrite16 { reg: 0x034D, val: 0x80 },
    RegWrite16 { reg: 0x034E, val: 0x04 }, // 1080 (0x0438)
    RegWrite16 { reg: 0x034F, val: 0x38 },
];

const UW13MP_MODES: &[SensorModeDesc] = &[
    SensorModeDesc {
        mode_id: SensorModeId::Full,
        width: 4160,
        height: 3120,
        fps: 30,
        data_rate_mbps: 1800,
        format: RawPixelFormat::Raw10MipiPacked,
        line_length_pck: 4600,
        frame_length_lines: 3300,
        pixel_clock_khz: 455_400,
        reg_seq: UW13MP_FULL_SEQ,
    },
    SensorModeDesc {
        mode_id: SensorModeId::Macro,
        width: 4160,
        height: 3120,
        fps: 30,
        data_rate_mbps: 1800,
        format: RawPixelFormat::Raw10MipiPacked,
        line_length_pck: 4600,
        frame_length_lines: 3300,
        pixel_clock_khz: 455_400,
        reg_seq: UW13MP_FULL_SEQ,
    },
    SensorModeDesc {
        mode_id: SensorModeId::Preview1080p,
        width: 1920,
        height: 1080,
        fps: 60,
        data_rate_mbps: 1500,
        format: RawPixelFormat::Raw10MipiPacked,
        line_length_pck: 2400,
        frame_length_lines: 1200,
        pixel_clock_khz: 172_800,
        reg_seq: UW13MP_1080P_SEQ,
    },
];

/// Declarative descriptor for Rear **13 MP 120° Ultrawide + Macro** on `marvel`.
pub const REAR_ULTRAWIDE_13MP_DESC: SensorDescriptor = SensorDescriptor {
    camera_id: CameraId::RearUltrawide,
    name: "marvel-ultrawide-macro-13mp",
    cci_bus_idx: 0,
    cci_master: CciMaster::Master1,
    i2c_addr_7bit: 0x10,
    chip_id_reg: 0x0000,
    expected_chip_id: 0x1385,
    vcm_i2c_addr_7bit: Some(0x0E), // Macro + infinity AF actuator
    ois_i2c_addr_7bit: None,
    flash_led: FlashLedId::Flash2RearDualToneMacro,
    csiphy_idx: CsiPhyIndex::Phy1,
    tfe_csid_idx: TfeCsidIndex::Csid1,
    phy_mode: MipiPhyMode::DPhy4Lane,
    lane_mask: 0x1F,
    num_lanes: 4,
    bayer_pattern: BayerPattern::Rggb,
    focal_length_mm_x100: 1300, // 13 mm equiv (120 deg FOV)
    aperture_f_x100: 220,
    min_focus_mm: 30, // 3 cm macro focus
    stream_ctrl_reg: 0x0100,
    group_hold_reg: 0x0104,
    coarse_integ_reg: 0x0202,
    analog_gain_reg: 0x0204,
    digital_gain_reg: 0x020E,
    frame_length_reg: 0x0340,
    init_seq: UW13MP_INIT_SEQ,
    modes: UW13MP_MODES,
};

const FRONT32MP_INIT_SEQ: &[RegWrite16] = &[
    RegWrite16 { reg: 0x0103, val: 0x01 },
    RegWrite16 { reg: 0x0114, val: 0x03 }, // 4-lane CSI-2
    RegWrite16 { reg: 0x0112, val: 0x0A }, // RAW10
];

const FRONT32MP_FULL_SEQ: &[RegWrite16] = &[
    RegWrite16 { reg: 0x034C, val: 0x19 }, // 6560 (0x19A0)
    RegWrite16 { reg: 0x034D, val: 0xA0 },
    RegWrite16 { reg: 0x034E, val: 0x13 }, // 4920 (0x1338)
    RegWrite16 { reg: 0x034F, val: 0x38 },
];

const FRONT32MP_1080P_SEQ: &[RegWrite16] = &[
    RegWrite16 { reg: 0x034C, val: 0x07 }, // 1920
    RegWrite16 { reg: 0x034D, val: 0x80 },
    RegWrite16 { reg: 0x034E, val: 0x04 }, // 1080
    RegWrite16 { reg: 0x034F, val: 0x38 },
];

const FRONT32MP_MODES: &[SensorModeDesc] = &[
    SensorModeDesc {
        mode_id: SensorModeId::Full,
        width: 6560,
        height: 4920,
        fps: 30,
        data_rate_mbps: 2000,
        format: RawPixelFormat::Raw10MipiPacked,
        line_length_pck: 7200,
        frame_length_lines: 5100,
        pixel_clock_khz: 1_101_600,
        reg_seq: FRONT32MP_FULL_SEQ,
    },
    SensorModeDesc {
        mode_id: SensorModeId::Preview1080p,
        width: 1920,
        height: 1080,
        fps: 60,
        data_rate_mbps: 1500,
        format: RawPixelFormat::Raw10MipiPacked,
        line_length_pck: 2400,
        frame_length_lines: 1200,
        pixel_clock_khz: 172_800,
        reg_seq: FRONT32MP_1080P_SEQ,
    },
];

/// Declarative descriptor for **32 MP Front Selfie** on `marvel`.
pub const FRONT_SELFIE_32MP_DESC: SensorDescriptor = SensorDescriptor {
    camera_id: CameraId::FrontSelfie,
    name: "marvel-front-selfie-32mp",
    cci_bus_idx: 1,
    cci_master: CciMaster::Master0,
    i2c_addr_7bit: 0x20,
    chip_id_reg: 0x0000,
    expected_chip_id: 0x3250,
    vcm_i2c_addr_7bit: None,
    ois_i2c_addr_7bit: None,
    flash_led: FlashLedId::Flash3FrontScreen,
    csiphy_idx: CsiPhyIndex::Phy2,
    tfe_csid_idx: TfeCsidIndex::Csid2,
    phy_mode: MipiPhyMode::DPhy4Lane,
    lane_mask: 0x1F,
    num_lanes: 4,
    bayer_pattern: BayerPattern::Rggb,
    focal_length_mm_x100: 2200,
    aperture_f_x100: 245,
    min_focus_mm: 350,
    stream_ctrl_reg: 0x0100,
    group_hold_reg: 0x0104,
    coarse_integ_reg: 0x0202,
    analog_gain_reg: 0x0204,
    digital_gain_reg: 0x020E,
    frame_length_reg: 0x0340,
    init_seq: FRONT32MP_INIT_SEQ,
    modes: FRONT32MP_MODES,
};

/// Registry of all 3 physical camera sensors on Motorola Edge 70 Fusion (`marvel`).
pub const MARVEL_SENSORS: [SensorDescriptor; 3] = [
    SONY_LYT710_DESC,
    REAR_ULTRAWIDE_13MP_DESC,
    FRONT_SELFIE_32MP_DESC,
];

pub const fn descriptor_for(id: CameraId) -> &'static SensorDescriptor {
    match id {
        CameraId::RearMain => &SONY_LYT710_DESC,
        CameraId::RearUltrawide => &REAR_ULTRAWIDE_13MP_DESC,
        CameraId::FrontSelfie => &FRONT_SELFIE_32MP_DESC,
    }
}

// ============================================================================
// Sensor, VCM Autofocus & OIS Hardware Control Functions (over Qualcomm CCI)
// ============================================================================

/// Probes a camera sensor's 16-bit chip ID over CCI and returns it.
pub fn probe_sensor_id(
    cci: &CciController,
    desc: &SensorDescriptor,
) -> Result<u16, HalError> {
    cci.read_reg16_u16(desc.cci_master, desc.i2c_addr_7bit, desc.chip_id_reg)
}

/// Writes sensor init sequence and resolution/binning mode registers (stream stays off).
pub fn init_sensor(
    cci: &CciController,
    desc: &SensorDescriptor,
    mode_id: SensorModeId,
) -> Result<SensorModeDesc, HalError> {
    let mode = desc.find_mode(mode_id).ok_or(HalError::Unsupported)?;
    // Ensure stream is halted before reprogramming PLL/geometry
    cci.write_reg16_u8(desc.cci_master, desc.i2c_addr_7bit, desc.stream_ctrl_reg, 0x00)?;

    for rw in desc.init_seq {
        cci.write_reg16_u8(desc.cci_master, desc.i2c_addr_7bit, rw.reg, rw.val)?;
    }
    for rw in mode.reg_seq {
        cci.write_reg16_u8(desc.cci_master, desc.i2c_addr_7bit, rw.reg, rw.val)?;
    }
    cci.write_reg16_u16(
        desc.cci_master,
        desc.i2c_addr_7bit,
        desc.frame_length_reg,
        mode.frame_length_lines,
    )?;

    // In Macro mode on Rear Ultrawide, preset VCM to close-range macro position (~820/1023)
    if mode_id == SensorModeId::Macro && desc.vcm_i2c_addr_7bit.is_some() {
        let _ = set_vcm_focus(cci, desc, 820);
    }
    Ok(mode)
}

/// Enables or disables MIPI CSI-2 sensor streaming (`STREAM_CTRL` register `0x0100`).
pub fn set_streaming(
    cci: &CciController,
    desc: &SensorDescriptor,
    enable: bool,
) -> Result<(), HalError> {
    cci.write_reg16_u8(
        desc.cci_master,
        desc.i2c_addr_7bit,
        desc.stream_ctrl_reg,
        if enable { 0x01 } else { 0x00 },
    )
}

/// Atomically programs exposure time (`exposure_us`) and ISO gain (`iso_x100`, where `100 == ISO 100`)
/// using the sensor's group-parameter hold (`0x0104`).
pub fn set_exposure_and_gain(
    cci: &CciController,
    desc: &SensorDescriptor,
    mode: &SensorModeDesc,
    exposure_us: u32,
    iso_x100: u32,
) -> Result<ExposureApplied, HalError> {
    if exposure_us == 0 || iso_x100 == 0 || mode.line_length_pck == 0 {
        return Err(HalError::InvalidAlignment);
    }
    // lines = exposure_us * pixel_clock_khz / (line_length_pck * 1000)
    let lines = ((exposure_us as u64) * (mode.pixel_clock_khz as u64))
        / ((mode.line_length_pck as u64) * 1000);
    let coarse_lines = lines.clamp(4, 0xFFF0) as u16;
    let vts = mode.frame_length_lines.max(coarse_lines.saturating_add(16));

    // Split ISO into analog gain (1x..16x) and digital gain (1x..4x, Q8.8)
    let gain_x256 = ((iso_x100 as u64) * 256 / 100).clamp(256, 64 * 256);
    let analog_x256 = gain_x256.min(16 * 256);
    // SMIA analog gain code: reg = 1024 - 1024 / (analog_x256 / 256) = 1024 - 262144 / analog_x256
    let analog_reg = (1024u64.saturating_sub(262_144 / analog_x256)).min(960) as u16;
    let digital_q8 = ((gain_x256 * 256) / analog_x256).clamp(256, 1024) as u16;

    // Group hold ON -> write VTS, coarse integration, analog gain, digital gain -> Group hold OFF
    cci.write_reg16_u8(desc.cci_master, desc.i2c_addr_7bit, desc.group_hold_reg, 0x01)?;
    cci.write_reg16_u16(desc.cci_master, desc.i2c_addr_7bit, desc.frame_length_reg, vts)?;
    cci.write_reg16_u16(
        desc.cci_master,
        desc.i2c_addr_7bit,
        desc.coarse_integ_reg,
        coarse_lines,
    )?;
    cci.write_reg16_u16(
        desc.cci_master,
        desc.i2c_addr_7bit,
        desc.analog_gain_reg,
        analog_reg,
    )?;
    cci.write_reg16_u16(
        desc.cci_master,
        desc.i2c_addr_7bit,
        desc.digital_gain_reg,
        digital_q8,
    )?;
    cci.write_reg16_u8(desc.cci_master, desc.i2c_addr_7bit, desc.group_hold_reg, 0x00)?;

    Ok(ExposureApplied {
        coarse_integ_lines: coarse_lines,
        frame_length_lines: vts,
        analog_gain_reg: analog_reg,
        digital_gain_reg: digital_q8,
    })
}

/// Commands the 10-bit Voice-Coil Motor (VCM) autofocus actuator (`0` = infinity, `1023` = macro).
pub fn set_vcm_focus(
    cci: &CciController,
    desc: &SensorDescriptor,
    position_10bit: u16,
) -> Result<(), HalError> {
    let vcm_addr = desc.vcm_i2c_addr_7bit.ok_or(HalError::Unsupported)?;
    if position_10bit > 1023 {
        return Err(HalError::InvalidAlignment);
    }
    // DW9800 / AK7375 standard 10-bit DAC layout: reg 0x03 = MSB[9:8], reg 0x04 = LSB[7:0]
    let msb = ((position_10bit >> 8) & 0x03) as u8;
    let lsb = (position_10bit & 0xFF) as u8;
    cci.write_reg8_u8(desc.cci_master, vcm_addr, 0x02, 0x02)?; // Active ringing-control mode
    cci.write_reg8_u8(desc.cci_master, vcm_addr, 0x03, msb)?;
    cci.write_reg8_u8(desc.cci_master, vcm_addr, 0x04, lsb)?;
    Ok(())
}

/// Configures the 2-axis Optical Image Stabilization (OIS) Hall/gyro actuator (Sony LYT-710 Rear Main).
pub fn set_ois_mode(
    cci: &CciController,
    desc: &SensorDescriptor,
    mode: OisMode,
    target_x: i16,
    target_y: i16,
) -> Result<(), HalError> {
    let ois_addr = desc.ois_i2c_addr_7bit.ok_or(HalError::Unsupported)?;
    // Program OIS mode register (0x0000), servo enable (0x0001), and manual X/Y shift (0x0002/0x0004)
    cci.write_reg16_u8(desc.cci_master, ois_addr, 0x0000, mode as u8)?;
    let servo_en = if mode == OisMode::Off { 0x00 } else { 0x01 };
    cci.write_reg16_u8(desc.cci_master, ois_addr, 0x0001, servo_en)?;
    if mode == OisMode::ManualShift {
        cci.write_reg16_u16(desc.cci_master, ois_addr, 0x0002, target_x as u16)?;
        cci.write_reg16_u16(desc.cci_master, ois_addr, 0x0004, target_y as u16)?;
    }
    Ok(())
}

// ============================================================================
// Synchronized Dual-Back Camera Fusion Session (`DualBackCameraSession`)
// ============================================================================

/// High-level fusion operating mode for synchronized Rear Main + Rear Ultrawide capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualBackMode {
    /// Seamless zoom handoff (`0.50x..10.0x`), keeping both rear pipelines phase-locked
    /// across the `0.90x..1.10x` optical crossover window.
    SeamlessZoomHandoff { zoom_x100: u16 },
    /// Timestamp-locked stereo pair for real-time disparity / depth map computation.
    StereoDepthMap,
    /// Simultaneous Main + Ultrawide Picture-in-Picture live view & dual capture.
    DualViewPip { corner: PipCorner },
}

/// Timestamp-synchronized pair of Rear Main + Rear Ultrawide frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncedDualFramePair {
    pub pair_seq: u64,
    pub main: CompletedFrame,
    pub ultrawide: CompletedFrame,
    pub timestamp_skew_ns: u64,
    pub active_zoom_x100: u16,
    /// Blend weight in Q8 (`0` = 100% Ultrawide, `256` = 100% Rear Main)
    pub handoff_weight_main_q8: u16,
}

/// Synchronized **Double Back Camera** session controller for Motorola Edge 70 Fusion (`marvel`).
///
/// Simultaneously drives `CSIPHY0 + TFE_CSID0` (Sony LYT-710 50 MP on `CCI0/Master0`) AND
/// `CSIPHY1 + TFE_CSID1` (13 MP 120° Ultrawide on `CCI0/Master1`), phase-locks frame cadence,
/// and aligns SOF/EOF hardware timestamps within `max_skew_ns` (default 2 ms).
#[derive(Debug, Clone, Copy)]
pub struct DualBackCameraSession {
    active: bool,
    mode: DualBackMode,
    main_mode: Option<SensorModeDesc>,
    uw_mode: Option<SensorModeDesc>,
    zoom_x100: u16,
    max_skew_ns: u64,
    pending_main: Option<CompletedFrame>,
    pending_uw: Option<CompletedFrame>,
    synced_pairs: u64,
    dropped_skew_pairs: u64,
}

impl DualBackCameraSession {
    /// Default timestamp alignment window: 2.0 ms (2_000_000 ns).
    pub const DEFAULT_MAX_SKEW_NS: u64 = 2_000_000;

    pub const fn new() -> Self {
        Self {
            active: false,
            mode: DualBackMode::SeamlessZoomHandoff { zoom_x100: 100 },
            main_mode: None,
            uw_mode: None,
            zoom_x100: 100,
            max_skew_ns: Self::DEFAULT_MAX_SKEW_NS,
            pending_main: None,
            pending_uw: None,
            synced_pairs: 0,
            dropped_skew_pairs: 0,
        }
    }

    pub const fn is_active(&self) -> bool {
        self.active
    }

    pub const fn mode(&self) -> DualBackMode {
        self.mode
    }

    pub const fn zoom_x100(&self) -> u16 {
        self.zoom_x100
    }

    pub const fn synced_pairs(&self) -> u64 {
        self.synced_pairs
    }

    pub const fn dropped_skew_pairs(&self) -> u64 {
        self.dropped_skew_pairs
    }

    pub fn set_max_skew_ns(&mut self, max_skew_ns: u64) {
        self.max_skew_ns = max_skew_ns;
    }

    /// Computes seamless zoom handoff weight (`0` = 100% Ultrawide, `256` = 100% Main).
    ///
    /// - `zoom <= 90` (`<= 0.90x`): 0 (Ultrawide)
    /// - `90 < zoom < 110`: smooth linear cross-fade (`0..256`)
    /// - `zoom >= 110` (`>= 1.10x`): 256 (Main 50 MP / in-sensor crop)
    pub const fn zoom_handoff_weight_main_q8(zoom_x100: u16) -> u16 {
        if zoom_x100 <= 90 {
            0
        } else if zoom_x100 >= 110 {
            256
        } else {
            (((zoom_x100 - 90) as u32 * 256) / 20) as u16
        }
    }

    /// Updates active zoom ratio (`50` = 0.5x Ultrawide .. `1000` = 10.0x Main digital/crop).
    pub fn set_zoom_ratio(&mut self, zoom_x100: u16) -> u16 {
        let clamped = zoom_x100.clamp(50, 1000);
        self.zoom_x100 = clamped;
        if let DualBackMode::SeamlessZoomHandoff { .. } = self.mode {
            self.mode = DualBackMode::SeamlessZoomHandoff { zoom_x100: clamped };
        }
        Self::zoom_handoff_weight_main_q8(clamped)
    }

    /// Simultaneously brings up `csiphy0 + tfe_csid0` (Rear Main) AND `csiphy1 + tfe_csid1`
    /// (Rear Ultrawide) on `cci0`, boosts CPAS QoS for dual-stream fusion, phase-locks both
    /// sensors, and starts synchronized streaming.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        &mut self,
        cpas: &mut CamCpas,
        cci0: &CciController,
        phy0: &mut CsiPhy,
        phy1: &mut CsiPhy,
        csid0: &mut TfeCsid,
        csid1: &mut TfeCsid,
        main_dma_ring: &[u64],
        uw_dma_ring: &[u64],
        main_mode_id: SensorModeId,
        uw_mode_id: SensorModeId,
        dual_mode: DualBackMode,
    ) -> Result<(SensorModeDesc, SensorModeDesc), HalError> {
        let main_desc = &SONY_LYT710_DESC;
        let uw_desc = &REAR_ULTRAWIDE_13MP_DESC;

        let main_m = init_sensor(cci0, main_desc, main_mode_id)?;
        let uw_m = init_sensor(cci0, uw_desc, uw_mode_id)?;

        // Boost CPAS AXI bandwidth vote & CamNOC urgency for simultaneous dual-back capture
        let total_bw_mbps = (main_m.data_rate_mbps + uw_m.data_rate_mbps) / 2;
        cpas.vote_bandwidth(total_bw_mbps, true);

        // Calibrate both MIPI CSI-2 PHYs (CSIPHY0 & CSIPHY1)
        let phy0_cfg = CsiPhyConfig {
            mode: main_desc.phy_mode,
            lane_mask: main_desc.lane_mask,
            lane_assign: 0x3210,
            data_rate_mbps: main_m.data_rate_mbps,
            timer_clk_mhz: 200,
        };
        let phy1_cfg = CsiPhyConfig {
            mode: uw_desc.phy_mode,
            lane_mask: uw_desc.lane_mask,
            lane_assign: 0x3210,
            data_rate_mbps: uw_m.data_rate_mbps,
            timer_clk_mhz: 200,
        };
        phy0.calibrate_and_enable(&phy0_cfg)?;
        phy1.calibrate_and_enable(&phy1_cfg)?;

        // Configure both TFE CSID front-ends + ping-pong DMA rings
        let csid0_cfg = TfeCsidConfig {
            phy_idx: main_desc.csiphy_idx,
            phy_mode: main_desc.phy_mode,
            num_lanes: main_desc.num_lanes,
            virtual_channel: 0,
            width: main_m.width,
            height: main_m.height,
            format: main_m.format,
        };
        let csid1_cfg = TfeCsidConfig {
            phy_idx: uw_desc.csiphy_idx,
            phy_mode: uw_desc.phy_mode,
            num_lanes: uw_desc.num_lanes,
            virtual_channel: 0,
            width: uw_m.width,
            height: uw_m.height,
            format: uw_m.format,
        };
        csid0.configure(&csid0_cfg, main_dma_ring)?;
        csid1.configure(&csid1_cfg, uw_dma_ring)?;

        // Arm both TFE CSID DMA masters before sensors emit first SOF
        csid0.start_stream()?;
        csid1.start_stream()?;

        // Emit CCI0 hardware sync trigger and enable streaming on both rear sensors back-to-back
        cci0.emit_sync_trigger(CciMaster::Master0, CciQueue::Queue1)?;
        set_streaming(cci0, main_desc, true)?;
        set_streaming(cci0, uw_desc, true)?;

        self.active = true;
        self.mode = dual_mode;
        if let DualBackMode::SeamlessZoomHandoff { zoom_x100 } = dual_mode {
            self.zoom_x100 = zoom_x100.clamp(50, 1000);
        }
        self.main_mode = Some(main_m);
        self.uw_mode = Some(uw_m);
        self.pending_main = None;
        self.pending_uw = None;
        Ok((main_m, uw_m))
    }

    /// Harmonizes exposure between Main (f/1.8) and Ultrawide (f/2.2) so brightness matches
    /// seamlessly across zoom handoffs (`EV compensation = (2.2 / 1.8)^2 ≈ 1.49x`).
    pub fn sync_exposure_and_gain(
        &self,
        cci0: &CciController,
        main_exposure_us: u32,
        main_iso_x100: u32,
    ) -> Result<(ExposureApplied, ExposureApplied), HalError> {
        let main_m = self.main_mode.ok_or(HalError::Unsupported)?;
        let uw_m = self.uw_mode.ok_or(HalError::Unsupported)?;
        let main_applied = set_exposure_and_gain(
            cci0,
            &SONY_LYT710_DESC,
            &main_m,
            main_exposure_us,
            main_iso_x100,
        )?;
        // Compensate Ultrawide aperture f/2.2 vs Main f/1.8 via ISO (+49%) while keeping shutter synced
        let f_main = SONY_LYT710_DESC.aperture_f_x100 as u64;
        let f_uw = REAR_ULTRAWIDE_13MP_DESC.aperture_f_x100 as u64;
        let uw_iso_x100 = ((main_iso_x100 as u64) * f_uw * f_uw / (f_main * f_main)) as u32;
        let uw_applied = set_exposure_and_gain(
            cci0,
            &REAR_ULTRAWIDE_13MP_DESC,
            &uw_m,
            main_exposure_us,
            uw_iso_x100.max(100),
        )?;
        Ok((main_applied, uw_applied))
    }

    /// Halts both rear camera pipelines cleanly.
    pub fn stop(
        &mut self,
        cci0: &CciController,
        phy0: &mut CsiPhy,
        phy1: &mut CsiPhy,
        csid0: &mut TfeCsid,
        csid1: &mut TfeCsid,
    ) -> Result<(), HalError> {
        let _ = set_streaming(cci0, &SONY_LYT710_DESC, false);
        let _ = set_streaming(cci0, &REAR_ULTRAWIDE_13MP_DESC, false);
        csid0.stop_stream();
        csid1.stop_stream();
        phy0.disable();
        phy1.disable();
        self.active = false;
        self.pending_main = None;
        self.pending_uw = None;
        Ok(())
    }

    /// Feeds a Rear Main (`tfe_csid0`) completed frame into the timestamp alignment engine.
    pub fn push_main_frame(&mut self, frame: CompletedFrame) -> Option<SyncedDualFramePair> {
        self.pending_main = Some(frame);
        self.try_match_synced_pair()
    }

    /// Feeds a Rear Ultrawide (`tfe_csid1`) completed frame into the timestamp alignment engine.
    pub fn push_ultrawide_frame(&mut self, frame: CompletedFrame) -> Option<SyncedDualFramePair> {
        self.pending_uw = Some(frame);
        self.try_match_synced_pair()
    }

    /// Attempts to pair pending Main + Ultrawide frames if their SOF timestamps fall within `max_skew_ns`.
    pub fn try_match_synced_pair(&mut self) -> Option<SyncedDualFramePair> {
        let (main, uw) = (self.pending_main?, self.pending_uw?);
        let skew = main.sof_timestamp_ns.abs_diff(uw.sof_timestamp_ns);
        if skew <= self.max_skew_ns {
            self.pending_main = None;
            self.pending_uw = None;
            self.synced_pairs = self.synced_pairs.wrapping_add(1);
            Some(SyncedDualFramePair {
                pair_seq: self.synced_pairs,
                main,
                ultrawide: uw,
                timestamp_skew_ns: skew,
                active_zoom_x100: self.zoom_x100,
                handoff_weight_main_q8: Self::zoom_handoff_weight_main_q8(self.zoom_x100),
            })
        } else {
            // Discard whichever frame is older so the matcher catches up cleanly
            self.dropped_skew_pairs = self.dropped_skew_pairs.wrapping_add(1);
            if main.sof_timestamp_ns < uw.sof_timestamp_ns {
                self.pending_main = None;
            } else {
                self.pending_uw = None;
            }
            None
        }
    }
}
