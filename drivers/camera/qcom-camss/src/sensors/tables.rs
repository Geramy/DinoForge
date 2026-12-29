use super::types::*;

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

use crate::cci::{CciMaster};
use crate::csiphy::{
    CsiPhyIndex, MipiPhyMode, RawPixelFormat,
    TfeCsidIndex,
};
use crate::isp::{BayerPattern};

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

