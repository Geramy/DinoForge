//! Exact NVIDIA Tegra X1 (`T210` / `T210B01`) Nintendo Switch 1 `DC0`, `MIPI-DSI`,
//! `MIPI_CAL`, and `JDI` panel register initialization sequences.
//!
//! All register offsets are byte offsets from the respective peripheral base
//! (`DC0 = 0x5420_0000`, `DSI = 0x5430_0000`, `MIPI_CAL = 0x700E_3000`).

/// A `(byte_offset, value)` 32-bit MMIO register write entry.
pub type RegPair = (u16, u32);

/// Initial `DC0` controller reset/configuration sequence before DSI bringup.
pub const DC_INIT_CONFIG: &[RegPair] = &[
    (0x0100, 0x0000_0000), // DC_CMD_STATE_ACCESS = ASSEMBLY
    (0x010C, 0x0000_0454), // DC_CMD_REG_ACT_CONTROL = WIN_A..D_ACT_HCNTR_SEL
    (0x0104, 0x0000_0100), // GENERAL_UPDATE
    (0x0104, 0x0000_0001), // GENERAL_ACT_REQ
    (0x1200, 0x0000_0000), // DC_DISP_DC_MCCIF_FIFOCTRL
    (0x100C, 0x0000_0000), // DC_DISP_DISP_MEM_HIGH_PRIORITY
    (0x1010, 0x0000_0000), // DC_DISP_DISP_MEM_HIGH_PRIORITY_TIMER
    (0x00D8, 0x0005_0155), // DC_CMD_DISPLAY_POWER_CONTROL = PW0..4 | PM0..1
    (0x0004, 0x0000_0100), // DC_CMD_GENERAL_INCR_SYNCPT_CNTRL = NO_STALL
    (0x00A0, 0x0000_0109), // DC_CMD_CONT_SYNCPT_VSYNC = ENABLE | INDX(9)
    (0x0104, 0x0000_1F00), // GENERAL | WIN_A..D UPDATE
    (0x0104, 0x0000_001F), // GENERAL | WIN_A..D ACT_REQ
    (0x0108, 0x0000_00F0), // WINDOW_A..D_SELECT
    (0x1C00, 0x0000_0000), // DC_WIN_WIN_OPTIONS = 0
    (0x1C38, 0x0000_0000), // DC_WIN_DV_CONTROL = 0
    (0x1844, 0x0000_00F0), // DC_WINC_CSC_YOF
    (0x1848, 0x0000_012A), // DC_WINC_CSC_KYRGB
    (0x184C, 0x0000_0000), // DC_WINC_CSC_KUR
    (0x1850, 0x0000_0198), // DC_WINC_CSC_KVR
    (0x1854, 0x0000_039B), // DC_WINC_CSC_KUG
    (0x1858, 0x0000_032F), // DC_WINC_CSC_KVG
    (0x185C, 0x0000_0204), // DC_WINC_CSC_KUB
    (0x1860, 0x0000_0000), // DC_WINC_CSC_KVB
    (0x10C0, 0x0000_0008), // DC_DISP_DISP_COLOR_CONTROL = BASE_COLOR_SIZE_888
    (0x10BC, 0x0000_0000), // DC_DISP_DISP_INTERFACE_CONTROL = DF1P1C
    (0x0C1C, 0x0100_0000), // DC_COM_PIN_OUTPUT_POLARITY(1) = LSC0_LOW
    (0x0C24, 0x0000_0000), // DC_COM_PIN_OUTPUT_POLARITY(3)
    (0x1390, 0x0000_0000), // DC_DISP_BLEND_BACKGROUND_COLOR
    (0x0C00, 0x0000_0000), // DC_COM_CRC_CONTROL
    (0x0104, 0x0000_1F00), // GENERAL | WIN_A..D UPDATE
    (0x0104, 0x0000_001F), // GENERAL | WIN_A..D ACT_REQ
    (0x1C58, 0x0100_00FF), // DC_WINBUF_BLEND_LAYER_CONTROL = BYPASS | DEPTH(255)
    (0x00C4, 0x0000_0000), // DC_CMD_DISPLAY_COMMAND_OPTION0
    (0x1008, 0x0000_0000), // DC_DISP_DISP_WIN_OPTIONS
    (0x00C8, 0x0000_0000), // DC_CMD_DISPLAY_COMMAND = STOP
    (0x0104, 0x0000_1F00), // GENERAL | WIN_A..D UPDATE
    (0x0104, 0x0000_001F), // GENERAL | WIN_A..D ACT_REQ
];

/// DSI packet-sequencer reset part 0 (before `DSI_INIT_SEQ_DATA_15`).
pub const DSI_SEQ_PKT_RESET_0: &[RegPair] = &[
    (0x0028, 0), (0x0030, 0), (0x0034, 0), (0x0038, 0),
    (0x006C, 0), (0x0070, 0), (0x0074, 0), (0x0078, 0),
];

/// DSI packet-sequencer reset part 1 (after `DSI_INIT_SEQ_DATA_15`).
pub const DSI_SEQ_PKT_RESET_1: &[RegPair] = &[
    (0x00CC, 0),
    (0x008C, 0), (0x0094, 0), (0x009C, 0), (0x00A4, 0), (0x00AC, 0), (0x00B4, 0),
    (0x0090, 0), (0x0098, 0), (0x00A0, 0), (0x00A8, 0), (0x00B0, 0), (0x00B8, 0),
    (0x0040, 0),
];

/// T210B01 (Mariko) DSI pad trimmer reset sequence.
pub const DSI_INIT_PADS_T210B01: &[RegPair] = &[
    (0x013C, 0), (0x0140, 0), (0x0144, 0), (0x0148, 0),
    (0x014C, 0), (0x0150, 0), (0x0154, 0),
];

/// DSI initial 19.2 MHz PHY timing + power-up sequence.
pub const DSI_INIT_CONFIG: &[RegPair] = &[
    (0x0130, 0),           // DSI_PAD_CONTROL_CD
    (0x0044, 24),          // DSI_SOL_DELAY
    (0x0048, 480),         // DSI_MAX_THRESHOLD
    (0x004C, 0),           // DSI_TRIGGER
    (0x0068, 0),           // DSI_INIT_SEQ_CONTROL
    (0x00D0, 0), (0x00D4, 0), (0x00D8, 0), (0x00DC, 0), // DSI_PKT_LEN_0_1..6_7
    (0x013C, 0),           // DSI_PAD_CONTROL_1
    (0x00F0, 0x0607_0603), // DSI_PHY_TIMING_0
    (0x00F4, 0x040A_0E05), // DSI_PHY_TIMING_1
    (0x00F8, 0x0003_0109), // DSI_PHY_TIMING_2
    (0x00FC, 0x0019_0A14), // DSI_BTA_TIMING
    (0x0110, 0x2000_FFFF), // DSI_TIMEOUT_0
    (0x0114, 0x0765_2000), // DSI_TIMEOUT_1
    (0x0118, 0),           // DSI_TO_TALLY
    (0x012C, 0),           // DSI_PAD_CONTROL_0 (power up)
    (0x002C, 1),           // DSI_POWER_CONTROL_ENABLE
];

/// DSI 50 MHz Low-Power (LP) command-mode PHY timings and host control.
pub const DSI_TIMING_LP_CONFIG: &[RegPair] = &[
    (0x013C, 0),           // DSI_PAD_CONTROL_1
    (0x00F0, 0x0607_0603), // DSI_PHY_TIMING_0
    (0x00F4, 0x040A_0E05), // DSI_PHY_TIMING_1
    (0x00F8, 0x0003_0118), // DSI_PHY_TIMING_2 (LP 50 MHz)
    (0x00FC, 0x0019_0A14), // DSI_BTA_TIMING
    (0x0110, 0x2000_FFFF), // DSI_TIMEOUT_0
    (0x0114, 0x1343_2000), // DSI_TIMEOUT_1
    (0x0118, 0),           // DSI_TO_TALLY
    (0x003C, 0x0010_2003), // DSI_HOST_CONTROL = CRC_RESET | TX_TRIG_HOST | CS | ECC
    (0x0040, 0x0000_0031), // DSI_CONTROL = LANES(3) | HOST_ENABLE
    (0x002C, 1),           // DSI_POWER_CONTROL_ENABLE
    (0x0048, 64),          // DSI_MAX_THRESHOLD
    (0x004C, 0),           // DSI_TRIGGER
    (0x0050, 0),           // DSI_TX_CRC
    (0x0068, 0),           // DSI_INIT_SEQ_CONTROL
];

/// Switch 1 `JDI LPM062M326A / LAM062M109A` (0x10) MIPI-DCS initialization sequence.
pub const DSI_PANEL_INIT_JDI: &[RegPair] = &[
    (0x0028, 0x0000_0439), (0x0028, 0x9483_FFB9), (0x004C, 0x02),
    (0x0028, 0x0000_BD15), (0x004C, 0x02),
    (0x0028, 0x0000_1939), (0x0028, 0xAAAA_AAD8), (0x0028, 0xAAAA_AAEB),
    (0x0028, 0xAAEB_AAAA), (0x0028, 0xAAAA_AAAA), (0x0028, 0xAAAA_AAEB),
    (0x0028, 0xAAEB_AAAA), (0x0028, 0x0000_00AA), (0x004C, 0x02),
    (0x0028, 0x0001_BD15), (0x004C, 0x02),
    (0x0028, 0x0000_2739), (0x0028, 0xFFFF_FFD8), (0x0028, 0xFFFF_FFFF),
    (0x0028, 0xFFFF_FFFF), (0x0028, 0xFFFF_FFFF), (0x0028, 0xFFFF_FFFF),
    (0x0028, 0xFFFF_FFFF), (0x0028, 0xFFFF_FFFF), (0x0028, 0xFFFF_FFFF),
    (0x0028, 0xFFFF_FFFF), (0x0028, 0x00FF_FFFF), (0x004C, 0x02),
    (0x0028, 0x0002_BD15), (0x004C, 0x02),
    (0x0028, 0x0000_0F39), (0x0028, 0xFFFF_FFD8), (0x0028, 0xFFFF_FFFF),
    (0x0028, 0xFFFF_FFFF), (0x0028, 0x00FF_FFFF), (0x004C, 0x02),
    (0x0028, 0x0000_BD15), (0x004C, 0x02),
    (0x0028, 0x0006_D915), (0x004C, 0x02),
    (0x0028, 0x0000_0439), (0x0028, 0x0000_00B9), (0x004C, 0x02),
];

/// DSI 234 MHz High-Speed (HS) video non-burst non-EoT packet sequence.
pub const DSI_SEQ_PKT_VIDEO_HS_CONFIG: &[RegPair] = &[
    (0x013C, 0),           // DSI_PAD_CONTROL_1
    (0x00F0, 0x0607_0603), // DSI_PHY_TIMING_0
    (0x00F4, 0x040A_0E05), // DSI_PHY_TIMING_1
    (0x00F8, 0x0003_0172), // DSI_PHY_TIMING_2 (HS 234 MHz)
    (0x00FC, 0x0019_0A14), // DSI_BTA_TIMING
    (0x0110, 0x2000_0A40), // DSI_TIMEOUT_0
    (0x0114, 0x5A2F_2000), // DSI_TIMEOUT_1
    (0x0118, 0),           // DSI_TO_TALLY
    (0x008C, 0x4000_0208), // DSI_PKT_SEQ_0_LO
    (0x009C, 0x4000_0308), // DSI_PKT_SEQ_2_LO
    (0x00AC, 0x4000_0308), // DSI_PKT_SEQ_4_LO
    (0x0094, 0x4000_0308), // DSI_PKT_SEQ_1_LO
    (0x00A4, 0x3F3B_2B08), // DSI_PKT_SEQ_3_LO
    (0x00A8, 0x0000_02CC), // DSI_PKT_SEQ_3_HI
    (0x00B4, 0x3F3B_2B08), // DSI_PKT_SEQ_5_LO
    (0x00B8, 0x0000_02CC), // DSI_PKT_SEQ_5_HI
    (0x00D0, (206 << 16) | 0),      // DSI_PKT_LEN_0_1
    (0x00D4, (2160 << 16) | 418),   // DSI_PKT_LEN_2_3 (720 * 3 BPP = 2160)
    (0x00D8, 400),                  // DSI_PKT_LEN_4_5
    (0x00DC, 400),                  // DSI_PKT_LEN_6_7
    (0x003C, 0),                    // DSI_HOST_CONTROL
];

/// DSI HS video host-mode enable sequence.
pub const DSI_HOST_MODE_CONFIG: &[RegPair] = &[
    (0x004C, 0),           // DSI_TRIGGER
    (0x0040, 0),           // DSI_CONTROL
    (0x0044, 6),           // DSI_SOL_DELAY
    (0x0048, 480),         // DSI_MAX_THRESHOLD
    (0x002C, 1),           // DSI_POWER_CONTROL_ENABLE
    (0x0040, 0x0010_3032), // HS_CLK_CTRL | FORMAT(3) | LANES(3) | VIDEO_ENABLE
    (0x003C, 0x0000_0033), // HS | FIFO_SEL | CS | ECC
    (0x0040, 0x0010_3032), // HS_CLK_CTRL | FORMAT(3) | LANES(3) | VIDEO_ENABLE
    (0x003C, 0x0000_0003), // TX_TRIG_SOL | CS | ECC
    (0x003C, 0x0000_0023), // HS | TX_TRIG_SOL | CS | ECC
];

/// `MIPI_CAL` (`0x700E_3000`) pre-calibration clear sequence.
pub const MIPI_PAD_CAL_CONFIG: &[RegPair] = &[
    (0x60, 0), (0x08, 0xF3F1_0000), (0x58, 0), (0x60, 0),
];

/// T210 (Erista) DSI pad pre-emphasis calibration registers.
pub const DSI_PAD_CAL_T210: &[RegPair] = &[
    (0x013C, 0), (0x0140, 0), (0x0144, 0x0000_3333), (0x0148, 0),
];

/// T210B01 (Mariko) DSI pad pre-emphasis calibration registers.
pub const DSI_PAD_CAL_T210B01: &[RegPair] = &[
    (0x013C, 0), (0x0140, 0), (0x0144, 0),
    (0x0148, 0x0007_7777), (0x014C, 0x0007_7777), (0x0150, 0x0000_1111), (0x0154, 0),
];

/// T210 (Erista) `MIPI_CAL` DSIA/DSIB production calibration offsets.
pub const MIPI_DSI_CAL_PROD_T210: &[RegPair] = &[
    (0x38, 0x0020_0200), (0x3C, 0x0020_0200),
    (0x64, 0x0020_0002), (0x68, 0x0020_0002),
];

/// T210B01 (Mariko) `MIPI_CAL` DSIA/DSIB production calibration offsets.
pub const MIPI_DSI_CAL_PROD_T210B01: &[RegPair] = &[
    (0x38, 0x0020_0006), (0x3C, 0x0020_0006),
    (0x64, 0x0026_0000), (0x68, 0x0026_0000),
];

/// Unused `MIPI_CAL` lane offsets zeroed before triggering calibration.
pub const MIPI_DSI_CAL_UNUSED: &[RegPair] = &[
    (0x14, 0), (0x18, 0), (0x1C, 0), (0x20, 0), (0x24, 0), (0x28, 0),
    (0x40, 0), (0x44, 0), (0x68, 0), (0x70, 0), (0x74, 0),
];

/// `DC0` `720×1280 @ 60 Hz` Switch 1 video timing and continuous-display start sequence.
pub const DC_VIDEO_MODE_CONFIG: &[RegPair] = &[
    (0x1014, 0x0000_0000),             // DC_DISP_DISP_TIMING_OPTIONS = VSYNC_H(0)
    (0x1018, (1 << 16) | 0),           // DC_DISP_REF_TO_SYNC
    (0x101C, (1 << 16) | 72),          // DC_DISP_SYNC_WIDTH
    (0x1020, (9 << 16) | 72),          // DC_DISP_BACK_PORCH
    (0x1028, (10 << 16) | 136),        // DC_DISP_FRONT_PORCH
    (0x1024, (1280 << 16) | 720),      // DC_DISP_ACTIVE = 720x1280
    (0x10C4, (1 << 16) | 1),           // DC_DISP_SHIFT_CLOCK_OPTIONS
    (0x0C0C, 0x0000_0000),             // DC_COM_PIN_OUTPUT_ENABLE(1)
    (0x10C8, (1 << 2) | 1),            // DC_DISP_DATA_ENABLE_OPTIONS
    (0x00C8, 1 << 5),                  // DC_CMD_DISPLAY_COMMAND = CONTINUOUS
    (0x0104, 1 << 8), (0x0104, 1 << 0),
    (0x0104, 1 << 8), (0x0104, 1 << 0),
    (0x0000, (3 << 8) | 1), (0x0000, (3 << 8) | 1),
    (0x0104, 1 << 8), (0x0104, 1 << 0),
];
