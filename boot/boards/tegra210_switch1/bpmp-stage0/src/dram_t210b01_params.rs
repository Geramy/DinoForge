//! Compact 204 MHz LPDDR4X BCT parameter tables for NVIDIA Tegra210B01 (`T210B01` Mariko).
//!
//! Covers all Switch V2 (`Iowa`), Switch Lite (`Hoag`), and Switch OLED (`Aula`) Samsung,
//! Hynix, and Micron 4 GiB / 8 GiB LPDDR4X DRAM IDs (`0..=34`) via the compact base table
//! plus per-code delta patches.

use super::RegPatch;

// Mariko `sdram_codes_mariko` bitmasks (`1u16 << dram_code`)
const CC_8GB_SAM_MGCJ: u16 = 1 << 1;
const CC_4GB_MIC_WTE: u16 = 1 << 2;
const CC_4GB_SAM_AA: u16 = 1 << 3;
const CC_8GB_SAM_AA: u16 = 1 << 4;
const CC_4GB_SAM_AB: u16 = 1 << 5;
const CC_4GB_MIC_WTF: u16 = 1 << 6;
const CC_4GB_HYN_NEE: u16 = 1 << 7;
const CC_4GB_HYN_C: u16 = 1 << 8;
const CC_4GB_MIC_WTB: u16 = 1 << 9;

const CC_PMACRO_IB: u16 = CC_8GB_SAM_MGCJ;
const CC_PUPD_VPR: u16 = CC_8GB_SAM_MGCJ
    | CC_4GB_MIC_WTE
    | CC_4GB_SAM_AA
    | CC_8GB_SAM_AA
    | CC_4GB_MIC_WTF
    | CC_4GB_HYN_NEE
    | CC_4GB_HYN_C
    | CC_4GB_MIC_WTB
    | CC_4GB_SAM_AB;
const CC_DSR: u16 = CC_4GB_MIC_WTE
    | CC_4GB_SAM_AA
    | CC_4GB_MIC_WTF
    | CC_4GB_HYN_NEE
    | CC_4GB_HYN_C
    | CC_4GB_MIC_WTB
    | CC_4GB_SAM_AB;
const CC_QUSE: u16 = CC_8GB_SAM_MGCJ
    | CC_4GB_SAM_AA
    | CC_8GB_SAM_AA
    | CC_4GB_MIC_WTF
    | CC_4GB_HYN_NEE
    | CC_4GB_HYN_C
    | CC_4GB_MIC_WTB
    | CC_4GB_SAM_AB;
const CC_FAW: u16 = CC_8GB_SAM_AA | CC_4GB_MIC_WTF | CC_4GB_HYN_NEE | CC_4GB_MIC_WTB;
pub(crate) const CC_8GB_MASK: u16 = CC_8GB_SAM_MGCJ | CC_8GB_SAM_AA;

/// Maps Mariko DRAM ID (`0..=34`) to compact patch code (`0..=9`).
pub(crate) const B01_DRAM_ENCODING: [u8; 35] = [
    0, 0, 0, 7, 0, 7, 7, 0, 0, 1, 0, 2, 0, 1, 0, 2, 0, 3, 4, 3, 5, 5, 5, 4, 3, 6, 6, 6, 4, 8, 8, 8,
    9, 9, 9,
];

// T210B01 BCT scalar parameters
pub(crate) const B01_EMC_CLK_SOURCE: u32 = 0x4018_8002; // PLLP_OUT0 / 2 = 204 MHz
pub(crate) const B01_EMC_CLK_SOURCE_DLL: u32 = 0x4000_0000;
pub(crate) const B01_PMC_VDDP_SEL: u32 = 0x0000_0001;
pub(crate) const B01_PMC_DDR_CNTRL: u32 = 0x0037_FF9F;
pub(crate) const B01_PMC_DDR_CFG: u32 = 0x0422_0100;
pub(crate) const B01_EMC_PMC_SCRATCH1: u32 = 0x4FAF_9FFF;
pub(crate) const B01_EMC_PMC_SCRATCH2: u32 = 0x7FFF_FFFF;
pub(crate) const B01_EMC_DBG_VAL: u32 = 0x0100_0C00;
pub(crate) const B01_EMC_DBG_WRITE_MUX: u32 = 0x0000_0001;
pub(crate) const B01_EMC_ZCAL_INTERVAL: u32 = 0x0006_4000;
pub(crate) const B01_EMC_ZCAL_WAIT_CNT: u32 = 0x0009_00CC;
pub(crate) const B01_EMC_ZCAL_MRW_CMD_BASE: u32 = 0x8051_004F;
pub(crate) const B01_EMC_ZCAL_INIT_DEV0: u32 = 0x8000_0001;
pub(crate) const B01_EMC_ZCAL_INIT_DEV1_8GB: u32 = 0x4000_0001;
pub(crate) const B01_EMC_PIN_GPIO_CFG: u32 = (3 << 16) | (3 << 12);
pub(crate) const B01_MC_EMEM_CFG_BASE: u32 = 0x0000_1000; // 4096 MiB

/// Phase 1: Early CMD/brick mapping, VTTGEN, and BG bias (before EMC clock source switch).
pub(crate) const B01_EMC_EARLY_MAP: &[(u16, u32)] = &[
    (0x584, 0x0000_3A3F), // EMC_FBIO_CFG7
    (0x380, 0x061B_0504), (0x384, 0x1C07_0302), (0x388, 0x0525_2523),
    (0x38C, 0x0A09_1D08), (0x390, 0x0D1E_0B24), (0x394, 0x0326_260C),
    (0x398, 0x231C_1B02), (0x39C, 0x0507_0403), (0x3A0, 0x0225_2506),
    (0x3A4, 0x0D1D_0B0A), (0x3A8, 0x1E09_0C08), (0x3AC, 0x0826_2624),
    (0x3B0, 0x9A07_0624), // EMC_CMD_MAPPING_BYTE
    (0xC80, 0x2809_1081), (0xC84, 0x44A5_3293), (0xC88, 0x7667_8A5B), // BRICK_MAPPING_0..2
    (0xC34, 0x0009_0000), (0xC38, 0x0010_3400), (0xCF0, 0x0000_0000), // VTTGEN_CTRL_0..2
    (0xC3C, 0x0000_0000), // EMC_PMACRO_BG_BIAS_CTRL_0
];

/// Phase 2: Swizzle, calibration, pad macros, T210B01 per-bit controls, PI, and DDLL trimmers.
pub(crate) const B01_EMC_PAD_PRE: &[(u16, u32)] = &[
    (0x5F0, 0x0000_0020), // EMC_CONFIG_SAMPLE_DELAY
    (0x5C8, 0x0CF3_0000), // EMC_FBIO_CFG8
    // Rank 0 & Rank 1 swizzle
    (0x404, 0x7654_3201), (0x408, 0x6532_4710), (0x40C, 0x2576_3410), (0x410, 0x2567_3401),
    (0x418, 0x3264_7501), (0x41C, 0x3456_7201), (0x420, 0x5674_2310), (0x424, 0x6732_4501),
    // Calibration impedance & autocal controls
    (0x30C, 0x0000_0030), // EMC_XM2COMPPADCTRL
    (0x578, 0x1600_1000), // EMC_XM2COMPPADCTRL2
    (0x2F4, 0x0090_1000), // EMC_XM2COMPPADCTRL3
    (0x458, 0x0000_0000), // EMC_AUTO_CAL_CONFIG2 (patched)
    (0x45C, 0x0088_0000), // EMC_AUTO_CAL_CONFIG3
    (0x5B0, 0x0088_0000), // EMC_AUTO_CAL_CONFIG4
    (0x5B4, 0x0000_1220), // EMC_AUTO_CAL_CONFIG5
    (0x5CC, 0x0088_0000), // EMC_AUTO_CAL_CONFIG6
    (0x574, 0x0088_0000), // EMC_AUTO_CAL_CONFIG7
    (0x2DC, 0x0088_0000), // EMC_AUTO_CAL_CONFIG8
    // Termination & drive strength
    (0xC48, 0x3F3F_3F3F), (0xC70, 0x3F3F_3F3F), (0xC74, 0x3F3F_3F3F),
    (0xC4C, 0x0000_1220), (0xC78, 0x0000_0804), (0x464, 0xC1E0_0302), (0xC44, 0x0050_5050),
    // DLL config & barrelshift
    (0x5E4, 0x1F13_4120), (0x5E8, 0x0001_0014), (0x2C8, 0x000F_3701),
    (0x588, 0x0024_9249), (0x58C, 0x0024_9249), (0x594, 0x0000_0000), (0x598, 0x0000_0000),
    (0x59C, 0x0000_0000), (0x5A0, 0x0000_0000), (0x5A4, 0x0000_0012), (0x5A8, 0x0000_0012),
    (0x5AC, 0x0000_0000), (0x5B8, 0x0000_0000), (0x5BC, 0x0000_0000), (0x5C4, 0x0000_0000),
    // Pad macro controls & termination
    (0x330, 0x0000_0000), (0xC40, 0x0000_0000), (0x318, 0x0000_0000), (0x334, 0x0000_0000),
    (0x31C, 0x0000_0000), (0xC54, 0x0505_0003), (0xC50, 0x0500_0000), (0xC64, 0x0000_0421),
    (0xC5C, 0x0000_0210), (0xC58, 0x0000_2000), (0xC60, 0x0000_0000),
    // Pad macro pins/bytes
    (0x49C, 0x0000_0040), // EMC_CFG_3
    (0x720, 0x1000_0000), (0x724, 0x0000_0000), (0x728, 0x0000_0000),
    (0x72C, 0x0000_0000), (0x730, 0x0040_0080), (0x734, 0x0080_1004), // TX_PWRD_4/5 patched 8GB
    (0x740, 0x0000_0000), (0x744, 0x0000_0000), (0x748, 0x0000_0000),
    (0x74C, 0x0000_0000), (0x750, 0x0000_0000), (0x754, 0x0000_0000),
    // T210B01 per-bit FGCG / RFU / RFU1 & PI controls
    (0xD40, 0x0000_0000), (0xD44, 0x0000_0000), (0xD48, 0x0000_0000),
    (0xD4C, 0x0000_0000), (0xD50, 0x0000_0000), (0xD54, 0x0000_0000),
    (0xD60, 0x0000_0000), (0xD64, 0x0000_0000), (0xD68, 0x0000_0000),
    (0xD6C, 0x0000_0000), (0xD70, 0x0000_0000), (0xD74, 0x0000_0000),
    (0xD80, 0x0000_0000), (0xD84, 0x0000_0000), (0xD88, 0x0000_0000),
    (0xD8C, 0x0000_0000), (0xD90, 0x0000_0000), (0xD94, 0x0000_0000),
    (0x110, 0x0000_1010), // EMC_PMACRO_DATA_PI_CTRL_B01
    (0x114, 0x0000_1010), // EMC_PMACRO_CMD_PI_CTRL_B01
    // DDLL bypass/power, cmd ctrl, inbound VREF
    (0x760, 0xEF00_EF00), (0x770, 0x0000_0000), (0x774, 0x0000_0000), (0x778, 0x1C1C_1C1C),
    (0x780, 0x0000_0000), (0x784, 0x0000_0000), (0x788, 0x0000_0000),
    (0xBE0, 0x2929_2929), (0xBE4, 0x2929_2929), // IB_VREF_DQ_0..1 (patched MGCJ 8GB)
    (0xBF0, 0x2929_2929), (0xBF4, 0x2929_2929), (0xCF4, 0x0000_0078),
    // QUSE DDLL trimmers (Rank 0 & Rank 1)
    (0x600, 0x0000_0000), (0x604, 0x0000_0000), (0x608, 0x0000_0000),
    (0x60C, 0x0000_0000), (0x610, 0x0000_0000), (0x614, 0x0000_0000),
    (0x620, 0x0000_0000), (0x624, 0x0000_0000), (0x628, 0x0000_0000),
    (0x62C, 0x0000_0000), (0x630, 0x0000_0000), (0x634, 0x0000_0000),
    // Outbound DQ DDLL trimmers (Rank 0 & Rank 1)
    (0x640, 0x0000_0000), (0x644, 0x0000_0000), (0x648, 0x0000_0000),
    (0x64C, 0x0000_0000), (0x650, 0x000D_0016), (0x654, 0x0017_000B),
    (0x660, 0x0000_0000), (0x664, 0x0000_0000), (0x668, 0x0000_0000),
    (0x66C, 0x0000_0000), (0x670, 0x000D_0016), (0x674, 0x0017_000B),
    // Outbound DQS DDLL trimmers (Rank 0 & Rank 1)
    (0x680, 0x0045_0043), (0x684, 0x0043_0045), (0x688, 0x0047_0046),
    (0x68C, 0x0046_0041), (0x690, 0x0003_000C), (0x694, 0x000D_0000),
    (0x6A0, 0x0045_0043), (0x6A4, 0x0043_0045), (0x6A8, 0x0047_0046),
    (0x6AC, 0x0046_0041), (0x6B0, 0x0003_000C), (0x6B4, 0x000D_0000),
    // Inbound DQS DDLL trimmers (Rank 0 & Rank 1; patched MGCJ 8GB)
    (0x6C0, 0x0028_0028), (0x6C4, 0x0028_0028), (0x6C8, 0x0028_0028), (0x6CC, 0x0028_0028),
    (0x6E0, 0x0028_0028), (0x6E4, 0x0028_0028), (0x6E8, 0x0028_0028), (0x6EC, 0x0028_0028),
    // Command DDLL trimmers + periodic offset
    (0xC00, 0x0016_0016), (0xC04, 0x000D_000D), (0xC08, 0x000B_000B),
    (0xC0C, 0x0017_0017), (0xC10, 0x0000_0016),
    (0xC20, 0x0000_0000), (0xC24, 0x0000_0000), (0xC28, 0x0000_0000),
    (0xCE8, 0x0000_0000), // EMC_PMACRO_DDLL_PERIODIC_OFFSET
];

/// Phase 3: MC VPR, SDRAM geometry, bank swizzle, carveouts, and arbiter for T210B01.
pub(crate) const B01_MC_CONFIG: &[(u16, u32)] = &[
    (0x648, 0xFFF0_0000), (0x978, 0x0000_0000), (0x64C, 0x0000_0000),
    (0x418, 0xE4FA_CB43), (0x590, 0x0600_FED3), (0x984, 0x2A80_0000), (0x988, 0x0000_0002),
    (0x054, 0x0000_0000), // MC_EMEM_ADR_CFG (1 rank; patched 8GB)
    (0x058, 0x0008_0302), // MC_EMEM_ADR_CFG_DEV0
    (0x05C, 0x0008_0302), // MC_EMEM_ADR_CFG_DEV1
    (0x060, 0xFFFF_2400), // MC_EMEM_ADR_CFG_CHANNEL_MASK
    (0x064, 0x6E57_4400), (0x068, 0x3972_2800), (0x06C, 0x4B9C_1000),
    (0x050, B01_MC_EMEM_CFG_BASE), // MC_EMEM_CFG (patched 8GB)
    (0x670, 0xFFF0_0000), (0x9D4, 0x0000_0000), (0x674, 0x0000_0000),
    (0x9A0, 0xFFF0_0000), (0x9A8, 0x0000_0000), (0x9A4, 0x0000_0000),
    (0x090, 0x0800_0001), (0x094, 0x8000_004C), (0x6F0, 0x000A_1020), (0x6F4, 0x8000_1028),
    (0x098, 0x0000_0001), (0x09C, 0x0000_0000), (0x0A0, 0x0000_0003), (0x0A4, 0x0000_0001),
    (0x0A8, 0x0000_0002), // MC_EMEM_ARB_TIMING_FAW (patched)
    (0x0AC, 0x0000_0001), (0x0B0, 0x0000_0002), (0x0B4, 0x0000_0005),
    (0x0B8, 0x0000_0001), // MC_EMEM_ARB_TIMING_R2R (patched 8GB)
    (0x0BC, 0x0000_0001), (0x6C4, 0x0000_0008), (0x0C0, 0x0000_0004), (0x0C4, 0x0000_0005),
    (0x6C0, 0x0000_0007), // MC_EMEM_ARB_TIMING_RFCPB
    (0x0D0, 0x0202_0000), // MC_EMEM_ARB_DA_TURNS (patched 8GB)
    (0x0D4, 0x0003_0201), (0x0D8, 0x72A3_0504), (0x0DC, 0x7000_0F0F), (0x0C8, 0x0000_0000),
    (0x0E0, 0x001F_0000), (0x0E8, 0x1000_0000), (0x968, 0x0000_0000), (0x0EC, 0xFF00_FF00),
    (0x9DC, 0x0000_0001),
];

/// Phase 4: EMC geometry and pad auto-calibration launch.
pub(crate) const B01_EMC_AUTOCAL_PRE: &[(u16, u32)] = &[
    (0x010, 0x0000_0000), // EMC_ADR_CFG (1 rank; patched 8GB)
    (0x140, 0x0000_0000), // EMC_CLKEN_OVERRIDE
    (0x700, 0x0404_0404), (0x704, 0x0404_0404), (0x708, 0x0404_0404),
    (0x2F8, 0xB3C5_BCBC), // EMC_AUTO_CAL_VREF_SEL_0 (patched)
    (0x300, 0x0000_9E3C), // EMC_AUTO_CAL_VREF_SEL_1
    (0x2A8, 0x001F_FFFF), // EMC_AUTO_CAL_INTERVAL
    (0x2A4, 0xA01A_51D8), // EMC_AUTO_CAL_CONFIG
];

/// Phase 5a: T210B01 EMC timing registers before read FIFO reset (`EMC_QRST`).
pub(crate) const B01_EMC_TIMINGS_1: &[(u16, u32)] = &[
    (0x42C, 0x0000_0000), // EMC_AUTO_CAL_CONFIG9_B01
    (0x2B8, 0x0011_0825), (0x560, 0x0FFF_0000), (0x55C, 0x0FFF_0000), (0x554, 0x0000_0000),
    (0x0F0, 0x1000_4408), (0x0F4, 0x0600_0404), (0x0C8, 0x00CC_0010), (0x0C4, 0x0033_000A),
    (0x104, 0x9160_A00D), (0x02C, 0x0000_000D), (0x030, 0x0000_003A), (0x590, 0x0000_001D),
    (0x580, 0x0000_0000), (0x0C0, 0x0000_0000), (0x034, 0x0000_0009), (0x038, 0x0000_0004),
    (0x0AC, 0x0000_0004),
    (0x0BC, 0x0000_0017), (0x0F8, 0x0000_0015), (0x0FC, 0x0000_0017), // TRTM/TWTM/TRATM_B01
    (0x108, 0x0000_001B), (0x10C, 0x0000_0000), // TWATM/TR2REF_B01
    (0x144, 0x0000_0000), (0x148, 0x0000_0000), (0x03C, 0x0000_000B), (0x040, 0x0000_000D),
    (0x044, 0x0000_0008), (0x048, 0x0000_000B), (0x5C0, 0x0000_0020), (0x04C, 0x0000_0006),
    (0x050, 0x0000_0006), (0x054, 0x0000_0006), (0x058, 0x0000_0003), (0x0B8, 0x0000_0000),
    (0x05C, 0x0000_0004), (0x4E0, 0x0000_0006), (0x498, 0x0000_0002), (0x494, 0x0000_0000),
    (0x2D0, 0x0000_0004), (0x490, 0x0000_0008), (0x48C, 0x0000_000E),
    (0x060, 0x0000_0005), // EMC_QUSE (patched)
    (0x568, 0x0000_0006), // EMC_QUSE_WIDTH (patched)
    (0x468, 0x0000_0000), (0x46C, 0x0000_0000),
    (0x14C, 0x0000_0002), // EMC_EINPUT (patched)
    (0x150, 0x0000_000D), // EMC_EINPUT_DURATION (patched)
    (0x154, 0x0000_0001), (0x56C, 0x8000_0000),
    (0x008, B01_EMC_DBG_VAL), // EMC_DBG
];

/// Phase 5b: Remaining T210B01 EMC timings, DSR VTTGEN, and pipe bypass config.
pub(crate) const B01_EMC_TIMINGS_2: &[(u16, u32)] = &[
    (0x068, 0x0000_0012), (0x06C, 0x0000_0018), (0x2CC, 0x0000_001A),
    (0x2D8, 0x0000_0016), (0x2D4, 0x0000_0018), (0x564, 0x0000_000A),
    (0x070, 0x0000_0304), (0x074, 0x0000_0000), (0x3DC, 0x0000_00C1),
    (0x078, 0x0000_0008), (0x07C, 0x0000_0008), (0x080, 0x0000_0003), (0x084, 0x0000_000A),
    (0x088, 0x0000_0003), (0x08C, 0x0000_0014), (0x11C, 0x0000_0005), (0x118, 0x0000_0002),
    (0x0B4, 0x0000_000D), (0x090, 0x0000_003B), (0x3E4, 0x0000_003B), (0x094, 0x0000_0005),
    (0x158, 0x0000_0005), (0x15C, 0x0000_0004),
    (0x098, 0x0000_0009), // EMC_TFAW (patched)
    (0x09C, 0x0000_0005), (0x0A0, 0x0000_0004), (0x0A4, 0x0000_0009), (0x0A8, 0x0000_031C),
    (0x0B0, 0x0000_0000), (0x2BC, 0x002C_00A0), (0x2C0, 0x0000_8000),
    (0x100, 0x0000_0010), (0x120, 0xFF00_FF00),
    (0x440, B01_EMC_PMC_SCRATCH1), (0x444, B01_EMC_PMC_SCRATCH2), (0x448, 0x4036_D71F),
    (0x124, 0x0000_0000), (0x480, 0x0000_0000),
    (0xC6C, 0x0000_0009), // EMC_PMACRO_DSR_VTTGEN_CTRL_0_B01
    (0x00C, 0x03C0_0000), // EMC_CFG pipe bypass
];

/// Phase 6: LPDDR4X Mode Register Writes (1-rank base; patched to 2-rank for 8 GiB SKUs).
pub(crate) const B01_EMC_MRW_SEQ: &[(u16, u32)] = &[
    (0x134, 0x8802_0000), // EMC_MRW2  (MR2)
    (0x0E8, 0x8801_0004), // EMC_MRW   (MR1)
    (0x138, 0x880D_0000), // EMC_MRW3  (MR13)
    (0x13C, 0xC000_0000), // EMC_MRW4
    (0x4A4, 0x8803_3131), // EMC_MRW6  (MR3)
    (0x4C4, 0x8816_1616), // EMC_MRW14 (MR22, patched)
    (0x4AC, 0x880B_0000), // EMC_MRW8  (MR11)
    (0x4BC, 0x8C0D_0808), // EMC_MRW12 (MR13 VRCG=1)
    (0x4B0, 0x8C0E_5D5D), // EMC_MRW9  (MR14 VREF-DQ)
    (0x4C0, 0x8C0D_0000), // EMC_MRW13 (MR13 VRCG=0)
];

/// Phase 7: Post-refresh T210B01 EMC power saving and swizzle lock.
pub(crate) const B01_EMC_POST_REF: &[(u16, u32)] = &[
    (0x3E0, 0x0000_0713), // EMC_DYN_SELF_REF_CONTROL (patched)
    (0x00C, 0xF320_0000), // EMC_CFG (final)
    (0x310, 0x8020_221F), // EMC_FDPD_CTRL_DQ
    (0x314, 0x0220_F40F), // EMC_FDPD_CTRL_CMD
    (0x3D8, 0x0004_000C), // EMC_SEL_DPD_CTRL
    (0x100, 0x0000_0012), // EMC_FBIO_SPARE | BIT(1)
];

/// Per-code EMC overrides for T210B01 (`sdram_cfg_vendor_patches_t210b01`).
pub(crate) const B01_EMC_PATCHES: &[RegPatch] = &[
    RegPatch { mask: CC_PMACRO_IB, offset: 0xBE0, value: 0x3535_3535 },
    RegPatch { mask: CC_PMACRO_IB, offset: 0xBE4, value: 0x3535_3535 },
    RegPatch { mask: CC_PMACRO_IB, offset: 0x6C0, value: 0x0010_0010 },
    RegPatch { mask: CC_PMACRO_IB, offset: 0x6C4, value: 0x0010_0010 },
    RegPatch { mask: CC_PMACRO_IB, offset: 0x6C8, value: 0x0010_0010 },
    RegPatch { mask: CC_PMACRO_IB, offset: 0x6CC, value: 0x0010_0010 },
    RegPatch { mask: CC_PMACRO_IB, offset: 0x6E0, value: 0x0010_0010 },
    RegPatch { mask: CC_PMACRO_IB, offset: 0x6E4, value: 0x0010_0010 },
    RegPatch { mask: CC_PMACRO_IB, offset: 0x6E8, value: 0x0010_0010 },
    RegPatch { mask: CC_PMACRO_IB, offset: 0x6EC, value: 0x0010_0010 },
    RegPatch { mask: CC_PUPD_VPR, offset: 0x458, value: 0x0550_0000 },
    RegPatch { mask: CC_PUPD_VPR, offset: 0x2F8, value: 0xC9AF_BCBC },
    RegPatch { mask: CC_DSR, offset: 0x4C4, value: 0x8816_1414 },
    RegPatch { mask: CC_DSR, offset: 0x3E0, value: 0x8000_0713 },
    RegPatch { mask: CC_QUSE, offset: 0x060, value: 0x0000_0006 },
    RegPatch { mask: CC_QUSE, offset: 0x568, value: 0x0000_0005 },
    RegPatch { mask: CC_QUSE, offset: 0x14C, value: 0x0000_0003 },
    RegPatch { mask: CC_QUSE, offset: 0x150, value: 0x0000_000C },
    RegPatch { mask: CC_FAW, offset: 0x098, value: 0x0000_0008 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x010, value: 0x0000_0001 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x0E8, value: 0x0801_0004 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x134, value: 0x0802_0000 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x138, value: 0x080D_0000 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x4A4, value: 0x0803_3131 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x4AC, value: 0x080B_0000 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x4B0, value: 0x0C0E_5D5D },
    RegPatch { mask: CC_8GB_MASK, offset: 0x4BC, value: 0x0C0D_0808 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x4C0, value: 0x0C0D_0000 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x4C4, value: 0x0816_1414 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x2E8, value: 0x0051_004F },
    RegPatch { mask: CC_8GB_MASK, offset: 0x730, value: 0x0000_0000 },
    RegPatch { mask: CC_8GB_MASK, offset: 0x734, value: 0x0000_1000 },
];

/// Per-code MC overrides for T210B01 (`sdram_cfg_vendor_patches_t210b01`).
pub(crate) const B01_MC_PATCHES: &[RegPatch] = &[
    RegPatch { mask: CC_FAW, offset: 0x0A8, value: 0x0000_0001 }, // MC_EMEM_ARB_TIMING_FAW
    RegPatch { mask: CC_8GB_MASK, offset: 0x054, value: 0x0000_0001 }, // MC_EMEM_ADR_CFG (2 ranks)
    RegPatch { mask: CC_8GB_MASK, offset: 0x050, value: 0x0000_2000 }, // MC_EMEM_CFG (8 GiB)
    RegPatch { mask: CC_8GB_MASK, offset: 0x0B8, value: 0x0000_0002 }, // MC_EMEM_ARB_TIMING_R2R
    RegPatch { mask: CC_8GB_MASK, offset: 0x0D0, value: 0x0202_0001 }, // MC_EMEM_ARB_DA_TURNS
];
