//! Compact 204 MHz LPDDR4 BCT parameter tables for NVIDIA Tegra210 (`T210` Erista).
//!
//! Stores the base Samsung 4 GiB (`strap 0`) / Micron 4 GiB (`strap 2`) register tables in exact
//! hardware write order alongside compact per-strap override patches for Hynix (`straps 1, 3`),
//! Samsung 6 GiB (`strap 4`), and Samsung 8 GiB (`strap 7`).

use super::RegPatch;

// Strap bitmasks (`1u16 << strap_id`)
const STRAP_HYNIX_MASK: u16 = (1 << 1) | (1 << 3);
const STRAP_SAMSUNG_6GB: u16 = 1 << 4;
const STRAP_SAMSUNG_8GB: u16 = 1 << 7;

// T210 BCT scalar parameters
pub(crate) const T210_PLLM_BASE_DIV: u32 = (0x22 << 8) | 0x01; // N=34, M=1, P=0
pub(crate) const T210_EMC_CLK_SOURCE: u32 = 0x4018_8002; // PLLP_OUT0 / 2 = 204 MHz
pub(crate) const T210_EMC_CLK_SOURCE_DLL: u32 = 0x4000_0000;
pub(crate) const T210_PMC_VDDP_SEL: u32 = 0x0000_0001;
pub(crate) const T210_PMC_DDR_CNTRL: u32 = 0x0007_FF8B;
pub(crate) const T210_PMC_DDR_CFG: u32 = 0x0422_0100;
pub(crate) const T210_EMC_PMC_SCRATCH1: u32 = 0x4FAF_FFFF;
pub(crate) const T210_EMC_PMC_SCRATCH2: u32 = 0x7FFF_FFFF;
pub(crate) const T210_EMC_DBG_VAL: u32 = 0x0100_0C00;
pub(crate) const T210_EMC_DBG_WRITE_MUX: u32 = 0x0000_0001;
pub(crate) const T210_EMC_ZCAL_INTERVAL: u32 = 0x0006_4000;
pub(crate) const T210_EMC_ZCAL_WAIT_CNT: u32 = 0x0009_00CC;
pub(crate) const T210_EMC_ZCAL_MRW_CMD: u32 = 0x0051_004F;
pub(crate) const T210_EMC_ZCAL_INIT_DEV0: u32 = 0x8000_0001;
pub(crate) const T210_EMC_ZCAL_INIT_DEV1: u32 = 0x4000_0001;
pub(crate) const T210_EMC_PIN_GPIO_CFG: u32 = (3 << 16) | (3 << 12);
pub(crate) const T210_MC_EMEM_ARB_MISC0_BASE: u32 = 0x71C3_0504;
pub(crate) const T210_MC_EMEM_CFG_BASE: u32 = 0x0000_1000; // 4096 MiB

/// Phase 1: EMC VTT regulator pad macro control (`EMC_PMACRO_VTTGEN_CTRL_0..2`).
pub(crate) const T210_EMC_VTTGEN: &[(u16, u32)] = &[
    (0xC34, 0x0003_0808), // EMC_PMACRO_VTTGEN_CTRL_0
    (0xC38, 0x0001_5C00), // EMC_PMACRO_VTTGEN_CTRL_1
    (0xCF0, 0x0010_1010), // EMC_PMACRO_VTTGEN_CTRL_2
];

/// Phase 2: EMC CMD/brick mapping, swizzle, impedance/autocal, DLL, barrelshift, and trimmers.
pub(crate) const T210_EMC_PAD_PRE: &[(u16, u32)] = &[
    // CMD mapping (required before brick mapping to guarantee differential CK)
    (0x584, 0x0000_3BBF), // EMC_FBIO_CFG7
    (0x380, 0x061B_0504), // EMC_CMD_MAPPING_CMD0_0
    (0x384, 0x1C07_0302), // EMC_CMD_MAPPING_CMD0_1
    (0x388, 0x0525_2523), // EMC_CMD_MAPPING_CMD0_2
    (0x38C, 0x0A09_1D08), // EMC_CMD_MAPPING_CMD1_0
    (0x390, 0x0D1E_0B24), // EMC_CMD_MAPPING_CMD1_1
    (0x394, 0x0326_260C), // EMC_CMD_MAPPING_CMD1_2
    (0x398, 0x231C_1B02), // EMC_CMD_MAPPING_CMD2_0
    (0x39C, 0x0507_0403), // EMC_CMD_MAPPING_CMD2_1
    (0x3A0, 0x0225_2506), // EMC_CMD_MAPPING_CMD2_2
    (0x3A4, 0x0D1D_0B0A), // EMC_CMD_MAPPING_CMD3_0
    (0x3A8, 0x1E09_0C08), // EMC_CMD_MAPPING_CMD3_1
    (0x3AC, 0x0826_2624), // EMC_CMD_MAPPING_CMD3_2
    (0x3B0, 0x9A07_0624), // EMC_CMD_MAPPING_BYTE
    // Brick mapping & initial RFU1
    (0xC80, 0x2809_1081), // EMC_PMACRO_BRICK_MAPPING_0
    (0xC84, 0x44A5_3293), // EMC_PMACRO_BRICK_MAPPING_1
    (0xC88, 0x7667_8A5B), // EMC_PMACRO_BRICK_MAPPING_2
    (0x330, 0x1EED_1EED), // EMC_PMACRO_BRICK_CTRL_RFU1 (stage 1)
    (0x5F0, 0x0000_0020), // EMC_CONFIG_SAMPLE_DELAY
    (0x5C8, 0x0CF3_0000), // EMC_FBIO_CFG8
    // Rank 0 & Rank 1 byte swizzle (includes BCT spare6/7 value for RANK0_BYTE0)
    (0x404, 0x7654_3201), // EMC_SWIZZLE_RANK0_BYTE0
    (0x408, 0x6532_4710), // EMC_SWIZZLE_RANK0_BYTE1
    (0x40C, 0x2576_3410), // EMC_SWIZZLE_RANK0_BYTE2
    (0x410, 0x2567_3401), // EMC_SWIZZLE_RANK0_BYTE3
    (0x418, 0x3264_7501), // EMC_SWIZZLE_RANK1_BYTE0
    (0x41C, 0x3456_7201), // EMC_SWIZZLE_RANK1_BYTE1
    (0x420, 0x5674_2310), // EMC_SWIZZLE_RANK1_BYTE2
    (0x424, 0x6732_4501), // EMC_SWIZZLE_RANK1_BYTE3
    // Calibration impedance & autocal controls
    (0x30C, 0x0000_0032), // EMC_XM2COMPPADCTRL
    (0x578, 0x0000_0000), // EMC_XM2COMPPADCTRL2
    (0x2F4, 0x0000_0000), // EMC_XM2COMPPADCTRL3
    (0x458, 0x0550_0000), // EMC_AUTO_CAL_CONFIG2
    (0x45C, 0x0077_0000), // EMC_AUTO_CAL_CONFIG3
    (0x5B0, 0x0077_0000), // EMC_AUTO_CAL_CONFIG4
    (0x5B4, 0x0077_0000), // EMC_AUTO_CAL_CONFIG5
    (0x5CC, 0x0077_0000), // EMC_AUTO_CAL_CONFIG6
    (0x574, 0x0077_0000), // EMC_AUTO_CAL_CONFIG7
    (0x2DC, 0x0077_0000), // EMC_AUTO_CAL_CONFIG8
    // Termination & drive strength
    (0xC48, 0x1F1F_1F1F), // EMC_PMACRO_RX_TERM
    (0xC70, 0x1F1F_1F1F), // EMC_PMACRO_DQ_TX_DRV
    (0xC74, 0x1F1F_1F1F), // EMC_PMACRO_CA_TX_DRV
    (0xC4C, 0x0000_1F1F), // EMC_PMACRO_CMD_TX_DRV
    (0xC78, 0x0000_0804), // EMC_PMACRO_AUTOCAL_CFG_COMMON
    (0x464, 0xC1E0_0303), // EMC_AUTO_CAL_CHANNEL
    (0xC44, 0x0000_0550), // EMC_PMACRO_ZCTRL
    // DLL config & barrelshift
    (0x5E4, 0x1F13_412F), // EMC_DLL_CFG_0
    (0x5E8, 0x0001_0014), // EMC_DLL_CFG_1
    (0x2C8, 0x0000_3701), // EMC_CFG_DIG_DLL_1
    (0x588, 0x0024_9249), // EMC_DATA_BRLSHFT_0
    (0x58C, 0x0024_9249), // EMC_DATA_BRLSHFT_1
    (0x594, 0x0000_0000), // EMC_DQS_BRLSHFT_0
    (0x598, 0x0000_0000), // EMC_DQS_BRLSHFT_1
    (0x59C, 0x0000_0000), // EMC_CMD_BRLSHFT_0
    (0x5A0, 0x0000_0000), // EMC_CMD_BRLSHFT_1
    (0x5A4, 0x0000_001B), // EMC_CMD_BRLSHFT_2
    (0x5A8, 0x0000_001B), // EMC_CMD_BRLSHFT_3
    (0x5AC, 0x0000_0000), // EMC_QUSE_BRLSHFT_0
    (0x5B8, 0x0000_0000), // EMC_QUSE_BRLSHFT_1
    (0x5BC, 0x0000_0000), // EMC_QUSE_BRLSHFT_2
    (0x5C4, 0x0000_0000), // EMC_QUSE_BRLSHFT_3
    // Pad macro controls & termination
    (0x330, 0x1E40_1E40), // EMC_PMACRO_BRICK_CTRL_RFU1 (stage 2)
    (0xC40, 0x0002_0000), // EMC_PMACRO_PAD_CFG_CTRL
    (0x318, 0x0000_0000), // EMC_PMACRO_CMD_BRICK_CTRL_FDPD
    (0x334, 0x0000_0000), // EMC_PMACRO_BRICK_CTRL_RFU2
    (0x31C, 0x0000_0000), // EMC_PMACRO_DATA_BRICK_CTRL_FDPD
    (0xC3C, 0x0000_0034), // EMC_PMACRO_BG_BIAS_CTRL_0
    (0xC54, 0x0005_0037), // EMC_PMACRO_DATA_PAD_RX_CTRL
    (0xC50, 0x0000_0000), // EMC_PMACRO_CMD_PAD_RX_CTRL
    (0xC64, 0x0200_0111), // EMC_PMACRO_DATA_PAD_TX_CTRL
    (0xC5C, 0x0000_0010), // EMC_PMACRO_DATA_RX_TERM_MODE (patched on Hynix)
    (0xC58, 0x0000_3000), // EMC_PMACRO_CMD_RX_TERM_MODE
    (0xC60, 0x0A00_0000), // EMC_PMACRO_CMD_PAD_TX_CTRL
    // Pad macro pins/bytes & DDLL power/bypass
    (0x49C, 0x0000_0040), // EMC_CFG_3
    (0x720, 0x1000_0000), // EMC_PMACRO_TX_PWRD_0
    (0x724, 0x0800_0000), // EMC_PMACRO_TX_PWRD_1
    (0x728, 0x0800_0000), // EMC_PMACRO_TX_PWRD_2
    (0x72C, 0x0000_0000), // EMC_PMACRO_TX_PWRD_3
    (0x730, 0x0000_0000), // EMC_PMACRO_TX_PWRD_4
    (0x734, 0x0000_1000), // EMC_PMACRO_TX_PWRD_5
    (0x740, 0x0000_0000), // EMC_PMACRO_TX_SEL_CLK_SRC_0
    (0x744, 0x0000_0000), // EMC_PMACRO_TX_SEL_CLK_SRC_1
    (0x748, 0x0000_0000), // EMC_PMACRO_TX_SEL_CLK_SRC_2
    (0x74C, 0x0000_0000), // EMC_PMACRO_TX_SEL_CLK_SRC_3
    (0x750, 0x0000_0000), // EMC_PMACRO_TX_SEL_CLK_SRC_4
    (0x754, 0x0000_0000), // EMC_PMACRO_TX_SEL_CLK_SRC_5
    (0x760, 0xEFFF_EFFF), // EMC_PMACRO_DDLL_BYPASS
    (0x770, 0xC0C0_C0C0), // EMC_PMACRO_DDLL_PWRD_0
    (0x774, 0xC0C0_C0C0), // EMC_PMACRO_DDLL_PWRD_1
    (0x778, 0xDCDC_DCDC), // EMC_PMACRO_DDLL_PWRD_2
    (0x780, 0x0A0A_0A0A), // EMC_PMACRO_CMD_CTRL_0
    (0x784, 0x0A0A_0A0A), // EMC_PMACRO_CMD_CTRL_1
    (0x788, 0x0A0A_0A0A), // EMC_PMACRO_CMD_CTRL_2
    // Inbound VREF & RXRT
    (0xBE0, 0x2828_2828), // EMC_PMACRO_IB_VREF_DQ_0
    (0xBE4, 0x2828_2828), // EMC_PMACRO_IB_VREF_DQ_1
    (0xBF0, 0x1111_1111), // EMC_PMACRO_IB_VREF_DQS_0
    (0xBF4, 0x1111_1111), // EMC_PMACRO_IB_VREF_DQS_1
    (0xCF4, 0x0000_00BE), // EMC_PMACRO_IB_RXRT
    // QUSE DDLL trimmers (Rank 0 & Rank 1) + final RFU1
    (0x600, 0x0000_0000), (0x604, 0x0000_0000), (0x608, 0x0000_0000),
    (0x60C, 0x0000_0000), (0x610, 0x0000_0000), (0x614, 0x0000_0000),
    (0x620, 0x0000_0000), (0x624, 0x0000_0000), (0x628, 0x0000_0000),
    (0x62C, 0x0000_0000), (0x630, 0x0000_0000), (0x634, 0x0000_0000),
    (0x330, 0x0000_1600), // EMC_PMACRO_BRICK_CTRL_RFU1 (final)
    // Outbound DQ DDLL trimmers (Rank 0 & Rank 1)
    (0x640, 0x0000_0000), (0x644, 0x0000_0000), (0x648, 0x0000_0000),
    (0x64C, 0x0000_0000), (0x650, 0x0012_0014), (0x654, 0x0014_0010),
    (0x660, 0x0000_0000), (0x664, 0x0000_0000), (0x668, 0x0000_0000),
    (0x66C, 0x0000_0000), (0x670, 0x0012_0014), (0x674, 0x0014_0010),
    // Outbound DQS DDLL trimmers (Rank 0 & Rank 1)
    (0x680, 0x002E_0030), (0x684, 0x0030_0033), (0x688, 0x0035_0033),
    (0x68C, 0x0032_0030), (0x690, 0x0000_0005), (0x694, 0x0000_0000),
    (0x6A0, 0x002E_0030), (0x6A4, 0x0030_0033), (0x6A8, 0x0035_0033),
    (0x6AC, 0x0032_0030), (0x6B0, 0x0000_0005), (0x6B4, 0x0000_0000),
    // Inbound DQS DDLL trimmers (Rank 0 & Rank 1)
    (0x6C0, 0x0028_0028), (0x6C4, 0x0028_0028), (0x6C8, 0x0028_0028), (0x6CC, 0x0028_0028),
    (0x6E0, 0x0028_0028), (0x6E4, 0x0028_0028), (0x6E8, 0x0028_0028), (0x6EC, 0x0028_0028),
    // Command DDLL trimmers
    (0xC00, 0x0014_0014), (0xC04, 0x0012_0012), (0xC08, 0x0010_0010),
    (0xC0C, 0x0014_0014), (0xC10, 0x0000_0014),
    (0xC20, 0x0000_0000), (0xC24, 0x0000_0000), (0xC28, 0x0000_0000),
    // Common pad macro TX ctrl + BCT spare4/5 patch (0x7001_BC68 = 0xA)
    (0xC68, 0x0000_000E), // (0x8 & 1) | 0xE
    (0xC68, 0x0000_000A), // BCT spare4/5 override
];

/// Phase 3: MC VPR, SDRAM geometry, bank swizzle, carveouts, and full arbiter registers.
pub(crate) const T210_MC_CONFIG: &[(u16, u32)] = &[
    // VPR settings
    (0x648, 0xFFF0_0000), // MC_VIDEO_PROTECT_BOM
    (0x978, 0x0000_0000), // MC_VIDEO_PROTECT_BOM_ADR_HI
    (0x64C, 0x0000_0000), // MC_VIDEO_PROTECT_SIZE_MB
    (0x418, 0xE4FA_CB43), // MC_VIDEO_PROTECT_VPR_OVERRIDE
    (0x590, 0x0000_FED3), // MC_VIDEO_PROTECT_VPR_OVERRIDE1
    (0x984, 0x2A80_0000), // MC_VIDEO_PROTECT_GPU_OVERRIDE_0
    (0x988, 0x0000_0002), // MC_VIDEO_PROTECT_GPU_OVERRIDE_1
    // SDRAM geometry, bank swizzling, and aperture
    (0x054, 0x0000_0001), // MC_EMEM_ADR_CFG (2 ranks)
    (0x058, 0x0007_0302), // MC_EMEM_ADR_CFG_DEV0 (patched 6GB/8GB)
    (0x05C, 0x0007_0302), // MC_EMEM_ADR_CFG_DEV1 (patched 6GB/8GB)
    (0x060, 0xFFFF_2400), // MC_EMEM_ADR_CFG_CHANNEL_MASK
    (0x064, 0x6E57_4400), // MC_EMEM_ADR_CFG_BANK_MASK_0
    (0x068, 0x3972_2800), // MC_EMEM_ADR_CFG_BANK_MASK_1
    (0x06C, 0x4B9C_1000), // MC_EMEM_ADR_CFG_BANK_MASK_2
    (0x050, T210_MC_EMEM_CFG_BASE), // MC_EMEM_CFG (patched 6GB/8GB)
    // SEC & MTS carveouts
    (0x670, 0xFFF0_0000), (0x9D4, 0x0000_0000), (0x674, 0x0000_0000),
    (0x9A0, 0xFFF0_0000), (0x9A8, 0x0000_0000), (0x9A4, 0x0000_0000),
    // Memory arbiter
    (0x090, 0x0800_0001), // MC_EMEM_ARB_CFG
    (0x094, 0x8000_004C), // MC_EMEM_ARB_OUTSTANDING_REQ
    (0x6F0, 0x000A_1020), // MC_EMEM_ARB_REFPB_HP_CTRL
    (0x6F4, 0x8000_1028), // MC_EMEM_ARB_REFPB_BANK_CTRL
    (0x098, 0x0000_0001), // MC_EMEM_ARB_TIMING_RCD
    (0x09C, 0x0000_0000), // MC_EMEM_ARB_TIMING_RP
    (0x0A0, 0x0000_0003), // MC_EMEM_ARB_TIMING_RC
    (0x0A4, 0x0000_0001), // MC_EMEM_ARB_TIMING_RAS
    (0x0A8, 0x0000_0002), // MC_EMEM_ARB_TIMING_FAW
    (0x0AC, 0x0000_0001), // MC_EMEM_ARB_TIMING_RRD
    (0x0B0, 0x0000_0002), // MC_EMEM_ARB_TIMING_RAP2PRE
    (0x0B4, 0x0000_0005), // MC_EMEM_ARB_TIMING_WAP2PRE
    (0x0B8, 0x0000_0002), // MC_EMEM_ARB_TIMING_R2R
    (0x0BC, 0x0000_0001), // MC_EMEM_ARB_TIMING_W2W
    (0x6C4, 0x0000_0008), // MC_EMEM_ARB_TIMING_CCDMW
    (0x0C0, 0x0000_0004), // MC_EMEM_ARB_TIMING_R2W (patched on Hynix)
    (0x0C4, 0x0000_0005), // MC_EMEM_ARB_TIMING_W2R
    (0x6C0, 0x0000_0004), // MC_EMEM_ARB_TIMING_RFCPB (patched 8GB)
    (0x0D0, 0x0202_0001), // MC_EMEM_ARB_DA_TURNS
    (0x0D4, 0x0003_0201), // MC_EMEM_ARB_DA_COVERS
    (0x0D8, T210_MC_EMEM_ARB_MISC0_BASE), // MC_EMEM_ARB_MISC0 (patched 8GB)
    (0x0DC, 0x7000_0F0F), // MC_EMEM_ARB_MISC1
    (0x0C8, 0x0000_0000), // MC_EMEM_ARB_MISC2
    (0x0E0, 0x001F_0000), // MC_EMEM_ARB_RING1_THROTTLE
    (0x0E8, 0x1000_0000), // MC_EMEM_ARB_OVERRIDE
    (0x968, 0x0000_0000), // MC_EMEM_ARB_OVERRIDE_1
    (0x0EC, 0xFF00_FF00), // MC_EMEM_ARB_RSV
    (0x9DC, 0x0000_0001), // MC_DA_CONFIG0
];

/// Phase 4: EMC geometry and pad auto-calibration launch.
pub(crate) const T210_EMC_AUTOCAL_PRE: &[(u16, u32)] = &[
    (0x010, 0x0000_0001), // EMC_ADR_CFG (2 ranks)
    (0x140, 0x0000_0000), // EMC_CLKEN_OVERRIDE
    (0x700, 0x0404_0404), // EMC_PMACRO_AUTOCAL_CFG_0
    (0x704, 0x0404_0404), // EMC_PMACRO_AUTOCAL_CFG_1
    (0x708, 0x0000_0000), // EMC_PMACRO_AUTOCAL_CFG_2
    (0x2F8, 0xB3AF_A6A6), // EMC_AUTO_CAL_VREF_SEL_0
    (0x300, 0x0000_9E3C), // EMC_AUTO_CAL_VREF_SEL_1
    (0x2A8, 0x001F_FFFF), // EMC_AUTO_CAL_INTERVAL
    (0x2A4, 0xA01A_51D8), // EMC_AUTO_CAL_CONFIG (triggers autocal)
];

/// Phase 5a: EMC core timing registers prior to read FIFO reset (`EMC_QRST`).
pub(crate) const T210_EMC_TIMINGS_1: &[(u16, u32)] = &[
    (0x2B8, 0x0011_0805), // EMC_CFG_2
    (0x560, 0x0FFF_0FFF), // EMC_CFG_PIPE
    (0x55C, 0x0FFF_0FFF), // EMC_CFG_PIPE_1
    (0x554, 0x0FFF_0FFF), // EMC_CFG_PIPE_2
    (0x0F0, 0x1000_4408), // EMC_CMDQ
    (0x0F4, 0x0600_0404), // EMC_MC2EMCQ
    (0x0C8, 0x00CC_0015), // EMC_MRS_WAIT_CNT
    (0x0C4, 0x0033_000A), // EMC_MRS_WAIT_CNT2
    (0x104, 0x9160_A00D), // EMC_FBIO_CFG5
    (0x02C, 0x0000_000D), // EMC_RC
    (0x030, 0x0000_0025), // EMC_RFC (patched 8GB)
    (0x590, 0x0000_0013), // EMC_RFCPB (patched 8GB)
    (0x580, 0x0000_0000), // EMC_REFCTRL2
    (0x0C0, 0x0000_0000), // EMC_RFC_SLR
    (0x034, 0x0000_0009), // EMC_RAS
    (0x038, 0x0000_0004), // EMC_RP
    (0x0AC, 0x0000_0004), // EMC_TPPD
    (0x144, 0x0000_0000), // EMC_R2R
    (0x148, 0x0000_0000), // EMC_W2W
    (0x03C, 0x0000_000B), // EMC_R2W (patched on Hynix)
    (0x040, 0x0000_000D), // EMC_W2R
    (0x044, 0x0000_0008), // EMC_R2P
    (0x048, 0x0000_000B), // EMC_W2P
    (0x5C0, 0x0000_0020), // EMC_CCDMW
    (0x04C, 0x0000_0006), // EMC_RD_RCD
    (0x050, 0x0000_0006), // EMC_WR_RCD
    (0x054, 0x0000_0006), // EMC_RRD
    (0x058, 0x0000_0003), // EMC_REXT
    (0x0B8, 0x0000_0000), // EMC_WEXT
    (0x05C, 0x0000_0004), // EMC_WDV
    (0x4E0, 0x0000_0006), // EMC_WDV_CHK
    (0x498, 0x0000_0002), // EMC_WSV
    (0x494, 0x0000_0000), // EMC_WEV
    (0x2D0, 0x0000_0004), // EMC_WDV_MASK
    (0x490, 0x0000_0008), // EMC_WS_DURATION
    (0x48C, 0x0000_000D), // EMC_WE_DURATION
    (0x060, 0x0000_0005), // EMC_QUSE
    (0x568, 0x0000_0006), // EMC_QUSE_WIDTH
    (0x468, 0x0000_0000), // EMC_IBDLY
    (0x46C, 0x0000_0000), // EMC_OBDLY
    (0x14C, 0x0000_0002), // EMC_EINPUT
    (0x150, 0x0000_000D), // EMC_EINPUT_DURATION
    (0x154, 0x0000_0000), // EMC_PUTERM_EXTRA (patched on Hynix)
    (0x56C, 0x0000_000B), // EMC_PUTERM_WIDTH (patched on Hynix)
    (0xC68, 0x0000_0008), // EMC_PMACRO_COMMON_PAD_TX_CTRL
    (0x008, T210_EMC_DBG_VAL), // EMC_DBG (clear write mux)
];

/// Phase 5b: Remaining EMC timing, refresh, power-down, scratch, and pipe-bypass config.
pub(crate) const T210_EMC_TIMINGS_2: &[(u16, u32)] = &[
    (0x068, 0x0000_0012), // EMC_QSAFE
    (0x06C, 0x0000_0014), // EMC_RDV
    (0x2CC, 0x0000_0016), // EMC_RDV_MASK
    (0x2D8, 0x0000_0012), // EMC_RDV_EARLY
    (0x2D4, 0x0000_0014), // EMC_RDV_EARLY_MASK
    (0x564, 0x0000_000A), // EMC_QPOP
    (0x070, 0x0000_0304), // EMC_REFRESH
    (0x074, 0x0000_0000), // EMC_BURST_REFRESH_NUM
    (0x3DC, 0x0000_00C1), // EMC_PRE_REFRESH_REQ_CNT
    (0x078, 0x0000_0008), // EMC_PDEX2WR
    (0x07C, 0x0000_0008), // EMC_PDEX2RD
    (0x080, 0x0000_0003), // EMC_PCHG2PDEN
    (0x084, 0x0000_0003), // EMC_ACT2PDEN
    (0x088, 0x0000_0003), // EMC_AR2PDEN
    (0x08C, 0x0000_0014), // EMC_RW2PDEN
    (0x11C, 0x0000_0005), // EMC_CKE2PDEN
    (0x118, 0x0000_0002), // EMC_PDEX2CKE
    (0x0B4, 0x0000_000D), // EMC_PDEX2MRR
    (0x090, 0x0000_0027), // EMC_TXSR (patched 8GB)
    (0x3E4, 0x0000_0027), // EMC_TXSRDLL (patched 8GB)
    (0x094, 0x0000_0005), // EMC_TCKE
    (0x158, 0x0000_0005), // EMC_TCKESR
    (0x15C, 0x0000_0004), // EMC_TPD
    (0x098, 0x0000_0009), // EMC_TFAW
    (0x09C, 0x0000_0005), // EMC_TRPAB
    (0x0A0, 0x0000_0004), // EMC_TCLKSTABLE
    (0x0A4, 0x0000_0009), // EMC_TCLKSTOP
    (0x0A8, 0x0000_031C), // EMC_TREFBW
    (0x0B0, 0x0000_0000), // EMC_ODT_WRITE
    (0x2BC, 0x002C_00A0), // EMC_CFG_DIG_DLL
    (0x2C0, 0x0000_8000), // EMC_CFG_DIG_DLL_PERIOD
    (0x100, 0x0000_0010), // EMC_FBIO_SPARE (bit 1 locked later)
    (0x120, 0xFF00_FF00), // EMC_CFG_RSV
    (0x440, T210_EMC_PMC_SCRATCH1), // EMC_PMC_SCRATCH1
    (0x444, T210_EMC_PMC_SCRATCH2), // EMC_PMC_SCRATCH2
    (0x448, 0x4006_D70B), // EMC_PMC_SCRATCH3
    (0x124, 0x0000_0000), // EMC_ACPD_CONTROL
    (0x480, 0x0000_0000), // EMC_TXDSRVTTGEN
    (0x00C, 0x03C0_0000), // EMC_CFG (pipe bypass enable before DRAM cmds)
];

/// Phase 6: LPDDR4 Mode Register Writes (`MR2/1/13/3/22/11/14`).
pub(crate) const T210_EMC_MRW_SEQ: &[(u16, u32)] = &[
    (0x134, 0x0802_0000), // EMC_MRW2  (MR2)
    (0x0E8, 0x0801_0004), // EMC_MRW   (MR1)
    (0x138, 0x080D_0000), // EMC_MRW3  (MR13)
    (0x13C, 0xC000_0000), // EMC_MRW4
    (0x4A4, 0x0803_7171), // EMC_MRW6  (MR3)
    (0x4C4, 0x0816_1414), // EMC_MRW14 (MR22)
    (0x4AC, 0x080B_0000), // EMC_MRW8  (MR11)
    (0x4BC, 0x0C0D_0808), // EMC_MRW12 (MR13 VRCG=1)
    (0x4B0, 0x0C0E_7272), // EMC_MRW9  (MR14 VREF-DQ)
    (0x4C0, 0x0C0D_0000), // EMC_MRW13 (MR13 VRCG=0)
];

/// Phase 7: Post-refresh EMC power-saving, final `EMC_CFG`, and swizzle lock.
pub(crate) const T210_EMC_POST_REF: &[(u16, u32)] = &[
    (0x3E0, 0x8000_0713), // EMC_DYN_SELF_REF_CONTROL
    (0x5F4, 0x7000_0301), // EMC_CFG_UPDATE
    (0x00C, 0xF320_0000), // EMC_CFG (final)
    (0x310, 0x8020_221F), // EMC_FDPD_CTRL_DQ
    (0x314, 0x0220_F40F), // EMC_FDPD_CTRL_CMD
    (0x3D8, 0x0004_0008), // EMC_SEL_DPD_CTRL
    (0x100, 0x0000_0012), // EMC_FBIO_SPARE | BIT(1) (lock addr swizzle)
];

/// Per-strap EMC register overrides for T210 (Hynix straps 1/3, Samsung 8 GiB strap 7).
pub(crate) const T210_EMC_PATCHES: &[RegPatch] = &[
    RegPatch { mask: STRAP_HYNIX_MASK, offset: 0x03C, value: 0x0000_000D }, // EMC_R2W
    RegPatch { mask: STRAP_HYNIX_MASK, offset: 0x154, value: 0x0000_0001 }, // EMC_PUTERM_EXTRA
    RegPatch { mask: STRAP_HYNIX_MASK, offset: 0x56C, value: 0x8000_0000 }, // EMC_PUTERM_WIDTH
    RegPatch { mask: STRAP_HYNIX_MASK, offset: 0xC5C, value: 0x0000_0210 }, // EMC_PMACRO_DATA_RX_TERM_MODE
    RegPatch { mask: STRAP_SAMSUNG_8GB, offset: 0x030, value: 0x0000_003A }, // EMC_RFC
    RegPatch { mask: STRAP_SAMSUNG_8GB, offset: 0x590, value: 0x0000_001D }, // EMC_RFCPB
    RegPatch { mask: STRAP_SAMSUNG_8GB, offset: 0x090, value: 0x0000_003B }, // EMC_TXSR
    RegPatch { mask: STRAP_SAMSUNG_8GB, offset: 0x3E4, value: 0x0000_003B }, // EMC_TXSRDLL
];

/// Per-strap MC register overrides for T210 (Hynix straps 1/3, Samsung 6 GiB strap 4, 8 GiB strap 7).
pub(crate) const T210_MC_PATCHES: &[RegPatch] = &[
    RegPatch { mask: STRAP_HYNIX_MASK, offset: 0x0C0, value: 0x0000_0005 }, // MC_EMEM_ARB_TIMING_R2W
    RegPatch { mask: STRAP_SAMSUNG_6GB, offset: 0x058, value: 0x000C_0302 }, // MC_EMEM_ADR_CFG_DEV0
    RegPatch { mask: STRAP_SAMSUNG_6GB, offset: 0x05C, value: 0x000C_0302 }, // MC_EMEM_ADR_CFG_DEV1
    RegPatch { mask: STRAP_SAMSUNG_6GB, offset: 0x050, value: 0x0000_1800 }, // MC_EMEM_CFG (6 GiB)
    RegPatch { mask: STRAP_SAMSUNG_8GB, offset: 0x058, value: 0x0008_0302 }, // MC_EMEM_ADR_CFG_DEV0
    RegPatch { mask: STRAP_SAMSUNG_8GB, offset: 0x05C, value: 0x0008_0302 }, // MC_EMEM_ADR_CFG_DEV1
    RegPatch { mask: STRAP_SAMSUNG_8GB, offset: 0x050, value: 0x0000_2000 }, // MC_EMEM_CFG (8 GiB)
    RegPatch { mask: STRAP_SAMSUNG_8GB, offset: 0x6C0, value: 0x0000_0007 }, // MC_EMEM_ARB_TIMING_RFCPB
    RegPatch { mask: STRAP_SAMSUNG_8GB, offset: 0x0D8, value: 0x72A3_0504 }, // MC_EMEM_ARB_MISC0
];
