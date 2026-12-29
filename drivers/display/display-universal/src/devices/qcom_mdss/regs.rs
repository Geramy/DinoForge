//! Qualcomm MDSS / DSI-2 hardware register constants and panel profiles.

use super::QcomMdssHw;
use kernel_driver_kit::display_crtp::{DISPLAY_BRIGHTNESS_MAX, DisplayEngine};

// --- Qualcomm MDSS MDP / CTL MMIO register offsets ---
pub const MDP_HW_VERSION: u64 = 0x0000;
pub const MDP_CTL_0_TOP: u64 = 0x01000;
pub const MDP_CTL_0_FLUSH: u64 = 0x01018;

/// `MDP_CTL_0_FLUSH` atomic commit bitmask (`VIG0 | LM0 | CTL`).
pub const MDP_FLUSH_VIG0: u32 = 1 << 0;
pub const MDP_FLUSH_LM0: u32 = 1 << 6;
pub const MDP_FLUSH_CTL: u32 = 1 << 17;
pub const MDP_FLUSH_ALL: u32 = MDP_FLUSH_VIG0 | MDP_FLUSH_LM0 | MDP_FLUSH_CTL;

// --- Qualcomm MDSS SSPP (VIG0/DMA0 Source Pipe) MMIO register offsets ---
pub const SSPP_SRC_SIZE: u64 = 0x04000;
pub const SSPP_OUT_SIZE: u64 = 0x04008;
pub const SSPP_SRC0_ADDR: u64 = 0x04014;
pub const SSPP_SRC_YSTRIDE0: u64 = 0x04024;
pub const SSPP_SRC_FORMAT: u64 = 0x04030;

// --- Qualcomm DSI Host Controller MMIO register offsets ---
pub const DSI_CTRL: u64 = 0x0004;
pub const DSI_CMD_DMA_CTRL: u64 = 0x003C;
pub const DSI_CMD_DMA_TX_BUF: u64 = 0x0044;

/// `DSI_CTRL` control bits.
pub const DSI_CTRL_ENABLE: u32 = 1 << 0;
pub const DSI_CTRL_CMD_MODE_EN: u32 = 1 << 2;
pub const DSI_CTRL_CLK_EN: u32 = 1 << 8;

/// `DSI_CMD_DMA_CTRL` command DMA trigger bits.
pub const DSI_CMD_DMA_EN: u32 = 1 << 0;
pub const DSI_CMD_DMA_LP_MODE: u32 = 1 << 26;
pub const DSI_CMD_DMA_TRIGGER: u32 = 1 << 28;

// --- MIPI DSI / DCS packet constants ---
pub const MIPI_DSI_SHORT_WRITE_0: u8 = 0x05;
pub const MIPI_DSI_SHORT_WRITE_1: u8 = 0x15;
pub const MIPI_DSI_LONG_WRITE: u8 = 0x39;
pub const MIPI_DCS_ENTER_SLEEP: u8 = 0x10;
pub const MIPI_DCS_EXIT_SLEEP: u8 = 0x11;
pub const MIPI_DCS_DISPLAY_OFF: u8 = 0x28;
pub const MIPI_DCS_DISPLAY_ON: u8 = 0x29;
pub const MIPI_DCS_SET_TEAR_ON: u8 = 0x35;
pub const MIPI_DCS_WRDISBV: u8 = 0x51;
/// Panel LTPO TE / frame-rate register command (DCS vendor page).
pub const MIPI_DCS_LTPO_REFRESH_RATE: u8 = 0x60;

/// Supported Qualcomm MDSS + MIPI-DSI panel hardware configurations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QcomPanelProfile {
    /// Samsung Galaxy S25 Ultra (`SM-S938W`) Dynamic AMOLED 2X `1440×3120` LTPO `1–120 Hz`, 2600 nits.
    SamsungS25UltraLtpo,
    /// Motorola Edge 70 Fusion (`SM7635`) pOLED `1272×2772` `60–144 Hz`, 1600 nits.
    MotoEdge70FusionPoled,
}

impl QcomPanelProfile {
    #[inline]
    pub const fn nit_range(self) -> (u16, u16) {
        match self {
            Self::SamsungS25UltraLtpo => (1, 2600),
            Self::MotoEdge70FusionPoled => (2, 1600),
        }
    }

    #[inline]
    pub const fn max_refresh_hz(self) -> u32 {
        match self {
            Self::SamsungS25UltraLtpo => 120,
            Self::MotoEdge70FusionPoled => 144,
        }
    }
}

/// Encodes a real MIPI DCS `0x51` (`WRDISBV`) 12-bit brightness long-write packet word:
/// - Byte 0: `MIPI_DCS_WRDISBV` (`0x51`)
/// - Byte 1: `DBV[11:8]` (high 4 bits)
/// - Byte 2: `DBV[7:0]` (low 8 bits)
/// - Byte 3: `MIPI_DSI_LONG_WRITE` (`0x39`)
#[inline]
pub const fn encode_mipi_dcs_wrdisbv_12bit(level_12bit: u16) -> u32 {
    let clamped = if level_12bit > DISPLAY_BRIGHTNESS_MAX {
        DISPLAY_BRIGHTNESS_MAX
    } else {
        level_12bit
    };
    let dbv_hi = ((clamped >> 8) & 0x0F) as u32;
    let dbv_lo = (clamped & 0xFF) as u32;
    (MIPI_DCS_WRDISBV as u32)
        | (dbv_hi << 8)
        | (dbv_lo << 16)
        | ((MIPI_DSI_LONG_WRITE as u32) << 24)
}

/// Encodes a MIPI DSI LTPO TE refresh-rate control packet word (`0x60` + target Hz + TE divider).
#[inline]
pub const fn encode_mipi_ltpo_te_packet(target_hz: u32, max_hz: u32) -> u32 {
    let hz = if target_hz == 0 { 1 } else { target_hz };
    let te_div = if max_hz >= hz { max_hz / hz } else { 1 };
    (MIPI_DCS_LTPO_REFRESH_RATE as u32)
        | ((hz & 0xFF) << 8)
        | ((te_div & 0xFF) << 16)
        | ((MIPI_DSI_LONG_WRITE as u32) << 24)
}

/// Concrete CRTP display engine for Qualcomm MDSS + DSI Host.
pub type QcomMdssDevice = DisplayEngine<QcomMdssHw>;

