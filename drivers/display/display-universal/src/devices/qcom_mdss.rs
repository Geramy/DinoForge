//! Real-silicon **Qualcomm MDSS MDP + DSI Host** leaf display driver.
//!
//! Implements real Qualcomm MDSS / DPU / DSI registers:
//! - **MDP / CTL**: `MDP_HW_VERSION`, `MDP_CTL_0_TOP`, `MDP_CTL_0_FLUSH` (`FLUSH_VIG0 | FLUSH_LM0 | FLUSH_CTL`)
//! - **SSPP (Source Surface Processing Pipe)**: `SSPP_SRC_SIZE`, `SSPP_OUT_SIZE`,
//!   `SSPP_SRC0_ADDR`, `SSPP_SRC_YSTRIDE0`, `SSPP_SRC_FORMAT`
//! - **DSI Host Command Mode**: `DSI_CTRL`, `DSI_CMD_DMA_CTRL`, `DSI_CMD_DMA_TX_BUF` with real
//!   MIPI DCS `0x51` (`WRDISBV`) 12-bit brightness packets and LTPO TE refresh control
//!   (`1–120 Hz` Samsung S25 Ultra / `60–144 Hz` Motorola Edge 70 Fusion).

use crate::profiles::{MOTO_EDGE70_FUSION_MODES, SAMSUNG_S25_ULTRA_MODES};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::display_crtp::{
    DISPLAY_BRIGHTNESS_MAX, DisplayChipDescriptor, DisplayEngine, DisplayHw, DisplayMode,
    DisplayTransport, DpmsState, PixelFormat,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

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

/// Real-silicon Qualcomm MDSS MDP + DSI Host (`DisplayHw`) leaf driver.
pub struct QcomMdssHw {
    panel: QcomPanelProfile,
    mdp_mmio: Option<MmioRegion>,
    dsi_mmio: Option<MmioRegion>,
    hw_version: u32,
    last_dcs_packet: u32,
    last_te_packet: u32,
    last_flush_mask: u32,
    reg_writes: u64,
}

impl DriverMeta for QcomMdssHw {
    const NAME: &'static str = "qcom-mdss";
    const KIND: DriverKind = DriverKind::Display;
}

impl QcomMdssHw {
    /// Creates a Qualcomm MDSS leaf bound to runtime/probed MDP and DSI Host MMIO bases.
    pub const fn new(
        panel: QcomPanelProfile,
        mdp_mmio_base: Option<u64>,
        dsi_mmio_base: Option<u64>,
    ) -> Self {
        let mdp_mmio = match mdp_mmio_base {
            Some(b) if b != 0 => Some(MmioRegion::new(b)),
            _ => None,
        };
        let dsi_mmio = match dsi_mmio_base {
            Some(b) if b != 0 => Some(MmioRegion::new(b)),
            _ => None,
        };
        Self {
            panel,
            mdp_mmio,
            dsi_mmio,
            hw_version: 0,
            last_dcs_packet: 0,
            last_te_packet: 0,
            last_flush_mask: 0,
            reg_writes: 0,
        }
    }

    pub const fn new_detached(panel: QcomPanelProfile) -> Self {
        Self::new(panel, None, None)
    }

    /// Instantiates a calibrated `QcomMdssDevice` with the panel's peak nit range.
    pub const fn new_device(
        panel: QcomPanelProfile,
        mdp_mmio_base: Option<u64>,
        dsi_mmio_base: Option<u64>,
    ) -> QcomMdssDevice {
        let (min_nits, max_nits) = panel.nit_range();
        DisplayEngine::with_nit_range(
            Self::new(panel, mdp_mmio_base, dsi_mmio_base),
            min_nits,
            max_nits,
        )
    }

    pub const fn panel(&self) -> QcomPanelProfile {
        self.panel
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.mdp_mmio.is_some()
    }

    pub const fn hw_version(&self) -> u32 {
        self.hw_version
    }

    pub const fn last_dcs_packet(&self) -> u32 {
        self.last_dcs_packet
    }

    pub const fn last_te_packet(&self) -> u32 {
        self.last_te_packet
    }

    pub const fn last_flush_mask(&self) -> u32 {
        self.last_flush_mask
    }

    pub const fn reg_writes(&self) -> u64 {
        self.reg_writes
    }

    #[inline]
    fn write_mdp(&mut self, offset: u64, val: u32) {
        if let Some(m) = self.mdp_mmio {
            m.write32(offset, val);
        }
        self.reg_writes = self.reg_writes.saturating_add(1);
    }

    #[inline]
    fn read_mdp(&self, offset: u64) -> u32 {
        match self.mdp_mmio {
            Some(m) => m.read32(offset),
            None => 0,
        }
    }

    #[inline]
    fn write_dsi(&mut self, offset: u64, val: u32) {
        if let Some(m) = self.dsi_mmio {
            m.write32(offset, val);
        }
        self.reg_writes = self.reg_writes.saturating_add(1);
    }

    fn send_dsi_cmd_packet(&mut self, packet_word: u32) {
        self.last_dcs_packet = packet_word;
        self.write_dsi(DSI_CMD_DMA_TX_BUF, packet_word);
        fence(Ordering::Release);
        self.write_dsi(
            DSI_CMD_DMA_CTRL,
            DSI_CMD_DMA_EN | DSI_CMD_DMA_LP_MODE | DSI_CMD_DMA_TRIGGER,
        );
    }

    fn flush_ctl0(&mut self) {
        fence(Ordering::Release);
        self.last_flush_mask = MDP_FLUSH_ALL;
        self.write_mdp(MDP_CTL_0_FLUSH, MDP_FLUSH_ALL);
    }

    #[inline]
    const fn sspp_format_word(format: PixelFormat) -> u32 {
        match format {
            // 4 BPP, RGB unpacked, 8-8-8-8 / 10-10-10-2
            PixelFormat::Xrgb8888 => 0x0002_36FF,
            PixelFormat::Argb8888 => 0x0002_37FF,
            PixelFormat::Xbgr2101010 => 0x0003_3EFF,
        }
    }
}

impl DisplayHw for QcomMdssHw {
    fn hw_descriptor(&self) -> DisplayChipDescriptor {
        let mmio_base = match self.mdp_mmio {
            Some(m) => m.base(),
            None => 0,
        };
        match self.panel {
            QcomPanelProfile::SamsungS25UltraLtpo => DisplayChipDescriptor {
                name: "samsung-s25-ultra-mdss",
                vendor: "Qualcomm/Samsung",
                transport: DisplayTransport::QcomMdssDsi,
                mmio_base,
                max_pipes: 2,
                max_width: 1440,
                max_height: 3120,
                max_refresh_hz: 120,
                supports_vrr: true,
                supports_hdr: true,
                firmware_path: "firmware/display/qcom/sm8750_mdss_dsi.bin",
            },
            QcomPanelProfile::MotoEdge70FusionPoled => DisplayChipDescriptor {
                name: "moto-edge70-fusion-mdss",
                vendor: "Qualcomm/Motorola",
                transport: DisplayTransport::QcomMdssDsi,
                mmio_base,
                max_pipes: 2,
                max_width: 1272,
                max_height: 2772,
                max_refresh_hz: 144,
                supports_vrr: true,
                supports_hdr: true,
                firmware_path: "firmware/display/qcom/sm7635_mdss_dsi.bin",
            },
        }
    }

    fn hw_supported_modes(&self) -> &'static [DisplayMode] {
        match self.panel {
            QcomPanelProfile::SamsungS25UltraLtpo => SAMSUNG_S25_ULTRA_MODES,
            QcomPanelProfile::MotoEdge70FusionPoled => MOTO_EDGE70_FUSION_MODES,
        }
    }

    fn hw_set_mode(
        &mut self,
        pipe: u8,
        mode: DisplayMode,
        format: PixelFormat,
    ) -> Result<(), HalError> {
        self.hw_version = self.read_mdp(MDP_HW_VERSION);

        // Qualcomm SSPP packs (HEIGHT << 16) | WIDTH
        let size_word = ((mode.height & 0xFFFF) << 16) | (mode.width & 0xFFFF);
        self.write_mdp(SSPP_SRC_SIZE, size_word);
        self.write_mdp(SSPP_OUT_SIZE, size_word);
        self.write_mdp(SSPP_SRC_FORMAT, Self::sspp_format_word(format));
        self.write_mdp(SSPP_SRC_YSTRIDE0, mode.min_stride_bytes(format));

        // Configure CTL_0_TOP for Command-Mode Smart Panel (bit 17 = CMD_MODE)
        let ctl_top = (1u32 << 17) | ((pipe as u32 & 0x3) << 8) | 0x1;
        self.write_mdp(MDP_CTL_0_TOP, ctl_top);

        // Enable DSI Host Command Mode and arm TE sync
        self.write_dsi(
            DSI_CTRL,
            DSI_CTRL_ENABLE | DSI_CTRL_CMD_MODE_EN | DSI_CTRL_CLK_EN,
        );
        let tear_on = (MIPI_DCS_SET_TEAR_ON as u32) | ((MIPI_DSI_SHORT_WRITE_1 as u32) << 24);
        self.send_dsi_cmd_packet(tear_on);

        // Commit MDP CTL_0 pipeline flush
        self.flush_ctl0();
        Ok(())
    }

    fn hw_set_vrr_refresh(&mut self, pipe: u8, refresh_hz: u32) -> Result<(), HalError> {
        let pkt = encode_mipi_ltpo_te_packet(refresh_hz, self.panel.max_refresh_hz());
        self.last_te_packet = pkt;
        self.send_dsi_cmd_packet(pkt);

        let ctl_top = (1u32 << 17) | ((pipe as u32 & 0x3) << 8) | (refresh_hz & 0xFF);
        self.write_mdp(MDP_CTL_0_TOP, ctl_top);
        self.flush_ctl0();
        Ok(())
    }

    fn hw_page_flip(
        &mut self,
        _pipe: u8,
        fb_phys: PhysAddr,
        stride_bytes: u32,
    ) -> Result<(), HalError> {
        self.write_mdp(SSPP_SRC0_ADDR, fb_phys.as_u64() as u32);
        self.write_mdp(SSPP_SRC_YSTRIDE0, stride_bytes);
        self.flush_ctl0();
        Ok(())
    }

    fn hw_set_brightness_nits(&mut self, nits: u16) -> Result<(), HalError> {
        let (_, max_nits) = self.panel.nit_range();
        let level_12bit = if max_nits == 0 {
            0
        } else {
            (((nits.min(max_nits) as u32) * (DISPLAY_BRIGHTNESS_MAX as u32) + (max_nits as u32 / 2))
                / (max_nits as u32))
                .min(DISPLAY_BRIGHTNESS_MAX as u32) as u16
        };
        let wrdisbv_pkt = encode_mipi_dcs_wrdisbv_12bit(level_12bit);
        self.send_dsi_cmd_packet(wrdisbv_pkt);
        Ok(())
    }

    fn hw_set_dpms(&mut self, state: DpmsState) -> Result<(), HalError> {
        match state {
            DpmsState::On => {
                self.write_dsi(
                    DSI_CTRL,
                    DSI_CTRL_ENABLE | DSI_CTRL_CMD_MODE_EN | DSI_CTRL_CLK_EN,
                );
                let exit_sleep =
                    (MIPI_DCS_EXIT_SLEEP as u32) | ((MIPI_DSI_SHORT_WRITE_0 as u32) << 24);
                let disp_on =
                    (MIPI_DCS_DISPLAY_ON as u32) | ((MIPI_DSI_SHORT_WRITE_0 as u32) << 24);
                self.send_dsi_cmd_packet(exit_sleep);
                self.send_dsi_cmd_packet(disp_on);
            }
            DpmsState::Standby | DpmsState::Suspend => {
                let disp_off =
                    (MIPI_DCS_DISPLAY_OFF as u32) | ((MIPI_DSI_SHORT_WRITE_0 as u32) << 24);
                self.send_dsi_cmd_packet(disp_off);
            }
            DpmsState::Off => {
                let disp_off =
                    (MIPI_DCS_DISPLAY_OFF as u32) | ((MIPI_DSI_SHORT_WRITE_0 as u32) << 24);
                let enter_sleep =
                    (MIPI_DCS_ENTER_SLEEP as u32) | ((MIPI_DSI_SHORT_WRITE_0 as u32) << 24);
                self.send_dsi_cmd_packet(disp_off);
                self.send_dsi_cmd_packet(enter_sleep);
                self.write_dsi(DSI_CTRL, 0);
            }
        }
        Ok(())
    }
}
