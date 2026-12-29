//! Profile-driven Tegra X1 `DC0` + `MIPI-DSI` linear RGBA/BGRA framebuffer setup.
//!
//! Consumes `BootStageConfig` (`dc_base`, `dsi_base`, `display: BootDisplayConfig`)
//! and optional register sequences (`&[RegWrite32]`), supporting live MMIO and detached mode.

use crate::devices::car_pmc::opt_mmio;
use boot_stage_core::config::{BootDisplayConfig, BootStageConfig, RegWrite32};
use kernel_driver_kit::mmio::MmioRegion;
use runtime_abi::{FramebufferInfo, PixelFormat};

// Tegra210 DC0 register offsets (TRM word index * 4)
pub const DC_CMD_STATE_ACCESS: u64 = 0x0100;
pub const DC_CMD_STATE_CONTROL: u64 = 0x0104;
pub const DC_CMD_DISPLAY_WINDOW_HEADER: u64 = 0x0108;
pub const DC_DISP_DISP_WIN_OPTIONS: u64 = 0x1008;
pub const DC_DISP_DISP_ACTIVE: u64 = 0x102C;
pub const DC_WIN_WIN_OPTIONS: u64 = 0x1C00;
pub const DC_WIN_COLOR_DEPTH: u64 = 0x1C0C;
pub const DC_WIN_POSITION: u64 = 0x1C10;
pub const DC_WIN_SIZE: u64 = 0x1C14;
pub const DC_WIN_PRESCALED_SIZE: u64 = 0x1C18;
pub const DC_WIN_LINE_STRIDE: u64 = 0x1C28;
pub const DC_WINBUF_START_ADDR: u64 = 0x2000;

pub const DC_STATE_ACCESS_WRITE_MUX: u32 = 1 << 2;
pub const DC_STATE_CTRL_GENERAL_UPDATE: u32 = 1 << 8;
pub const DC_STATE_CTRL_WIN_A_UPDATE: u32 = 1 << 9;
pub const DC_STATE_CTRL_GENERAL_ACT_REQ: u32 = 1 << 0;
pub const DC_STATE_CTRL_WIN_A_ACT_REQ: u32 = 1 << 1;
pub const DC_WIN_HEADER_WINDOW_A: u32 = 1 << 4;
pub const DC_WIN_OPTIONS_WIN_ENABLE: u32 = 1 << 30;
pub const DC_DISP_WIN_OPTIONS_DSI_ENABLE: u32 = 1 << 29;

// Tegra210 MIPI-DSI register offsets
pub const DSI_POWER_CONTROL: u64 = 0x02C;
pub const DSI_HOST_DSI_CONTROL: u64 = 0x038;
pub const DSI_CONTROL: u64 = 0x03C;
pub const DSI_PAD_CONTROL_0: u64 = 0x124;

/// Tegra210 `DC0` + `MIPI-DSI` display controller driven by `BootStageConfig`.
pub struct TegraDisplay {
    dc: Option<MmioRegion>,
    dsi: Option<MmioRegion>,
    pwm: Option<MmioRegion>,
    writes: u64,
    active_fb: Option<FramebufferInfo>,
}

impl TegraDisplay {
    pub const fn from_config(cfg: &BootStageConfig) -> Self {
        Self {
            dc: opt_mmio(cfg.dc_base),
            dsi: opt_mmio(cfg.dsi_base),
            pwm: opt_mmio(cfg.display.backlight_pwm_base),
            writes: 0,
            active_fb: None,
        }
    }

    pub const fn writes(&self) -> u64 {
        self.writes
    }

    pub const fn active_framebuffer(&self) -> Option<FramebufferInfo> {
        self.active_fb
    }

    #[inline]
    fn wr_dc(&mut self, off: u64, val: u32) {
        if let Some(m) = self.dc {
            m.write32(off, val);
        }
        self.writes = self.writes.saturating_add(1);
    }

    #[inline]
    fn wr_dsi(&mut self, off: u64, val: u32) {
        if let Some(m) = self.dsi {
            m.write32(off, val);
        }
        self.writes = self.writes.saturating_add(1);
    }

    /// Initializes MIPI-DSI + DC0 Window A linear scanout from `BootDisplayConfig`.
    pub fn init_from_config(
        &mut self,
        disp: &BootDisplayConfig,
        hhdm_offset: u64,
        pixel_format: PixelFormat,
        dsi_init_seq: &[RegWrite32],
        dc_init_seq: &[RegWrite32],
    ) -> Result<Option<FramebufferInfo>, &'static str> {
        if !disp.enabled {
            self.active_fb = None;
            return Ok(None);
        }
        if disp.width == 0 || disp.height == 0 || disp.stride_pixels < disp.width {
            return Err("invalid BootDisplayConfig dimensions");
        }
        if disp.framebuffer_base == 0 || (disp.framebuffer_base & 0xFF) != 0 {
            return Err("invalid BootDisplayConfig framebuffer_base alignment");
        }

        self.wr_dsi(DSI_POWER_CONTROL, 0x0000_0001);
        self.wr_dsi(DSI_PAD_CONTROL_0, 0x0000_0000);
        for w in dsi_init_seq {
            self.wr_dsi(w.offset as u64, w.value);
        }
        let lane_bits = (disp.dsi_lanes.saturating_sub(1) as u32 & 0x3) << 16;
        self.wr_dsi(DSI_HOST_DSI_CONTROL, 0x0000_0001 | lane_bits);
        self.wr_dsi(DSI_CONTROL, 0x0000_0111 | lane_bits);

        self.wr_dc(DC_CMD_STATE_ACCESS, DC_STATE_ACCESS_WRITE_MUX);
        for w in dc_init_seq {
            self.wr_dc(w.offset as u64, w.value);
        }

        let bpp_bytes = ((disp.bpp.max(32) as u32) / 8).max(4);
        let dims = (disp.height << 16) | disp.width;
        let stride_bytes = disp.stride_pixels.saturating_mul(bpp_bytes);
        let prescaled = (disp.height << 16) | disp.width.saturating_mul(bpp_bytes);
        let color_depth = match pixel_format {
            PixelFormat::Bgr888 => 12u32,
            PixelFormat::Rgb888 => 13u32,
            PixelFormat::Bitmask => 12u32,
        };

        self.wr_dc(DC_DISP_DISP_ACTIVE, dims);
        self.wr_dc(DC_DISP_DISP_WIN_OPTIONS, DC_DISP_WIN_OPTIONS_DSI_ENABLE);
        self.wr_dc(DC_CMD_DISPLAY_WINDOW_HEADER, DC_WIN_HEADER_WINDOW_A);
        self.wr_dc(DC_WIN_COLOR_DEPTH, color_depth);
        self.wr_dc(DC_WIN_POSITION, 0x0000_0000);
        self.wr_dc(DC_WIN_SIZE, dims);
        self.wr_dc(DC_WIN_PRESCALED_SIZE, prescaled);
        self.wr_dc(DC_WIN_LINE_STRIDE, stride_bytes);
        self.wr_dc(DC_WINBUF_START_ADDR, disp.framebuffer_base as u32);
        self.wr_dc(DC_WIN_WIN_OPTIONS, DC_WIN_OPTIONS_WIN_ENABLE);

        self.wr_dc(
            DC_CMD_STATE_CONTROL,
            DC_STATE_CTRL_GENERAL_UPDATE | DC_STATE_CTRL_WIN_A_UPDATE,
        );
        self.wr_dc(
            DC_CMD_STATE_CONTROL,
            DC_STATE_CTRL_GENERAL_ACT_REQ | DC_STATE_CTRL_WIN_A_ACT_REQ,
        );

        if disp.backlight_duty != 0 {
            if let Some(pwm) = self.pwm {
                pwm.write32(0x00, (1 << 31) | ((disp.backlight_duty as u32) << 16) | 0x01);
            }
            self.writes = self.writes.saturating_add(1);
        }

        let size_bytes = (stride_bytes as u64).saturating_mul(disp.height as u64);
        let fb = FramebufferInfo {
            phys_base: disp.framebuffer_base,
            virt_base: hhdm_offset.wrapping_add(disp.framebuffer_base),
            size_bytes,
            width: disp.width,
            height: disp.height,
            stride_pixels: disp.stride_pixels,
            pixel_format,
        };
        self.active_fb = Some(fb);
        Ok(Some(fb))
    }
}
