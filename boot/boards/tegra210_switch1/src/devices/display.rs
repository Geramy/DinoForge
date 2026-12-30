//! Profile-driven Tegra X1 `DC0` + `MIPI-DSI` + `MIPI_CAL` + `PLLD` + `TPS65132` + `LM36922`/PWM
//! physical Nintendo Switch 1 display bringup.
//!
//! Performs the full cold-boot Tegra210 Switch 1 LCD sequence (or attaches seamlessly when BPMP
//! Stage-0 already brought up `DC0` in continuous mode so Stage-1 never blanks/flashes the screen).

use crate::devices::car_pmc::opt_mmio;
use crate::devices::display_hw::{
    DSI_INIT_SEQ_DATA_15, DSI_INIT_SEQ_DATA_15_B01, I2C_BUS_CLEAR_CONFIG, I2C_BUS_CLEAR_STATUS,
    I2C_CLK_DIVISOR, I2C_INT_STATUS, TEGRA_APB_MISC_BASE, TEGRA_DC0_BASE, TEGRA_DSI_BASE,
    TEGRA_GPIO_BASE, TEGRA_I2C1_BASE, TEGRA_PINMUX_BASE, bringup_live_clocks_pmc_and_ldo0,
    enable_plld_live, i2c_load_cfg_wait, i2c_write_reg_mmio, run_mipi_cal_live, usleep_live,
};
use crate::devices::display_tables::*;
use boot_stage_core::config::{BootDisplayConfig, BootStageConfig, RegWrite32};
use kernel_driver_kit::mmio::MmioRegion;
use runtime_abi::{FramebufferInfo, PixelFormat};

pub use crate::devices::display_hw::*;

const DSI_TRIGGER_HOST: u32 = 1 << 1;
const DSI_HOST_IMM_BTA: u32 = 1 << 3;
const DSI_DT_DCS_SHORT_WRITE_0: u32 = 0x05;
const DSI_DT_DCS_READ_0: u32 = 0x06;
const DSI_DT_DCS_SHORT_WRITE_1: u32 = 0x15;
const DSI_DT_SET_MAX_RETURN_PKT_SIZE: u32 = 0x37;

const GPIO_PORT_I_CNF: u64 = 0x200;
const GPIO_PORT_I_OE: u64 = 0x210;
const GPIO_PORT_I_OUT: u64 = 0x220;
const GPIO_PIN_EN_AVDD: u32 = 1 << 0;
const GPIO_PIN_EN_AVEE: u32 = 1 << 1;
const GPIO_PORT_V_CNF: u64 = 0x504;
const GPIO_PORT_V_OE: u64 = 0x514;
const GPIO_PORT_V_OUT: u64 = 0x524;
const GPIO_PIN_BL_PWM: u32 = 1 << 0;
const GPIO_PIN_BL_EN: u32 = 1 << 1;
const GPIO_PIN_LCD_RESET: u32 = 1 << 2;

/// Tegra210 `DC0` + `MIPI-DSI` + `MIPI_CAL` + `PLLD` + `TPS65132`/`LM36922` display controller.
pub struct TegraDisplay {
    dc: Option<MmioRegion>,
    dsi: Option<MmioRegion>,
    pwm: Option<MmioRegion>,
    i2c1: Option<MmioRegion>,
    gpio: Option<MmioRegion>,
    live_tegra: bool,
    writes: u64,
    active_fb: Option<FramebufferInfo>,
    telemetry: DisplayBringupTelemetry,
}

impl TegraDisplay {
    pub const fn from_config(cfg: &BootStageConfig) -> Self {
        let live_tegra = cfg.dc_base == TEGRA_DC0_BASE && cfg.dsi_base == TEGRA_DSI_BASE;
        Self {
            dc: opt_mmio(cfg.dc_base),
            dsi: opt_mmio(cfg.dsi_base),
            pwm: opt_mmio(cfg.display.backlight_pwm_base),
            i2c1: if live_tegra { Some(MmioRegion::new(TEGRA_I2C1_BASE)) } else { None },
            gpio: if live_tegra { Some(MmioRegion::new(TEGRA_GPIO_BASE)) } else { None },
            live_tegra,
            writes: 0,
            active_fb: None,
            telemetry: DisplayBringupTelemetry::empty(),
        }
    }

    pub const fn with_i2c1_base(mut self, base: u64) -> Self { self.i2c1 = opt_mmio(base); self }
    pub const fn with_gpio_base(mut self, base: u64) -> Self { self.gpio = opt_mmio(base); self }
    pub const fn writes(&self) -> u64 { self.writes }
    pub const fn active_framebuffer(&self) -> Option<FramebufferInfo> { self.active_fb }
    pub const fn telemetry(&self) -> DisplayBringupTelemetry { self.telemetry }

    #[inline]
    fn wr_dc(&mut self, off: u64, val: u32) {
        if let Some(m) = self.dc { m.write32(off, val); }
        self.writes = self.writes.saturating_add(1);
        self.telemetry.dc_writes = self.telemetry.dc_writes.saturating_add(1);
    }

    #[inline]
    fn wr_dsi(&mut self, off: u64, val: u32) {
        if let Some(m) = self.dsi { m.write32(off, val); }
        self.writes = self.writes.saturating_add(1);
        self.telemetry.dsi_writes = self.telemetry.dsi_writes.saturating_add(1);
    }

    #[inline]
    fn wr_gpio(&mut self, off: u64, val: u32) {
        if let Some(m) = self.gpio { m.write32(off, val); }
        self.writes = self.writes.saturating_add(1);
        self.telemetry.gpio_writes = self.telemetry.gpio_writes.saturating_add(1);
    }

    #[inline]
    fn rd_gpio(&self, off: u64) -> u32 { self.gpio.map(|m| m.read32(off)).unwrap_or(0) }
    fn wr_dc_seq(&mut self, seq: &[RegPair]) { for &(o, v) in seq { self.wr_dc(o as u64, v); } }
    fn wr_dsi_seq(&mut self, seq: &[RegPair]) { for &(o, v) in seq { self.wr_dsi(o as u64, v); } }

    fn i2c1_init(&mut self) {
        if let Some(m) = self.i2c1 {
            m.write32(I2C_CLK_DIVISOR, (5 << 16) | 1);
            m.write32(I2C_BUS_CLEAR_CONFIG, (9 << 16) | 0x03);
            i2c_load_cfg_wait(m, self.live_tegra);
            for _ in 0..10 {
                if (m.read32(I2C_INT_STATUS) & (1 << 11)) != 0 { break; }
                usleep_live(self.live_tegra, 25);
            }
            let _ = m.read32(I2C_BUS_CLEAR_STATUS);
            let ist = m.read32(I2C_INT_STATUS);
            m.write32(I2C_INT_STATUS, ist);
        }
        self.writes = self.writes.saturating_add(4);
    }

    fn i2c1_write_reg(&mut self, addr: u8, reg: u8, val: u8) {
        if let Some(m) = self.i2c1 { i2c_write_reg_mmio(m, self.live_tegra, addr, reg, val); }
        self.writes = self.writes.saturating_add(5);
    }

    fn power_up_lcd_bias_and_reset(&mut self) {
        let mask_i = GPIO_PIN_EN_AVDD | GPIO_PIN_EN_AVEE;
        self.wr_gpio(GPIO_PORT_I_CNF, self.rd_gpio(GPIO_PORT_I_CNF) | mask_i);
        self.wr_gpio(GPIO_PORT_I_OE, self.rd_gpio(GPIO_PORT_I_OE) | mask_i);
        let out_i = self.rd_gpio(GPIO_PORT_I_OUT) | GPIO_PIN_EN_AVDD;
        self.wr_gpio(GPIO_PORT_I_OUT, out_i);
        usleep_live(self.live_tegra, 10_000);
        self.wr_gpio(GPIO_PORT_I_OUT, out_i | GPIO_PIN_EN_AVEE);
        usleep_live(self.live_tegra, 10_000);

        self.i2c1_init();
        self.i2c1_write_reg(TPS65132_I2C_ADDR, TPS65132_REG_VPOS, TPS65132_VBIAS_5V4);
        self.i2c1_write_reg(TPS65132_I2C_ADDR, TPS65132_REG_VNEG, TPS65132_VBIAS_5V4);
        self.i2c1_write_reg(TPS65132_I2C_ADDR, TPS65132_REG_APPS_DISP_DISN, TPS65132_APPS_DISN_TABLET);
        self.telemetry.tps65132_writes = self.telemetry.tps65132_writes.saturating_add(3);

        self.wr_gpio(GPIO_PORT_V_CNF, self.rd_gpio(GPIO_PORT_V_CNF) | GPIO_PIN_LCD_RESET);
        self.wr_gpio(GPIO_PORT_V_OE, self.rd_gpio(GPIO_PORT_V_OE) | GPIO_PIN_LCD_RESET);
        let base_v = self.rd_gpio(GPIO_PORT_V_OUT) & !GPIO_PIN_LCD_RESET;
        self.wr_gpio(GPIO_PORT_V_OUT, base_v);
        usleep_live(self.live_tegra, 10_000);
        self.wr_gpio(GPIO_PORT_V_OUT, base_v | GPIO_PIN_LCD_RESET);
        usleep_live(self.live_tegra, 60_000);
    }

    fn dsi_send_dcs(&mut self, cmd: u8, param: Option<u8>, wait_us: u32) {
        let pkt = match param {
            None => DSI_DT_DCS_SHORT_WRITE_0 | ((cmd as u32) << 8),
            Some(p) => DSI_DT_DCS_SHORT_WRITE_1 | ((cmd as u32) << 8) | ((p as u32) << 16),
        };
        self.wr_dsi(DSI_WR_DATA, pkt);
        self.wr_dsi(DSI_TRIGGER, DSI_TRIGGER_HOST);
        if let Some(m) = self.dsi {
            for _ in 0..512 { if (m.read32(DSI_TRIGGER) & DSI_TRIGGER_HOST) == 0 { break; } }
        }
        usleep_live(self.live_tegra, wait_us);
        self.telemetry.dcs_commands = self.telemetry.dcs_commands.saturating_add(1);
    }

    fn probe_panel_id(&mut self) -> SwitchPanelId {
        if !self.live_tegra {
            self.wr_dsi(DSI_WR_DATA, DSI_DT_DCS_READ_0 | ((DCS_READ_DISPLAY_ID as u32) << 8));
            self.wr_dsi(DSI_TRIGGER, DSI_TRIGGER_HOST);
            let raw = self.dsi.map(|m| m.read32(DSI_RD_DATA)).unwrap_or(0);
            return SwitchPanelId::from_vendor_byte((raw & 0xFF) as u8);
        }
        self.wr_dsi(DSI_BTA_TIMING, 0x0005_0204);
        let Some(m) = self.dsi else { return SwitchPanelId::Unknown(0); };
        for _ in 0..3 {
            let cnt = m.read32(DSI_STATUS) & 0x1F;
            for _ in 0..cnt { let _ = m.read32(DSI_RD_DATA); }
            self.wr_dsi(DSI_WR_DATA, DSI_DT_SET_MAX_RETURN_PKT_SIZE | (3 << 8));
            self.wr_dsi(DSI_TRIGGER, DSI_TRIGGER_HOST);
            self.wr_dsi(DSI_WR_DATA, DSI_DT_DCS_READ_0 | ((DCS_READ_DISPLAY_ID as u32) << 8));
            self.wr_dsi(DSI_TRIGGER, DSI_TRIGGER_HOST);
            let hc = m.read32(DSI_HOST_DSI_CONTROL);
            self.wr_dsi(DSI_HOST_DSI_CONTROL, hc | DSI_HOST_IMM_BTA);
            for _ in 0..2048 {
                if (m.read32(DSI_HOST_DSI_CONTROL) & DSI_HOST_IMM_BTA) == 0 { break; }
                usleep_live(true, 50);
            }
            usleep_live(true, 5_000);
            let n = (m.read32(DSI_STATUS) & 0x1F).min(8);
            if n >= 3 {
                let (w0, _w1, w2) = (m.read32(DSI_RD_DATA), m.read32(DSI_RD_DATA), m.read32(DSI_RD_DATA));
                for _ in 3..n { let _ = m.read32(DSI_RD_DATA); }
                if (w0 & 0xFF) == 0x87 { return SwitchPanelId::from_vendor_byte((w2 & 0xFF) as u8); }
            }
            usleep_live(true, 5_000);
        }
        SwitchPanelId::Unknown(0)
    }

    fn init_panel_dcs(&mut self, panel: SwitchPanelId) {
        if self.live_tegra {
            match panel {
                SwitchPanelId::JdiLpm062m326a => {
                    self.wr_dsi_seq(DSI_PANEL_INIT_JDI);
                    self.dsi_send_dcs(DCS_EXIT_SLEEP_MODE, None, 180_000);
                }
                SwitchPanelId::InnoluxP062ccaAz1 | SwitchPanelId::AuoA062tan01 => {
                    self.dsi_send_dcs(DCS_EXIT_SLEEP_MODE, None, 180_000);
                    self.wr_dsi(DSI_WR_DATA, 0x0439);
                    self.wr_dsi(DSI_WR_DATA, 0x9483_FFB9);
                    self.wr_dsi(DSI_TRIGGER, DSI_TRIGGER_HOST);
                    usleep_live(true, 5_000);
                    self.wr_dsi(DSI_WR_DATA, 0x0739);
                    let b1 = if panel == SwitchPanelId::InnoluxP062ccaAz1 { 0x7515_48B1 } else { 0x7111_48B1 };
                    self.wr_dsi(DSI_WR_DATA, b1);
                    self.wr_dsi(DSI_WR_DATA, 0x0014_3209);
                    self.wr_dsi(DSI_TRIGGER, DSI_TRIGGER_HOST);
                    usleep_live(true, 5_000);
                }
                SwitchPanelId::Unknown(_) => self.dsi_send_dcs(DCS_EXIT_SLEEP_MODE, None, 120_000),
            }
            self.dsi_send_dcs(DCS_SET_DISPLAY_ON, None, 20_000);
            return;
        }
        self.dsi_send_dcs(DCS_EXIT_SLEEP_MODE, None, 0);
        match panel {
            SwitchPanelId::JdiLpm062m326a => {
                self.dsi_send_dcs(0xB0, Some(0x04), 0);
                self.dsi_send_dcs(0xB9, Some(0x00), 0);
            }
            SwitchPanelId::InnoluxP062ccaAz1 => self.dsi_send_dcs(0xFF, Some(0x01), 0),
            SwitchPanelId::AuoA062tan01 => self.dsi_send_dcs(0xB0, Some(0x00), 0),
            SwitchPanelId::Unknown(_) => {}
        }
        self.dsi_send_dcs(DCS_SET_PIXEL_FORMAT, Some(0x77), 0);
        self.dsi_send_dcs(DCS_SET_ADDRESS_MODE, Some(0x00), 0);
        self.dsi_send_dcs(DCS_SET_TEAR_ON, Some(0x00), 0);
        self.dsi_send_dcs(DCS_SET_DISPLAY_ON, None, 0);
    }

    fn bringup_backlight(&mut self, duty: u16) {
        if duty == 0 { return; }
        let mask = GPIO_PIN_BL_PWM | GPIO_PIN_BL_EN;
        self.wr_gpio(GPIO_PORT_V_CNF, self.rd_gpio(GPIO_PORT_V_CNF) | mask);
        self.wr_gpio(GPIO_PORT_V_OE, self.rd_gpio(GPIO_PORT_V_OE) | mask);
        self.wr_gpio(GPIO_PORT_V_OUT, self.rd_gpio(GPIO_PORT_V_OUT) | mask);

        let level_11bit = ((duty.min(255) as u32) * 2047) / 255;
        self.i2c1_write_reg(LM36922_I2C_ADDR, LM36922_REG_ENABLE, 0x05);
        self.i2c1_write_reg(LM36922_I2C_ADDR, LM36922_REG_BRIGHTNESS_CTRL, 0x00);
        self.i2c1_write_reg(LM36922_I2C_ADDR, LM36922_REG_BRT_LSB, (level_11bit & 0x07) as u8);
        self.i2c1_write_reg(LM36922_I2C_ADDR, LM36922_REG_BRT_MSB, ((level_11bit >> 3) & 0xFF) as u8);
        self.telemetry.lm36922_writes = self.telemetry.lm36922_writes.saturating_add(4);

        if let Some(pwm) = self.pwm {
            pwm.write32(0x00, (1 << 31) | ((duty as u32 & 0xFF) << 16) | 0x01);
        }
        if self.live_tegra {
            let pin = MmioRegion::new(TEGRA_PINMUX_BASE);
            pin.write32(0x1FC, (pin.read32(0x1FC) & !0x3) | 0x1);
            self.wr_gpio(GPIO_PORT_V_CNF, self.rd_gpio(GPIO_PORT_V_CNF) & !GPIO_PIN_BL_PWM);
        }
        self.writes = self.writes.saturating_add(1);
        self.telemetry.pwm_writes = self.telemetry.pwm_writes.saturating_add(1);
    }

    /// Initializes Switch 1 LCD (`PLLD` + `MIPI_CAL` + `TPS65132` + `MIPI-DSI` + `DC0` + `LM36922`/PWM),
    /// or preserves the already-active `DC0` continuous scanout when brought up by BPMP Stage-0.
    pub fn init_from_config(
        &mut self,
        disp: &BootDisplayConfig,
        hhdm_offset: u64,
        pixel_format: PixelFormat,
        dsi_init_seq: &[RegWrite32],
        dc_init_seq: &[RegWrite32],
    ) -> Result<Option<FramebufferInfo>, &'static str> {
        if !disp.enabled { self.active_fb = None; return Ok(None); }
        if disp.width == 0 || disp.height == 0 || disp.stride_pixels < disp.width {
            return Err("invalid BootDisplayConfig dimensions");
        }
        if disp.framebuffer_base == 0 || (disp.framebuffer_base & 0xFF) != 0 {
            return Err("invalid BootDisplayConfig framebuffer_base alignment");
        }

        let (fb_w, fb_h, fb_stride) = if self.live_tegra { (720u32, 1280u32, 720u32) }
            else { (disp.width, disp.height, disp.stride_pixels) };
        let bpp_bytes = ((disp.bpp.max(32) as u32) / 8).max(4);
        let stride_bytes = fb_stride.saturating_mul(bpp_bytes);

        if self.live_tegra {
            let dc_cmd = self.dc.map(|m| m.read32(DC_CMD_DISPLAY_COMMAND)).unwrap_or(0);
            let dsi_pwr = self.dsi.map(|m| m.read32(DSI_POWER_CONTROL)).unwrap_or(0);
            let cur_fb = self.dc.map(|m| m.read32(DC_WINBUF_START_ADDR)).unwrap_or(0);
            if (dc_cmd & DC_DISP_CTRL_MODE_MASK) == DC_DISP_CTRL_MODE_C_DISPLAY
                && (dsi_pwr & 1) != 0 && cur_fb != 0
            {
                let fb_phys = cur_fb as u64;
                let fb = FramebufferInfo {
                    phys_base: fb_phys, virt_base: hhdm_offset.wrapping_add(fb_phys),
                    size_bytes: (stride_bytes as u64).saturating_mul(fb_h as u64),
                    width: fb_w, height: fb_h, stride_pixels: fb_stride, pixel_format,
                };
                self.active_fb = Some(fb);
                return Ok(Some(fb));
            }
        }

        let tegra_t210 = !self.live_tegra
            || ((MmioRegion::new(TEGRA_APB_MISC_BASE).read32(0x804) >> 4) & 0xF) < 2;
        if self.live_tegra { bringup_live_clocks_pmc_and_ldo0(tegra_t210); }
        self.power_up_lcd_bias_and_reset();

        if self.live_tegra {
            self.wr_dc_seq(DC_INIT_CONFIG);
            self.wr_dsi_seq(DSI_SEQ_PKT_RESET_0);
            self.wr_dsi(if tegra_t210 { DSI_INIT_SEQ_DATA_15 } else { DSI_INIT_SEQ_DATA_15_B01 }, 0);
            self.wr_dsi_seq(DSI_SEQ_PKT_RESET_1);
            if !tegra_t210 { self.wr_dsi_seq(DSI_INIT_PADS_T210B01); }
            self.wr_dsi_seq(DSI_INIT_CONFIG); usleep_live(true, 10);
            self.wr_dsi(DSI_POWER_CONTROL, 0); usleep_live(true, 10);
            self.wr_dsi_seq(DSI_TIMING_LP_CONFIG); usleep_live(true, 10_000);
        } else {
            self.wr_dsi(DSI_POWER_CONTROL, 1);
            for p in [DSI_PAD_CONTROL_0, DSI_PAD_CONTROL_1, DSI_PAD_CONTROL_2, DSI_PAD_CONTROL_3, DSI_PAD_CONTROL_4] {
                self.wr_dsi(p, 0);
            }
            self.wr_dsi(DSI_PHY_TIMING_0, 0x0607_0603);
            self.wr_dsi(DSI_PHY_TIMING_1, 0x040A_0E05);
            self.wr_dsi(DSI_PHY_TIMING_2, 0x0003_0118);
            self.wr_dsi(DSI_SOL_DELAY, 24);
            self.wr_dsi(DSI_MAX_THRESHOLD, 480);
            let lane_bits = (disp.dsi_lanes.saturating_sub(1) as u32 & 0x3) << 4;
            self.wr_dsi(DSI_HOST_DSI_CONTROL, 0x0010_2003);
            self.wr_dsi(DSI_CONTROL, 1 | lane_bits);
        }
        for w in dsi_init_seq { self.wr_dsi(w.offset as u64, w.value); }
        let panel = self.probe_panel_id();
        self.telemetry.panel_id = panel;
        self.init_panel_dcs(panel);

        if self.live_tegra {
            enable_plld_live(1, 24, false, tegra_t210);
            self.wr_dsi_seq(DSI_SEQ_PKT_VIDEO_HS_CONFIG);
            self.wr_dc(DC_DISP_DISP_CLOCK_CONTROL, 4);
            self.wr_dsi_seq(DSI_HOST_MODE_CONFIG); usleep_live(true, 10_000);
            run_mipi_cal_live(self.dsi, tegra_t210);
            self.wr_dc_seq(DC_VIDEO_MODE_CONFIG);
        } else {
            self.wr_dc(DC_CMD_STATE_ACCESS, DC_STATE_ACCESS_WRITE_MUX);
            self.wr_dc(DC_DISP_REF_TO_SYNC, 1 << 16);
            self.wr_dc(DC_DISP_SYNC_WIDTH, (1 << 16) | 72);
            self.wr_dc(DC_DISP_BACK_PORCH, (9 << 16) | 72);
            self.wr_dc(DC_DISP_FRONT_PORCH, (10 << 16) | 136);
        }
        for w in dc_init_seq { self.wr_dc(w.offset as u64, w.value); }

        let dims = (fb_h << 16) | fb_w;
        let prescaled = (fb_h << 16) | fb_w.saturating_mul(bpp_bytes);
        let color_depth = match pixel_format {
            PixelFormat::Bgr888 | PixelFormat::Bitmask => 0xCu32,
            PixelFormat::Rgb888 => 0xDu32,
        };
        let line_stride = if self.live_tegra { ((fb_stride * 2) << 16) | stride_bytes } else { stride_bytes };
        self.wr_dc(DC_DISP_DISP_ACTIVE, dims);
        self.wr_dc(DC_CMD_DISPLAY_WINDOW_HEADER, DC_WIN_HEADER_WINDOW_A);
        self.wr_dc(DC_WIN_WIN_OPTIONS, 0);
        self.wr_dc(DC_DISP_DISP_WIN_OPTIONS, DC_DISP_WIN_OPTIONS_DSI_ENABLE);
        self.wr_dc(DC_WIN_COLOR_DEPTH, color_depth);
        self.wr_dc(DC_WIN_POSITION, 0);
        self.wr_dc(DC_WIN_H_INITIAL_DDA, 0);
        self.wr_dc(DC_WIN_V_INITIAL_DDA, 0);
        self.wr_dc(DC_WIN_PRESCALED_SIZE, prescaled);
        self.wr_dc(DC_WIN_DDA_INC, 0x1000_1000);
        self.wr_dc(DC_WIN_SIZE, dims);
        self.wr_dc(DC_WIN_LINE_STRIDE, line_stride);
        self.wr_dc(DC_WIN_BUFFER_CONTROL, 0);
        self.wr_dc(DC_WINBUF_SURFACE_KIND, 0);
        self.wr_dc(DC_WINBUF_START_ADDR, disp.framebuffer_base as u32);
        self.wr_dc(DC_WINBUF_ADDR_H_OFFSET, 0);
        self.wr_dc(DC_WINBUF_ADDR_V_OFFSET, 0);
        self.wr_dc(DC_WIN_WIN_OPTIONS, DC_WIN_OPTIONS_WIN_ENABLE);
        self.wr_dc(DC_CMD_DISPLAY_COMMAND, DC_DISP_CTRL_MODE_C_DISPLAY);
        self.wr_dc(DC_CMD_STATE_CONTROL, DC_STATE_CTRL_GENERAL_UPDATE | DC_STATE_CTRL_WIN_A_UPDATE);
        self.wr_dc(DC_CMD_STATE_CONTROL, DC_STATE_CTRL_GENERAL_ACT_REQ | DC_STATE_CTRL_WIN_A_ACT_REQ);

        self.bringup_backlight(disp.backlight_duty);

        let fb = FramebufferInfo {
            phys_base: disp.framebuffer_base,
            virt_base: hhdm_offset.wrapping_add(disp.framebuffer_base),
            size_bytes: (stride_bytes as u64).saturating_mul(fb_h as u64),
            width: fb_w, height: fb_h, stride_pixels: fb_stride, pixel_format,
        };
        self.active_fb = Some(fb);
        Ok(Some(fb))
    }
}
