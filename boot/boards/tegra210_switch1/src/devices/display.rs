//! Profile-driven Tegra X1 `DC0` + `MIPI-DSI` + `TPS65132` + `LM36922`/PWM display bringup.
//!
//! Full physical Switch 1 sequence: LCD bias GPIOs (`EN_AVDD`/`EN_AVEE`) + `TPS65132` ±5.4V
//! over I2C1 (`0x3E`), `LCD_RESET_N` pulse, MIPI-DSI panel ID probe (`JDI`/`Innolux`/`AUO`) +
//! LP-mode DCS init (`0x11`, `0x3A`, `0x36`, `0x35`, `0x29`), DC0 Window A 1280×720 BGRA32
//! scanout, and `LM36922` (`0x36`) + Tegra `PWM0` backlight bringup.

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

// Tegra210 MIPI-DSI register offsets (within 0x200 for mock MMIO compatibility)
pub const DSI_RD_DATA: u64 = 0x024;
pub const DSI_WR_DATA: u64 = 0x028;
pub const DSI_POWER_CONTROL: u64 = 0x02C;
pub const DSI_HOST_DSI_CONTROL: u64 = 0x038;
pub const DSI_CONTROL: u64 = 0x03C;
pub const DSI_SOL_DELAY: u64 = 0x040;
pub const DSI_MAX_THRESHOLD: u64 = 0x044;
pub const DSI_TRIGGER: u64 = 0x04C;
pub const DSI_PHY_TIMING_0: u64 = 0x0D0;
pub const DSI_PHY_TIMING_1: u64 = 0x0D4;
pub const DSI_PHY_TIMING_2: u64 = 0x0D8;
pub const DSI_PAD_CONTROL_0: u64 = 0x124;
pub const DSI_PAD_CONTROL_1: u64 = 0x128;
pub const DSI_PAD_CONTROL_2: u64 = 0x12C;
pub const DSI_PAD_CONTROL_3: u64 = 0x130;
pub const DSI_PAD_CONTROL_4: u64 = 0x134;

const DSI_TRIGGER_HOST: u32 = 1 << 1;
const DSI_DT_DCS_SHORT_WRITE_0: u32 = 0x05;
const DSI_DT_DCS_READ_0: u32 = 0x06;
const DSI_DT_DCS_SHORT_WRITE_1: u32 = 0x15;

// MIPI-DCS command IDs
pub const DCS_READ_DISPLAY_ID: u8 = 0x04;
pub const DCS_EXIT_SLEEP_MODE: u8 = 0x11;
pub const DCS_SET_DISPLAY_ON: u8 = 0x29;
pub const DCS_SET_TEAR_ON: u8 = 0x35;
pub const DCS_SET_ADDRESS_MODE: u8 = 0x36;
pub const DCS_SET_PIXEL_FORMAT: u8 = 0x3A;

// Physical Switch 1 display-bus bases (auto-bound only when DC0/DSI match live Tegra210 bases)
const TEGRA_DC0_BASE: u64 = 0x5420_0000;
const TEGRA_DSI_BASE: u64 = 0x5430_0000;
const TEGRA_I2C1_BASE: u64 = 0x7000_C000;
const TEGRA_GPIO_BASE: u64 = 0x6000_D000;

// Local Tegra I2C1 offsets (avoids editing shared regs.rs)
const I2C1_CNFG: u64 = 0x00;
const I2C1_CMD_ADDR0: u64 = 0x04;
const I2C1_CMD_DATA1: u64 = 0x0C;
const I2C1_STATUS: u64 = 0x1C;
const I2C1_CLK_DIVISOR: u64 = 0x6C;
const I2C1_BUS_CLEAR_CONFIG: u64 = 0x84;
const I2C1_CONFIG_LOAD: u64 = 0x8C;
const I2C1_CNFG_SEND: u32 = 1 << 9;
const I2C1_CNFG_LEN_2BYTES: u32 = 1 << 1;
const I2C1_STATUS_BUSY: u32 = 1 << 8;
const I2C1_CONFIG_LOAD_MSTR: u32 = 1 << 0;

// Switch 1 I2C1 display peripherals: TPS65132 (±5.4V bias) and LM36922 (WLED backlight)
pub const TPS65132_I2C_ADDR: u8 = 0x3E;
pub const TPS65132_REG_VPOS: u8 = 0x00;
pub const TPS65132_REG_VNEG: u8 = 0x01;
pub const TPS65132_REG_APPS_DISP_DISN: u8 = 0x03;
pub const TPS65132_VBIAS_5V4: u8 = 0x0E;
pub const TPS65132_APPS_DISN_TABLET: u8 = 0x43;

pub const LM36922_I2C_ADDR: u8 = 0x36;
pub const LM36922_REG_ENABLE: u8 = 0x10;
pub const LM36922_REG_BRIGHTNESS_CTRL: u8 = 0x11;
pub const LM36922_REG_BRT_LSB: u8 = 0x18;
pub const LM36922_REG_BRT_MSB: u8 = 0x19;

// Switch 1 LCD / Backlight GPIO offsets within Tegra GPIO (0x6000_D000)
const GPIO_PORT_I_CNF: u64 = 0x200;
const GPIO_PORT_I_OE: u64 = 0x210;
const GPIO_PORT_I_OUT: u64 = 0x220;
const GPIO_PIN_EN_AVDD: u32 = 1 << 0;
const GPIO_PIN_EN_AVEE: u32 = 1 << 1;
const GPIO_PORT_V_CNF: u64 = 0x504;
const GPIO_PORT_V_OE: u64 = 0x514;
const GPIO_PORT_V_OUT: u64 = 0x524;
const GPIO_PIN_BL_EN: u32 = 1 << 0;
const GPIO_PIN_BL_RST: u32 = 1 << 1;
const GPIO_PIN_LCD_RESET: u32 = 1 << 2;

/// Identified Nintendo Switch 1 6.2-inch 720p MIPI-DSI LCD panel vendor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchPanelId {
    JdiLpm062m326a,
    InnoluxP062ccaAz1,
    AuoA062tan01,
    Unknown(u8),
}

impl SwitchPanelId {
    pub const fn from_vendor_byte(id: u8) -> Self {
        match id {
            0x10 => Self::JdiLpm062m326a,
            0x20 => Self::InnoluxP062ccaAz1,
            0x30 => Self::AuoA062tan01,
            other => Self::Unknown(other),
        }
    }
}

/// Telemetry counters recorded during display bringup (works in live and detached modes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayBringupTelemetry {
    pub panel_id: SwitchPanelId,
    pub tps65132_writes: u32,
    pub gpio_writes: u32,
    pub dcs_commands: u32,
    pub lm36922_writes: u32,
    pub pwm_writes: u32,
    pub dc_writes: u32,
    pub dsi_writes: u32,
}

impl DisplayBringupTelemetry {
    const fn empty() -> Self {
        Self {
            panel_id: SwitchPanelId::Unknown(0), tps65132_writes: 0, gpio_writes: 0,
            dcs_commands: 0, lm36922_writes: 0, pwm_writes: 0, dc_writes: 0, dsi_writes: 0,
        }
    }
}

/// Tegra210 `DC0` + `MIPI-DSI` + `TPS65132`/`LM36922` display controller.
pub struct TegraDisplay {
    dc: Option<MmioRegion>,
    dsi: Option<MmioRegion>,
    pwm: Option<MmioRegion>,
    i2c1: Option<MmioRegion>,
    gpio: Option<MmioRegion>,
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
    fn rd_gpio(&self, off: u64) -> u32 {
        self.gpio.map(|m| m.read32(off)).unwrap_or(0)
    }

    fn i2c1_init(&mut self) {
        if let Some(m) = self.i2c1 {
            m.write32(I2C1_CLK_DIVISOR, 0x0019_0001);
            m.write32(I2C1_BUS_CLEAR_CONFIG, 0x0000_0000);
            m.write32(I2C1_CONFIG_LOAD, I2C1_CONFIG_LOAD_MSTR);
        }
        self.writes = self.writes.saturating_add(3);
    }

    fn i2c1_write_reg(&mut self, addr: u8, reg: u8, val: u8) {
        if let Some(m) = self.i2c1 {
            m.write32(I2C1_CMD_ADDR0, ((addr as u32) & 0x7F) << 1);
            m.write32(I2C1_CMD_DATA1, ((val as u32) << 8) | (reg as u32));
            m.write32(I2C1_CONFIG_LOAD, I2C1_CONFIG_LOAD_MSTR);
            m.write32(I2C1_CNFG, I2C1_CNFG_LEN_2BYTES | I2C1_CNFG_SEND);
            for _ in 0..4096 {
                if (m.read32(I2C1_STATUS) & I2C1_STATUS_BUSY) == 0 {
                    break;
                }
            }
        }
        self.writes = self.writes.saturating_add(4);
    }

    fn power_up_lcd_bias_and_reset(&mut self) {
        let mask_i = GPIO_PIN_EN_AVDD | GPIO_PIN_EN_AVEE;
        self.wr_gpio(GPIO_PORT_I_CNF, self.rd_gpio(GPIO_PORT_I_CNF) | mask_i);
        self.wr_gpio(GPIO_PORT_I_OE, self.rd_gpio(GPIO_PORT_I_OE) | mask_i);
        let out_i = self.rd_gpio(GPIO_PORT_I_OUT) | GPIO_PIN_EN_AVDD;
        self.wr_gpio(GPIO_PORT_I_OUT, out_i);
        self.wr_gpio(GPIO_PORT_I_OUT, out_i | GPIO_PIN_EN_AVEE);

        self.i2c1_init();
        self.i2c1_write_reg(TPS65132_I2C_ADDR, TPS65132_REG_VPOS, TPS65132_VBIAS_5V4);
        self.i2c1_write_reg(TPS65132_I2C_ADDR, TPS65132_REG_VNEG, TPS65132_VBIAS_5V4);
        self.i2c1_write_reg(TPS65132_I2C_ADDR, TPS65132_REG_APPS_DISP_DISN, TPS65132_APPS_DISN_TABLET);
        self.telemetry.tps65132_writes = self.telemetry.tps65132_writes.saturating_add(3);

        self.wr_gpio(GPIO_PORT_V_CNF, self.rd_gpio(GPIO_PORT_V_CNF) | GPIO_PIN_LCD_RESET);
        self.wr_gpio(GPIO_PORT_V_OE, self.rd_gpio(GPIO_PORT_V_OE) | GPIO_PIN_LCD_RESET);
        let base_v = self.rd_gpio(GPIO_PORT_V_OUT) & !GPIO_PIN_LCD_RESET;
        self.wr_gpio(GPIO_PORT_V_OUT, base_v);
        for _ in 0..64 { core::hint::spin_loop(); }
        self.wr_gpio(GPIO_PORT_V_OUT, base_v | GPIO_PIN_LCD_RESET);
    }

    fn dsi_send_dcs(&mut self, cmd: u8, param: Option<u8>) {
        let pkt = match param {
            None => DSI_DT_DCS_SHORT_WRITE_0 | ((cmd as u32) << 8),
            Some(p) => DSI_DT_DCS_SHORT_WRITE_1 | ((cmd as u32) << 8) | ((p as u32) << 16),
        };
        self.wr_dsi(DSI_WR_DATA, pkt);
        self.wr_dsi(DSI_TRIGGER, DSI_TRIGGER_HOST);
        if let Some(m) = self.dsi {
            for _ in 0..512 {
                if (m.read32(DSI_TRIGGER) & DSI_TRIGGER_HOST) == 0 { break; }
            }
        }
        self.telemetry.dcs_commands = self.telemetry.dcs_commands.saturating_add(1);
    }

    fn probe_panel_id(&mut self) -> SwitchPanelId {
        self.wr_dsi(DSI_WR_DATA, DSI_DT_DCS_READ_0 | ((DCS_READ_DISPLAY_ID as u32) << 8));
        self.wr_dsi(DSI_TRIGGER, DSI_TRIGGER_HOST);
        let raw = self.dsi.map(|m| m.read32(DSI_RD_DATA)).unwrap_or(0);
        SwitchPanelId::from_vendor_byte((raw & 0xFF) as u8)
    }

    fn init_panel_dcs(&mut self, panel: SwitchPanelId) {
        self.dsi_send_dcs(DCS_EXIT_SLEEP_MODE, None);
        match panel {
            SwitchPanelId::JdiLpm062m326a => {
                self.dsi_send_dcs(0xB0, Some(0x04));
                self.dsi_send_dcs(0xB9, Some(0x00));
            }
            SwitchPanelId::InnoluxP062ccaAz1 => self.dsi_send_dcs(0xFF, Some(0x01)),
            SwitchPanelId::AuoA062tan01 => self.dsi_send_dcs(0xB0, Some(0x00)),
            SwitchPanelId::Unknown(_) => {}
        }
        self.dsi_send_dcs(DCS_SET_PIXEL_FORMAT, Some(0x77));
        self.dsi_send_dcs(DCS_SET_ADDRESS_MODE, Some(0x00));
        self.dsi_send_dcs(DCS_SET_TEAR_ON, Some(0x00));
        self.dsi_send_dcs(DCS_SET_DISPLAY_ON, None);
    }

    fn bringup_backlight(&mut self, duty: u16) {
        if duty == 0 { return; }
        let mask = GPIO_PIN_BL_EN | GPIO_PIN_BL_RST;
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
        self.writes = self.writes.saturating_add(1);
        self.telemetry.pwm_writes = self.telemetry.pwm_writes.saturating_add(1);
    }

    /// Initializes TPS65132 + MIPI-DSI panel + DC0 Window A scanout + LM36922/PWM backlight.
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

        self.power_up_lcd_bias_and_reset();

        self.wr_dsi(DSI_POWER_CONTROL, 0x0000_0001);
        for pad in [DSI_PAD_CONTROL_0, DSI_PAD_CONTROL_1, DSI_PAD_CONTROL_2, DSI_PAD_CONTROL_3, DSI_PAD_CONTROL_4] {
            self.wr_dsi(pad, 0x0000_0000);
        }
        self.wr_dsi(DSI_PHY_TIMING_0, 0x0607_0603);
        self.wr_dsi(DSI_PHY_TIMING_1, 0x040A_0302);
        self.wr_dsi(DSI_PHY_TIMING_2, 0x0003_000A);
        self.wr_dsi(DSI_SOL_DELAY, 0x0000_0018);
        self.wr_dsi(DSI_MAX_THRESHOLD, 0x0000_01E0);

        let lane_bits = (disp.dsi_lanes.saturating_sub(1) as u32 & 0x3) << 16;
        self.wr_dsi(DSI_HOST_DSI_CONTROL, 0x0000_0001 | lane_bits);
        for w in dsi_init_seq { self.wr_dsi(w.offset as u64, w.value); }
        let panel = self.probe_panel_id();
        self.telemetry.panel_id = panel;
        self.init_panel_dcs(panel);
        self.wr_dsi(DSI_CONTROL, 0x0000_0111 | lane_bits);

        self.wr_dc(DC_CMD_STATE_ACCESS, DC_STATE_ACCESS_WRITE_MUX);
        for w in dc_init_seq { self.wr_dc(w.offset as u64, w.value); }
        let bpp_bytes = ((disp.bpp.max(32) as u32) / 8).max(4);
        let dims = (disp.height << 16) | disp.width;
        let stride_bytes = disp.stride_pixels.saturating_mul(bpp_bytes);
        let prescaled = (disp.height << 16) | disp.width.saturating_mul(bpp_bytes);
        let color_depth = match pixel_format {
            PixelFormat::Bgr888 | PixelFormat::Bitmask => 12u32,
            PixelFormat::Rgb888 => 13u32,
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
        self.wr_dc(DC_CMD_STATE_CONTROL, DC_STATE_CTRL_GENERAL_UPDATE | DC_STATE_CTRL_WIN_A_UPDATE);
        self.wr_dc(DC_CMD_STATE_CONTROL, DC_STATE_CTRL_GENERAL_ACT_REQ | DC_STATE_CTRL_WIN_A_ACT_REQ);

        self.bringup_backlight(disp.backlight_duty);

        let fb = FramebufferInfo {
            phys_base: disp.framebuffer_base,
            virt_base: hhdm_offset.wrapping_add(disp.framebuffer_base),
            size_bytes: (stride_bytes as u64).saturating_mul(disp.height as u64),
            width: disp.width,
            height: disp.height,
            stride_pixels: disp.stride_pixels,
            pixel_format,
        };
        self.active_fb = Some(fb);
        Ok(Some(fb))
    }
}
