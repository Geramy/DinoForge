//! Tegra X1 (`T210` / `T210B01`) display register offsets, panel identifiers, telemetry,
//! and live SoC `CAR`/`PMC`/`PLLD`/`MIPI_CAL`/`I2C` hardware helpers.

use crate::devices::display_tables::*;
use kernel_driver_kit::mmio::MmioRegion;

// Tegra210 DC0 register offsets (TRM word index * 4)
pub const DC_CMD_DISPLAY_COMMAND: u64 = 0x00C8;
pub const DC_CMD_STATE_ACCESS: u64 = 0x0100;
pub const DC_CMD_STATE_CONTROL: u64 = 0x0104;
pub const DC_CMD_DISPLAY_WINDOW_HEADER: u64 = 0x0108;
pub const DC_DISP_DISP_WIN_OPTIONS: u64 = 0x1008;
pub const DC_DISP_REF_TO_SYNC: u64 = 0x1018;
pub const DC_DISP_SYNC_WIDTH: u64 = 0x101C;
pub const DC_DISP_BACK_PORCH: u64 = 0x1020;
pub const DC_DISP_DISP_ACTIVE: u64 = 0x1024;
pub const DC_DISP_FRONT_PORCH: u64 = 0x1028;
pub const DC_DISP_DISP_CLOCK_CONTROL: u64 = 0x10B8;
pub const DC_WIN_WIN_OPTIONS: u64 = 0x1C00;
pub const DC_WIN_BUFFER_CONTROL: u64 = 0x1C08;
pub const DC_WIN_COLOR_DEPTH: u64 = 0x1C0C;
pub const DC_WIN_POSITION: u64 = 0x1C10;
pub const DC_WIN_SIZE: u64 = 0x1C14;
pub const DC_WIN_PRESCALED_SIZE: u64 = 0x1C18;
pub const DC_WIN_H_INITIAL_DDA: u64 = 0x1C1C;
pub const DC_WIN_V_INITIAL_DDA: u64 = 0x1C20;
pub const DC_WIN_DDA_INC: u64 = 0x1C24;
pub const DC_WIN_LINE_STRIDE: u64 = 0x1C28;
pub const DC_WINBUF_START_ADDR: u64 = 0x2000;
pub const DC_WINBUF_ADDR_H_OFFSET: u64 = 0x2018;
pub const DC_WINBUF_ADDR_V_OFFSET: u64 = 0x2020;
pub const DC_WINBUF_SURFACE_KIND: u64 = 0x202C;

pub const DC_DISP_CTRL_MODE_C_DISPLAY: u32 = 1 << 5;
pub const DC_DISP_CTRL_MODE_MASK: u32 = 3 << 5;
pub const DC_STATE_ACCESS_WRITE_MUX: u32 = 1 << 2;
pub const DC_STATE_CTRL_GENERAL_UPDATE: u32 = 1 << 8;
pub const DC_STATE_CTRL_WIN_A_UPDATE: u32 = 1 << 9;
pub const DC_STATE_CTRL_GENERAL_ACT_REQ: u32 = 1 << 0;
pub const DC_STATE_CTRL_WIN_A_ACT_REQ: u32 = 1 << 1;
pub const DC_WIN_HEADER_WINDOW_A: u32 = 1 << 4;
pub const DC_WIN_OPTIONS_WIN_ENABLE: u32 = 1 << 30;
pub const DC_DISP_WIN_OPTIONS_DSI_ENABLE: u32 = 1 << 29;

// Tegra210 MIPI-DSI register offsets (TRM word index * 4, all < 0x200)
pub const DSI_RD_DATA: u64 = 0x024;
pub const DSI_WR_DATA: u64 = 0x028;
pub const DSI_POWER_CONTROL: u64 = 0x02C;
pub const DSI_HOST_DSI_CONTROL: u64 = 0x03C;
pub const DSI_CONTROL: u64 = 0x040;
pub const DSI_SOL_DELAY: u64 = 0x044;
pub const DSI_MAX_THRESHOLD: u64 = 0x048;
pub const DSI_TRIGGER: u64 = 0x04C;
pub const DSI_STATUS: u64 = 0x054;
pub const DSI_PHY_TIMING_0: u64 = 0x0F0;
pub const DSI_PHY_TIMING_1: u64 = 0x0F4;
pub const DSI_PHY_TIMING_2: u64 = 0x0F8;
pub const DSI_BTA_TIMING: u64 = 0x0FC;
pub const DSI_PAD_CONTROL_0: u64 = 0x12C;
pub const DSI_PAD_CONTROL_1: u64 = 0x13C;
pub const DSI_PAD_CONTROL_2: u64 = 0x140;
pub const DSI_PAD_CONTROL_3: u64 = 0x144;
pub const DSI_PAD_CONTROL_4: u64 = 0x148;
pub(crate) const DSI_INIT_SEQ_DATA_15: u64 = 0x17C;
pub(crate) const DSI_INIT_SEQ_DATA_15_B01: u64 = 0x188;

// MIPI-DCS command IDs
pub const DCS_READ_DISPLAY_ID: u8 = 0x04;
pub const DCS_EXIT_SLEEP_MODE: u8 = 0x11;
pub const DCS_SET_DISPLAY_ON: u8 = 0x29;
pub const DCS_SET_TEAR_ON: u8 = 0x35;
pub const DCS_SET_ADDRESS_MODE: u8 = 0x36;
pub const DCS_SET_PIXEL_FORMAT: u8 = 0x3A;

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

// Fixed Tegra210 physical MMIO bases (accessed only in `live_tegra` mode)
pub(crate) const TEGRA_DC0_BASE: u64 = 0x5420_0000;
pub(crate) const TEGRA_DSI_BASE: u64 = 0x5430_0000;
pub(crate) const TEGRA_TMRUS_BASE: u64 = 0x6000_5010;
pub(crate) const TEGRA_CAR_BASE: u64 = 0x6000_6000;
pub(crate) const TEGRA_GPIO_BASE: u64 = 0x6000_D000;
pub(crate) const TEGRA_APB_MISC_BASE: u64 = 0x7000_0000;
pub(crate) const TEGRA_PINMUX_BASE: u64 = 0x7000_3000;
pub(crate) const TEGRA_I2C1_BASE: u64 = 0x7000_C000;
pub(crate) const TEGRA_I2C5_BASE: u64 = 0x7000_D000;
pub(crate) const TEGRA_PMC_BASE: u64 = 0x7000_E400;
pub(crate) const TEGRA_MIPI_CAL_BASE: u64 = 0x700E_3000;

// Tegra210 I2C controller offsets & bits (Hekate i2c.c)
pub(crate) const I2C_CNFG: u64 = 0x00;
pub(crate) const I2C_CMD_ADDR0: u64 = 0x04;
pub(crate) const I2C_CMD_DATA1: u64 = 0x0C;
pub(crate) const I2C_STATUS: u64 = 0x1C;
pub(crate) const I2C_INT_STATUS: u64 = 0x68;
pub(crate) const I2C_CLK_DIVISOR: u64 = 0x6C;
pub(crate) const I2C_BUS_CLEAR_CONFIG: u64 = 0x84;
pub(crate) const I2C_BUS_CLEAR_STATUS: u64 = 0x88;
pub(crate) const I2C_CONFIG_LOAD: u64 = 0x8C;
pub(crate) const I2C_CNFG_NORMAL_MODE_GO: u32 = 1 << 9;
pub(crate) const I2C_CNFG_NEW_MASTER_FSM: u32 = 1 << 11;
pub(crate) const I2C_CNFG_DEBOUNCE_4T: u32 = 2 << 12;
pub(crate) const I2C_CNFG_LEN_2BYTES: u32 = 1 << 1;
pub(crate) const I2C_STATUS_BUSY: u32 = 1 << 8;
pub(crate) const I2C_CONFIG_LOAD_VAL: u32 = 0x25;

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
    pub(crate) const fn empty() -> Self {
        Self {
            panel_id: SwitchPanelId::Unknown(0), tps65132_writes: 0, gpio_writes: 0,
            dcs_commands: 0, lm36922_writes: 0, pwm_writes: 0, dc_writes: 0, dsi_writes: 0,
        }
    }
}

/// Bounded microsecond wait via `TMRUS_CNTR_1US` (`0x6000_5010`) on live Tegra210.
pub(crate) fn usleep_live(live_tegra: bool, us: u32) {
    if !live_tegra || us == 0 { return; }
    let tmr = MmioRegion::new(TEGRA_TMRUS_BASE);
    let start = tmr.read32(0);
    let (mut ticked, mut spins) = (false, 0u32);
    let limit = us.saturating_mul(64).saturating_add(1024);
    while tmr.read32(0).wrapping_sub(start) < us {
        if tmr.read32(0) != start { ticked = true; }
        spins = spins.wrapping_add(1);
        if (!ticked && spins >= 512) || spins >= limit { break; }
    }
}

pub(crate) fn i2c_load_cfg_wait(m: MmioRegion, live_tegra: bool) {
    m.write32(I2C_CONFIG_LOAD, I2C_CONFIG_LOAD_VAL);
    for _ in 0..20 {
        if (m.read32(I2C_CONFIG_LOAD) & 1) == 0 { break; }
        usleep_live(live_tegra, 1);
    }
}

pub(crate) fn i2c_write_reg_mmio(m: MmioRegion, live_tegra: bool, addr: u8, reg: u8, val: u8) {
    m.write32(I2C_CMD_ADDR0, ((addr as u32) & 0x7F) << 1);
    m.write32(I2C_CMD_DATA1, ((val as u32) << 8) | (reg as u32));
    let cnfg = I2C_CNFG_LEN_2BYTES | I2C_CNFG_DEBOUNCE_4T | I2C_CNFG_NEW_MASTER_FSM;
    m.write32(I2C_CNFG, cnfg);
    i2c_load_cfg_wait(m, live_tegra);
    m.write32(I2C_CNFG, cnfg | I2C_CNFG_NORMAL_MODE_GO);
    for _ in 0..4096 {
        if (m.read32(I2C_STATUS) & I2C_STATUS_BUSY) == 0 { break; }
    }
}

pub(crate) fn enable_plld_live(divp: u32, divn: u32, lowpower: bool, tegra_t210: bool) {
    let car = MmioRegion::new(TEGRA_CAR_BASE);
    let plld_div = (divp << 20) | (divn << 11) | 1;
    let sdm = if lowpower && tegra_t210 { 0x0AAA } else { 0xFC00 };
    let misc = (1 << 21) | (1 << 19) | (1 << 18) | (1 << 16) | sdm;
    car.write32(0x138, 2 << 29);
    car.write32(0x0D0, (1 << 30) | (1 << 27) | plld_div);
    car.write32(0x0D8, if tegra_t210 { 0x20 } else { 0 });
    car.write32(0x0DC, misc);
    for _ in 0..1000 {
        if (car.read32(0x0D0) & (1 << 27)) != 0 { break; }
        usleep_live(true, 1);
    }
    usleep_live(true, 2);
}

pub(crate) fn bringup_live_clocks_pmc_and_ldo0(tegra_t210: bool) {
    let pmc = MmioRegion::new(TEGRA_PMC_BASE);
    let car = MmioRegion::new(TEGRA_CAR_BASE);
    let pin = MmioRegion::new(TEGRA_PINMUX_BASE);
    i2c_write_reg_mmio(MmioRegion::new(TEGRA_I2C5_BASE), true, 0x3C, 0x23, 0xD0);
    for part in [18u32, 17u32] {
        let bit = 1u32 << part;
        if (pmc.read32(0x038) & bit) == 0 {
            pmc.write32(0x030, (1 << 8) | part);
            for _ in 0..5000 {
                if (pmc.read32(0x038) & bit) != 0 { break; }
                usleep_live(true, 1);
            }
        }
        pmc.write32(0x034, bit);
    }
    car.write32(0x180, (4 << 29) | 3);
    car.write32(0x124, (6 << 29) | 3);
    car.write32(0x110, (6 << 29) | 4);
    car.write32(0x30C, (1 << 24) | (1 << 16));
    car.write32(0x328, (1 << 24) | (1 << 16));
    car.write32(0x304, (1 << 28) | (1 << 27) | (1 << 17) | (1 << 12));
    car.write32(0x320, (1 << 28) | (1 << 27) | (1 << 17) | (1 << 12));
    car.write32(0x284, 1 << 17); car.write32(0x66C, 10);
    car.write32(0x448, 1 << 19); car.write32(0x620, 10);
    pmc.write32(0x1B8, 1 << 30); pmc.write32(0x1C0, 1 << 30);
    pin.write32(0x0BC, 0x40); pin.write32(0x0C0, 0x40);
    for off in [0x1D0u64, 0x1D4, 0x1FC, 0x200, 0x204] { pin.write32(off, 0x04); }
    let mcal = MmioRegion::new(TEGRA_MIPI_CAL_BASE);
    mcal.write32(0x60, 0); mcal.write32(0x58, 0);
    if !tegra_t210 { MmioRegion::new(TEGRA_APB_MISC_BASE).write32(0xAC0, 0); }
    enable_plld_live(3, 20, true, tegra_t210);
}

pub(crate) fn run_mipi_cal_live(dsi: Option<MmioRegion>, tegra_t210: bool) {
    let mcal = MmioRegion::new(TEGRA_MIPI_CAL_BASE);
    for &(off, val) in MIPI_PAD_CAL_CONFIG { mcal.write32(off as u64, val); }
    for _ in 0..2 {
        mcal.write32(0x60, 0x0001_0010);
        mcal.write32(0x5C, if tegra_t210 { 0x300 } else { 0 });
        if tegra_t210 {
            if let Some(d) = dsi { for &(o, v) in DSI_PAD_CAL_T210 { d.write32(o as u64, v); } }
            for &(o, v) in MIPI_DSI_CAL_PROD_T210 { mcal.write32(o as u64, v); }
        } else {
            if let Some(d) = dsi { for &(o, v) in DSI_PAD_CAL_T210B01 { d.write32(o as u64, v); } }
            for &(o, v) in MIPI_DSI_CAL_PROD_T210B01 { mcal.write32(o as u64, v); }
        }
        for &(o, v) in MIPI_DSI_CAL_UNUSED { mcal.write32(o as u64, v); }
        mcal.write32(0x00, 0x2A00_0001);
    }
    usleep_live(true, 10_000);
}
