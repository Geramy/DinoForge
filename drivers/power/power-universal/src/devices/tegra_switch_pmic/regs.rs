use kernel_driver_kit::power_crtp::{
    FanCurvePoint, 
    
};

/// Tegra210 PWM controller physical MMIO base address (fan + LCD backlight PWM).
pub const TEGRA_PWM_MMIO_BASE: u64 = 0x7000_A000;
/// Tegra210 I2C1 (MAX17050 / BQ24193) and PWR_I2C / I2C5 (MAX77620) physical MMIO bases.
pub const TEGRA_I2C1_MMIO_BASE: u64 = 0x7000_C000;
pub const TEGRA_PWR_I2C_MMIO_BASE: u64 = 0x7000_D000;

/// Maxim MAX17050 Fuel Gauge 7-bit I2C address & registers.
pub const MAX17050_I2C_ADDR: u8 = 0x36;
pub const MAX17050_REG_STATUS: u8 = 0x00;
pub const MAX17050_REG_REP_SOC: u8 = 0x06;
pub const MAX17050_REG_TEMP: u8 = 0x08;
pub const MAX17050_REG_VCELL: u8 = 0x09;
pub const MAX17050_REG_CURRENT: u8 = 0x0A;
pub const MAX17050_REG_FULL_CAP: u8 = 0x10;

/// Texas Instruments BQ24193 USB-C/I2C Battery Charger 7-bit I2C address & registers.
pub const BQ24193_I2C_ADDR: u8 = 0x6B;
pub const BQ24193_REG_IN_SRC_CTRL: u8 = 0x00;
pub const BQ24193_REG_PWR_ON_CFG: u8 = 0x01;
pub const BQ24193_REG_CHG_CURR_CTRL: u8 = 0x02;
pub const BQ24193_REG_TERM_PRECHG: u8 = 0x03;
pub const BQ24193_REG_CHG_VOLT: u8 = 0x04;
pub const BQ24193_REG_SYS_STATUS: u8 = 0x08;

/// Maxim MAX77620 Main PMIC 7-bit I2C address & key registers.
pub const MAX77620_I2C_ADDR: u8 = 0x3C;
pub const MAX77620_REG_CNFG_GLBL1: u8 = 0x00;
pub const MAX77620_REG_SD0: u8 = 0x16;
pub const MAX77620_REG_SD1: u8 = 0x17;
pub const MAX77620_REG_ONOFFCNFG1: u8 = 0x41;
pub const MAX77620_REG_ONOFFCNFG2: u8 = 0x42;

/// Maxim MAX77621 dedicated CPU Buck Regulator (`VDD_CPU`) 7-bit I2C address & registers.
pub const MAX77621_I2C_ADDR: u8 = 0x1B;
pub const MAX77621_REG_VOUT: u8 = 0x00;
pub const MAX77621_VOUT_EN: u8 = 1 << 7;

/// Tegra210 Clock & Reset (`CAR`) and External Memory Controller (`EMC`) physical MMIO bases.
pub const TEGRA_CAR_MMIO_BASE: u64 = 0x6000_6000;
pub const TEGRA_EMC_MMIO_BASE: u64 = 0x7001_B000;

/// Tegra210 CAR register offsets for CPU (`PLL_X`), GPU (`PLL_G`), and DRAM (`PLL_M`/`PLL_MB`).
pub const CAR_CCLK_BURST_POLICY: u64 = 0x0020;
pub const CAR_SUPER_CCLK_DIVIDER: u64 = 0x0024;
pub const CAR_PLLM_BASE: u64 = 0x0090;
pub const CAR_PLLX_BASE: u64 = 0x00E0;
pub const CAR_PLLX_MISC: u64 = 0x00E4;
pub const CAR_PLLG_BASE: u64 = 0x00E8;
pub const CAR_CLK_SOURCE_EMC: u64 = 0x019C;
pub const CAR_PLLMB_BASE: u64 = 0x05E8;
pub const CAR_CLK_SOURCE_GPU: u64 = 0x0610;
pub const CAR_CLK_SOURCE_EMC_DLL: u64 = 0x0664;

pub const CAR_PLL_ENABLE: u32 = 1 << 30;
pub const CAR_PLL_LOCK: u32 = 1 << 27;
/// `CAR_CCLK_BURST_POLICY` safe bypass (`PLLP_OUT0 = 0x4`) while relocking `PLL_X`.
pub const CAR_CCLK_POLICY_PLLP: u32 = 0x2000_4444;
/// `CAR_CCLK_BURST_POLICY` active CPU PLL (`PLLX_OUT0 = 0x8`, RUN state `2 << 28`).
pub const CAR_CCLK_POLICY_PLLX: u32 = 0x2000_8888;

/// Tegra210 EMC shadow timing & atomic update registers.
pub const EMC_STATUS: u64 = 0x0004;
pub const EMC_STATUS_TIMING_UPDATE_STALLED: u32 = 1 << 23;
pub const EMC_TIMING_CONTROL: u64 = 0x0028;
pub const EMC_TIMING_UPDATE: u32 = 1 << 0;
pub const EMC_RC: u64 = 0x002C;
pub const EMC_RFC: u64 = 0x0030;
pub const EMC_RAS: u64 = 0x0034;
pub const EMC_RP: u64 = 0x0038;
pub const EMC_R2W: u64 = 0x003C;
pub const EMC_W2R: u64 = 0x0040;
pub const EMC_R2P: u64 = 0x0044;
pub const EMC_W2P: u64 = 0x0048;
pub const EMC_RD_RCD: u64 = 0x004C;
pub const EMC_WR_RCD: u64 = 0x0050;
pub const EMC_RRD: u64 = 0x0054;
pub const EMC_REXT: u64 = 0x0058;
pub const EMC_WDV: u64 = 0x005C;
pub const EMC_QUSE: u64 = 0x0060;
pub const EMC_REFRESH: u64 = 0x0070;
pub const EMC_BURST_REFRESH_NUM: u64 = 0x0074;
pub const EMC_MRS_WAIT_CNT: u64 = 0x00C8;

pub const SWITCH_DVFS_LOG_CAP: usize = 32;

/// Tegra210 PWM Fan & Backlight CSR register offsets and enable bit.
pub const TEGRA_PWM_FAN_CSR: u64 = 0x0000;
pub const TEGRA_PWM_BACKLIGHT_CSR: u64 = 0x0010;
pub const PWM_ENABLE: u32 = 1 << 31;

/// Handheld (5V / 1.5A = 7.5W -> 8W ceiling) vs Docked USB-C PD (15V / 2.6A = 39W) envelopes.
pub const SWITCH_HANDHELD_MAX_WATTS: u16 = 8;
pub const SWITCH_HANDHELD_INPUT_MA: u16 = 1500;
pub const SWITCH_HANDHELD_VBUS_MV: u16 = 5000;

pub const SWITCH_DOCKED_MAX_WATTS: u16 = 39;
pub const SWITCH_DOCKED_INPUT_MA: u16 = 2600;
pub const SWITCH_DOCKED_VBUS_MV: u16 = 15_000;

/// Maximum RPM of the Nintendo Switch 1 blower cooling fan.
pub const SWITCH_FAN_MAX_RPM: u32 = 6000;

/// Default 4-point fan curve for Nintendo Switch 1 in Handheld mode (quiet acoustics, skin limit).
pub const SWITCH_HANDHELD_FAN_CURVE: [FanCurvePoint; 4] = [
    FanCurvePoint {
        temp_decideg_c: 400,
        duty_pct: 0,
    },
    FanCurvePoint {
        temp_decideg_c: 480,
        duty_pct: 25,
    },
    FanCurvePoint {
        temp_decideg_c: 560,
        duty_pct: 55,
    },
    FanCurvePoint {
        temp_decideg_c: 640,
        duty_pct: 100,
    },
];

/// Default 4-point fan curve for Nintendo Switch 1 in Docked mode (higher Tegra X1 GPU clocks).
pub const SWITCH_DOCKED_FAN_CURVE: [FanCurvePoint; 4] = [
    FanCurvePoint {
        temp_decideg_c: 400,
        duty_pct: 20,
    },
    FanCurvePoint {
        temp_decideg_c: 520,
        duty_pct: 50,
    },
    FanCurvePoint {
        temp_decideg_c: 620,
        duty_pct: 80,
    },
    FanCurvePoint {
        temp_decideg_c: 700,
        duty_pct: 100,
    },
];

pub const SWITCH_I2C_LOG_CAP: usize = 32;

/// Nintendo Switch 1 operating dock / power delivery state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchDockMode {
    /// Handheld / Tabletop mode: 5V / 1.5A USB-C input, conservative skin-temp fan curve.
    Handheld,
    /// Docked TV mode: 15V / 2.6A (39W) USB-C PD input, aggressive cooling fan curve.
    Docked,
}

impl SwitchDockMode {
    #[inline]
    pub const fn max_input_watts(self) -> u16 {
        match self {
            Self::Handheld => SWITCH_HANDHELD_MAX_WATTS,
            Self::Docked => SWITCH_DOCKED_MAX_WATTS,
        }
    }

    #[inline]
    pub const fn nominal_vbus_mv(self) -> u16 {
        match self {
            Self::Handheld => SWITCH_HANDHELD_VBUS_MV,
            Self::Docked => SWITCH_DOCKED_VBUS_MV,
        }
    }

    #[inline]
    pub const fn nominal_input_ma(self) -> u16 {
        match self {
            Self::Handheld => SWITCH_HANDHELD_INPUT_MA,
            Self::Docked => SWITCH_DOCKED_INPUT_MA,
        }
    }

    #[inline]
    pub const fn fan_curve(self) -> [FanCurvePoint; 4] {
        match self {
            Self::Handheld => SWITCH_HANDHELD_FAN_CURVE,
            Self::Docked => SWITCH_DOCKED_FAN_CURVE,
        }
    }
}

/// Recorded Switch I2C transaction to MAX17050 (`0x36`), BQ24193 (`0x6B`), or MAX77620 (`0x3C`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwitchI2cTransaction {
    pub addr: u8,
    pub reg: u8,
    pub value: u16,
    pub is_write: bool,
}

/// Decodes MAX17050 `REG_VCELL (0x09)` (`78.125 uV/LSB`) to millivolts.
#[inline]
pub const fn max17050_decode_vcell_mv(raw: u16) -> u32 {
    (((raw as u64) * 625) / 8000) as u32
}

/// Encodes millivolts into MAX17050 `REG_VCELL (0x09)` raw register units.
#[inline]
pub const fn max17050_encode_vcell_mv(mv: u32) -> u16 {
    let raw = ((mv as u64) * 8000) / 625;
    if raw > u16::MAX as u64 {
        u16::MAX
    } else {
        raw as u16
    }
}

/// Decodes MAX17050 `REG_REP_SOC (0x06)` (8.8 fixed-point percentage) to integer `0..=100%`.
#[inline]
pub const fn max17050_decode_soc_pct(raw: u16) -> u8 {
    let pct = (raw >> 8) as u8;
    if pct > 100 { 100 } else { pct }
}

/// Decodes MAX17050 `REG_TEMP (0x08)` (signed 8.8 fixed-point °C) to tenths of °C.
#[inline]
pub const fn max17050_decode_temp_decideg_c(raw: i16) -> i16 {
    (((raw as i32) * 10) / 256) as i16
}

/// Decodes MAX17050 `REG_CURRENT (0x0A)` across Switch's `10 mOhm` sense resistor (`0.15625 mA/LSB`).
#[inline]
pub const fn max17050_decode_current_ma(raw: i16) -> i32 {
    (((raw as i64) * 15_625) / 100_000) as i32
}

/// Encodes TI BQ24193 `REG_IN_SRC_CTRL (0x00)` from input current limit in `mA` and Hi-Z flag.
/// Bits `[2:0]` encode IINLIM (`100..=3000 mA`), bits `[6:3]` keep VINDPM = `4.36V` (`0x06 << 3`).
#[inline]
pub const fn bq24193_encode_in_src_ctrl(iinlim_ma: u16, hiz: bool) -> u8 {
    let code: u8 = if iinlim_ma >= 2500 {
        0x07 // 3.0A (covers 15V/2.6A Docked USB-C PD)
    } else if iinlim_ma >= 2000 {
        0x06 // 2.0A
    } else if iinlim_ma >= 1500 {
        0x05 // 1.5A (Handheld 5V/1.5A)
    } else if iinlim_ma >= 1200 {
        0x04 // 1.2A
    } else if iinlim_ma >= 900 {
        0x03 // 900mA
    } else if iinlim_ma >= 500 {
        0x02 // 500mA
    } else if iinlim_ma >= 150 {
        0x01 // 150mA
    } else {
        0x00 // 100mA
    };
    let vindpm: u8 = 0x06 << 3;
    let hiz_bit: u8 = if hiz { 1 << 7 } else { 0 };
    hiz_bit | vindpm | code
}

/// Encodes TI BQ24193 `REG_PWR_ON_CFG (0x01)` (`SYS_MIN = 3.5V`, `CHG_CONFIG` enable/disable).
#[inline]
pub const fn bq24193_encode_pwr_on_cfg(charge_enable: bool) -> u8 {
    let chg_cfg: u8 = if charge_enable { 0x01 << 4 } else { 0x00 };
    let sys_min_3v5: u8 = 0x05 << 1;
    chg_cfg | sys_min_3v5 | 0x01
}

/// Encodes TI BQ24193 `REG_CHG_CURR_CTRL (0x02)` fast-charge current (`512 mA + step * 64 mA`).
#[inline]
pub const fn bq24193_encode_chg_curr_ctrl(ichg_ma: u16) -> u8 {
    let clamped = if ichg_ma < 512 {
        512
    } else if ichg_ma > 2048 {
        2048
    } else {
        ichg_ma
    };
    let steps = ((clamped - 512) / 64) as u8;
    (steps & 0x3F) << 2
}

/// Encodes Tegra210 `PWM_CSR` (`TEGRA_PWM_FAN_CSR = 0x0000`):
/// - Bit 31: `PWM_ENABLE`
/// - Bits `[24:16]`: pulse width (`0..=256`, scaled from `0..=100%`)
/// - Bits `[12:0]`: frequency divider (`0x0001`)
#[inline]
pub const fn tegra_pwm_encode_csr(duty_pct: u8, enable: bool) -> u32 {
    let clamped = if duty_pct > 100 { 100 } else { duty_pct };
    let pulse_width = (((clamped as u32) * 256) / 100) & 0x1FF;
    let en = if enable && clamped > 0 { PWM_ENABLE } else { 0 };
    en | (pulse_width << 16) | 0x0001
}

/// Ordered Switch 1 DVFS event trace for verifying voltage-before-frequency / frequency-before-voltage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchDvfsStep {
    None,
    Voltage { addr: u8, reg: u8, mv: u16 },
    CpuPll { freq_khz: u32, pllx_base: u32 },
    GpuPll { freq_khz: u32, pllg_base: u32 },
    EmcSwitch { freq_khz: u32, clk_src_emc: u32, use_pllmb: bool },
}

/// Encodes Maxim MAX77621 `REG_VOUT (0x00)`: `606.25 mV + code * 6.25 mV` with `VOUT_EN` bit 7.
#[inline]
pub const fn max77621_encode_vout_mv(mv: u16) -> u8 {
    let clamped = if mv < 606 {
        606
    } else if mv > 1400 {
        1400
    } else {
        mv
    };
    let steps = ((((clamped - 606) as u32) * 4 + 12) / 25) as u8;
    let code = if steps > 0x7F { 0x7F } else { steps };
    MAX77621_VOUT_EN | code
}

/// Encodes Maxim MAX77620 SD0/SD1 step-down rail (`600 mV + code * 12.5 mV`, range `600..=1400 mV`).
#[inline]
pub const fn max77620_encode_sd_mv(mv: u16) -> u8 {
    let clamped = if mv < 600 {
        600
    } else if mv > 1400 {
        1400
    } else {
        mv
    };
    let steps = ((((clamped - 600) as u32) * 2 + 12) / 25) as u8;
    if steps > 0x40 { 0x40 } else { steps }
}

/// Encodes a Tegra210 CAR PLL `_BASE` control word (`ENABLE | DIVP[24:20] | DIVN[15:8] | DIVM[7:0]`).
#[inline]
pub const fn tegra_encode_pll_base(divm: u32, divn: u32, divp: u32, enable: bool) -> u32 {
    let en = if enable { CAR_PLL_ENABLE } else { 0 };
    en | ((divp & 0x1F) << 20) | ((divn & 0xFF) << 8) | (divm & 0xFF)
}

