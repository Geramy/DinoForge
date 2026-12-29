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

