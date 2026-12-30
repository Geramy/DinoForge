//! Profile-driven Tegra I2C controller + `MAX77620` PMIC rail bring-up.
//!
//! All controller base address, I2C slave address, rail voltages (`vdd_core_mv`, `vdd_mem_mv`,
//! `vddq_mv`), and register `init_writes` come strictly from `BootStageConfig`.

use boot_stage_core::config::{BootPmicConfig, BootStageConfig};
use kernel_driver_kit::mmio::MmioRegion;

// Tegra I2C register offsets
pub const I2C_CNFG: u64 = 0x00;
pub const I2C_CMD_ADDR0: u64 = 0x04;
pub const I2C_CMD_DATA1: u64 = 0x0C;
pub const I2C_STATUS: u64 = 0x1C;
pub const I2C_CLK_DIVISOR: u64 = 0x6C;
pub const I2C_BUS_CLEAR_CONFIG: u64 = 0x84;
pub const I2C_CONFIG_LOAD: u64 = 0x8C;

pub const I2C_CNFG_SEND: u32 = 1 << 9;
pub const I2C_CNFG_LEN_2BYTES: u32 = 1 << 1;
pub const I2C_STATUS_BUSY: u32 = 1 << 8;
pub const I2C_STATUS_NOACK: u32 = 0x0F;
pub const I2C_CONFIG_LOAD_MSTR: u32 = 1 << 0;

// MAX77620 PMIC silicon register indices
pub const MAX77620_REG_CNFGGLBL1: u8 = 0x00;
pub const MAX77620_REG_SD0: u8 = 0x16;
pub const MAX77620_REG_SD1: u8 = 0x17;
pub const MAX77620_REG_CNFG_SD0: u8 = 0x1A;
pub const MAX77620_REG_CNFG_SD1: u8 = 0x1B;
pub const MAX77620_REG_LDO2_CFG: u8 = 0x27;

/// Encodes MAX77620 `SD0`/`SD1` voltage (`600 mV + step * 12.5 mV`, clamped `600..=1400 mV`).
pub const fn encode_sd_mv(mv: u16) -> u8 {
    let clamped = if mv < 600 {
        600
    } else if mv > 1400 {
        1400
    } else {
        mv
    };
    (((clamped - 600) * 2) / 25) as u8
}

/// Encodes MAX77620 `LDO` (`800 mV + step * 50 mV`, bit `[7:6] = 0b11` enabled).
pub const fn encode_ldo_mv(mv: u16, enable: bool) -> u8 {
    let clamped = if mv < 800 {
        800
    } else if mv > 3950 {
        3950
    } else {
        mv
    };
    let code = ((clamped - 800) / 50) as u8 & 0x3F;
    if enable { code | 0xC0 } else { code }
}

/// Tegra I2C master controller (live `MmioRegion` or `None` detached mode).
pub struct TegraI2cController {
    mmio: Option<MmioRegion>,
    writes: u64,
}

impl TegraI2cController {
    pub const fn new(mmio_base: u64) -> Self {
        let mmio = if mmio_base != 0 {
            Some(MmioRegion::new(mmio_base))
        } else {
            None
        };
        Self { mmio, writes: 0 }
    }

    pub const fn writes(&self) -> u64 {
        self.writes
    }

    #[inline]
    fn wr(&mut self, off: u64, val: u32) {
        if let Some(m) = self.mmio {
            m.write32(off, val);
        }
        self.writes = self.writes.saturating_add(1);
    }

    #[inline]
    fn rd(&self, off: u64) -> u32 {
        self.mmio.map(|m| m.read32(off)).unwrap_or(0)
    }

    fn load_config(&mut self) -> Result<(), &'static str> {
        self.wr(I2C_CONFIG_LOAD, I2C_CONFIG_LOAD_MSTR);
        if self.mmio.is_none() {
            return Ok(());
        }
        for _ in 0..25_000u32 {
            if (self.rd(I2C_CONFIG_LOAD) & I2C_CONFIG_LOAD_MSTR) == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err("Tegra I2C config load timeout")
    }

    pub fn init(&mut self, bus_khz: u32) -> Result<(), &'static str> {
        let div = if bus_khz >= 400 { 0x0019_0001 } else { 0x0064_0001 };
        self.wr(I2C_CLK_DIVISOR, div);
        self.wr(I2C_BUS_CLEAR_CONFIG, 0x0000_0000);
        self.load_config()
    }

    /// Writes `(reg, val)` to 7-bit I2C slave `addr`.
    pub fn write_reg(&mut self, addr: u8, reg: u8, val: u8) -> Result<(), &'static str> {
        self.wr(I2C_CMD_ADDR0, ((addr as u32) & 0x7F) << 1);
        self.wr(I2C_CMD_DATA1, ((val as u32) << 8) | (reg as u32));
        self.wr(I2C_CNFG, I2C_CNFG_LEN_2BYTES);
        self.load_config()?;
        self.wr(I2C_CNFG, I2C_CNFG_LEN_2BYTES | I2C_CNFG_SEND);

        if self.mmio.is_none() {
            return Ok(());
        }
        for _ in 0..20_000 {
            let st = self.rd(I2C_STATUS);
            if (st & I2C_STATUS_BUSY) == 0 {
                if (st & I2C_STATUS_NOACK) != 0 {
                    return Err("Tegra I2C NACK");
                }
                return Ok(());
            }
        }
        Err("Tegra I2C transfer timeout")
    }
}

/// Shadowed rail configuration applied to `MAX77620`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Max77620RailState {
    pub vdd_core_mv: u16,
    pub vdd_mem_mv: u16,
    pub vddq_mv: u16,
    pub writes_applied: usize,
    pub initialized: bool,
}

/// Maxim `MAX77620` PMIC driver driven strictly by `BootStageConfig` / `BootPmicConfig`.
pub struct Max77620Pmic {
    i2c: TegraI2cController,
    pmic_addr: u8,
    state: Max77620RailState,
}

impl Max77620Pmic {
    pub const fn from_config(cfg: &BootStageConfig) -> Self {
        Self {
            i2c: TegraI2cController::new(cfg.pmic_i2c_base),
            pmic_addr: cfg.pmic_addr,
            state: Max77620RailState {
                vdd_core_mv: 0,
                vdd_mem_mv: 0,
                vddq_mv: 0,
                writes_applied: 0,
                initialized: false,
            },
        }
    }

    pub const fn state(&self) -> Max77620RailState {
        self.state
    }

    pub const fn i2c_writes(&self) -> u64 {
        self.i2c.writes()
    }

    /// Executes `pmic_cfg.init_writes` and programs `vdd_core_mv`/`vdd_mem_mv` SD rails when enabled.
    pub fn bringup_rails(&mut self, pmic_cfg: &BootPmicConfig) -> Result<Max77620RailState, &'static str> {
        if !pmic_cfg.enabled {
            return Ok(self.state);
        }
        if self.pmic_addr == 0 {
            return Err("PMIC enabled in BootStageConfig with pmic_addr == 0");
        }
        self.i2c.init(pmic_cfg.i2c_bus_khz)?;

        let mut applied = 0usize;
        if pmic_cfg.vdd_core_mv != 0 {
            self.i2c.write_reg(
                self.pmic_addr,
                MAX77620_REG_SD0,
                encode_sd_mv(pmic_cfg.vdd_core_mv),
            )?;
            self.i2c.write_reg(self.pmic_addr, MAX77620_REG_CNFG_SD0, 0x29)?;
            applied += 2;
        }
        if pmic_cfg.vdd_mem_mv != 0 {
            self.i2c.write_reg(
                self.pmic_addr,
                MAX77620_REG_SD1,
                encode_sd_mv(pmic_cfg.vdd_mem_mv),
            )?;
            self.i2c.write_reg(self.pmic_addr, MAX77620_REG_CNFG_SD1, 0x29)?;
            applied += 2;
        }
        for w in pmic_cfg.init_writes {
            self.i2c.write_reg(self.pmic_addr, w.reg, w.value)?;
            for _ in 0..w.delay_us {
                core::hint::spin_loop();
            }
            applied += 1;
        }

        self.state = Max77620RailState {
            vdd_core_mv: pmic_cfg.vdd_core_mv,
            vdd_mem_mv: pmic_cfg.vdd_mem_mv,
            vddq_mv: pmic_cfg.vddq_mv,
            writes_applied: applied,
            initialized: true,
        };
        Ok(self.state)
    }

    /// Enables `MAX77620` `LDO2` at 3.3V (`0xF2`) for `SDMMC1` VDDIO bring-up.
    pub fn enable_sdmmc1_ldo2_3v3(&mut self) -> Result<(), &'static str> {
        self.set_sdmmc1_voltage_1v8(false)
    }

    /// Switches `LDO2` (`SDMMC1` VDDIO) between 3.3V and 1.8V.
    pub fn set_sdmmc1_voltage_1v8(&mut self, use_1v8: bool) -> Result<(), &'static str> {
        if self.pmic_addr == 0 {
            return Err("PMIC address unconfigured");
        }
        let mv = if use_1v8 { 1800 } else { 3300 };
        self.i2c
            .write_reg(self.pmic_addr, MAX77620_REG_LDO2_CFG, encode_ldo_mv(mv, true))
    }
}
