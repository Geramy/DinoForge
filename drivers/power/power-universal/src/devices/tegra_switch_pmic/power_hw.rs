use super::*;
use kernel_driver_kit::power_crtp::{
    BACKLIGHT_MAX, BatteryTelemetry, ClockDomain, PowerChipDescriptor, PowerEngine, PowerHw,
    PowerTransport, SystemPowerMode, ThermalZone,
};
use kernel_hal::HalError;
use runtime_abi::DramOppTable;


impl PowerHw for TegraSwitchPmicHw {
    fn hw_descriptor(&self) -> PowerChipDescriptor {
        PowerChipDescriptor {
            name: "tegra-switch-pmic",
            vendor: "NVIDIA/Maxim/TI",
            transport: PowerTransport::QcomPmicGlink,
            mmio_base: self.mmio_base,
            max_charge_watts: SWITCH_DOCKED_MAX_WATTS,
            supports_fan: true,
            supports_haptics: false,
            supports_usb_pd: true,
            firmware_path: "",
        }
    }

    fn hw_read_battery(&mut self) -> Result<BatteryTelemetry, HalError> {
        let _status = self.i2c_read(MAX17050_I2C_ADDR, MAX17050_REG_STATUS, self.max17050_status);
        let rep_soc = self.i2c_read(MAX17050_I2C_ADDR, MAX17050_REG_REP_SOC, self.max17050_rep_soc);
        let raw_temp =
            self.i2c_read(MAX17050_I2C_ADDR, MAX17050_REG_TEMP, self.max17050_temp as u16) as i16;
        let vcell = self.i2c_read(MAX17050_I2C_ADDR, MAX17050_REG_VCELL, self.max17050_vcell);
        let raw_curr = self.i2c_read(
            MAX17050_I2C_ADDR,
            MAX17050_REG_CURRENT,
            self.max17050_current as u16,
        ) as i16;
        let _full_cap =
            self.i2c_read(MAX17050_I2C_ADDR, MAX17050_REG_FULL_CAP, self.max17050_full_cap);
        let sys_stat = self.i2c_read(BQ24193_I2C_ADDR, BQ24193_REG_SYS_STATUS, self.bq_sys_status as u16) as u8;

        let charging = self.charger_enabled && ((sys_stat & 0x30) != 0);
        Ok(BatteryTelemetry {
            soc_pct: max17050_decode_soc_pct(rep_soc),
            voltage_mv: max17050_decode_vcell_mv(vcell),
            current_ma: max17050_decode_current_ma(raw_curr),
            temp_decideg_c: max17050_decode_temp_decideg_c(raw_temp),
            charging,
            fast_charge_watts: if charging {
                self.active_charge_limit_watts
            } else {
                0
            },
            cycle_count: self.battery_cycles,
        })
    }

    fn hw_read_thermal_zones(&mut self, out: &mut [ThermalZone]) -> Result<usize, HalError> {
        let count = self.zones.len().min(out.len());
        let mut i = 0;
        while i < count {
            out[i] = self.zones[i];
            i += 1;
        }
        Ok(count)
    }

    fn hw_set_power_mode(&mut self, mode: SystemPowerMode) -> Result<(), HalError> {
        self.active_mode = mode;
        let (sd0, sd1) = match (self.dock_mode, mode) {
            (_, SystemPowerMode::UltraSaver) => (0x20, 0x18),
            (_, SystemPowerMode::BatterySaver) => (0x24, 0x1C),
            (SwitchDockMode::Handheld, SystemPowerMode::Balanced) => (0x28, 0x20),
            (SwitchDockMode::Handheld, SystemPowerMode::Performance | SystemPowerMode::Turbo) => {
                (0x30, 0x28)
            }
            (SwitchDockMode::Docked, SystemPowerMode::Balanced) => (0x30, 0x2A),
            (SwitchDockMode::Docked, SystemPowerMode::Performance | SystemPowerMode::Turbo) => {
                (0x38, 0x34)
            }
        };
        self.max77620_sd0_vsel = sd0;
        self.max77620_sd1_vsel = sd1;
        self.i2c_write(MAX77620_I2C_ADDR, MAX77620_REG_SD0, sd0 as u16);
        self.i2c_write(MAX77620_I2C_ADDR, MAX77620_REG_SD1, sd1 as u16);
        Ok(())
    }

    fn hw_set_charge_limit_watts(&mut self, watts: u16, enabled: bool) -> Result<(), HalError> {
        let mode_cap = self.dock_mode.max_input_watts();
        let eff_w = if enabled { watts.min(mode_cap) } else { 0 };
        self.active_charge_limit_watts = eff_w;
        self.charger_enabled = enabled && eff_w > 0;

        let vbus_mv = self.dock_mode.nominal_vbus_mv() as u32;
        let target_in_ma = (((eff_w as u32) * 1_000_000) / vbus_mv).min(3000) as u16;
        let target_chg_ma = if self.charger_enabled {
            match self.dock_mode {
                SwitchDockMode::Handheld => target_in_ma.clamp(512, 1536),
                SwitchDockMode::Docked => target_in_ma.clamp(512, 2048),
            }
        } else {
            512
        };

        self.bq_in_src_ctrl = bq24193_encode_in_src_ctrl(target_in_ma, false);
        self.bq_pwr_on_cfg = bq24193_encode_pwr_on_cfg(self.charger_enabled);
        self.bq_chg_curr_ctrl = bq24193_encode_chg_curr_ctrl(target_chg_ma);

        self.i2c_write(BQ24193_I2C_ADDR, BQ24193_REG_IN_SRC_CTRL, self.bq_in_src_ctrl as u16);
        self.i2c_write(BQ24193_I2C_ADDR, BQ24193_REG_PWR_ON_CFG, self.bq_pwr_on_cfg as u16);
        self.i2c_write(BQ24193_I2C_ADDR, BQ24193_REG_CHG_CURR_CTRL, self.bq_chg_curr_ctrl as u16);
        Ok(())
    }

    fn hw_set_backlight(&mut self, level_12bit: u16) -> Result<(), HalError> {
        let clamped = level_12bit.min(BACKLIGHT_MAX);
        let duty_pct = (((clamped as u32) * 100) / (BACKLIGHT_MAX as u32)) as u8;
        let csr = tegra_pwm_encode_csr(duty_pct, clamped > 0);
        self.last_backlight_pwm_csr = csr;
        if let Some(m) = self.mmio {
            m.write32(TEGRA_PWM_BACKLIGHT_CSR, csr);
        }
        Ok(())
    }

    fn hw_set_fan_duty(&mut self, duty_pct: u8) -> Result<u32, HalError> {
        let clamped = duty_pct.min(100);
        let csr = tegra_pwm_encode_csr(clamped, clamped > 0);
        self.last_fan_pwm_csr = csr;
        if let Some(m) = self.mmio {
            m.write32(TEGRA_PWM_FAN_CSR, csr);
        }
        let rpm = ((clamped as u32) * SWITCH_FAN_MAX_RPM) / 100;
        self.zones[0].fan_rpm = rpm;
        Ok(rpm)
    }

    fn hw_set_domain_freq_khz(
        &mut self,
        domain: ClockDomain,
        target_khz: u32,
    ) -> Result<u32, HalError> {
        self.set_domain_freq_inner(domain, target_khz)
    }

    fn hw_load_dram_opp_table(&mut self, table: &DramOppTable) {
        self.load_dram_opp_table_inner(table);
    }
}

/// Instantiates a real-silicon Nintendo Switch 1 (`T210` / `T210B01`) `PowerEngine` configured
/// with the Handheld thermal fan curve by default.
pub fn open_tegra_switch_pmic(mmio_base: Option<u64>) -> TegraSwitchPmicDevice {
    let mut dev = PowerEngine::new(TegraSwitchPmicHw::new(mmio_base));
    dev.set_fan_curve(SWITCH_HANDHELD_FAN_CURVE);
    dev
}
