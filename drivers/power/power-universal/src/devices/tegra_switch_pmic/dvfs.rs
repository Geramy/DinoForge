//! Nintendo Switch 1 (`T210` / `T210B01`) Multi-Domain DVFS (`Cpu`, `Gpu`, `DramEmc`).
//!
//! Enforces strict voltage-before-frequency ordering on ramp-up and frequency-before-voltage on
//! ramp-down across:
//! - **CPU (`ClockDomain::Cpu`)**: Maxim `MAX77621` `VDD_CPU` + Tegra210 `PLL_X` (`CAR_PLLX_BASE`,
//!   `CAR_CCLK_BURST_POLICY`).
//! - **GPU (`ClockDomain::Gpu`)**: Maxim `MAX77620 SD1` + GM20B `PLL_G` (`CAR_PLLG_BASE`,
//!   `CAR_CLK_SOURCE_GPU`), enforcing Handheld (`384 MHz`) vs Docked (`768 MHz`) caps.
//! - **DRAM/EMC (`ClockDomain::DramEmc`)**: CRC32-verified [`DramOppTable`] (`DFEMC001`) handoff,
//!   strictly refusing any untrained OPP, programming `MAX77620 SD0` (`VDD_CORE`), alternating
//!   `PLL_M`/`PLL_MB`, staging shadow EMC timing registers, and committing `CLK_SOURCE_EMC` +
//!   `EMC_TIMING_CONTROL`.

use super::*;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::power_crtp::{ClockDomain, SystemPowerMode};
use kernel_hal::HalError;
use runtime_abi::{DramOppEntry, DramOppTable};

/// Discrete Tegra210 CPU or GPU Operating Performance Point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchPllOpp {
    pub freq_khz: u32,
    pub voltage_mv: u16,
    pub divm: u32,
    pub divn: u32,
    pub divp: u32,
    pub docked_only: bool,
}

/// Nintendo Switch 1 Tegra210 `PLL_X` CPU OPP table (`1_785_000 kHz` requires Docked or Turbo).
pub const SWITCH_CPU_OPPS: [SwitchPllOpp; 5] = [
    SwitchPllOpp {
        freq_khz: 306_000,
        voltage_mv: 825,
        divm: 4,
        divn: 64,
        divp: 1,
        docked_only: false,
    },
    SwitchPllOpp {
        freq_khz: 714_000,
        voltage_mv: 875,
        divm: 4,
        divn: 149,
        divp: 1,
        docked_only: false,
    },
    SwitchPllOpp {
        freq_khz: 1_020_000,
        voltage_mv: 950,
        divm: 4,
        divn: 106,
        divp: 0,
        docked_only: false,
    },
    SwitchPllOpp {
        freq_khz: 1_581_000,
        voltage_mv: 1_100,
        divm: 4,
        divn: 165,
        divp: 0,
        docked_only: false,
    },
    SwitchPllOpp {
        freq_khz: 1_785_000,
        voltage_mv: 1_175,
        divm: 4,
        divn: 186,
        divp: 0,
        docked_only: true,
    },
];

/// Nintendo Switch 1 GM20B `PLL_G` GPU OPP table (`384 MHz` Handheld max, `768 MHz` Docked max).
pub const SWITCH_GPU_OPPS: [SwitchPllOpp; 4] = [
    SwitchPllOpp {
        freq_khz: 76_800,
        voltage_mv: 725,
        divm: 2,
        divn: 16,
        divp: 2,
        docked_only: false,
    },
    SwitchPllOpp {
        freq_khz: 307_200,
        voltage_mv: 850,
        divm: 2,
        divn: 32,
        divp: 1,
        docked_only: false,
    },
    SwitchPllOpp {
        freq_khz: 384_000,
        voltage_mv: 925,
        divm: 2,
        divn: 40,
        divp: 1,
        docked_only: false,
    },
    SwitchPllOpp {
        freq_khz: 768_000,
        voltage_mv: 1_075,
        divm: 2,
        divn: 40,
        divp: 0,
        docked_only: true,
    },
];

fn select_pll_opp(table: &[SwitchPllOpp], target_khz: u32, allow_restricted: bool) -> SwitchPllOpp {
    let mut highest = table[0];
    for &opp in table {
        if opp.docked_only && !allow_restricted {
            continue;
        }
        highest = opp;
        if opp.freq_khz >= target_khz {
            return opp;
        }
    }
    highest
}

impl TegraSwitchPmicHw {
    /// Installs a CRC32-verified bootloader [`DramOppTable`] (`DFEMC001`) for live EMC DVFS.
    pub(super) fn load_dram_opp_table_inner(&mut self, table: &DramOppTable) {
        if !table.is_valid() {
            return;
        }
        self.dram_opp_table = Some(*table);
        self.emc_use_pllmb = false;
        if let Some(active) = table.active_entry()
            && active.is_usable()
        {
            self.emc_freq_khz = active.freq_khz;
            self.emc_vdd_core_mv = active.vdd_core_mv;
            self.last_clk_src_emc = active.clk_src_emc;
        }
    }

    /// Routes a `ClockDomain` frequency request to the real Tegra210 PLL + PMIC rail handler.
    pub(super) fn set_domain_freq_inner(
        &mut self,
        domain: ClockDomain,
        target_khz: u32,
    ) -> Result<u32, HalError> {
        match domain {
            ClockDomain::Cpu => self.set_cpu_freq_khz(target_khz),
            ClockDomain::Gpu => self.set_gpu_freq_khz(target_khz),
            ClockDomain::DramEmc => self.set_dram_emc_freq_khz(target_khz),
            _ => Ok(target_khz),
        }
    }

    fn set_cpu_freq_khz(&mut self, target_khz: u32) -> Result<u32, HalError> {
        let allow_turbo =
            self.dock_mode == SwitchDockMode::Docked || self.active_mode == SystemPowerMode::Turbo;
        let opp = select_pll_opp(&SWITCH_CPU_OPPS, target_khz, allow_turbo);
        if opp.freq_khz == self.cpu_freq_khz {
            return Ok(self.cpu_freq_khz);
        }

        let ramp_up = opp.freq_khz > self.cpu_freq_khz || opp.voltage_mv > self.cpu_vdd_mv;
        if ramp_up {
            self.apply_cpu_voltage(opp.voltage_mv);
            self.program_pllx(opp);
        } else {
            self.program_pllx(opp);
            self.apply_cpu_voltage(opp.voltage_mv);
        }

        self.cpu_freq_khz = opp.freq_khz;
        self.cpu_vdd_mv = opp.voltage_mv;
        Ok(opp.freq_khz)
    }

    fn set_gpu_freq_khz(&mut self, target_khz: u32) -> Result<u32, HalError> {
        let allow_docked = self.dock_mode == SwitchDockMode::Docked;
        let opp = select_pll_opp(&SWITCH_GPU_OPPS, target_khz, allow_docked);
        if opp.freq_khz == self.gpu_freq_khz {
            return Ok(self.gpu_freq_khz);
        }

        let ramp_up = opp.freq_khz > self.gpu_freq_khz || opp.voltage_mv > self.gpu_vdd_mv;
        if ramp_up {
            self.apply_gpu_voltage(opp.voltage_mv);
            self.program_pllg(opp);
        } else {
            self.program_pllg(opp);
            self.apply_gpu_voltage(opp.voltage_mv);
        }

        self.gpu_freq_khz = opp.freq_khz;
        self.gpu_vdd_mv = opp.voltage_mv;
        Ok(opp.freq_khz)
    }

    fn set_dram_emc_freq_khz(&mut self, target_khz: u32) -> Result<u32, HalError> {
        let Some(table) = self.dram_opp_table else {
            return Ok(self.emc_freq_khz);
        };
        let allow_docked = self.dock_mode == SwitchDockMode::Docked;
        let Some((_, entry)) = table.select_for_target(target_khz, allow_docked) else {
            return Ok(self.emc_freq_khz);
        };
        // CRITICAL SAFETY GUARD: Never program an untrained or unverified EMC divider.
        if !entry.is_usable() {
            return Ok(self.emc_freq_khz);
        }
        if entry.freq_khz == self.emc_freq_khz {
            return Ok(self.emc_freq_khz);
        }

        let ramp_up =
            entry.freq_khz > self.emc_freq_khz || entry.vdd_core_mv > self.emc_vdd_core_mv;
        if ramp_up {
            self.apply_vdd_core_voltage(entry.vdd_core_mv);
            self.program_emc_shadow_handoff(&entry);
        } else {
            self.program_emc_shadow_handoff(&entry);
            self.apply_vdd_core_voltage(entry.vdd_core_mv);
        }

        self.emc_freq_khz = entry.freq_khz;
        self.emc_vdd_core_mv = entry.vdd_core_mv;
        Ok(entry.freq_khz)
    }

    fn apply_cpu_voltage(&mut self, mv: u16) {
        let code = max77621_encode_vout_mv(mv);
        self.max77621_vout = code;
        self.i2c_write(MAX77621_I2C_ADDR, MAX77621_REG_VOUT, code as u16);
        self.record_dvfs(SwitchDvfsStep::Voltage {
            addr: MAX77621_I2C_ADDR,
            reg: MAX77621_REG_VOUT,
            mv,
        });
    }

    fn apply_gpu_voltage(&mut self, mv: u16) {
        let vsel = max77620_encode_sd_mv(mv);
        self.max77620_sd1_vsel = vsel;
        self.i2c_write(MAX77620_I2C_ADDR, MAX77620_REG_SD1, vsel as u16);
        self.record_dvfs(SwitchDvfsStep::Voltage {
            addr: MAX77620_I2C_ADDR,
            reg: MAX77620_REG_SD1,
            mv,
        });
    }

    fn apply_vdd_core_voltage(&mut self, mv: u16) {
        let vsel = max77620_encode_sd_mv(mv);
        self.max77620_sd0_vsel = vsel;
        self.i2c_write(MAX77620_I2C_ADDR, MAX77620_REG_SD0, vsel as u16);
        self.record_dvfs(SwitchDvfsStep::Voltage {
            addr: MAX77620_I2C_ADDR,
            reg: MAX77620_REG_SD0,
            mv,
        });
    }

    fn program_pllx(&mut self, opp: SwitchPllOpp) {
        let pllx_word = tegra_encode_pll_base(opp.divm, opp.divn, opp.divp, true);
        self.last_pllx_base = pllx_word;
        if let Some(car) = self.car_mmio {
            car.write32(CAR_CCLK_BURST_POLICY, CAR_CCLK_POLICY_PLLP);
            car.write32(CAR_PLLX_BASE, pllx_word & !CAR_PLL_ENABLE);
            car.write32(CAR_PLLX_BASE, pllx_word);
            for _ in 0..64u32 {
                if (car.read32(CAR_PLLX_BASE) & CAR_PLL_LOCK) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            car.write32(CAR_CCLK_BURST_POLICY, CAR_CCLK_POLICY_PLLX);
            fence(Ordering::SeqCst);
        }
        self.record_dvfs(SwitchDvfsStep::CpuPll {
            freq_khz: opp.freq_khz,
            pllx_base: pllx_word,
        });
    }

    fn program_pllg(&mut self, opp: SwitchPllOpp) {
        let pllg_word = tegra_encode_pll_base(opp.divm, opp.divn, opp.divp, true);
        self.last_pllg_base = pllg_word;
        if let Some(car) = self.car_mmio {
            car.write32(CAR_PLLG_BASE, pllg_word & !CAR_PLL_ENABLE);
            car.write32(CAR_PLLG_BASE, pllg_word);
            for _ in 0..64u32 {
                if (car.read32(CAR_PLLG_BASE) & CAR_PLL_LOCK) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            car.write32(CAR_CLK_SOURCE_GPU, opp.divp & 0xFF);
            fence(Ordering::SeqCst);
        }
        self.record_dvfs(SwitchDvfsStep::GpuPll {
            freq_khz: opp.freq_khz,
            pllg_base: pllg_word,
        });
    }

    fn program_emc_shadow_handoff(&mut self, entry: &DramOppEntry) {
        let use_pllmb = !self.emc_use_pllmb;
        let pll_word = tegra_encode_pll_base(entry.pll_divm, entry.pll_divn, entry.pll_divp, true);
        if let Some(car) = self.car_mmio {
            let pll_reg = if use_pllmb {
                CAR_PLLMB_BASE
            } else {
                CAR_PLLM_BASE
            };
            car.write32(pll_reg, pll_word & !CAR_PLL_ENABLE);
            car.write32(pll_reg, pll_word);
            for _ in 0..64u32 {
                if (car.read32(pll_reg) & CAR_PLL_LOCK) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        if let Some(emc) = self.emc_mmio {
            emc.write32(EMC_RC, entry.emc_rc);
            emc.write32(EMC_RFC, entry.emc_rfc);
            emc.write32(EMC_RAS, entry.emc_ras);
            emc.write32(EMC_RP, entry.emc_rp);
            emc.write32(EMC_R2W, entry.emc_r2w);
            emc.write32(EMC_W2R, entry.emc_w2r);
            emc.write32(EMC_R2P, entry.emc_r2p);
            emc.write32(EMC_W2P, entry.emc_w2p);
            emc.write32(EMC_RD_RCD, entry.emc_rd_rcd);
            emc.write32(EMC_WR_RCD, entry.emc_wr_rcd);
            emc.write32(EMC_RRD, entry.emc_rrd);
            emc.write32(EMC_REXT, entry.emc_rext);
            emc.write32(EMC_WDV, entry.emc_wdv);
            emc.write32(EMC_QUSE, entry.emc_quse);
            emc.write32(EMC_BURST_REFRESH_NUM, entry.emc_burst_refresh_num);
            emc.write32(EMC_REFRESH, entry.emc_refresh);
            emc.write32(EMC_MRS_WAIT_CNT, entry.emc_mrs_wait_cnt);
            fence(Ordering::Release);
        }
        if let Some(car) = self.car_mmio {
            if entry.clk_src_emc_dll != 0 {
                car.write32(CAR_CLK_SOURCE_EMC_DLL, entry.clk_src_emc_dll);
            }
            car.write32(CAR_CLK_SOURCE_EMC, entry.clk_src_emc);
        }
        if let Some(emc) = self.emc_mmio {
            emc.write32(EMC_TIMING_CONTROL, EMC_TIMING_UPDATE);
            for _ in 0..64u32 {
                if (emc.read32(EMC_STATUS) & EMC_STATUS_TIMING_UPDATE_STALLED) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            fence(Ordering::SeqCst);
        }
        self.emc_use_pllmb = use_pllmb;
        self.last_clk_src_emc = entry.clk_src_emc;
        self.record_dvfs(SwitchDvfsStep::EmcSwitch {
            freq_khz: entry.freq_khz,
            clk_src_emc: entry.clk_src_emc,
            use_pllmb,
        });
    }
}
