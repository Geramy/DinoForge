//! Complete cold-boot NVIDIA Tegra210 (`T210` Erista) 204 MHz LPDDR4 SDRAM initialization.
//!
//! Executes the full hardware power, IO DPD3/DPD4, PLLM/EMC clock, EMC pad macro & DDLL
//! trimmer, MC carveout/geometry/arbiter, pad auto-calibration, JEDEC LPDDR4 RESET/CKE
//! timing, Mode Register Write (`MR1/2/3/11/13/14/22`), dual-rank `ZQCAL`, and refresh
//! enable sequence using compact per-strap parameter tables (`dram_t210_params`).

use crate::bringup::{mmio_read32, mmio_write32, usleep};

use super::dram_t210_params::{
    T210_EMC_AUTOCAL_PRE, T210_EMC_CLK_SOURCE, T210_EMC_CLK_SOURCE_DLL, T210_EMC_DBG_VAL,
    T210_EMC_DBG_WRITE_MUX, T210_EMC_MRW_SEQ, T210_EMC_PAD_PRE, T210_EMC_PATCHES,
    T210_EMC_PIN_GPIO_CFG, T210_EMC_PMC_SCRATCH1, T210_EMC_PMC_SCRATCH2, T210_EMC_POST_REF,
    T210_EMC_TIMINGS_1, T210_EMC_TIMINGS_2, T210_EMC_VTTGEN, T210_EMC_ZCAL_INIT_DEV0,
    T210_EMC_ZCAL_INIT_DEV1, T210_EMC_ZCAL_INTERVAL, T210_EMC_ZCAL_MRW_CMD,
    T210_EMC_ZCAL_WAIT_CNT, T210_MC_CONFIG, T210_MC_EMEM_ARB_MISC0_BASE, T210_MC_EMEM_CFG_BASE,
    T210_MC_PATCHES, T210_PLLM_BASE_DIV, T210_PMC_DDR_CFG, T210_PMC_DDR_CNTRL, T210_PMC_VDDP_SEL,
};
use super::{
    CAR_CLK_ENB_H_SET, CAR_CLK_ENB_X_SET, CAR_CLK_SOURCE_EMC, CAR_CLK_SOURCE_EMC_DLL,
    CAR_DEV_H_MC_EMC, CAR_DEV_X_EMC_DLL, CAR_PLL_ENABLE, CAR_PLL_LOCK, CAR_PLLM_BASE,
    CAR_PLLM_MISC1, CAR_PLLM_MISC2, CAR_RST_DEV_H_CLR, EMC_CFG_PIPE_CLK, EMC_DBG,
    EMC_FDPD_CTRL_CMD_NO_RAMP, EMC_ISSUE_QRST, EMC_PIN, EMC_PMACRO_BRICK_CTRL_RFU2, EMC_QRST,
    EMC_REF, EMC_REFCTRL, EMC_TIMING_CONTROL, EMC_ZCAL_INTERVAL, EMC_ZCAL_MRW_CMD,
    EMC_ZCAL_WAIT_CNT, EMC_ZQ_CAL, MC_CLKEN_OVERRIDE, MC_EMEM_CFG_ACCESS_CTRL,
    MC_MTS_CARVEOUT_REG_CTRL, MC_SEC_CARVEOUT_REG_CTRL, MC_STAT_CONTROL, MC_TIMING_CONTROL,
    MC_VIDEO_PROTECT_REG_CTRL, PMC_DDR_CFG, PMC_DDR_CNTRL, PMC_DDR_PWR, PMC_IO_DPD_REQ_DPD_OFF,
    PMC_IO_DPD_REQ_DPD_ON, PMC_IO_DPD3_REQ, PMC_IO_DPD4_REQ, PMC_NO_IOPOWER,
    PMC_NO_IOPOWER_SDMMC1, PMC_REG_SHORT, PMC_VDDP_SEL, PMC_WEAK_BIAS,
    SYSREG_AHB_ARBITRATION_XBAR_CTRL, patched_val, wait_emc_autocal_idle, write_reg_table,
};

/// Executes the complete Tegra210 Erista 204 MHz LPDDR4 cold-boot training sequence.
/// Returns the configured external memory size in MiB (`4096`, `6144`, or `8192`).
pub(crate) fn init_t210_lpddr4_204mhz(
    car: u32,
    pmc: u32,
    mc: u32,
    emc: u32,
    strap_id: u8,
) -> u32 {
    let strap_bit = if strap_id < 16 { 1u16 << strap_id } else { 0u16 };

    // 1. PMC VDDP select, MEM IO power enable (preserving SDMMC1 state), and DPD3/DPD4 setup.
    mmio_write32(pmc + PMC_VDDP_SEL, T210_PMC_VDDP_SEL);
    usleep(2);

    let ddr_pwr = mmio_read32(pmc + PMC_DDR_PWR);
    mmio_write32(pmc + PMC_DDR_PWR, ddr_pwr);

    let no_iopwr = mmio_read32(pmc + PMC_NO_IOPOWER) & PMC_NO_IOPOWER_SDMMC1;
    mmio_write32(pmc + PMC_NO_IOPOWER, no_iopwr);
    mmio_write32(pmc + PMC_REG_SHORT, 0);
    mmio_write32(pmc + PMC_DDR_CNTRL, T210_PMC_DDR_CNTRL);

    // Cold-boot DPD3/DPD4: enable sel_dpd on unused pins, disable e_dpd_vttgen and e_dpd_bg.
    let dpd3 = (T210_EMC_PMC_SCRATCH1 & 0x3FFF_FFFF) | PMC_IO_DPD_REQ_DPD_ON;
    mmio_write32(pmc + PMC_IO_DPD3_REQ, (dpd3 ^ 0xFFFF) & 0xC000_FFFF);
    usleep(1);

    let dpd4 = (T210_EMC_PMC_SCRATCH2 & 0x3FFF_FFFF) | PMC_IO_DPD_REQ_DPD_ON;
    mmio_write32(pmc + PMC_IO_DPD4_REQ, (dpd4 & 0xFFFF_0000) ^ 0x3FFF_0000);
    usleep(2);
    mmio_write32(pmc + PMC_IO_DPD4_REQ, (dpd4 ^ 0xFFFF) & 0xC000_FFFF);
    usleep(2);

    mmio_write32(pmc + PMC_WEAK_BIAS, 0);
    usleep(1);

    // 2. Start PLLM with bounded lock wait (300 us cap for qemu-t210 safety) and set EMC clocks.
    mmio_write32(car + CAR_PLLM_MISC1, 0);
    mmio_write32(car + CAR_PLLM_MISC2, 0);
    mmio_write32(car + CAR_PLLM_BASE, T210_PLLM_BASE_DIV);
    mmio_write32(car + CAR_PLLM_BASE, T210_PLLM_BASE_DIV | CAR_PLL_ENABLE);

    let mut locked = false;
    let mut poll = 0u32;
    while poll < 300 {
        if (mmio_read32(car + CAR_PLLM_BASE) & CAR_PLL_LOCK) != 0 {
            locked = true;
            break;
        }
        usleep(1);
        poll += 1;
    }
    if locked {
        usleep(10);
    }

    let arb_misc0 = patched_val(0x0D8, T210_MC_EMEM_ARB_MISC0_BASE, strap_bit, T210_MC_PATCHES);
    let emc_clk_src = ((arb_misc0 >> 11) & 0x0001_0000) | (T210_EMC_CLK_SOURCE & 0xFFFE_FFFF);
    mmio_write32(car + CAR_CLK_SOURCE_EMC, emc_clk_src);
    mmio_write32(car + CAR_CLK_SOURCE_EMC_DLL, T210_EMC_CLK_SOURCE_DLL);
    mmio_write32(car + CAR_CLK_ENB_H_SET, CAR_DEV_H_MC_EMC);
    mmio_write32(car + CAR_CLK_ENB_X_SET, CAR_DEV_X_EMC_DLL);
    mmio_write32(car + CAR_RST_DEV_H_CLR, CAR_DEV_H_MC_EMC);

    // 3. Configure EMC pad VTT regulators, latch, and enable EMC write mux.
    write_reg_table(emc, T210_EMC_VTTGEN, strap_bit, T210_EMC_PATCHES);
    mmio_write32(emc + EMC_TIMING_CONTROL, 1);
    usleep(10);
    mmio_write32(emc + EMC_DBG, (T210_EMC_DBG_WRITE_MUX << 1) | T210_EMC_DBG_VAL);

    // 4. Program EMC CMD/brick mapping, swizzle, impedance, DLL, barrelshift, and DDLL trimmers.
    write_reg_table(emc, T210_EMC_PAD_PRE, strap_bit, T210_EMC_PATCHES);
    mmio_write32(emc + EMC_TIMING_CONTROL, 1);

    // 5. Program MC VPR, SDRAM geometry, bank swizzle, carveouts, and arbiter.
    write_reg_table(mc, T210_MC_CONFIG, strap_bit, T210_MC_PATCHES);
    mmio_write32(mc + MC_TIMING_CONTROL, 1);
    mmio_write32(mc + MC_CLKEN_OVERRIDE, 0x0000_8000);
    mmio_write32(mc + MC_STAT_CONTROL, 0);

    // 6. Start EMC pad auto-calibration and settle (417 us + bounded idle check).
    write_reg_table(emc, T210_EMC_AUTOCAL_PRE, strap_bit, T210_EMC_PATCHES);
    usleep(0x1A1);
    wait_emc_autocal_idle(emc);
    mmio_write32(pmc + PMC_WEAK_BIAS, 0); // BCT spare8/9 patch

    // 7. Program full EMC timings, clear read FIFO, and arm pipe bypass before DRAM commands.
    write_reg_table(emc, T210_EMC_TIMINGS_1, strap_bit, T210_EMC_PATCHES);
    mmio_write32(emc + EMC_QRST, 0x0001_0000);
    mmio_write32(emc + EMC_ISSUE_QRST, 1);
    mmio_write32(emc + EMC_ISSUE_QRST, 0);
    write_reg_table(emc, T210_EMC_TIMINGS_2, strap_bit, T210_EMC_PATCHES);

    // Release SEL_DPD_CMD, finalize RFU2, prepare ZQCAL timings, and latch timings.
    mmio_write32(
        pmc + PMC_IO_DPD3_REQ,
        (T210_EMC_PMC_SCRATCH1 & 0x0FFF_0000) | PMC_IO_DPD_REQ_DPD_OFF,
    );
    usleep(1);
    mmio_write32(emc + EMC_PMACRO_BRICK_CTRL_RFU2, 0);
    mmio_write32(emc + EMC_ZCAL_WAIT_CNT, T210_EMC_ZCAL_WAIT_CNT);
    mmio_write32(emc + EMC_ZCAL_MRW_CMD, T210_EMC_ZCAL_MRW_CMD);
    mmio_write32(emc + EMC_TIMING_CONTROL, 1);
    usleep(0x1E);

    // 8. Deassert HOLD_CKE_LOW and execute JEDEC LPDDR4 RESET / CKE bringup delays.
    let ddr_cntrl = mmio_read32(pmc + PMC_DDR_CNTRL);
    mmio_write32(pmc + PMC_DDR_CNTRL, ddr_cntrl & 0xFFF8_007F);

    mmio_write32(emc + EMC_PIN, T210_EMC_PIN_GPIO_CFG);
    let _ = mmio_read32(emc + EMC_PIN);
    usleep(200);
    mmio_write32(emc + EMC_PIN, T210_EMC_PIN_GPIO_CFG | 0x100);
    let _ = mmio_read32(emc + EMC_PIN);
    usleep(2000);
    mmio_write32(emc + EMC_PIN, T210_EMC_PIN_GPIO_CFG | 0x101);
    let _ = mmio_read32(emc + EMC_PIN);
    usleep(2);

    // 9. Issue LPDDR4 Mode Register Writes and dual-rank ZQCAL start + latch.
    write_reg_table(emc, T210_EMC_MRW_SEQ, strap_bit, T210_EMC_PATCHES);

    mmio_write32(emc + EMC_ZQ_CAL, T210_EMC_ZCAL_INIT_DEV0);
    usleep(1);
    mmio_write32(emc + EMC_ZQ_CAL, T210_EMC_ZCAL_INIT_DEV0 ^ 3);
    mmio_write32(emc + EMC_ZQ_CAL, T210_EMC_ZCAL_INIT_DEV1);
    usleep(1);
    mmio_write32(emc + EMC_ZQ_CAL, T210_EMC_ZCAL_INIT_DEV1 ^ 3);

    // 10. Enable periodic ZQCAL, extra refresh, auto-refresh, power saving, and AHB MEM_INIT_DONE.
    mmio_write32(pmc + PMC_DDR_CFG, T210_PMC_DDR_CFG);
    mmio_write32(emc + EMC_ZCAL_INTERVAL, T210_EMC_ZCAL_INTERVAL);
    mmio_write32(emc + EMC_ZCAL_WAIT_CNT, T210_EMC_ZCAL_WAIT_CNT);
    mmio_write32(emc + EMC_ZCAL_MRW_CMD, T210_EMC_ZCAL_MRW_CMD);
    mmio_write32(emc + EMC_TIMING_CONTROL, 1);

    mmio_write32(emc + EMC_REF, 0x0000_0303); // 2^2 extra refreshes, both ranks
    mmio_write32(emc + EMC_REFCTRL, 1 << 31); // enable refresh, both ranks (dev_select = 0)

    write_reg_table(emc, T210_EMC_POST_REF, strap_bit, T210_EMC_PATCHES);
    mmio_write32(emc + EMC_TIMING_CONTROL, 1);
    mmio_write32(emc + EMC_CFG_PIPE_CLK, 0);
    mmio_write32(emc + EMC_FDPD_CTRL_CMD_NO_RAMP, 1);

    let xbar = mmio_read32(SYSREG_AHB_ARBITRATION_XBAR_CTRL);
    mmio_write32(SYSREG_AHB_ARBITRATION_XBAR_CTRL, (xbar & 0xFFFE_FFFF) | (1 << 16));

    mmio_write32(mc + MC_VIDEO_PROTECT_REG_CTRL, 0);
    mmio_write32(mc + MC_SEC_CARVEOUT_REG_CTRL, 0);
    mmio_write32(mc + MC_MTS_CARVEOUT_REG_CTRL, 0);
    mmio_write32(mc + MC_EMEM_CFG_ACCESS_CTRL, 1);

    patched_val(0x050, T210_MC_EMEM_CFG_BASE, strap_bit, T210_MC_PATCHES) & 0x3FFF
}
