//! Complete cold-boot NVIDIA Tegra210B01 (`T210B01` Mariko) 204 MHz LPDDR4X SDRAM initialization.
//!
//! Executes the full Mariko LPDDR4X power, DPD3/DPD4, early CMD/brick/VTTGEN/BG bias,
//! clock-source switch, per-bit & PI pad macro, MC arbiter/carveout, pad auto-calibration,
//! T210B01 timing (`TRTM`/`TWTM`/`TRATM`/`TWATM`/`TR2REF`), JEDEC RESET/CKE delays, LPDDR4X
//! Mode Register Writes, ZQCAL, and refresh enable sequence (`dram_t210b01_params`).

use crate::bringup::{mmio_read32, mmio_write32, usleep};

use super::dram_t210b01_params::{
    B01_DRAM_ENCODING, B01_EMC_AUTOCAL_PRE, B01_EMC_CLK_SOURCE, B01_EMC_CLK_SOURCE_DLL,
    B01_EMC_DBG_VAL, B01_EMC_DBG_WRITE_MUX, B01_EMC_EARLY_MAP, B01_EMC_MRW_SEQ, B01_EMC_PAD_PRE,
    B01_EMC_PATCHES, B01_EMC_PIN_GPIO_CFG, B01_EMC_PMC_SCRATCH1, B01_EMC_PMC_SCRATCH2,
    B01_EMC_POST_REF, B01_EMC_TIMINGS_1, B01_EMC_TIMINGS_2, B01_EMC_ZCAL_INIT_DEV0,
    B01_EMC_ZCAL_INIT_DEV1_8GB, B01_EMC_ZCAL_INTERVAL, B01_EMC_ZCAL_MRW_CMD_BASE,
    B01_EMC_ZCAL_WAIT_CNT, B01_MC_CONFIG, B01_MC_EMEM_CFG_BASE, B01_MC_PATCHES, B01_PMC_DDR_CFG,
    B01_PMC_DDR_CNTRL, B01_PMC_VDDP_SEL, CC_8GB_MASK,
};
use super::{
    CAR_CLK_SOURCE_EMC, CAR_CLK_SOURCE_EMC_DLL, EMC_CFG_PIPE_CLK, EMC_CFG_UPDATE, EMC_DBG,
    EMC_FDPD_CTRL_CMD_NO_RAMP, EMC_ISSUE_QRST, EMC_PIN, EMC_QRST, EMC_REF, EMC_REFCTRL,
    EMC_TIMING_CONTROL, EMC_ZCAL_INTERVAL, EMC_ZCAL_MRW_CMD, EMC_ZCAL_WAIT_CNT, EMC_ZQ_CAL,
    MC_CLKEN_OVERRIDE, MC_EMEM_CFG_ACCESS_CTRL, MC_MTS_CARVEOUT_REG_CTRL, MC_SEC_CARVEOUT_REG_CTRL,
    MC_STAT_CONTROL, MC_TIMING_CONTROL, MC_VIDEO_PROTECT_REG_CTRL, PMC_DDR_CFG, PMC_DDR_CNTRL,
    PMC_IO_DPD_REQ_DPD_OFF, PMC_IO_DPD_REQ_DPD_ON, PMC_IO_DPD3_REQ, PMC_IO_DPD4_REQ,
    PMC_NO_IOPOWER, PMC_NO_IOPOWER_SDMMC1, PMC_REG_SHORT, PMC_VDDP_SEL, PMC_WEAK_BIAS,
    SYSREG_AHB_ARBITRATION_XBAR_CTRL, patched_val, wait_emc_autocal_idle, write_reg_table,
};

const EMC_PMACRO_CMD_PAD_TX_CTRL: u32 = 0xC60;
const MC_UNTRANSLATED_REGION_CHECK_B01: u32 = 0x948;

/// Executes the complete Tegra210B01 Mariko 204 MHz LPDDR4X cold-boot training sequence.
/// Returns the configured external memory size in MiB (`4096` or `8192`).
pub(crate) fn init_t210b01_lpddr4x_204mhz(
    car: u32,
    pmc: u32,
    mc: u32,
    emc: u32,
    strap_id: u8,
) -> u32 {
    let dram_code = if (strap_id as usize) < B01_DRAM_ENCODING.len() {
        B01_DRAM_ENCODING[strap_id as usize]
    } else {
        0
    };
    let code_bit = if dram_code != 0 && dram_code < 16 { 1u16 << dram_code } else { 0u16 };
    let is_8gb = (code_bit & CC_8GB_MASK) != 0;
    let dev_select: u32 = if is_8gb { 0 } else { 2 };

    // 1. PMC VDDP select, MEM IO power enable (preserving SDMMC1), and T210B01 DPD3/DPD4.
    mmio_write32(pmc + PMC_VDDP_SEL, B01_PMC_VDDP_SEL);
    usleep(2);

    let no_iopwr = mmio_read32(pmc + PMC_NO_IOPOWER) & PMC_NO_IOPOWER_SDMMC1;
    mmio_write32(pmc + PMC_NO_IOPOWER, no_iopwr);
    mmio_write32(pmc + PMC_REG_SHORT, 0);
    mmio_write32(pmc + PMC_DDR_CNTRL, B01_PMC_DDR_CNTRL);

    let s1 = !B01_EMC_PMC_SCRATCH1;
    let weak_bias = ((s1 & 0x1000) << 19) | ((s1 & 0x0FFF) << 18) | ((s1 & 0x8000) << 15);
    mmio_write32(pmc + PMC_WEAK_BIAS, weak_bias);
    mmio_write32(pmc + PMC_IO_DPD3_REQ, (s1 & 0x9FFF) | PMC_IO_DPD_REQ_DPD_ON);
    usleep(1);

    let s2 = !B01_EMC_PMC_SCRATCH2;
    mmio_write32(pmc + PMC_IO_DPD4_REQ, (s2 & 0x3FFF_0000) | PMC_IO_DPD_REQ_DPD_ON);
    usleep(2);
    mmio_write32(pmc + PMC_IO_DPD4_REQ, (s2 & 0x1FFF) | PMC_IO_DPD_REQ_DPD_ON);
    usleep(1);

    // 2. Program early CMD/brick mapping, VTTGEN, and BG bias, then switch EMC clock sources.
    write_reg_table(emc, B01_EMC_EARLY_MAP, code_bit, B01_EMC_PATCHES);
    mmio_write32(emc + EMC_TIMING_CONTROL, 1);
    usleep(4);

    mmio_write32(car + CAR_CLK_SOURCE_EMC, B01_EMC_CLK_SOURCE);
    mmio_write32(car + CAR_CLK_SOURCE_EMC_DLL, B01_EMC_CLK_SOURCE_DLL);
    mmio_write32(emc + EMC_DBG, (B01_EMC_DBG_WRITE_MUX << 1) | B01_EMC_DBG_VAL);

    // 3. Program swizzle, calibration, pad macros, T210B01 per-bit/PI controls, and trimmers.
    write_reg_table(emc, B01_EMC_PAD_PRE, code_bit, B01_EMC_PATCHES);
    mmio_write32(emc + EMC_TIMING_CONTROL, 1);

    // 4. Program MC VPR, SDRAM geometry, bank swizzle, carveouts, and arbiter.
    write_reg_table(mc, B01_MC_CONFIG, code_bit, B01_MC_PATCHES);
    mmio_write32(mc + MC_TIMING_CONTROL, 1);
    mmio_write32(mc + MC_CLKEN_OVERRIDE, 0x0000_8000);
    mmio_write32(mc + MC_STAT_CONTROL, 0);

    // 5. Launch EMC pad auto-calibration and settle (417 us + bounded idle check).
    write_reg_table(emc, B01_EMC_AUTOCAL_PRE, code_bit, B01_EMC_PATCHES);
    usleep(0x1A1);
    wait_emc_autocal_idle(emc);

    // 6. Program T210B01 EMC timings, clear read FIFO, and arm pipe bypass before DRAM cmds.
    write_reg_table(emc, B01_EMC_TIMINGS_1, code_bit, B01_EMC_PATCHES);
    mmio_write32(emc + EMC_QRST, 0x0001_0000);
    mmio_write32(emc + EMC_ISSUE_QRST, 1);
    mmio_write32(emc + EMC_ISSUE_QRST, 0);
    write_reg_table(emc, B01_EMC_TIMINGS_2, code_bit, B01_EMC_PATCHES);

    // Release SEL_DPD_CMD, finalize CMD_PAD_TX_CTRL, set ZQCAL command, and latch timings.
    mmio_write32(
        pmc + PMC_IO_DPD3_REQ,
        (B01_EMC_PMC_SCRATCH1 & 0x0FFF_0000) | PMC_IO_DPD_REQ_DPD_OFF,
    );
    usleep(1);
    mmio_write32(emc + EMC_PMACRO_CMD_PAD_TX_CTRL, 0);

    let zcal_mrw = patched_val(0x2E8, B01_EMC_ZCAL_MRW_CMD_BASE, code_bit, B01_EMC_PATCHES);
    mmio_write32(emc + EMC_ZCAL_WAIT_CNT, B01_EMC_ZCAL_WAIT_CNT);
    mmio_write32(emc + EMC_ZCAL_MRW_CMD, zcal_mrw);
    mmio_write32(emc + EMC_TIMING_CONTROL, 1);
    usleep(0x1E);

    // 7. Deassert HOLD_CKE_LOW (Mariko mask) and execute JEDEC LPDDR4X RESET / CKE bringup.
    let ddr_cntrl = mmio_read32(pmc + PMC_DDR_CNTRL);
    mmio_write32(pmc + PMC_DDR_CNTRL, ddr_cntrl & 0xFF78_007F);

    mmio_write32(emc + EMC_PIN, B01_EMC_PIN_GPIO_CFG);
    let _ = mmio_read32(emc + EMC_PIN);
    usleep(200);
    mmio_write32(emc + EMC_PIN, B01_EMC_PIN_GPIO_CFG | 0x100);
    let _ = mmio_read32(emc + EMC_PIN);
    usleep(2000);
    mmio_write32(emc + EMC_PIN, B01_EMC_PIN_GPIO_CFG | 0x101);
    let _ = mmio_read32(emc + EMC_PIN);
    usleep(2);

    // 8. Issue LPDDR4X Mode Register Writes and ZQCAL (rank 0, plus rank 1 on 8 GiB SKUs).
    write_reg_table(emc, B01_EMC_MRW_SEQ, code_bit, B01_EMC_PATCHES);

    mmio_write32(emc + EMC_ZQ_CAL, B01_EMC_ZCAL_INIT_DEV0);
    usleep(1);
    mmio_write32(emc + EMC_ZQ_CAL, B01_EMC_ZCAL_INIT_DEV0 ^ 3);
    if (dev_select & 2) == 0 {
        mmio_write32(emc + EMC_ZQ_CAL, B01_EMC_ZCAL_INIT_DEV1_8GB);
        usleep(1);
        mmio_write32(emc + EMC_ZQ_CAL, B01_EMC_ZCAL_INIT_DEV1_8GB ^ 3);
    }

    // 9. Enable periodic ZQCAL, extra refresh, auto-refresh, power saving, and AHB MEM_INIT_DONE.
    mmio_write32(pmc + PMC_DDR_CFG, B01_PMC_DDR_CFG);
    mmio_write32(emc + EMC_ZCAL_INTERVAL, B01_EMC_ZCAL_INTERVAL);
    mmio_write32(emc + EMC_ZCAL_WAIT_CNT, B01_EMC_ZCAL_WAIT_CNT);
    mmio_write32(emc + EMC_ZCAL_MRW_CMD, zcal_mrw);
    mmio_write32(emc + EMC_TIMING_CONTROL, 1);

    mmio_write32(emc + EMC_REF, 0x0000_0303 | (dev_select << 30));
    mmio_write32(emc + EMC_REFCTRL, dev_select | (1 << 31));

    write_reg_table(emc, B01_EMC_POST_REF, code_bit, B01_EMC_PATCHES);
    mmio_write32(emc + EMC_TIMING_CONTROL, 1);
    mmio_write32(emc + EMC_CFG_UPDATE, 0x7000_0301);
    mmio_write32(emc + EMC_CFG_PIPE_CLK, 0);
    mmio_write32(emc + EMC_FDPD_CTRL_CMD_NO_RAMP, 1);

    mmio_write32(mc + MC_UNTRANSLATED_REGION_CHECK_B01, 0);
    mmio_write32(mc + MC_VIDEO_PROTECT_REG_CTRL, 0);
    mmio_write32(mc + MC_SEC_CARVEOUT_REG_CTRL, 0);
    mmio_write32(mc + MC_MTS_CARVEOUT_REG_CTRL, 0);
    mmio_write32(mc + MC_EMEM_CFG_ACCESS_CTRL, 1);

    let xbar = mmio_read32(SYSREG_AHB_ARBITRATION_XBAR_CTRL);
    mmio_write32(SYSREG_AHB_ARBITRATION_XBAR_CTRL, (xbar & 0xFFFE_FFFF) | (1 << 16));

    patched_val(0x050, B01_MC_EMEM_CFG_BASE, code_bit, B01_MC_PATCHES) & 0x3FFF
}
