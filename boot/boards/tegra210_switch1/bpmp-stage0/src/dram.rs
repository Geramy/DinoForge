//! Cold-boot NVIDIA Tegra X1 (`T210` Erista + `T210B01` Mariko) 204 MHz LPDDR4 / LPDDR4X
//! SDRAM initialization facade and warm-boot / Hekate-chainload preservation.
//!
//! Preserves already-trained DRAM (warm boot / Hekate chainload) without resetting `PLLM`,
//! `MC`, or `EMC`. On cold RCM boot (and `qemu-t210`), enables MC/EMC clocks & AHB redirect
//! and dispatches to the complete T210 (`dram_t210`) or T210B01 (`dram_t210b01`) cold-boot
//! BCT sequence, followed by non-destructive dual-region canary verification at both
//! `0x8000_F000` (low DRAM) and `0xC000_0000` (framebuffer region, +1 GiB).

#[path = "dram_t210.rs"]
mod dram_t210;
#[path = "dram_t210_params.rs"]
mod dram_t210_params;
#[path = "dram_t210b01.rs"]
mod dram_t210b01;
#[path = "dram_t210b01_params.rs"]
mod dram_t210b01_params;

use crate::bringup::{
    BOOT_CFG, DramType, DramVendor, SocRevision, memory_barrier, mmio_read32, mmio_write32,
    uart_put_hex32, uart_puts, usleep,
};

// Shared CAR (`0x6000_6000`) register offsets
pub(crate) const CAR_RST_DEVICES_H: u32 = 0x008;
pub(crate) const CAR_CLK_OUT_ENB_H: u32 = 0x014;
pub(crate) const CAR_PLLM_BASE: u32 = 0x090;
pub(crate) const CAR_PLLM_MISC1: u32 = 0x098;
pub(crate) const CAR_PLLM_MISC2: u32 = 0x09C;
pub(crate) const CAR_CLK_SOURCE_EMC: u32 = 0x19C;
pub(crate) const CAR_CLK_ENB_X_SET: u32 = 0x284;
pub(crate) const CAR_CLK_ENB_Y_SET: u32 = 0x29C;
pub(crate) const CAR_RST_DEV_H_CLR: u32 = 0x30C;
pub(crate) const CAR_CLK_ENB_H_SET: u32 = 0x328;
pub(crate) const CAR_LVL2_CLK_GATE_OVRD: u32 = 0x3A4;
pub(crate) const CAR_CLK_ENB_W_SET: u32 = 0x448;
pub(crate) const CAR_PLLMB_BASE: u32 = 0x5E8;
pub(crate) const CAR_CLK_SOURCE_EMC_DLL: u32 = 0x664;

pub(crate) const CAR_PLL_LOCK: u32 = 1 << 27;
pub(crate) const CAR_PLL_ENABLE: u32 = 1 << 30;
pub(crate) const CAR_DEV_H_MC_EMC: u32 = (1 << 0) | (1 << 25); // CLK_H_MEM | CLK_H_EMC
pub(crate) const CAR_DEV_W_MC1: u32 = 1 << 30;
pub(crate) const CAR_DEV_X_EMC_DLL: u32 = 1 << 14;
pub(crate) const CAR_DEV_X_MC_ALL: u32 =
    (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | CAR_DEV_X_EMC_DLL;
pub(crate) const CAR_DEV_Y_MC_ALL: u32 = (1 << 8) | (1 << 9);

// Shared PMC (`0x7000_E400`) register offsets & masks
pub(crate) const PMC_NO_IOPOWER: u32 = 0x044;
pub(crate) const PMC_NO_IOPOWER_SDMMC1: u32 = 1 << 12;
pub(crate) const PMC_DDR_PWR: u32 = 0x0E8;
pub(crate) const PMC_VDDP_SEL: u32 = 0x1CC;
pub(crate) const PMC_DDR_CFG: u32 = 0x1D0;
pub(crate) const PMC_WEAK_BIAS: u32 = 0x2C8;
pub(crate) const PMC_REG_SHORT: u32 = 0x2CC;
pub(crate) const PMC_CNTRL2: u32 = 0x440;
pub(crate) const PMC_CNTRL2_HOLD_CKE_LOW_EN: u32 = 1 << 12;
pub(crate) const PMC_IO_DPD3_REQ: u32 = 0x45C;
pub(crate) const PMC_IO_DPD4_REQ: u32 = 0x464;
pub(crate) const PMC_DDR_CNTRL: u32 = 0x4E4;
pub(crate) const PMC_IO_DPD_REQ_DPD_OFF: u32 = 1 << 30;
pub(crate) const PMC_IO_DPD_REQ_DPD_ON: u32 = 2 << 30;

// Shared SYSREG (`0x6000_C000`) AHB crossbar arbitration control
pub(crate) const SYSREG_AHB_ARBITRATION_XBAR_CTRL: u32 = 0x6000_C0E0;

// Shared MC (`0x7001_9000`) register offsets
pub(crate) const MC_EMEM_CFG: u32 = 0x050;
pub(crate) const MC_CLKEN_OVERRIDE: u32 = 0x0F4;
pub(crate) const MC_TIMING_CONTROL: u32 = 0x0FC;
pub(crate) const MC_STAT_CONTROL: u32 = 0x100;
pub(crate) const MC_VIDEO_PROTECT_REG_CTRL: u32 = 0x650;
pub(crate) const MC_IRAM_BOM: u32 = 0x65C;
pub(crate) const MC_IRAM_TOM: u32 = 0x660;
pub(crate) const MC_EMEM_CFG_ACCESS_CTRL: u32 = 0x664;
pub(crate) const MC_SEC_CARVEOUT_REG_CTRL: u32 = 0x678;
pub(crate) const MC_MTS_CARVEOUT_REG_CTRL: u32 = 0x9AC;

// Shared EMC (`0x7001_B000`) register offsets
pub(crate) const EMC_DBG: u32 = 0x008;
pub(crate) const EMC_REFCTRL: u32 = 0x020;
pub(crate) const EMC_PIN: u32 = 0x024;
pub(crate) const EMC_TIMING_CONTROL: u32 = 0x028;
pub(crate) const EMC_QRST: u32 = 0x064;
pub(crate) const EMC_REF: u32 = 0x0D4;
pub(crate) const EMC_FBIO_CFG5: u32 = 0x104;
pub(crate) const EMC_AUTO_CAL_STATUS: u32 = 0x2AC;
pub(crate) const EMC_ZCAL_INTERVAL: u32 = 0x2E0;
pub(crate) const EMC_ZCAL_WAIT_CNT: u32 = 0x2E4;
pub(crate) const EMC_ZCAL_MRW_CMD: u32 = 0x2E8;
pub(crate) const EMC_ZQ_CAL: u32 = 0x2EC;
pub(crate) const EMC_PMACRO_BRICK_CTRL_RFU2: u32 = 0x334;
pub(crate) const EMC_ISSUE_QRST: u32 = 0x428;
pub(crate) const EMC_FDPD_CTRL_CMD_NO_RAMP: u32 = 0x4D8;
pub(crate) const EMC_CFG_PIPE_CLK: u32 = 0x558;
pub(crate) const EMC_CFG_UPDATE: u32 = 0x5F4;

// Non-destructive DRAM verification canary addresses (low DRAM + framebuffer @ +1 GiB)
const DRAM_PROBE_LOW: u32 = 0x8000_F000;
const DRAM_PROBE_HIGH: u32 = 0xC000_0000;
const CANARY_L0: u32 = 0xD1A0_5A5A;
const CANARY_L1: u32 = 0xA5A5_1234;
const CANARY_H0: u32 = 0x5AF0_C3C3;
const CANARY_H1: u32 = 0x3C3C_789A;

/// Compact per-strap/per-code register override entry.
#[derive(Clone, Copy)]
pub(crate) struct RegPatch {
    pub mask: u16,
    pub offset: u16,
    pub value: u32,
}

#[inline]
pub(crate) fn patched_val(
    offset: u16,
    base_val: u32,
    selector_bit: u16,
    patches: &[RegPatch],
) -> u32 {
    let mut val = base_val;
    let mut i = 0usize;
    while i < patches.len() {
        let p = patches[i];
        if p.offset == offset && (p.mask & selector_bit) != 0 {
            val = p.value;
        }
        i += 1;
    }
    val
}

pub(crate) fn write_reg_table(
    base: u32,
    table: &[(u16, u32)],
    selector_bit: u16,
    patches: &[RegPatch],
) {
    let mut i = 0usize;
    while i < table.len() {
        let (off, val) = table[i];
        let v = patched_val(off, val, selector_bit, patches);
        mmio_write32(base + (off as u32), v);
        i += 1;
    }
}

/// Bounded wait for `EMC_AUTO_CAL_STATUS.AUTO_CAL_ACTIVE` (bit 31) to clear.
/// Breaks immediately on `qemu-t210` where stubbed EMC reads return `0`.
pub(crate) fn wait_emc_autocal_idle(emc: u32) {
    let mut i = 0u32;
    while i < 1_000 {
        if (mmio_read32(emc + EMC_AUTO_CAL_STATUS) & (1 << 31)) == 0 {
            break;
        }
        usleep(1);
        i += 1;
    }
}

/// Enables MC/EMC clocks, deasserts resets, enables AHB redirect (`0x4000_0000..0x7FFF_FFFF`),
/// disables `PLLMB`, and arms `PMC_CNTRL2.HOLD_CKE_LOW_EN` prior to cold-boot training.
fn mc_enable_cold_boot(car: u32, pmc: u32, mc: u32) {
    let cntrl2 = mmio_read32(pmc + PMC_CNTRL2);
    mmio_write32(pmc + PMC_CNTRL2, cntrl2 | PMC_CNTRL2_HOLD_CKE_LOW_EN);

    // Ensure PLLMB is disabled before PLLM/PLLP EMC clock setup.
    let pllmb = mmio_read32(car + CAR_PLLMB_BASE);
    mmio_write32(car + CAR_PLLMB_BASE, pllmb & !CAR_PLL_ENABLE);

    // Enable MC daisy-chain clocks (W/X/Y), reset EMC clock source to PLLP, ungate MC + EMC.
    mmio_write32(car + CAR_CLK_ENB_W_SET, CAR_DEV_W_MC1);
    mmio_write32(car + CAR_CLK_ENB_X_SET, CAR_DEV_X_MC_ALL);
    mmio_write32(car + CAR_CLK_ENB_Y_SET, CAR_DEV_Y_MC_ALL);

    let emc_src = mmio_read32(car + CAR_CLK_SOURCE_EMC);
    mmio_write32(car + CAR_CLK_SOURCE_EMC, (emc_src & 0x1FFF_FFFF) | (2 << 29));
    mmio_write32(car + CAR_CLK_ENB_H_SET, CAR_DEV_H_MC_EMC);
    mmio_write32(car + CAR_CLK_ENB_X_SET, CAR_DEV_X_EMC_DLL);
    mmio_write32(car + CAR_RST_DEV_H_CLR, CAR_DEV_H_MC_EMC);
    usleep(5);

    // Enable AHB redirect (IRAM + low MMIO clients) while bypassing ARC clock gating.
    let ovrd = mmio_read32(car + CAR_LVL2_CLK_GATE_OVRD);
    mmio_write32(car + CAR_LVL2_CLK_GATE_OVRD, ovrd | (1 << 19));
    mmio_write32(mc + MC_IRAM_BOM, 0x4000_0000);
    mmio_write32(mc + MC_IRAM_TOM, 0x7FFF_FFFF);
}

const fn decode_vendor_and_type(soc_rev: SocRevision, strap_id: u8) -> (DramVendor, DramType) {
    match soc_rev {
        SocRevision::T210B01 => {
            let vendor = match strap_id {
                3 | 5 | 6 | 10 | 14 | 29 | 30 | 31 => DramVendor::Hynix,
                11 | 15 | 25 | 26 | 27 | 32 | 33 | 34 => DramVendor::Micron,
                4 | 8 | 9 | 12 | 13 | 17..=24 | 28 => DramVendor::Samsung,
                _ => DramVendor::Samsung,
            };
            (vendor, DramType::Lpddr4x)
        }
        SocRevision::T210 | SocRevision::Generic => {
            let vendor = match strap_id {
                0 | 4 | 7 => DramVendor::Samsung,
                1 | 3 | 5 => DramVendor::Hynix,
                2 | 6 => DramVendor::Micron,
                _ => DramVendor::Samsung,
            };
            (vendor, DramType::Lpddr4)
        }
    }
}

const fn vendor_name(v: DramVendor) -> &'static str {
    match v {
        DramVendor::Samsung => "Samsung",
        DramVendor::Hynix => "Hynix",
        DramVendor::Micron => "Micron",
        DramVendor::Unknown => "Unknown",
    }
}

const fn dram_type_name(t: DramType) -> &'static str {
    match t {
        DramType::Lpddr4 => "LPDDR4",
        DramType::Lpddr4x => "LPDDR4X",
        DramType::Auto => "LPDDR4",
    }
}

const fn size_mib_str(size_mib: u32) -> &'static str {
    match size_mib {
        8192 => "8192MiB",
        6144 => "6144MiB",
        _ => "4096MiB",
    }
}

fn probe_single_canary(addr: u32) -> bool {
    let saved0 = mmio_read32(addr);
    let saved1 = mmio_read32(addr + 4);
    mmio_write32(addr, CANARY_L0);
    mmio_write32(addr + 4, CANARY_L1);
    memory_barrier();
    let r0 = mmio_read32(addr);
    let r1 = mmio_read32(addr + 4);
    mmio_write32(addr, saved0);
    mmio_write32(addr + 4, saved1);
    memory_barrier();
    r0 == CANARY_L0 && r1 == CANARY_L1
}

/// Non-destructive simultaneous low (`0x8000_F000`) + high (`0xC000_0000`) canary probe.
/// Uses distinct words to detect address-line aliasing and unconditionally restores originals.
fn probe_dual_canary() -> Result<(), &'static str> {
    let saved_l0 = mmio_read32(DRAM_PROBE_LOW);
    let saved_l1 = mmio_read32(DRAM_PROBE_LOW + 4);
    let saved_h0 = mmio_read32(DRAM_PROBE_HIGH);
    let saved_h1 = mmio_read32(DRAM_PROBE_HIGH + 4);

    mmio_write32(DRAM_PROBE_LOW, CANARY_L0);
    mmio_write32(DRAM_PROBE_LOW + 4, CANARY_L1);
    mmio_write32(DRAM_PROBE_HIGH, CANARY_H0);
    mmio_write32(DRAM_PROBE_HIGH + 4, CANARY_H1);
    memory_barrier();

    let rl0 = mmio_read32(DRAM_PROBE_LOW);
    let rl1 = mmio_read32(DRAM_PROBE_LOW + 4);
    let rh0 = mmio_read32(DRAM_PROBE_HIGH);
    let rh1 = mmio_read32(DRAM_PROBE_HIGH + 4);

    mmio_write32(DRAM_PROBE_HIGH, saved_h0);
    mmio_write32(DRAM_PROBE_HIGH + 4, saved_h1);
    mmio_write32(DRAM_PROBE_LOW, saved_l0);
    mmio_write32(DRAM_PROBE_LOW + 4, saved_l1);
    memory_barrier();

    if rl0 != CANARY_L0 || rl1 != CANARY_L1 {
        return Err("DRAM canary mismatch @0x8000F000");
    }
    if rh0 != CANARY_H0 || rh1 != CANARY_H1 {
        return Err("DRAM canary mismatch @0xC0000000");
    }
    Ok(())
}

fn log_dram_status(
    prefix: &str,
    soc_rev: SocRevision,
    strap_id: u8,
    vendor: DramVendor,
    dram_type: DramType,
    size_mib: u32,
) {
    uart_puts(prefix);
    uart_puts(soc_rev.as_str());
    uart_puts(" strap=0x");
    uart_put_hex32(strap_id as u32);
    uart_puts(" ");
    uart_puts(vendor_name(vendor));
    uart_puts(" ");
    uart_puts(dram_type_name(dram_type));
    uart_puts(" ");
    uart_puts(size_mib_str(size_mib));
    uart_puts("\r\n");
}

/// Checks whether DRAM is already initialized (e.g., Hekate chainload / warm boot)
/// without disturbing `PLLM`, `PLLMB`, `MC`, or `EMC`.
fn detect_already_trained(car: u32, mc: u32, emc: u32) -> Option<u32> {
    let clk_h = mmio_read32(car + CAR_CLK_OUT_ENB_H);
    let rst_h = mmio_read32(car + CAR_RST_DEVICES_H);
    if (clk_h & CAR_DEV_H_MC_EMC) != CAR_DEV_H_MC_EMC || (rst_h & CAR_DEV_H_MC_EMC) != 0 {
        return None;
    }
    let emem_mib = mmio_read32(mc + MC_EMEM_CFG) & 0x3FFF;
    if !(256..=8192).contains(&emem_mib) {
        return None;
    }
    if mmio_read32(emc + EMC_FBIO_CFG5) == 0 {
        return None;
    }
    if !probe_single_canary(DRAM_PROBE_LOW) {
        return None;
    }
    Some(emem_mib)
}

/// Runs full cold-boot Erista (`T210`) / Mariko (`T210B01`) 204 MHz LPDDR4/LPDDR4X SDRAM
/// training, or preserves already-trained DRAM when chainloaded from Hekate.
pub fn bringup_dram(soc_rev: SocRevision, strap_id: u8) -> Result<(), &'static str> {
    let car = BOOT_CFG.car_base as u32;
    let pmc = BOOT_CFG.pmc_base as u32;
    let mc = BOOT_CFG.mc_base as u32;
    let emc = BOOT_CFG.emc_base as u32;
    let (vendor, dram_type) = decode_vendor_and_type(soc_rev, strap_id);

    // 1. Preserve already-trained DRAM on warm boot / Hekate chainload.
    if let Some(emem_mib) = detect_already_trained(car, mc, emc) {
        log_dram_status(
            "[DINOBOOT-BPMP] DRAM already trained: ",
            soc_rev,
            strap_id,
            vendor,
            dram_type,
            emem_mib,
        );
        return Ok(());
    }

    // 2. Enable MC/EMC clocks, deassert resets, and configure AHB redirect for cold boot.
    mc_enable_cold_boot(car, pmc, mc);

    // 3. Execute complete cold-boot 204 MHz LPDDR4 / LPDDR4X BCT sequence.
    let size_mib = match soc_rev {
        SocRevision::T210B01 => dram_t210b01::init_t210b01_lpddr4x_204mhz(car, pmc, mc, emc, strap_id),
        SocRevision::T210 | SocRevision::Generic => {
            dram_t210::init_t210_lpddr4_204mhz(car, pmc, mc, emc, strap_id)
        }
    };

    // 4. Non-destructive dual-region canary verification (0x8000_F000 + 0xC000_0000).
    probe_dual_canary()?;
    log_dram_status(
        "[DINOBOOT-BPMP] DRAM ok: ",
        soc_rev,
        strap_id,
        vendor,
        dram_type,
        size_mib,
    );
    Ok(())
}
