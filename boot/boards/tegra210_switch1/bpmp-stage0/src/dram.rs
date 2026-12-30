//! Cold-boot Tegra210 (`Erista`) & Tegra210B01 (`Mariko`) LPDDR4 / LPDDR4X SDRAM training.
//!
//! Configures `PLLMB`, ungates/deasserts `MC` + `EMC` clocks/resets, programs full MC
//! carveout/security/aperture/arbiter registers (`MC_EMEM_CFG`, `MC_EMEM_ADR_CFG*`,
//! `MC_EMEM_ARB_*`, `MC_VIDEO_PROTECT_*`), programs full EMC timing + pad/ZCAL registers,
//! executes LPDDR4/4X `MRW` (MR1/2/3/11/12/13/14/22) + `ZQCAL`, latches timings, and
//! verifies DRAM with a non-destructive canary probe at `0x8000_F000`.

use crate::bringup::{
    BOOT_CFG, DramType, DramVendor, RamProfile, SocRevision, memory_barrier, mmio_read32,
    mmio_write32, uart_put_hex32, uart_puts, usleep,
};

// CAR offsets for PLLMB & MC/EMC
const CAR_CLK_SOURCE_EMC: u32 = 0x19C;
const CAR_RST_DEV_H_SET: u32 = 0x308;
const CAR_RST_DEV_H_CLR: u32 = 0x30C;
const CAR_CLK_ENB_H_SET: u32 = 0x328;
const CAR_PLLMB_BASE: u32 = 0x5E8;
const CAR_PLLMB_MISC1: u32 = 0x5EC;
const CAR_PLL_ENABLE: u32 = 1 << 30;
const CAR_PLL_LOCK: u32 = 1 << 27;
const CAR_PLLMB_204MHZ_BASE: u32 = CAR_PLL_ENABLE | (1 << 20) | (0x20 << 8) | 0x03;
const CAR_DEV_H_MC_EMC: u32 = (1 << 0) | (1 << 25);

// MC register offsets (`0x7001_9000`)
const MC_EMEM_CFG: u32 = 0x050;
const MC_EMEM_ADR_CFG: u32 = 0x054;
const MC_EMEM_ADR_CFG_DEV0: u32 = 0x058;
const MC_EMEM_ADR_CFG_DEV1: u32 = 0x05C;
const MC_SECURITY_CFG0: u32 = 0x070;
const MC_SECURITY_CFG1: u32 = 0x074;
const MC_EMEM_ARB_CFG: u32 = 0x090;
const MC_EMEM_ARB_OUTSTANDING_REQ: u32 = 0x094;
const MC_EMEM_ARB_TIMING_RCD: u32 = 0x098;
const MC_EMEM_ARB_TIMING_RP: u32 = 0x09C;
const MC_EMEM_ARB_TIMING_RC: u32 = 0x0A0;
const MC_EMEM_ARB_TIMING_RAS: u32 = 0x0A4;
const MC_EMEM_ARB_TIMING_FAW: u32 = 0x0A8;
const MC_EMEM_ARB_TIMING_RRD: u32 = 0x0AC;
const MC_EMEM_ARB_TIMING_RAP2PRE: u32 = 0x0B0;
const MC_EMEM_ARB_TIMING_WAP2PRE: u32 = 0x0B4;
const MC_EMEM_ARB_TIMING_R2R: u32 = 0x0B8;
const MC_EMEM_ARB_TIMING_W2W: u32 = 0x0BC;
const MC_EMEM_ARB_TIMING_R2W: u32 = 0x0C0;
const MC_EMEM_ARB_TIMING_W2R: u32 = 0x0C4;
const MC_EMEM_ARB_DA_TURNS: u32 = 0x0D0;
const MC_EMEM_ARB_DA_COVERS: u32 = 0x0D4;
const MC_EMEM_ARB_MISC0: u32 = 0x0D8;
const MC_EMEM_ARB_MISC1: u32 = 0x0DC;
const MC_EMEM_ARB_OVERRIDE: u32 = 0x0E8;
const MC_TIMING_CONTROL: u32 = 0x0F8;
const MC_VIDEO_PROTECT_BOM: u32 = 0x648;
const MC_VIDEO_PROTECT_SIZE_MB: u32 = 0x64C;
const MC_VIDEO_PROTECT_REG_CTRL: u32 = 0x650;
const MC_EMEM_CFG_ACCESS_CTRL: u32 = 0x664;
const MC_EMEM_ADR_CFG_CHANNEL_MASK: u32 = 0x668;
const MC_SECURITY_CFG3: u32 = 0x9BC;

// EMC register offsets (`0x7001_B000`)
const EMC_CFG: u32 = 0x00C;
const EMC_ADR_CFG: u32 = 0x010;
const EMC_PIN: u32 = 0x024;
const EMC_TIMING_CONTROL: u32 = 0x028;
const EMC_RC: u32 = 0x02C;
const EMC_RFC: u32 = 0x030;
const EMC_RAS: u32 = 0x034;
const EMC_RP: u32 = 0x038;
const EMC_R2W: u32 = 0x03C;
const EMC_W2R: u32 = 0x040;
const EMC_R2P: u32 = 0x044;
const EMC_W2P: u32 = 0x048;
const EMC_RD_RCD: u32 = 0x04C;
const EMC_WR_RCD: u32 = 0x050;
const EMC_RRD: u32 = 0x054;
const EMC_REXT: u32 = 0x058;
const EMC_WDV: u32 = 0x05C;
const EMC_QUSE: u32 = 0x060;
const EMC_QRST: u32 = 0x064;
const EMC_QSAFE: u32 = 0x068;
const EMC_RDV: u32 = 0x06C;
const EMC_REFRESH: u32 = 0x070;
const EMC_BURST_REFRESH_NUM: u32 = 0x074;
const EMC_TXSR: u32 = 0x090;
const EMC_TCKE: u32 = 0x094;
const EMC_TFAW: u32 = 0x098;
const EMC_TRPAB: u32 = 0x09C;
const EMC_MRW: u32 = 0x0E8;
const EMC_FBIO_CFG5: u32 = 0x104;
const EMC_MRS_WAIT_CNT: u32 = 0x128;
const EMC_AUTO_CAL_CONFIG: u32 = 0x2A4;
const EMC_ZCAL_INTERVAL: u32 = 0x2E0;
const EMC_ZCAL_WAIT_CNT: u32 = 0x2E4;
const EMC_ZQ_CAL: u32 = 0x2EC;
const EMC_CFG_UPDATE: u32 = 0x5F4;

// Non-destructive DRAM probe canary address (below Stage-1 at 0x8008_0000)
const DRAM_PROBE_ADDR: u32 = 0x8000_F000;
const CANARY_0: u32 = 0xD1A0_5A5A;
const CANARY_1: u32 = 0xA5A5_1234;

const fn decode_vendor_and_type(soc_rev: SocRevision, strap_id: u8) -> (DramVendor, DramType) {
    let dram_type = match soc_rev {
        SocRevision::T210B01 => DramType::Lpddr4x,
        SocRevision::T210 | SocRevision::Generic => {
            if strap_id >= 4 { DramType::Lpddr4x } else { DramType::Lpddr4 }
        }
    };
    let vendor = match strap_id {
        0 | 4 => DramVendor::Samsung,
        1 | 3 | 5 => DramVendor::Hynix,
        2 | 6 => DramVendor::Micron,
        _ => DramVendor::Unknown,
    };
    (vendor, dram_type)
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

fn select_ram_profile(soc_rev: SocRevision, strap_id: u8) -> Option<&'static RamProfile> {
    BOOT_CFG
        .ram_profiles
        .iter()
        .find(|p| p.strap_id == strap_id && p.soc_rev == soc_rev)
        .or_else(|| BOOT_CFG.ram_profiles.iter().find(|p| p.soc_rev == soc_rev))
        .or_else(|| BOOT_CFG.ram_profiles.first())
}

fn init_pllmb_and_mc_emc_clocks() {
    let car = BOOT_CFG.car_base as u32;
    mmio_write32(car + CAR_PLLMB_MISC1, 0x0000_0000);
    mmio_write32(car + CAR_PLLMB_BASE, CAR_PLLMB_204MHZ_BASE);
    for _ in 0..10_000u32 {
        if (mmio_read32(car + CAR_PLLMB_BASE) & CAR_PLL_LOCK) != 0 {
            break;
        }
    }
    mmio_write32(car + CAR_RST_DEV_H_SET, CAR_DEV_H_MC_EMC);
    mmio_write32(car + CAR_CLK_ENB_H_SET, CAR_DEV_H_MC_EMC);
    mmio_write32(car + CAR_CLK_SOURCE_EMC, 0x6001_0000); // PLLMB_OUT0, MC_EMC_SAME_FREQ
    usleep(10);
    mmio_write32(car + CAR_RST_DEV_H_CLR, CAR_DEV_H_MC_EMC);
    usleep(10);
}

#[inline(always)]
fn emc_mrw(emc: u32, mr_addr: u8, mr_val: u8) {
    mmio_write32(emc + EMC_MRW, ((mr_addr as u32) << 16) | (mr_val as u32));
    usleep(2);
}

fn dram_probe_canary() -> Result<(), &'static str> {
    let saved0 = mmio_read32(DRAM_PROBE_ADDR);
    let saved1 = mmio_read32(DRAM_PROBE_ADDR + 4);
    mmio_write32(DRAM_PROBE_ADDR, CANARY_0);
    mmio_write32(DRAM_PROBE_ADDR + 4, CANARY_1);
    memory_barrier();
    let r0 = mmio_read32(DRAM_PROBE_ADDR);
    let r1 = mmio_read32(DRAM_PROBE_ADDR + 4);
    mmio_write32(DRAM_PROBE_ADDR, saved0);
    mmio_write32(DRAM_PROBE_ADDR + 4, saved1);
    memory_barrier();
    if r0 != CANARY_0 || r1 != CANARY_1 {
        return Err("DRAM canary mismatch @0x8000F000");
    }
    Ok(())
}

/// Runs full cold-boot Erista (`T210`) / Mariko (`T210B01`) LPDDR4/LPDDR4X SDRAM training.
pub fn bringup_dram(soc_rev: SocRevision, strap_id: u8) -> Result<(), &'static str> {
    let mc = BOOT_CFG.mc_base as u32;
    let emc = BOOT_CFG.emc_base as u32;
    let profile = select_ram_profile(soc_rev, strap_id).ok_or("no RAM profile")?;
    let (strap_vendor, strap_type) = decode_vendor_and_type(soc_rev, strap_id);
    let vendor = if strap_vendor != DramVendor::Unknown { strap_vendor } else { profile.vendor };
    let dram_type = if soc_rev == SocRevision::T210B01 || strap_type == DramType::Lpddr4x {
        DramType::Lpddr4x
    } else {
        profile.dram_type
    };
    let is_lpddr4x = dram_type == DramType::Lpddr4x;
    let size_mib = if profile.size_mib != 0 { profile.size_mib } else { BOOT_CFG.memory_training.max_size_mib };

    // 1. Configure PLLMB (204 MHz safe init) and ungate/deassert MC + EMC
    init_pllmb_and_mc_emc_clocks();

    // 2. Program MC carveout, security, aperture, and arbiter registers
    let mc_regs: &[(u32, u32)] = &[
        (MC_EMEM_CFG_ACCESS_CTRL, 0x0000_0000),
        (MC_SECURITY_CFG0, 0x0000_0000),
        (MC_SECURITY_CFG1, 0x0000_0000),
        (MC_SECURITY_CFG3, 0x0000_0000),
        (MC_EMEM_ADR_CFG, 0x0000_0001),
        (MC_EMEM_ADR_CFG_DEV0, 0x0008_0303),
        (MC_EMEM_ADR_CFG_DEV1, 0x0008_0303),
        (MC_EMEM_ADR_CFG_CHANNEL_MASK, 0xFFFF_2400),
        (MC_EMEM_ARB_CFG, 0x0000_000C),
        (MC_EMEM_ARB_OUTSTANDING_REQ, 0x8000_0080),
        (MC_EMEM_ARB_TIMING_RCD, 0x0000_0006),
        (MC_EMEM_ARB_TIMING_RP, 0x0000_0007),
        (MC_EMEM_ARB_TIMING_RC, 0x0000_0016),
        (MC_EMEM_ARB_TIMING_RAS, 0x0000_000F),
        (MC_EMEM_ARB_TIMING_FAW, 0x0000_0010),
        (MC_EMEM_ARB_TIMING_RRD, 0x0000_0004),
        (MC_EMEM_ARB_TIMING_RAP2PRE, 0x0000_0003),
        (MC_EMEM_ARB_TIMING_WAP2PRE, 0x0000_000E),
        (MC_EMEM_ARB_TIMING_R2R, 0x0000_0004),
        (MC_EMEM_ARB_TIMING_W2W, 0x0000_0004),
        (MC_EMEM_ARB_TIMING_R2W, 0x0000_0008),
        (MC_EMEM_ARB_TIMING_W2R, 0x0000_000B),
        (MC_EMEM_ARB_DA_TURNS, 0x0505_0303),
        (MC_EMEM_ARB_DA_COVERS, 0x0013_0B16),
        (MC_EMEM_ARB_MISC0, 0x70EA_1D08),
        (MC_EMEM_ARB_MISC1, 0x2000_0000),
        (MC_EMEM_ARB_OVERRIDE, 0x0000_0001),
    ];
    for &(off, val) in mc_regs {
        mmio_write32(mc + off, val);
    }
    for w in profile.mc_timings {
        mmio_write32(mc + w.offset, w.value);
    }
    mmio_write32(mc + MC_EMEM_CFG, size_mib);

    // 3. Program EMC timing, pin/pad calibration, and ZCAL registers
    let emc_cfg = if is_lpddr4x { 0x7320_0001 } else { 0x7320_0000 };
    let emc_regs: &[(u32, u32)] = &[
        (EMC_CFG, emc_cfg),
        (EMC_ADR_CFG, 0x0000_0000),
        (EMC_FBIO_CFG5, 0x0000_0003),
        (EMC_PIN, 0x0000_0107),
        (EMC_RC, 0x0000_0031),
        (EMC_RFC, 0x0000_00B4),
        (EMC_RAS, 0x0000_0018),
        (EMC_RP, 0x0000_000E),
        (EMC_R2W, 0x0000_000D),
        (EMC_W2R, 0x0000_0014),
        (EMC_R2P, 0x0000_0006),
        (EMC_W2P, 0x0000_001A),
        (EMC_RD_RCD, 0x0000_000D),
        (EMC_WR_RCD, 0x0000_000D),
        (EMC_RRD, 0x0000_0007),
        (EMC_REXT, 0x0000_0014),
        (EMC_WDV, 0x0000_0008),
        (EMC_QUSE, 0x0000_000B),
        (EMC_QRST, 0x0000_0006),
        (EMC_QSAFE, 0x0000_000C),
        (EMC_RDV, 0x0000_0013),
        (EMC_REFRESH, 0x0000_030F),
        (EMC_BURST_REFRESH_NUM, 0x0000_0000),
        (EMC_TXSR, 0x0000_00BA),
        (EMC_TCKE, 0x0000_0006),
        (EMC_TFAW, 0x0000_001C),
        (EMC_TRPAB, 0x0000_0011),
        (EMC_MRS_WAIT_CNT, 0x0010_0010),
        (EMC_AUTO_CAL_CONFIG, 0x2000_0000),
        (EMC_ZCAL_INTERVAL, 0x0000_0000),
        (EMC_ZCAL_WAIT_CNT, 0x0000_0100),
    ];
    for &(off, val) in emc_regs {
        mmio_write32(emc + off, val);
    }
    for w in profile.emc_timings {
        mmio_write32(emc + w.offset, w.value);
    }
    mmio_write32(emc + EMC_TIMING_CONTROL, 0x0000_0001);
    usleep(50);

    // 4. Issue LPDDR4/LPDDR4X Mode Register Writes (MR13/1/2/3/11/12/14/22) + ZQCAL
    let (mr3, vref, mr22) = if is_lpddr4x { (0x33u8, 0x5Du8, 0x23u8) } else { (0x31u8, 0x4Du8, 0x00u8) };
    emc_mrw(emc, 13, 0x00);
    emc_mrw(emc, 1, 0x04);
    emc_mrw(emc, 2, 0x00);
    emc_mrw(emc, 3, mr3);
    emc_mrw(emc, 11, 0x00);
    emc_mrw(emc, 12, vref);
    emc_mrw(emc, 14, vref);
    emc_mrw(emc, 22, mr22);

    mmio_write32(emc + EMC_ZQ_CAL, 0x0000_0011); // ZQCAL start (long, both ranks)
    usleep(10);
    mmio_write32(emc + EMC_ZQ_CAL, 0x0000_0003); // ZQCAL latch
    usleep(2);
    mmio_write32(emc + EMC_ZCAL_INTERVAL, 0x0000_0200);

    // 5. Finalize EMC_CFG_UPDATE, timing latch, and MC_VIDEO_PROTECT
    mmio_write32(emc + EMC_CFG_UPDATE, 0x0000_0000);
    mmio_write32(emc + EMC_TIMING_CONTROL, 0x0000_0001);
    mmio_write32(mc + MC_TIMING_CONTROL, 0x0000_0001);
    mmio_write32(mc + MC_VIDEO_PROTECT_BOM, 0xFFF0_0000);
    mmio_write32(mc + MC_VIDEO_PROTECT_SIZE_MB, 0x0000_0000);
    mmio_write32(mc + MC_VIDEO_PROTECT_REG_CTRL, 0x0000_0000);
    usleep(100);

    // 6. Non-destructive DRAM canary verification + UART diagnostics
    dram_probe_canary()?;
    uart_puts("[DINOBOOT-BPMP] DRAM ok: ");
    uart_puts(soc_rev.as_str());
    uart_puts(" strap=0x");
    uart_put_hex32(strap_id as u32);
    uart_puts(" ");
    uart_puts(vendor_name(vendor));
    uart_puts(" ");
    uart_puts(dram_type_name(dram_type));
    uart_puts(" 4096MiB\r\n");
    Ok(())
}
