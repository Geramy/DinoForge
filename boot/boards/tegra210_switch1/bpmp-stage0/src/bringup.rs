//! Tegra X1 (`T210` / `T210B01`) BPMP Stage-0 hardware bringup:
//! UART-A early console, CAR/PMC clocks & resets, SoC/strap detection,
//! I2C5 -> MAX77620 PMIC rails, EMC/MC LPDDR4/4X init & DRAM check, and CCPLEX AArch64 launch.

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

pub const CCPLEX_ENTRY_PHYS: u32 = 0x8008_0000;

// Fixed Tegra210 auxiliary SoC MMIO bases
const APB_MISC_GP_HIDREV: u32 = 0x7000_0804;
const FUSE_SKU_INFO: u32 = 0x7000_F910;
const UART_A_BASE: u32 = 0x7000_6000;
const TMRUS_CNTR_1US: u32 = 0x6000_5010;
const SB_BASE: u32 = 0x6000_C200;
const FLOW_BASE: u32 = 0x6000_7000;
const BPMP_CACHE_BASE: u32 = 0x5004_0000;

// CAR register offsets
const CAR_CCLK_BURST_POLICY: u32 = 0x020;
const CAR_SUPER_CCLK_DIVIDER: u32 = 0x024;
const CAR_SCLK_BURST_POLICY: u32 = 0x028;
const CAR_SUPER_SCLK_DIVIDER: u32 = 0x02C;
const CAR_PLLP_BASE: u32 = 0x0A0;
const CAR_PLLX_BASE: u32 = 0x0E0;
const CAR_PLLX_MISC: u32 = 0x0E4;
const CAR_CLK_SOURCE_I2C1: u32 = 0x124;
const CAR_CLK_SOURCE_I2C5: u32 = 0x128;
const CAR_CLK_SOURCE_SDMMC1: u32 = 0x150;
const CAR_CLK_SOURCE_UARTA: u32 = 0x178;
const CAR_CLK_SOURCE_EMC: u32 = 0x19C;
const CAR_RST_DEV_L_SET: u32 = 0x300;
const CAR_RST_DEV_L_CLR: u32 = 0x304;
const CAR_RST_DEV_H_SET: u32 = 0x308;
const CAR_RST_DEV_H_CLR: u32 = 0x30C;
const CAR_CLK_ENB_L_SET: u32 = 0x320;
const CAR_CLK_ENB_H_SET: u32 = 0x328;
const CAR_RST_CPU_CMPLX_CLR: u32 = 0x344;
const CAR_CPU_SOFTRST_CTRL2: u32 = 0x388;
const CAR_RST_CPUG_CMPLX_SET: u32 = 0x450;
const CAR_RST_CPUG_CMPLX_CLR: u32 = 0x454;
const CAR_CLK_CPUG_CMPLX_SET: u32 = 0x460;
const CAR_PLL_ENABLE: u32 = 1 << 30;
const CAR_DEV_L_MASK: u32 = (1 << 6) | (1 << 12) | (1 << 14); // UARTA | I2C1 | SDMMC1
const CAR_DEV_H_MASK: u32 = (1 << 0) | (1 << 15) | (1 << 25); // MC | I2C5 | EMC

// PMC / SB / FLOW / I2C / MAX77620 / MC / EMC offsets
const PMC_PWRGATE_TOGGLE: u32 = 0x030;
const PMC_PWRGATE_STATUS: u32 = 0x038;
const PMC_STRAPPING_OPT_A: u32 = 0x464;
const SB_AA64_RESET_LOW: u32 = 0x030;
const SB_AA64_RESET_HIGH: u32 = 0x034;
const FLOW_HALT_CPU0_EVENTS: u32 = 0x000;
const FLOW_HALT_COP_EVENTS: u32 = 0x004;
const FLOW_CPU0_CSR: u32 = 0x008;
const FLOW_STOP_UNTIL_IRQ: u32 = 0x5000_0000;
const I2C_CNFG: u32 = 0x00;
const I2C_CMD_ADDR0: u32 = 0x04;
const I2C_CMD_DATA1: u32 = 0x0C;
const I2C_STATUS: u32 = 0x1C;
const I2C_CLK_DIVISOR: u32 = 0x6C;
const I2C_BUS_CLEAR_CONFIG: u32 = 0x84;
const I2C_CONFIG_LOAD: u32 = 0x8C;
const MC_EMEM_CFG: u32 = 0x050;
const MC_EMEM_ADR_CFG: u32 = 0x054;
const MC_SECURITY_CFG0: u32 = 0x070;
const MC_SECURITY_CFG1: u32 = 0x074;
const MC_TIMING_CONTROL: u32 = 0x0F8;
const EMC_TIMING_CONTROL: u32 = 0x028;

// Profile-generated `BOOT_CFG`, `RAM_PROFILES`, and POD schema (`build.rs` / `DINOFORGE_BOOT_CFG_RS`)
include!(concat!(env!("OUT_DIR"), "/boot_cfg_gen.rs"));

#[inline(always)]
pub fn mmio_read32(addr: u32) -> u32 {
    unsafe { read_volatile(addr as *const u32) }
}

#[inline(always)]
pub fn mmio_write32(addr: u32, val: u32) {
    unsafe { write_volatile(addr as *mut u32, val) }
}

#[inline(always)]
pub fn mmio_read16(addr: u32) -> u16 {
    unsafe { read_volatile(addr as *const u16) }
}

#[inline(always)]
pub fn mmio_write16(addr: u32, val: u16) {
    unsafe { write_volatile(addr as *mut u16, val) }
}

#[inline(always)]
pub fn mmio_read8(addr: u32) -> u8 {
    unsafe { read_volatile(addr as *const u8) }
}

#[inline(always)]
pub fn mmio_write8(addr: u32, val: u8) {
    unsafe { write_volatile(addr as *mut u8, val) }
}

#[inline(always)]
fn memory_barrier() {
    // ARM7TDMI is strictly in-order with no DMB instruction; empty asm acts as full compiler fence.
    unsafe { asm!("", options(nostack, preserves_flags)) };
}

pub fn usleep(us: u32) {
    let start = mmio_read32(TMRUS_CNTR_1US);
    let mut spins = 0u32;
    let limit = us.saturating_mul(128).saturating_add(1024);
    while mmio_read32(TMRUS_CNTR_1US).wrapping_sub(start) < us {
        spins = spins.wrapping_add(1);
        if spins > limit {
            break;
        }
    }
}

pub fn uart_init_and_banner() {
    let car = BOOT_CFG.car_base as u32;
    mmio_write32(car + CAR_RST_DEV_L_SET, 1 << 6);
    mmio_write32(car + CAR_CLK_ENB_L_SET, 1 << 6);
    mmio_write32(car + CAR_CLK_SOURCE_UARTA, 0x0000_0000);
    mmio_write32(car + CAR_RST_DEV_L_CLR, 1 << 6);
    usleep(5);

    // NS16550 UART-A @ 0x7000_6000: 115200 8N1 (PLLP 408 MHz -> divisor 0x00DD)
    mmio_write32(UART_A_BASE + 0x04, 0x00); // IER
    mmio_write32(UART_A_BASE + 0x0C, 0x80); // LCR = DLAB
    mmio_write32(UART_A_BASE + 0x00, 0xDD); // DLL
    mmio_write32(UART_A_BASE + 0x04, 0x00); // DLM
    mmio_write32(UART_A_BASE + 0x0C, 0x03); // LCR = 8N1
    mmio_write32(UART_A_BASE + 0x08, 0x07); // FCR = FIFO enable + reset
    mmio_write32(UART_A_BASE + 0x10, 0x00); // MCR
    uart_puts("[DINOBOOT-BPMP] Switch1 Stage-0 IRAM 0x40010000\r\n");
}

pub fn uart_putc(b: u8) {
    for _ in 0..10_000u32 {
        if (mmio_read32(UART_A_BASE + 0x14) & (1 << 5)) != 0 {
            break;
        }
    }
    mmio_write32(UART_A_BASE, b as u32);
}

pub fn uart_puts(s: &str) {
    for &b in s.as_bytes() {
        uart_putc(b);
    }
}

pub fn uart_put_hex32(val: u32) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut shift = 28i32;
    while shift >= 0 {
        uart_putc(HEX[((val >> (shift as u32)) & 0xF) as usize]);
        shift -= 4;
    }
}

pub fn bringup_clocks_and_resets() {
    let car = BOOT_CFG.car_base as u32;
    mmio_write32(car + CAR_PLLP_BASE, CAR_PLL_ENABLE | (0x15 << 8) | 0x01);
    mmio_write32(car + CAR_PLLX_BASE, CAR_PLL_ENABLE | (0x35 << 8) | 0x01);
    mmio_write32(car + CAR_SCLK_BURST_POLICY, 0x2000_3333);
    mmio_write32(car + CAR_SUPER_SCLK_DIVIDER, 0x8000_0000);

    mmio_write32(car + CAR_RST_DEV_L_SET, CAR_DEV_L_MASK);
    mmio_write32(car + CAR_RST_DEV_H_SET, CAR_DEV_H_MASK);
    mmio_write32(car + CAR_CLK_ENB_L_SET, CAR_DEV_L_MASK);
    mmio_write32(car + CAR_CLK_ENB_H_SET, CAR_DEV_H_MASK);

    mmio_write32(car + CAR_CLK_SOURCE_UARTA, 0x0000_0000);
    mmio_write32(car + CAR_CLK_SOURCE_I2C1, 0x0000_0004);
    mmio_write32(car + CAR_CLK_SOURCE_I2C5, 0x0000_0004);
    mmio_write32(car + CAR_CLK_SOURCE_SDMMC1, 0x0000_0008);
    mmio_write32(car + CAR_CLK_SOURCE_EMC, 0x0000_0000);
    usleep(10);

    mmio_write32(car + CAR_RST_DEV_L_CLR, CAR_DEV_L_MASK);
    mmio_write32(car + CAR_RST_DEV_H_CLR, CAR_DEV_H_MASK);
    usleep(10);
}

pub fn detect_soc_and_strap() -> (SocRevision, u8) {
    let hidrev = mmio_read32(APB_MISC_GP_HIDREV);
    let chip_id = (hidrev >> 8) & 0xFF;
    let major = (hidrev >> 4) & 0xF;
    let soc_rev = if chip_id == 0x21 && major == 0x2 {
        SocRevision::T210B01
    } else if chip_id == 0x21 && major == 0x1 {
        SocRevision::T210
    } else if (mmio_read32(FUSE_SKU_INFO) & 0xFF) == 0x83 {
        SocRevision::T210B01
    } else {
        BOOT_CFG.soc_rev
    };

    let pmc = BOOT_CFG.pmc_base as u32;
    let mask = if BOOT_CFG.memory_training.strap_mask == 0 { 0x0F } else { BOOT_CFG.memory_training.strap_mask };
    let strap_id = ((mmio_read32(pmc + PMC_STRAPPING_OPT_A) >> 4) as u8) & mask;
    (soc_rev, strap_id)
}

const fn encode_sd_mv(mv: u16) -> u8 {
    let c = if mv < 600 { 600 } else if mv > 1400 { 1400 } else { mv };
    (((c - 600) * 2) / 25) as u8
}

fn i2c5_write_reg(i2c_base: u32, addr: u8, reg: u8, val: u8) -> Result<(), &'static str> {
    mmio_write32(i2c_base + I2C_CMD_ADDR0, ((addr as u32) & 0x7F) << 1);
    mmio_write32(i2c_base + I2C_CMD_DATA1, ((val as u32) << 8) | (reg as u32));
    mmio_write32(i2c_base + I2C_CONFIG_LOAD, 1);
    mmio_write32(i2c_base + I2C_CNFG, (1 << 1) | (1 << 9));
    for _ in 0..20_000u32 {
        let st = mmio_read32(i2c_base + I2C_STATUS);
        if (st & (1 << 8)) == 0 {
            return if (st & 0x0F) != 0 { Err("I2C5 NACK") } else { Ok(()) };
        }
    }
    Err("I2C5 timeout")
}

pub fn bringup_pmic() -> Result<(), &'static str> {
    let pmic = &BOOT_CFG.pmic;
    let i2c_base = BOOT_CFG.pmic_i2c_base as u32;
    let addr = BOOT_CFG.pmic_addr;
    if !pmic.enabled || i2c_base == 0 || addr == 0 {
        return Ok(());
    }
    let div = if pmic.i2c_bus_khz >= 400 { 0x0019_0001 } else { 0x0064_0001 };
    mmio_write32(i2c_base + I2C_CLK_DIVISOR, div);
    mmio_write32(i2c_base + I2C_BUS_CLEAR_CONFIG, 0x0000_0000);
    mmio_write32(i2c_base + I2C_CONFIG_LOAD, 1);
    usleep(50);

    // Enable SD0 (CPU), SD1 (DRAM 1.1V), LDO2 (3.3V SDMMC1 IO rail) + profile rail sequence
    if pmic.vdd_core_mv != 0 {
        i2c5_write_reg(i2c_base, addr, 0x16, encode_sd_mv(pmic.vdd_core_mv))?;
        i2c5_write_reg(i2c_base, addr, 0x1A, 0x29)?;
    }
    if pmic.vdd_mem_mv != 0 {
        i2c5_write_reg(i2c_base, addr, 0x17, encode_sd_mv(pmic.vdd_mem_mv))?;
        i2c5_write_reg(i2c_base, addr, 0x1B, 0x29)?;
    }
    i2c5_write_reg(i2c_base, addr, 0x27, 0xF2)?; // LDO2 3.3V enabled

    for w in pmic.init_writes {
        i2c5_write_reg(i2c_base, addr, w.reg, w.value)?;
        if w.delay_us != 0 {
            usleep(w.delay_us as u32);
        }
    }
    Ok(())
}

fn select_ram_profile(soc_rev: SocRevision, strap_id: u8) -> Option<&'static RamProfile> {
    BOOT_CFG
        .ram_profiles
        .iter()
        .find(|p| p.strap_id == strap_id && p.soc_rev == soc_rev)
        .or_else(|| BOOT_CFG.ram_profiles.iter().find(|p| p.soc_rev == soc_rev))
        .or_else(|| BOOT_CFG.ram_profiles.first())
}

pub fn bringup_dram(soc_rev: SocRevision, strap_id: u8) -> Result<(), &'static str> {
    let mc = BOOT_CFG.mc_base as u32;
    let emc = BOOT_CFG.emc_base as u32;
    let profile = select_ram_profile(soc_rev, strap_id).ok_or("no RAM profile")?;
    let size_mib = if profile.size_mib != 0 { profile.size_mib } else { BOOT_CFG.memory_training.max_size_mib };

    // Program MC aperture, security carveouts, and profile MC timing table
    mmio_write32(mc + MC_SECURITY_CFG0, 0x0000_0000);
    mmio_write32(mc + MC_SECURITY_CFG1, 0x0000_0000);
    mmio_write32(mc + MC_EMEM_ADR_CFG, 0x0000_0000);
    for w in profile.mc_timings {
        mmio_write32(mc + w.offset, w.value);
    }
    mmio_write32(mc + MC_EMEM_CFG, size_mib);

    // Program EMC LPDDR4/LPDDR4X timing registers and latch
    for w in profile.emc_timings {
        mmio_write32(emc + w.offset, w.value);
    }
    mmio_write32(emc + EMC_TIMING_CONTROL, 0x0000_0001);
    mmio_write32(mc + MC_TIMING_CONTROL, 0x0000_0001);
    usleep(100);

    // DRAM write/readback verification at 0x8008_0000
    mmio_write32(CCPLEX_ENTRY_PHYS, 0xD1A0_5A5A);
    mmio_write32(CCPLEX_ENTRY_PHYS + 4, 0xA5A5_1234);
    memory_barrier();
    let r0 = mmio_read32(CCPLEX_ENTRY_PHYS);
    let r1 = mmio_read32(CCPLEX_ENTRY_PHYS + 4);
    mmio_write32(CCPLEX_ENTRY_PHYS, 0);
    mmio_write32(CCPLEX_ENTRY_PHYS + 4, 0);
    if r0 != 0xD1A0_5A5A || r1 != 0xA5A5_1234 {
        return Err("DRAM readback mismatch @0x80080000");
    }
    Ok(())
}

fn pmc_ungate_partition(partid: u32) {
    let pmc = BOOT_CFG.pmc_base as u32;
    let bit = 1u32 << (partid & 31);
    if (mmio_read32(pmc + PMC_PWRGATE_STATUS) & bit) != 0 {
        return;
    }
    mmio_write32(pmc + PMC_PWRGATE_TOGGLE, (1 << 8) | partid);
    for _ in 0..10_000u32 {
        if (mmio_read32(pmc + PMC_PWRGATE_STATUS) & bit) != 0 {
            break;
        }
    }
}

fn flush_bpmp_cache_and_buffers(entry_phys: u32) {
    memory_barrier();
    if (mmio_read32(BPMP_CACHE_BASE) & 1) != 0 {
        mmio_write32(BPMP_CACHE_BASE + 0x28, 0x0000_0009);
        for _ in 0..10_000u32 {
            if (mmio_read32(BPMP_CACHE_BASE + 0x28) & 1) == 0 {
                break;
            }
        }
    }
    let _ = mmio_read32(entry_phys);
    memory_barrier();
}

pub fn launch_ccplex_aarch64(entry_phys: u32) -> ! {
    let car = BOOT_CFG.car_base as u32;
    flush_bpmp_cache_and_buffers(entry_phys);

    // Program AArch64 reset vector (bit 0 = 1 selects AArch64 mode)
    mmio_write32(SB_BASE + SB_AA64_RESET_LOW, entry_phys | 1);
    mmio_write32(SB_BASE + SB_AA64_RESET_HIGH, 0);

    // Configure PLLX + CCLK burst policy
    mmio_write32(car + CAR_PLLX_MISC, 0x0000_0000);
    mmio_write32(car + CAR_PLLX_BASE, CAR_PLL_ENABLE | (0x35 << 8) | 0x01);
    mmio_write32(car + CAR_CCLK_BURST_POLICY, 0x2000_8888);
    mmio_write32(car + CAR_SUPER_CCLK_DIVIDER, 0x8000_0000);

    // Hold cluster reset, ungate CRAIL (0) + CE0 (14), enable CPU0 clock, release CPU0 reset
    mmio_write32(car + CAR_RST_CPUG_CMPLX_SET, 0x2000_000F);
    pmc_ungate_partition(0);
    pmc_ungate_partition(14);
    mmio_write32(car + CAR_CLK_CPUG_CMPLX_SET, 0x2000_0001);
    mmio_write32(car + CAR_CPU_SOFTRST_CTRL2, 0x0000_0000);
    mmio_write32(car + CAR_RST_CPU_CMPLX_CLR, 0x2001_0001);
    mmio_write32(car + CAR_RST_CPUG_CMPLX_CLR, 0x2000_0001);

    // Clear FLOW_CTLR CPU0 halt and halt BPMP cleanly
    mmio_write32(FLOW_BASE + FLOW_CPU0_CSR, 0x0000_0000);
    mmio_write32(FLOW_BASE + FLOW_HALT_CPU0_EVENTS, 0x0000_0000);
    halt_bpmp()
}

pub fn halt_bpmp() -> ! {
    loop {
        mmio_write32(FLOW_BASE + FLOW_HALT_COP_EVENTS, FLOW_STOP_UNTIL_IRQ);
    }
}
