//! Tegra X1 (`T210` / `T210B01`) BPMP Stage-0 hardware bringup:
//! UART-A early console, oscillator/SCLK/MC/CL-DVFS/I2C clocks (preserving `PLLP_BASE`),
//! profile-driven `PINMUX_AUX` & `GPIO`, `MAX77620`/`MAX77621` PMIC, `SDMMC1`, and CCPLEX launch.

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

use crate::i2c::{i2c_init, i2c_read_reg, i2c_write_reg};

pub const CCPLEX_ENTRY_PHYS: u32 = 0x8008_0000;

// Fixed Tegra210 auxiliary SoC MMIO bases
const APB_MISC_PP_PINMUX_GLOBAL: u32 = 0x7000_0040;
const APB_MISC_GP_HIDREV: u32 = 0x7000_0804;
const APB_MISC_GP_ASDBGREG: u32 = 0x7000_0810;
const APB_MISC_GP_SDMMC1_CLK_LPBK_CONTROL: u32 = 0x7000_08D4;
const APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL: u32 = 0x7000_0A98;
const FUSE_SKU_INFO: u32 = 0x7000_F910;
const UART_A_BASE: u32 = 0x7000_6000;
const SYSCTR0_BASE: u32 = 0x700F_0000;
const TMRUS_CNTR_1US: u32 = 0x6000_5010;
const TIMERUS_USEC_CFG: u32 = 0x6000_5014;
const SYSREG_BASE: u32 = 0x6000_C000;
const SB_BASE: u32 = 0x6000_C200;
const EXCP_VEC_BASE: u32 = 0x6000_F000;
const FLOW_BASE: u32 = 0x6000_7000;
const BPMP_CACHE_BASE: u32 = 0x5004_0000;

// CAR (`0x6000_6000`) & PMC (`0x7000_E400`) register offsets
const CAR_CCLK_BURST_POLICY: u32 = 0x020;
const CAR_SUPER_CCLK_DIVIDER: u32 = 0x024;
const CAR_SCLK_BURST_POLICY: u32 = 0x028;
const CAR_SUPER_SCLK_DIVIDER: u32 = 0x02C;
const CAR_CLK_SYSTEM_RATE: u32 = 0x030;
const CAR_OSC_CTRL: u32 = 0x050;
const CAR_PLLP_OUTB: u32 = 0x0A8;
const CAR_PLLX_BASE: u32 = 0x0E0;
const CAR_PLLX_MISC: u32 = 0x0E4;
const CAR_CLK_SOURCE_I2C1: u32 = 0x124;
const CAR_CLK_SOURCE_I2C5: u32 = 0x128;
const CAR_CLK_SOURCE_SDMMC1: u32 = 0x150;
const CAR_CLK_SOURCE_UARTA: u32 = 0x178;
const CAR_CLK_SOURCE_EMC: u32 = 0x19C;
const CAR_CLK_ENB_X_SET: u32 = 0x284;
const CAR_CLK_ENB_Y_SET: u32 = 0x29C;
const CAR_RST_DEV_L_SET: u32 = 0x300;
const CAR_RST_DEV_H_SET: u32 = 0x308;
const CAR_CLK_ENB_L_SET: u32 = 0x320;
const CAR_CLK_ENB_H_SET: u32 = 0x328;
const CAR_CPU_SOFTRST_CTRL2: u32 = 0x388;
const CAR_CLK_SOURCE_MSELECT: u32 = 0x3B4;
const CAR_CLK_SOURCE_SYS: u32 = 0x400;
const CAR_RST_DEV_V_CLR: u32 = 0x434;
const CAR_RST_DEV_W_SET: u32 = 0x438;
const CAR_CLK_ENB_V_SET: u32 = 0x440;
const CAR_CLK_ENB_W_SET: u32 = 0x448;
const CAR_RST_CPUG_CMPLX_CLR: u32 = 0x454;
const CAR_PLLX_MISC_3: u32 = 0x518;
const CAR_SPARE_REG0: u32 = 0x55C;
const CAR_PLLMB_BASE: u32 = 0x5E8;
const CAR_CLK_SOURCE_SDMMC_LEGACY_TM: u32 = 0x694;

const PMC_PWRGATE_TOGGLE: u32 = 0x030;
const PMC_PWRGATE_STATUS: u32 = 0x038;
const PMC_NO_IOPOWER: u32 = 0x044;
const PMC_PWR_DET: u32 = 0x048;
const PMC_SCRATCH0: u32 = 0x050;
const PMC_PWR_DET_VAL: u32 = 0x0E4;
const PMC_OSC_EDPD_OVER: u32 = 0x1A4;
const PMC_TSC_MULT: u32 = 0x2B4;
const PMC_CNTRL2: u32 = 0x440;
const PMC_STRAPPING_OPT_A: u32 = 0x464;
const PMC_SDMMC1_IO_RAIL_BIT: u32 = 1 << 12;
const MAX77620_REG_LDO2_CFG: u8 = 0x27;
const MAX77620_LDO2_3V3_ENABLE: u8 = 0xF2;

// Profile-generated `BOOT_CFG`, `RAM_PROFILES`, and POD schema (`build.rs` / `DINOFORGE_BOOT_CFG_RS`)
include!(concat!(env!("OUT_DIR"), "/boot_cfg_gen.rs"));

#[inline(always)] pub fn mmio_read32(addr: u32) -> u32 { unsafe { read_volatile(addr as *const u32) } }
#[inline(always)] pub fn mmio_write32(addr: u32, val: u32) { unsafe { write_volatile(addr as *mut u32, val) } }
#[inline(always)] pub fn mmio_read16(addr: u32) -> u16 { unsafe { read_volatile(addr as *const u16) } }
#[inline(always)] pub fn mmio_write16(addr: u32, val: u16) { unsafe { write_volatile(addr as *mut u16, val) } }
#[inline(always)] pub fn mmio_read8(addr: u32) -> u8 { unsafe { read_volatile(addr as *const u8) } }
#[inline(always)] pub fn mmio_write8(addr: u32, val: u8) { unsafe { write_volatile(addr as *mut u8, val) } }
#[inline(always)] pub fn memory_barrier() { unsafe { asm!("", options(nostack, preserves_flags)) }; }

pub fn usleep(us: u32) {
    let start = mmio_read32(TMRUS_CNTR_1US);
    let (mut ticked, mut spins) = (false, 0u32);
    let limit = us.saturating_mul(2048).saturating_add(65_536);
    while mmio_read32(TMRUS_CNTR_1US).wrapping_sub(start) < us {
        if mmio_read32(TMRUS_CNTR_1US) != start { ticked = true; }
        spins = spins.wrapping_add(1);
        if (!ticked && spins >= 20_000) || spins >= limit { break; }
    }
}

// Every CAR *_CLR register sits at *_SET + 4 (`CLK_CLR_OFFSET = 4` in clock.h)
fn car_enable_clk(car: u32, rst_set: u32, enb_set: u32, src_off: u32, src_val: u32, bit: u32) {
    mmio_write32(car + rst_set, bit);
    mmio_write32(car + enb_set + 4, bit);
    if src_off != 0 { mmio_write32(car + src_off, src_val); }
    mmio_write32(car + enb_set, bit);
    usleep(2);
    mmio_write32(car + rst_set + 4, bit);
    let _ = mmio_read32(car + rst_set);
}

fn gpio_apply(gpio_base: u32, bank_off: u32, port_off: u32, bit: u8, output: bool, high: bool) {
    if gpio_base == 0 || bit >= 8 { return; }
    let mask = 1u32 << bit;
    let (cnf, oe, out) = (gpio_base + bank_off + port_off, gpio_base + bank_off + 0x10 + port_off, gpio_base + bank_off + 0x20 + port_off);
    if !output {
        mmio_write32(oe, mmio_read32(oe) & !mask);
        mmio_write32(cnf, mmio_read32(cnf) | mask);
        return;
    }
    mmio_write32(cnf, mmio_read32(cnf) | mask);
    let cur_out = mmio_read32(out);
    mmio_write32(out, if high { cur_out | mask } else { cur_out & !mask });
    let cur_oe = mmio_read32(oe);
    mmio_write32(oe, cur_oe | mask);
}

pub fn uart_init_and_banner() {
    let car = BOOT_CFG.car_base as u32;
    car_enable_clk(car, CAR_RST_DEV_L_SET, CAR_CLK_ENB_L_SET, CAR_CLK_SOURCE_UARTA, 0, 1 << 6);
    for &(off, val) in &[(0x04u32, 0x00u32), (0x0C, 0x80), (0x00, 0xDD), (0x04, 0x00), (0x0C, 0x03), (0x08, 0x07), (0x10, 0x00)] {
        mmio_write32(UART_A_BASE + off, val);
    }
    uart_puts("[DINOBOOT-BPMP] Switch1 Stage-0 IRAM 0x40010000\r\n");
}

pub fn uart_putc(b: u8) {
    crate::boot_log::record_byte(b);
    for _ in 0..10_000u32 { if (mmio_read32(UART_A_BASE + 0x14) & (1 << 5)) != 0 { break; } }
    mmio_write32(UART_A_BASE, b as u32);
}
pub fn uart_puts(s: &str) { for &b in s.as_bytes() { uart_putc(b); } }
pub fn uart_put_hex32(val: u32) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for i in (0..8).rev() { uart_putc(HEX[((val >> (i * 4)) & 0xF) as usize]); }
}

/// Exact Tegra210 MBIST WAR, oscillator, SCLK, MC enable, declarative pinmux/GPIO, CL-DVFS & I2C setup.
/// Preserves BootROM `CAR_PLLP_BASE` (408 MHz) untouched.
pub fn bringup_base_clocks_and_resets(soc_rev: SocRevision) {
    let (car, pmc, mc) = (BOOT_CFG.car_base as u32, BOOT_CFG.pmc_base as u32, BOOT_CFG.mc_base as u32);

    // Clear APB2JTAG/OBS overrides & scratch49; run T210 MBIST WAR on real cold-boot Erista.
    mmio_write32(SYSREG_BASE + 0x110, mmio_read32(SYSREG_BASE + 0x110) & 0xFFFF_FF9F);
    mmio_write32(pmc + 0x244, mmio_read32(pmc + 0x244) & 0xFFFF_FFFC); // PMC_SCRATCH49
    if soc_rev != SocRevision::T210B01 && ((mmio_read32(APB_MISC_GP_HIDREV) >> 8) & 0xFF) == 0x21 {
        crate::mbist::mbist_workaround_t210(car);
    }
    mmio_write32(car + CAR_PLLP_OUTB, 0x0003_0003);

    // mc_enable(): switch EMC to running PLLP_OUT0 (src 2, NEVER stopped PLLM!), ungate MC/EMC.
    let emc_src = mmio_read32(car + CAR_CLK_SOURCE_EMC);
    mmio_write32(car + CAR_CLK_SOURCE_EMC, (emc_src & 0x1FFF_FFFF) | (2 << 29));
    mmio_write32(car + CAR_CLK_ENB_H_SET, (1 << 0) | (1 << 25));
    mmio_write32(car + CAR_CLK_ENB_X_SET, 1 << 14);
    mmio_write32(car + CAR_RST_DEV_H_SET + 4, (1 << 0) | (1 << 25));
    usleep(5);
    if mc != 0 {
        mmio_write32(car + 0x3A4, mmio_read32(car + 0x3A4) | (1 << 19)); // LVL2_CLK_GATE_OVRD
        mmio_write32(mc + 0x65C, 0x4000_0000); // MC_IRAM_BOM
        mmio_write32(mc + 0x660, 0x7FFF_FFFF); // MC_IRAM_TOM
    }

    // _config_oscillators() from Hekate hw_init.c (38.4 MHz crystal -> 19.2 MHz CLK_M -> 204 MHz SCLK)
    mmio_write32(car + CAR_SPARE_REG0, (mmio_read32(car + CAR_SPARE_REG0) & 0xFFFF_FFF3) | 4);
    mmio_write32(SYSCTR0_BASE + 0x20, 19_200_000);
    mmio_write32(SYSCTR0_BASE + 0x00, 3);
    mmio_write32(TIMERUS_USEC_CFG, 0x045F);
    mmio_write32(car + CAR_OSC_CTRL, 0x5000_0071);
    mmio_write32(pmc + PMC_OSC_EDPD_OVER, (mmio_read32(pmc + PMC_OSC_EDPD_OVER) & 0xFFFF_FF81) | 0x0E);
    mmio_write32(pmc + PMC_OSC_EDPD_OVER, (mmio_read32(pmc + PMC_OSC_EDPD_OVER) & 0xFFBF_FFFF) | (1 << 22));
    mmio_write32(pmc + PMC_CNTRL2, (mmio_read32(pmc + PMC_CNTRL2) & 0xFFFF_EFFF) | (1 << 12));
    mmio_write32(APB_MISC_GP_ASDBGREG, (mmio_read32(APB_MISC_GP_ASDBGREG) & 0xFCFF_FFFF) | (2 << 24));
    mmio_write32(car + CAR_CLK_SYSTEM_RATE, 0x10);
    mmio_write32(car + CAR_PLLMB_BASE, mmio_read32(car + CAR_PLLMB_BASE) & 0xBFFF_FFFF);
    mmio_write32(pmc + PMC_TSC_MULT, (mmio_read32(pmc + PMC_TSC_MULT) & 0xFFFF_0000) | 0x249F);
    mmio_write32(car + CAR_CLK_SOURCE_SYS, 0);
    mmio_write32(car + CAR_SCLK_BURST_POLICY, 0x2000_4444);
    mmio_write32(car + CAR_SUPER_SCLK_DIVIDER, 0x8000_0000);
    mmio_write32(car + CAR_CLK_SYSTEM_RATE, 2);

    // Apply declarative profile pinmux & GPIOs (clamping tristated inputs)
    mmio_write32(APB_MISC_PP_PINMUX_GLOBAL, 0);
    mmio_write32(car + CAR_CLK_ENB_L_SET, 1 << 8);
    mmio_write32(car + CAR_RST_DEV_L_SET + 4, 1 << 8);
    if BOOT_CFG.pinmux_base != 0 {
        let pbase = BOOT_CFG.pinmux_base as u32;
        for p in BOOT_CFG.pins { mmio_write32(pbase + p.offset, p.value); }
    }
    if BOOT_CFG.gpio_base != 0 {
        let gbase = BOOT_CFG.gpio_base as u32;
        for g in BOOT_CFG.gpios { gpio_apply(gbase, g.bank_offset, g.port_offset, g.bit, g.output, g.high); }
    }

    // Enable CL-DVFS (mandatory for I2C5 sharing), I2C1 (CLK_M/4), and I2C5 (CLK_M/1) per clock.c
    car_enable_clk(car, CAR_RST_DEV_W_SET, CAR_CLK_ENB_W_SET, 0, 0, 1 << 27);
    car_enable_clk(car, CAR_RST_DEV_L_SET, CAR_CLK_ENB_L_SET, CAR_CLK_SOURCE_I2C1, (6 << 29) | 3, 1 << 12);
    car_enable_clk(car, CAR_RST_DEV_H_SET, CAR_CLK_ENB_H_SET, CAR_CLK_SOURCE_I2C5, (6 << 29) | 0, 1 << 15);
    usleep(10);
}

pub fn detect_soc_and_strap() -> (SocRevision, u8) {
    let hidrev = mmio_read32(APB_MISC_GP_HIDREV);
    let (chip_id, major) = ((hidrev >> 8) & 0xFF, (hidrev >> 4) & 0xF);
    let soc_rev = if chip_id == 0x21 && major >= 0x2 { SocRevision::T210B01 }
        else if chip_id == 0x21 && major == 0x1 { SocRevision::T210 }
        else if (mmio_read32(FUSE_SKU_INFO) & 0xFF) == 0x83 { SocRevision::T210B01 }
        else { BOOT_CFG.soc_rev };
    let pmc = BOOT_CFG.pmc_base as u32;
    let mask = if BOOT_CFG.memory_training.strap_mask == 0 { 0x0F } else { BOOT_CFG.memory_training.strap_mask };
    (soc_rev, ((mmio_read32(pmc + PMC_STRAPPING_OPT_A) >> 4) as u8) & mask)
}

pub fn bringup_pmic(soc_rev: SocRevision) -> Result<(), &'static str> {
    let (pmic, i2c_base, addr) = (&BOOT_CFG.pmic, BOOT_CFG.pmic_i2c_base as u32, BOOT_CFG.pmic_addr);
    let (pmc, car, is_t210) = (BOOT_CFG.pmc_base as u32, BOOT_CFG.car_base as u32, soc_rev != SocRevision::T210B01);
    if !pmic.enabled || i2c_base == 0 || addr == 0 { return Ok(()); }
    i2c_init(i2c_base)?;

    if is_t210 { i2c_write_reg(i2c_base, addr, 0x2B, 0xD0)?; }
    i2c_write_reg(i2c_base, addr, 0x00, 0x92)?; // CNFGGLBL1: disable low-battery shutdown
    // Power on non-MEM/non-SDMMC1 IO rails before cycling SDMMC1
    mmio_write32(pmc + PMC_NO_IOPOWER, mmio_read32(pmc + PMC_NO_IOPOWER) & ((1 << 23) | PMC_SDMMC1_IO_RAIL_BIT | (1 << 14)));
    i2c_write_reg(i2c_base, addr, MAX77620_REG_LDO2_CFG, 0x00)?; // Power-cycle SDMMC1 LDO2 off
    gpio_apply(BOOT_CFG.gpio_base as u32, 0x100, 0x00, 4, true, false); // GPIO_E4 LOW
    mmio_write32(pmc + PMC_NO_IOPOWER, mmio_read32(pmc + PMC_NO_IOPOWER) | PMC_SDMMC1_IO_RAIL_BIT);
    let _ = mmio_read32(pmc + PMC_NO_IOPOWER);
    i2c_write_reg(i2c_base, addr, 0x04, 0x40)?; // CNFGBBC: resistor 1K, charger off
    i2c_write_reg(i2c_base, addr, 0x41, 0x58)?; // ONOFFCNFG1: 6s forced shutdown
    i2c_write_reg(i2c_base, addr, 0x22, 0x05)?; // SD_CFG2: ROVS_EN_SD0 | RSVD (disable SD1 remote sense)
    mmio_write32(pmc + 0x818, mmio_read32(pmc + 0x818) & !1); // PMC_SCRATCH190: clear WDT_DURING_BR

    if is_t210 {
        for &(reg, val) in &[
            (0x43u8, 0x38u8), (0x44, 0x3A), (0x45, 0x38),
            (0x4A, 0x0F), (0x4E, 0xC7), (0x4F, 0x4F), (0x50, 0x29), (0x52, 0x1B), (0x56, 0x22),
            (0x16, 0x2A),
        ] { i2c_write_reg(i2c_base, addr, reg, val)?; }
    } else {
        for &(reg, val) in &[(0x16u8, 0x24u8), (0x18, 0x3A), (0x1F, 0x71)] {
            i2c_write_reg(i2c_base, addr, reg, val)?;
        }
    }
    for w in pmic.init_writes {
        if w.reg == MAX77620_REG_LDO2_CFG || (!is_t210 && w.reg == 0x16) { continue; }
        i2c_write_reg(i2c_base, addr, w.reg, w.value)?;
        if w.delay_us != 0 { usleep(w.delay_us as u32); }
    }
    mmio_write32(car + CAR_SCLK_BURST_POLICY, 0x2000_3333); // BPMP SCLK -> 408 MHz
    crate::mbist::config_ahb_arbiter();
    Ok(())
}

/// Powers SDMMC1 (`GPIO_E4` + settle + `LDO2` 3.3V + PMC rail + loopback + slew) and enables clocks.
pub fn bringup_sdmmc1_pins_power_and_clocks(soc_rev: SocRevision) -> Result<(), &'static str> {
    let (pmc, car, is_b01) = (BOOT_CFG.pmc_base as u32, BOOT_CFG.car_base as u32, soc_rev == SocRevision::T210B01);
    mmio_write32(APB_MISC_GP_SDMMC1_CLK_LPBK_CONTROL, 1);
    if BOOT_CFG.pinmux_base != 0 {
        let pbase = BOOT_CFG.pinmux_base as u32;
        mmio_write32(pbase + 0x0B4, 0x0006); // DMIC3_CLK -> GPIO_E4 (SDMMC1_PWR)
        mmio_write32(pbase + 0x000, if is_b01 { 0x3040 } else { 0x2044 });
        for off in [0x04u32, 0x08, 0x0C, 0x10, 0x14] {
            mmio_write32(pbase + off, if is_b01 { 0x3048 } else { 0x2048 });
        }
        mmio_write32(pbase + 0x280, 0x004A); // GPIO_Z1 card detect (active-low)
        mmio_write32(0x7000_0B74, 0); // APB_MISC_GP_VGPIO_GPIO_MUX_SEL (0x7000_0000 + 0xB74)
        if BOOT_CFG.gpio_base != 0 {
            let gbase = BOOT_CFG.gpio_base as u32;
            mmio_write32(gbase + 0x300, mmio_read32(gbase + 0x300) & !0x3F); // PM0..5 -> SFIO
            gpio_apply(gbase, 0x600, 0x04, 1, false, false);
        }
    }
    // Keep SDMMC1 pads isolated while powering up card VDD (GPIO_E4) + IO rail (LDO2 3.3V)
    mmio_write32(pmc + PMC_NO_IOPOWER, mmio_read32(pmc + PMC_NO_IOPOWER) | PMC_SDMMC1_IO_RAIL_BIT);
    gpio_apply(BOOT_CFG.gpio_base as u32, 0x100, 0x00, 4, true, true); // GPIO_E4 HIGH
    if BOOT_CFG.pmic.enabled && BOOT_CFG.pmic_i2c_base != 0 && BOOT_CFG.pmic_addr != 0 {
        i2c_write_reg(BOOT_CFG.pmic_i2c_base as u32, BOOT_CFG.pmic_addr, MAX77620_REG_LDO2_CFG, MAX77620_LDO2_3V3_ENABLE)?;
    }
    usleep(20_000); // Min 10..20ms card VDD + LDO2 3.3V power-on settle
    mmio_write32(pmc + PMC_PWR_DET, mmio_read32(pmc + PMC_PWR_DET) | PMC_SDMMC1_IO_RAIL_BIT);
    mmio_write32(pmc + PMC_PWR_DET_VAL, mmio_read32(pmc + PMC_PWR_DET_VAL) | PMC_SDMMC1_IO_RAIL_BIT);
    let _ = mmio_read32(pmc + PMC_PWR_DET_VAL);
    mmio_write32(pmc + PMC_NO_IOPOWER, mmio_read32(pmc + PMC_NO_IOPOWER) & !PMC_SDMMC1_IO_RAIL_BIT);
    let _ = mmio_read32(pmc + PMC_NO_IOPOWER);
    usleep(1000);
    if !is_b01 {
        let cur = mmio_read32(APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL);
        mmio_write32(APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL, (cur & 0x0FFF_FFFF) | 0x5000_0000);
        let _ = mmio_read32(APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL);
        usleep(1000);
    }
    // Relax BPMP SCLK around SDMMC1 clock enable & hold reset >= 100 cycles (clock.c:931-949)
    let saved_sclk = mmio_read32(car + CAR_SCLK_BURST_POLICY);
    mmio_write32(car + CAR_SCLK_BURST_POLICY, 0x2000_4444);
    mmio_write32(car + CAR_CLK_SOURCE_SDMMC_LEGACY_TM, (4 << 29) | 66);
    mmio_write32(car + CAR_CLK_ENB_Y_SET, 1 << 1);
    mmio_write32(car + CAR_CLK_ENB_L_SET + 4, 1 << 14);
    mmio_write32(car + CAR_RST_DEV_L_SET, 1 << 14);
    mmio_write32(car + CAR_CLK_SOURCE_SDMMC1, 0x0000_001F); // PLLP_OUT0 / 16.5 = 24.7 MHz
    mmio_write32(car + CAR_CLK_ENB_L_SET, 1 << 14);
    let _ = mmio_read32(car + CAR_RST_DEV_L_SET);
    usleep(10);
    mmio_write32(car + CAR_RST_DEV_L_SET + 4, 1 << 14);
    let _ = mmio_read32(car + CAR_RST_DEV_L_SET);
    mmio_write32(car + CAR_SCLK_BURST_POLICY, saved_sclk);
    usleep(10);
    Ok(())
}

fn pmc_ungate_partition(partid: u32) {
    let (pmc, bit) = (BOOT_CFG.pmc_base as u32, 1u32 << (partid & 31));
    if (mmio_read32(pmc + PMC_PWRGATE_STATUS) & bit) != 0 { return; }
    for _ in 0..5_000u32 { if (mmio_read32(pmc + PMC_PWRGATE_TOGGLE) & (1 << 8)) == 0 { break; } usleep(1); }
    mmio_write32(pmc + PMC_PWRGATE_TOGGLE, (1 << 8) | partid);
    for _ in 0..5_000u32 { if (mmio_read32(pmc + PMC_PWRGATE_STATUS) & bit) != 0 { break; } usleep(1); }
}

fn clock_enable_pllx(car: u32) {
    if (mmio_read32(car + CAR_PLLX_BASE) & (1 << 30)) == 0 {
        mmio_write32(car + CAR_PLLX_MISC_3, mmio_read32(car + CAR_PLLX_MISC_3) & !(1 << 3));
        usleep(2);
        const PLLX_DIV_CFG: u32 = (2 << 20) | (156 << 8) | 2; // 998.4 MHz
        mmio_write32(car + CAR_PLLX_BASE, (1 << 31) | PLLX_DIV_CFG);
        mmio_write32(car + CAR_PLLX_BASE, PLLX_DIV_CFG);
        mmio_write32(car + CAR_PLLX_MISC, mmio_read32(car + CAR_PLLX_MISC) | (1 << 18));
        mmio_write32(car + CAR_PLLX_BASE, (1 << 30) | PLLX_DIV_CFG);
    }
    for _ in 0..300u32 { if (mmio_read32(car + CAR_PLLX_BASE) & (1 << 27)) != 0 { break; } usleep(1); }
    usleep(2);
}

fn enable_ccplex_power_t210() {
    let (i2c_base, pmic_addr, cpu_addr) = (BOOT_CFG.pmic_i2c_base as u32, BOOT_CFG.pmic_addr, BOOT_CFG.pmic.cpu_pmic_addr);
    if !BOOT_CFG.pmic.enabled || i2c_base == 0 || pmic_addr == 0 { return; }
    if let Ok(ame) = i2c_read_reg(i2c_base, pmic_addr, 0x40) { let _ = i2c_write_reg(i2c_base, pmic_addr, 0x40, ame & !(1 << 5)); }
    let _ = i2c_write_reg(i2c_base, pmic_addr, 0x3B, 0x09); // MAX77620 GPIO5 output HIGH
    if cpu_addr != 0 {
        for &(reg, val) in &[(0x02u8, 0x20u8), (0x03, 0x60), (0x00, 0xB7), (0x01, 0xB7)] { let _ = i2c_write_reg(i2c_base, cpu_addr, reg, val); }
        usleep(1000);
    }
}

fn flush_bpmp_cache_and_buffers(entry_phys: u32) {
    memory_barrier();
    if (mmio_read32(BPMP_CACHE_BASE) & 1) != 0 {
        mmio_write32(BPMP_CACHE_BASE + 0x28, 0x0000_0009);
        for _ in 0..10_000u32 { if (mmio_read32(BPMP_CACHE_BASE + 0x28) & 1) == 0 { break; } }
    }
    let _ = mmio_read32(entry_phys);
    memory_barrier();
}

pub fn launch_ccplex_aarch64(entry_phys: u32, soc_rev: SocRevision) -> ! {
    let car = BOOT_CFG.car_base as u32;
    flush_bpmp_cache_and_buffers(entry_phys);
    mmio_write32(SYSCTR0_BASE + 0x20, 19_200_000);
    mmio_write32(SYSCTR0_BASE + 0x00, 3);

    mmio_write32(FLOW_BASE + 0x98, mmio_read32(FLOW_BASE + 0x98) & !1); // FAST cluster
    if soc_rev != SocRevision::T210B01 { enable_ccplex_power_t210(); }
    clock_enable_pllx(car);

    mmio_write32(car + CAR_CLK_SOURCE_MSELECT, 6); // 102 MHz
    mmio_write32(car + CAR_CLK_ENB_V_SET, (1 << 3) | (1 << 0)); // MSELECT | CPUG
    mmio_write32(car + CAR_CCLK_BURST_POLICY, 0x2000_8888);
    mmio_write32(car + CAR_SUPER_CCLK_DIVIDER, 0x8000_0000);
    mmio_write32(car + CAR_CPU_SOFTRST_CTRL2, mmio_read32(car + CAR_CPU_SOFTRST_CTRL2) & 0xFFFF_F000);

    for partid in [0u32, 15, 14] { pmc_ungate_partition(partid); } // CRAIL, C0NC, CE0

    mmio_write32(FLOW_BASE + 0x40, 1); // FLOW_CTLR_RAM_REPAIR_REQ
    for _ in 0..10_000u32 { if (mmio_read32(FLOW_BASE + 0x40) & 2) != 0 { break; } }

    mmio_write32(EXCP_VEC_BASE + 0x100, 0); // EVP_CPU_RESET_VECTOR
    mmio_write32(SB_BASE + 0x30, entry_phys | 1); // SB_AA64_RESET_LOW
    mmio_write32(SB_BASE + 0x34, 0); // SB_AA64_RESET_HIGH

    mmio_write32(car + CAR_RST_DEV_V_CLR, 1 << 3); // Clear MSELECT reset
    mmio_write32(car + CAR_RST_CPUG_CMPLX_CLR, 1 << 29); // Clear NONCPU reset
    mmio_write32(car + CAR_RST_CPUG_CMPLX_CLR, (1 << 30) | (1 << 24) | (1 << 16) | (1 << 0));

    mmio_write32(FLOW_BASE + 0x008, 0);
    mmio_write32(FLOW_BASE + 0x000, 0);
    halt_bpmp()
}

pub fn mark_rcm_recovery_scratch() {
    let pmc = BOOT_CFG.pmc_base as u32;
    if pmc != 0 {
        mmio_write32(pmc + PMC_SCRATCH0, mmio_read32(pmc + PMC_SCRATCH0) | (1 << 1));
    }
}

pub fn halt_bpmp() -> ! {
    loop { mmio_write32(FLOW_BASE + 0x004, 0x5000_0000); }
}
