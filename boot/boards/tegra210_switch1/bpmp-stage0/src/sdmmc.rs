//! Bare-metal Tegra210 `SDMMC1` (`0x700B_0000`) SDHCI microSD host driver for BPMP Stage-0.
//!
//! Performs Tegra210 vendor pad calibration (`0x100`/`0x1AC`/`0x1E0`/`0x1E4`/`0x1EC`/`0x1F0`)
//! with APB_MISC fallback, proper SD power-on clock stabilization before `CMD0`, `CMD6` High-Speed
//! 50 MHz negotiation with safe fallback to 24.7 MHz Default Speed, and `CMD17`/`CMD18` +
//! Auto-CMD12 multi-block PIO reads with strict `INT_BRR` clear-before-FIFO-drain ordering.

use crate::bringup::{
    BOOT_CFG, mmio_read8, mmio_read16, mmio_read32, mmio_write8, mmio_write16, mmio_write32,
    uart_put_hex32, uart_puts, usleep,
};

const APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL: u32 = 0x7000_0A98;
const CAR_SCLK_BURST_POLICY: u32 = 0x028;
const CAR_CLK_SOURCE_SDMMC1: u32 = 0x150;
const CAR_CLK_SRC_SDMMC1_HS48: u32 = 0x0000_000F; // PLLP_OUT0 / 8.5 = 48.0 MHz (<= 50 MHz SD HS spec!)
const SDHCI_INT_ST_MASK: u32 = 0x027F_00FB; // Standard CMD/DATA/ERR status bits (no vendor reserved)

// Standard SDHCI register offsets
const SDHCI_BLK_SIZE: u32 = 0x04;
const SDHCI_BLK_CNT: u32 = 0x06;
const SDHCI_ARG: u32 = 0x08;
const SDHCI_XFER_MODE: u32 = 0x0C;
const SDHCI_CMD: u32 = 0x0E;
const SDHCI_RESP0: u32 = 0x10;
const SDHCI_DATA_PORT: u32 = 0x20;
const SDHCI_PRESENT: u32 = 0x24;
const SDHCI_HOST_CTRL: u32 = 0x28;
const SDHCI_PWR_CTRL: u32 = 0x29;
const SDHCI_CLK_CTRL: u32 = 0x2C;
const SDHCI_TIMEOUT: u32 = 0x2E;
const SDHCI_SW_RESET: u32 = 0x2F;
const SDHCI_INT_STATUS: u32 = 0x30;
const SDHCI_INT_ST_EN: u32 = 0x34;
const SDHCI_INT_SIG_EN: u32 = 0x38;

// Tegra210 SDHCI vendor registers (`sdmmc_t210.h`)
const SDHCI_TEGRA_VENCLKCTL: u32 = 0x100;
const SDHCI_TEGRA_VENSYSCTL: u32 = 0x104;
const SDHCI_TEGRA_VENIOTRIMCTL: u32 = 0x1AC;
const SDHCI_TEGRA_VENTUNCTL0: u32 = 0x1C0;
const SDHCI_TEGRA_SDMEMCMPPADCTL: u32 = 0x1E0;
const SDHCI_TEGRA_AUTOCALCFG: u32 = 0x1E4;
const SDHCI_TEGRA_AUTOCALSTS: u32 = 0x1EC;
const SDHCI_TEGRA_IOSPARE: u32 = 0x1F0;

const INT_CMD_DONE: u32 = 1 << 0;
const INT_XFER_DONE: u32 = 1 << 1;
const INT_BRR: u32 = 1 << 5;
const INT_ERR: u32 = 0xFFFF_8000;
const XFER_SINGLE_READ: u16 = 1 << 4;
const XFER_MULTI_READ_ACMD12: u16 = 0x0036; // MULTI | READ | AUTO_CMD12 | BLK_CNT_EN

pub struct Sdmmc1 {
    base: u32,
    sdhc: bool,
    rca: u16,
}

impl Sdmmc1 {
    fn set_clock(&self, div_lo: u16) {
        let cur = mmio_read16(self.base + SDHCI_CLK_CTRL) & !0x0004;
        mmio_write16(self.base + SDHCI_CLK_CTRL, cur);
        mmio_write16(self.base + SDHCI_CLK_CTRL, ((div_lo & 0xFF) << 8) | 0x0001);
        for _ in 0..10_000u32 {
            if (mmio_read16(self.base + SDHCI_CLK_CTRL) & 0x0002) != 0 {
                break;
            }
        }
        mmio_write16(self.base + SDHCI_CLK_CTRL, ((div_lo & 0xFF) << 8) | 0x0005);
        let _ = mmio_read16(self.base + SDHCI_CLK_CTRL);
    }

    fn reset_cmd_dat(&self) {
        mmio_write8(self.base + SDHCI_SW_RESET, 0x06);
        for _ in 0..4_000u32 {
            if (mmio_read8(self.base + SDHCI_SW_RESET) & 0x06) == 0 {
                break;
            }
        }
    }

    fn calibrate_tegra_pads(&self) {
        let b = self.base;
        // Trim=2, tap=4 (T210 SDMMC1 default), 1-cycle cmd_oen, Band Gap VREG DLL supply
        mmio_write32(b + SDHCI_TEGRA_VENSYSCTL, 0x0000_0000);
        mmio_write32(b + SDHCI_TEGRA_IOSPARE, mmio_read32(b + SDHCI_TEGRA_IOSPARE) | (1 << 19));
        mmio_write32(b + SDHCI_TEGRA_VENIOTRIMCTL, mmio_read32(b + SDHCI_TEGRA_VENIOTRIMCTL) & !(1 << 2));
        let vc = (mmio_read32(b + SDHCI_TEGRA_VENCLKCTL) & 0xE000_FFFB) | (2 << 24) | (4 << 16);
        mmio_write32(b + SDHCI_TEGRA_VENCLKCTL, vc);

        // SDMEM_COMP_PADCTRL VREF_SEL=7 + E_INPUT_PWRD enabled during autocal (3.3V off_pd=0x7D)
        let pad = (mmio_read32(b + SDHCI_TEGRA_SDMEMCMPPADCTL) & !0x0F) | 7 | (1 << 31);
        mmio_write32(b + SDHCI_TEGRA_SDMEMCMPPADCTL, pad);
        let _ = mmio_read16(b + SDHCI_CLK_CTRL);
        usleep(1);

        let ac = (mmio_read32(b + SDHCI_TEGRA_AUTOCALCFG) & 0xFFFF_8080) | (0x7D << 8);
        mmio_write32(b + SDHCI_TEGRA_AUTOCALCFG, ac | (1 << 29) | (1 << 31));
        let _ = mmio_read16(b + SDHCI_CLK_CTRL);
        usleep(2);

        let mut done = false;
        for _ in 0..10_000u32 {
            if (mmio_read32(b + SDHCI_TEGRA_AUTOCALSTS) & (1 << 31)) == 0 {
                done = true;
                break;
            }
            usleep(1);
        }
        if !done {
            mmio_write32(b + SDHCI_TEGRA_AUTOCALCFG, ac);
            let cfg = (mmio_read32(APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL) & 0xF808_0FFF) | (0xC0C << 12);
            mmio_write32(APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL, cfg);
            let _ = mmio_read32(APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL);
        }
        mmio_write32(b + SDHCI_TEGRA_SDMEMCMPPADCTL, pad & !(1 << 31));
    }

    pub fn init(base: u32) -> Result<Self, &'static str> {
        let mut sd = Self { base, sdhc: true, rca: 0 };
        mmio_write8(base + SDHCI_SW_RESET, 0x01);
        for _ in 0..10_000u32 {
            if (mmio_read8(base + SDHCI_SW_RESET) & 0x01) == 0 {
                break;
            }
        }
        sd.calibrate_tegra_pads();

        mmio_write8(base + SDHCI_PWR_CTRL, 0x0E); // Select 3.3V first, then assert POWER_ON
        mmio_write8(base + SDHCI_PWR_CTRL, 0x0F);
        mmio_write8(base + SDHCI_TIMEOUT, 0x0E);
        sd.set_clock(0x20); // 24.728 MHz / 64 = 386 kHz SD ID clock (clock.c:878)
        mmio_write32(base + SDHCI_INT_ST_EN, SDHCI_INT_ST_MASK);
        mmio_write32(base + SDHCI_INT_SIG_EN, 0x0000_0000);
        // Wait >= 1ms + 74 card clock cycles (~2ms) before CMD0 (sdmmc.c:2012)
        usleep(2000);

        sd.cmd(0, 0, 0x00, false)?; // CMD0: GO_IDLE_STATE
        usleep(1000);
        if (sd.cmd(8, 0x0000_01AA, 0x1A, false)? & 0xFFF) != 0x1AA {
            return Err("CMD8 mismatch");
        }
        let mut ocr = 0u32;
        for _ in 0..2000u32 {
            sd.cmd(55, 0, 0x1A, false)?;
            let r41 = sd.cmd(41, 0x4030_0000, 0x02, false)?;
            if (r41 & (1 << 31)) != 0 {
                ocr = r41;
                break;
            }
            usleep(1000);
        }
        if (ocr & (1 << 31)) == 0 {
            return Err("ACMD41 timeout");
        }
        sd.sdhc = (ocr & (1 << 30)) != 0;

        let _ = sd.cmd(2, 0, 0x09, false)?; // CMD2: ALL_SEND_CID
        sd.rca = ((sd.cmd(3, 0, 0x1A, false)? >> 16) & 0xFFFF) as u16; // CMD3: RCA
        let rca_arg = (sd.rca as u32) << 16;

        // Step up to 24.7 MHz Default Speed before SELECT_CARD (matches sdmmc.c:2042)
        sd.set_clock(0x00);
        sd.cmd(7, rca_arg, 0x1B, false)?; // CMD7: SELECT_CARD (R1b busy wait)
        sd.cmd(16, 512, 0x1A, false)?; // CMD16: block size 512

        // Disconnect 50k pull-up Card Detect resistor on DAT3 before 4-bit transfers (ACMD42)
        let _ = sd.cmd(55, rca_arg, 0x1A, false).and_then(|_| sd.cmd(42, 0, 0x1A, false));

        let use_4bit = BOOT_CFG.storage.bus_width >= 4;
        if use_4bit {
            sd.cmd(55, rca_arg, 0x1A, false)?;
            sd.cmd(6, 0x02, 0x1A, false)?; // ACMD6: 4-bit bus
        }
        mmio_write8(base + SDHCI_HOST_CTRL, if use_4bit { 0x02 } else { 0x00 });
        if use_4bit && BOOT_CFG.storage.max_khz >= 50_000 {
            sd.try_enable_high_speed();
        }
        Ok(sd)
    }

    fn switch_func_64(&self, arg: u32, out: &mut [u8; 64]) -> Result<(), &'static str> {
        mmio_write16(self.base + SDHCI_BLK_SIZE, 64);
        mmio_write16(self.base + SDHCI_BLK_CNT, 1);
        mmio_write16(self.base + SDHCI_XFER_MODE, XFER_SINGLE_READ);
        self.cmd(6, arg, 0x3A, true)?; // CMD6: SWITCH_FUNC (64-byte status block)
        self.wait_int(6, INT_BRR, "SD CMD6 BRR")?;
        // Clear INT_BRR BEFORE draining 16 FIFO words
        mmio_write32(self.base + SDHCI_INT_STATUS, INT_BRR);
        for i in 0..16usize {
            let word = mmio_read32(self.base + SDHCI_DATA_PORT);
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        self.wait_int(6, INT_XFER_DONE, "SD CMD6 xfer")?;
        mmio_write32(self.base + SDHCI_INT_STATUS, INT_CMD_DONE | INT_BRR | INT_XFER_DONE);
        Ok(())
    }

    fn try_enable_high_speed(&self) {
        let mut status = [0u8; 64];
        // Mode 0 check: verify card reports High-Speed support & selectable Group 1 = 1
        if self.switch_func_64(0x00FF_FFF1, &mut status).is_err()
            || (status[13] & 0x02) == 0
            || (status[16] & 0x0F) != 1
        {
            self.reset_cmd_dat();
            let stale = mmio_read32(self.base + SDHCI_INT_STATUS);
            if stale != 0 {
                mmio_write32(self.base + SDHCI_INT_STATUS, stale);
            }
            return;
        }
        // Mode 1 switch: commit Group 1 = 1 (High-Speed 50 MHz)
        if self.switch_func_64(0x80FF_FFF1, &mut status).is_err() || (status[16] & 0x0F) != 1 {
            self.reset_cmd_dat();
            let stale = mmio_read32(self.base + SDHCI_INT_STATUS);
            if stale != 0 {
                mmio_write32(self.base + SDHCI_INT_STATUS, stale);
            }
            return;
        }
        // Accepted: disable SDCLK, lock tap=4, enable HISPD, clock CAR to 51 MHz, re-enable SDCLK
        let b = self.base;
        mmio_write16(b + SDHCI_CLK_CTRL, mmio_read16(b + SDHCI_CLK_CTRL) & !0x0004);
        mmio_write32(b + SDHCI_TEGRA_VENTUNCTL0, mmio_read32(b + SDHCI_TEGRA_VENTUNCTL0) & !(1 << 17));
        let vc = (mmio_read32(b + SDHCI_TEGRA_VENCLKCTL) & !0x00FF_0000) | (4 << 16);
        mmio_write32(b + SDHCI_TEGRA_VENCLKCTL, vc);
        self.reset_cmd_dat();
        mmio_write8(b + SDHCI_HOST_CTRL, mmio_read8(b + SDHCI_HOST_CTRL) | 0x04);
        let _ = mmio_read16(b + SDHCI_CLK_CTRL);
        if BOOT_CFG.car_base != 0 {
            let car = BOOT_CFG.car_base as u32;
            let saved_sclk = mmio_read32(car + CAR_SCLK_BURST_POLICY);
            mmio_write32(car + CAR_SCLK_BURST_POLICY, 0x2000_4444);
            mmio_write32(car + CAR_CLK_SOURCE_SDMMC1, CAR_CLK_SRC_SDMMC1_HS48);
            usleep(10);
            mmio_write32(car + CAR_SCLK_BURST_POLICY, saved_sclk);
        }
        self.set_clock(0x00); // 48.0 MHz SD HS clock (PLLP_OUT0 / 8.5, within 50 MHz SD HS spec)
        usleep(10);
    }

    fn log_sd_err(&self, idx: u8, st: u32) {
        let prs = mmio_read32(self.base + SDHCI_PRESENT);
        let cd = if BOOT_CFG.gpio_base != 0 {
            (mmio_read32(BOOT_CFG.gpio_base as u32 + 0x634) >> 1) & 1
        } else {
            0xFF
        };
        uart_puts("[SD] err cmd=0x"); uart_put_hex32(idx as u32);
        uart_puts(" int=0x"); uart_put_hex32(st);
        uart_puts(" prs=0x"); uart_put_hex32(prs);
        uart_puts(" cd=0x"); uart_put_hex32(cd);
        uart_puts("\r\n");
        crate::lcd::puts("[SD] err cmd=0x"); crate::lcd::put_hex32(idx as u32);
        crate::lcd::puts(" int=0x"); crate::lcd::put_hex32(st);
        crate::lcd::puts(" prs=0x"); crate::lcd::put_hex32(prs);
        crate::lcd::puts(" cd=0x"); crate::lcd::put_hex32(cd);
        crate::lcd::puts("\n");
    }

    fn wait_int(&self, idx: u8, flag: u32, err: &'static str) -> Result<(), &'static str> {
        for _ in 0..250_000u32 {
            let st = mmio_read32(self.base + SDHCI_INT_STATUS);
            if (st & INT_ERR) != 0 {
                self.log_sd_err(idx, st);
                mmio_write32(self.base + SDHCI_INT_STATUS, st);
                self.reset_cmd_dat();
                return Err(err);
            }
            if (st & flag) != 0 {
                return Ok(());
            }
        }
        self.log_sd_err(idx, mmio_read32(self.base + SDHCI_INT_STATUS));
        self.reset_cmd_dat();
        Err(err)
    }

    fn cmd(&self, idx: u8, arg: u32, flags: u16, has_data: bool) -> Result<u32, &'static str> {
        let is_r1b = (flags & 0x03) == 0x03;
        let mask = if has_data || is_r1b { 0x03 } else { 0x01 };
        for _ in 0..50_000u32 {
            if (mmio_read32(self.base + SDHCI_PRESENT) & mask) == 0 {
                break;
            }
        }
        let stale = mmio_read32(self.base + SDHCI_INT_STATUS);
        if stale != 0 {
            mmio_write32(self.base + SDHCI_INT_STATUS, stale);
        }
        if !has_data {
            mmio_write16(self.base + SDHCI_XFER_MODE, 0);
        }
        mmio_write32(self.base + SDHCI_ARG, arg);
        mmio_write16(self.base + SDHCI_CMD, (((idx as u16) & 0x3F) << 8) | (flags & 0xFF));
        self.wait_int(idx, INT_CMD_DONE, "SD cmd error")?;
        if is_r1b {
            for _ in 0..50_000u32 {
                let st = mmio_read32(self.base + SDHCI_INT_STATUS);
                if (st & INT_XFER_DONE) != 0 || (mmio_read32(self.base + SDHCI_PRESENT) & 0x02) == 0 {
                    break;
                }
            }
            mmio_write32(self.base + SDHCI_INT_STATUS, INT_CMD_DONE | INT_XFER_DONE);
        } else if !has_data {
            mmio_write32(self.base + SDHCI_INT_STATUS, INT_CMD_DONE);
        }
        Ok(mmio_read32(self.base + SDHCI_RESP0))
    }

    pub fn read_sector(&self, lba: u32, buf: &mut [u8; 512]) -> Result<(), &'static str> {
        let arg = if self.sdhc { lba } else { lba.wrapping_mul(512) };
        mmio_write16(self.base + SDHCI_BLK_SIZE, 512);
        mmio_write16(self.base + SDHCI_BLK_CNT, 1);
        mmio_write16(self.base + SDHCI_XFER_MODE, XFER_SINGLE_READ);
        self.cmd(17, arg, 0x3A, true)?; // CMD17
        self.wait_int(17, INT_BRR, "SD BRR error")?;
        // Clear INT_BRR BEFORE draining 128 FIFO words
        mmio_write32(self.base + SDHCI_INT_STATUS, INT_BRR);
        for i in 0..128usize {
            let word = mmio_read32(self.base + SDHCI_DATA_PORT);
            buf[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        self.wait_int(17, INT_XFER_DONE, "SD xfer error")?;
        mmio_write32(self.base + SDHCI_INT_STATUS, INT_CMD_DONE | INT_BRR | INT_XFER_DONE);
        Ok(())
    }

    pub fn read_sectors_dram(&self, lba: u32, count: u16, mut dst: u32) -> Result<(), &'static str> {
        if count == 0 {
            return Ok(());
        }
        let arg = if self.sdhc { lba } else { lba.wrapping_mul(512) };
        mmio_write16(self.base + SDHCI_BLK_SIZE, 512);
        mmio_write16(self.base + SDHCI_BLK_CNT, count);
        let (op, xfer) = if count == 1 {
            (17u8, XFER_SINGLE_READ)
        } else {
            (18u8, XFER_MULTI_READ_ACMD12)
        };
        mmio_write16(self.base + SDHCI_XFER_MODE, xfer);
        self.cmd(op, arg, 0x3A, true)?; // CMD17 / CMD18 (with Auto-CMD12)
        for _ in 0..count {
            self.wait_int(op, INT_BRR, "SD BRR error")?;
            // Clear INT_BRR FIRST so hardware's assertion of INT_BRR for block N+1 on word 128 is kept!
            mmio_write32(self.base + SDHCI_INT_STATUS, INT_BRR);
            for _ in 0..128usize {
                mmio_write32(dst, mmio_read32(self.base + SDHCI_DATA_PORT));
                dst = dst.wrapping_add(4);
            }
        }
        self.wait_int(op, INT_XFER_DONE, "SD xfer error")?;
        mmio_write32(self.base + SDHCI_INT_STATUS, INT_CMD_DONE | INT_BRR | INT_XFER_DONE);
        Ok(())
    }
}
