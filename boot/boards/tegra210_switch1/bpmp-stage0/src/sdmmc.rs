//! Bare-metal Tegra210 `SDMMC1` (`0x700B_0000`) SDHCI microSD host driver for BPMP Stage-0.
//!
//! Supports `CMD17` single-block and `CMD18` + Auto-CMD12 multi-block PIO reads with strict
//! `INT_BRR` clear-before-FIFO-drain ordering so multi-sector clusters (`spc = 1, 8, 64`)
//! never lose block `N+1`'s `INT_BRR` interrupt on real Tegra silicon or `yellows8/tegra_qemu`.

use crate::bringup::{
    BOOT_CFG, mmio_read8, mmio_read16, mmio_read32, mmio_write8, mmio_write16, mmio_write32,
    usleep,
};

// SDHCI register offsets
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
    fn set_clock(&self, div: u16) {
        mmio_write16(self.base + SDHCI_CLK_CTRL, (div << 8) | 0x0001);
        for _ in 0..10_000u32 {
            if (mmio_read16(self.base + SDHCI_CLK_CTRL) & 0x0002) != 0 {
                break;
            }
        }
        mmio_write16(self.base + SDHCI_CLK_CTRL, (div << 8) | 0x0005);
    }

    fn reset_cmd_dat(&self) {
        mmio_write8(self.base + SDHCI_SW_RESET, 0x06);
        for _ in 0..4_000u32 {
            if (mmio_read8(self.base + SDHCI_SW_RESET) & 0x06) == 0 {
                break;
            }
        }
    }

    pub fn init(base: u32) -> Result<Self, &'static str> {
        let mut sd = Self { base, sdhc: true, rca: 0 };
        mmio_write8(base + SDHCI_SW_RESET, 0x01);
        for _ in 0..10_000u32 {
            if (mmio_read8(base + SDHCI_SW_RESET) & 0x01) == 0 {
                break;
            }
        }
        // Tegra vendor pad/clock calibration registers
        mmio_write32(base + 0x104, 0x0000_0000);
        mmio_write32(base + 0x1E0, 0x0007_0007);
        mmio_write32(base + 0x1E4, 0x2000_0000);
        mmio_write32(base + 0x100, 0x0000_0001);

        mmio_write8(base + SDHCI_PWR_CTRL, 0x0F); // 3.3V bus power
        mmio_write8(base + SDHCI_TIMEOUT, 0x0E);
        sd.set_clock(0x80); // 400 kHz init clock
        mmio_write32(base + SDHCI_INT_ST_EN, 0xFFFF_FFFF);
        mmio_write32(base + SDHCI_INT_SIG_EN, 0x0000_0000);
        usleep(1000);

        sd.cmd(0, 0, 0x00, false)?; // CMD0: GO_IDLE_STATE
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
            usleep(500);
        }
        if (ocr & (1 << 31)) == 0 {
            return Err("ACMD41 timeout");
        }
        sd.sdhc = (ocr & (1 << 30)) != 0;

        let _ = sd.cmd(2, 0, 0x09, false)?; // CMD2: ALL_SEND_CID
        sd.rca = ((sd.cmd(3, 0, 0x1A, false)? >> 16) & 0xFFFF) as u16; // CMD3: RCA
        let rca_arg = (sd.rca as u32) << 16;
        sd.cmd(7, rca_arg, 0x1B, false)?; // CMD7: SELECT_CARD

        let use_4bit = BOOT_CFG.storage.bus_width >= 4;
        if use_4bit {
            sd.cmd(55, rca_arg, 0x1A, false)?;
            sd.cmd(6, 0x02, 0x1A, false)?; // ACMD6: 4-bit bus
        }
        sd.cmd(16, 512, 0x1A, false)?; // CMD16: block size 512
        let hc = (if use_4bit { 2 } else { 0 }) | (if BOOT_CFG.storage.max_khz >= 25_000 { 4 } else { 0 });
        mmio_write8(base + SDHCI_HOST_CTRL, hc);
        sd.set_clock(if BOOT_CFG.storage.max_khz >= 50_000 { 0x02 } else { 0x04 });
        Ok(sd)
    }

    fn wait_int(&self, flag: u32, err: &'static str) -> Result<(), &'static str> {
        for _ in 0..150_000u32 {
            let st = mmio_read32(self.base + SDHCI_INT_STATUS);
            if (st & INT_ERR) != 0 {
                mmio_write32(self.base + SDHCI_INT_STATUS, st);
                self.reset_cmd_dat();
                return Err(err);
            }
            if (st & flag) != 0 {
                return Ok(());
            }
        }
        self.reset_cmd_dat();
        Err(err)
    }

    fn cmd(&self, idx: u8, arg: u32, flags: u16, has_data: bool) -> Result<u32, &'static str> {
        let mask = if has_data { 0x03 } else { 0x01 };
        for _ in 0..50_000u32 {
            if (mmio_read32(self.base + SDHCI_PRESENT) & mask) == 0 {
                break;
            }
        }
        let stale = mmio_read32(self.base + SDHCI_INT_STATUS);
        if stale != 0 {
            mmio_write32(self.base + SDHCI_INT_STATUS, stale);
        }
        mmio_write32(self.base + SDHCI_ARG, arg);
        mmio_write16(self.base + SDHCI_CMD, (((idx as u16) & 0x3F) << 8) | (flags & 0xFF));
        self.wait_int(INT_CMD_DONE, "SD cmd error")?;
        if !has_data {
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
        self.wait_int(INT_BRR, "SD BRR error")?;
        // Clear INT_BRR BEFORE draining 128 FIFO words
        mmio_write32(self.base + SDHCI_INT_STATUS, INT_BRR);
        for i in 0..128usize {
            let word = mmio_read32(self.base + SDHCI_DATA_PORT);
            buf[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        self.wait_int(INT_XFER_DONE, "SD xfer error")?;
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
            self.wait_int(INT_BRR, "SD BRR error")?;
            // Clear INT_BRR FIRST so hardware's assertion of INT_BRR for block N+1 on word 128 is kept!
            mmio_write32(self.base + SDHCI_INT_STATUS, INT_BRR);
            for _ in 0..128usize {
                mmio_write32(dst, mmio_read32(self.base + SDHCI_DATA_PORT));
                dst = dst.wrapping_add(4);
            }
        }
        self.wait_int(INT_XFER_DONE, "SD xfer error")?;
        mmio_write32(self.base + SDHCI_INT_STATUS, INT_CMD_DONE | INT_BRR | INT_XFER_DONE);
        Ok(())
    }
}
