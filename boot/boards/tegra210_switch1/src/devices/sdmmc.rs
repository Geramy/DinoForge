//! Profile-driven Tegra X1 `SDMMC1` SDHCI microSD controller implementing `boot_stage_core::BlockSource`.
//!
//! Supports both single-block (`CMD17`) and multi-block (`CMD18` + Auto-CMD12) PIO reads with
//! proper `INT_BRR` clear-before-FIFO-drain ordering, live MMIO hardware, `None` detached mode,
//! and static zero-`dyn` mock SDHCI bus testing.

use crate::devices::car_pmc::opt_mmio;
use boot_stage_core::config::{BootStageConfig, BootStorageConfig};
use boot_stage_core::fat32::BlockSource;
use kernel_driver_kit::mmio::MmioRegion;

// Standard SDHCI register offsets
pub const SDHCI_DMA_ADDR: u64 = 0x00;
pub const SDHCI_BLOCK_SIZE: u64 = 0x04;
pub const SDHCI_BLOCK_COUNT: u64 = 0x06;
pub const SDHCI_ARGUMENT: u64 = 0x08;
pub const SDHCI_XFER_MODE: u64 = 0x0C;
pub const SDHCI_CMD: u64 = 0x0E;
pub const SDHCI_RESPONSE_0: u64 = 0x10;
pub const SDHCI_RESPONSE_1: u64 = 0x14;
pub const SDHCI_RESPONSE_2: u64 = 0x18;
pub const SDHCI_RESPONSE_3: u64 = 0x1C;
pub const SDHCI_BUF_DATA_PORT: u64 = 0x20;
pub const SDHCI_PRESENT_STATE: u64 = 0x24;
pub const SDHCI_HOST_CTRL: u64 = 0x28;
pub const SDHCI_PWR_CTRL: u64 = 0x29;
pub const SDHCI_CLK_CTRL: u64 = 0x2C;
pub const SDHCI_TIMEOUT_CTRL: u64 = 0x2E;
pub const SDHCI_SW_RESET: u64 = 0x2F;
pub const SDHCI_INT_STATUS: u64 = 0x30;
pub const SDHCI_INT_STATUS_EN: u64 = 0x34;
pub const SDHCI_INT_SIG_EN: u64 = 0x38;

// Tegra vendor SDMMC registers
pub const TEGRA_SDMMC_VENDOR_CLOCK_CNTRL: u64 = 0x100;
pub const TEGRA_SDMMC_VENDOR_SYS_SW_CNTRL: u64 = 0x104;
pub const TEGRA_SDMMC_SDMEMCOMPPADCTRL: u64 = 0x1E0;
pub const TEGRA_SDMMC_AUTO_CAL_CONFIG: u64 = 0x1E4;

pub const SDHCI_RESET_ALL: u8 = 0x01;
pub const SDHCI_RESET_CMD: u8 = 0x02;
pub const SDHCI_RESET_DAT: u8 = 0x04;
pub const SDHCI_CMD_INHIBIT: u32 = 1 << 0;
pub const SDHCI_DATA_INHIBIT: u32 = 1 << 1;
pub const SDHCI_BUFFER_READ_READY: u32 = 1 << 5;
pub const SDHCI_INT_CMD_COMPLETE: u32 = 1 << 0;
pub const SDHCI_INT_XFER_COMPLETE: u32 = 1 << 1;
pub const SDHCI_INT_ERR_MASK: u32 = 0xFFFF_8000;
pub const SDHCI_XFER_SINGLE_READ: u16 = 1 << 4;
pub const SDHCI_XFER_MULTI_READ_ACMD12: u16 = 0x0036; // MULTI | READ | AUTO_CMD12 | BLK_CNT_EN
pub const SDHCI_HOST_4BIT: u8 = 1 << 1;
pub const SDHCI_HOST_HIGHSPEED: u8 = 1 << 2;
pub const SDHCI_PWR_ON_3V3: u8 = (0x07 << 1) | 0x01;

/// Static register transport for SDHCI controllers (zero `dyn`).
pub trait SdhciBus {
    fn is_live(&self) -> bool;
    fn read8(&mut self, off: u64) -> u8;
    fn write8(&mut self, off: u64, val: u8);
    fn read16(&mut self, off: u64) -> u16;
    fn write16(&mut self, off: u64, val: u16);
    fn read32(&mut self, off: u64) -> u32;
    fn write32(&mut self, off: u64, val: u32);
}

/// Live `MmioRegion` (or `None` detached) SDHCI register bus.
#[derive(Clone, Copy)]
pub struct MmioSdhciBus(Option<MmioRegion>);

impl MmioSdhciBus {
    pub const fn new(mmio_base: u64) -> Self {
        Self(opt_mmio(mmio_base))
    }
}

impl SdhciBus for MmioSdhciBus {
    #[inline]
    fn is_live(&self) -> bool { self.0.is_some() }
    #[inline]
    fn read8(&mut self, off: u64) -> u8 { self.0.map(|m| m.read8(off)).unwrap_or(0) }
    #[inline]
    fn write8(&mut self, off: u64, val: u8) { if let Some(m) = self.0 { m.write8(off, val); } }
    #[inline]
    fn read16(&mut self, off: u64) -> u16 { self.0.map(|m| m.read16(off)).unwrap_or(0) }
    #[inline]
    fn write16(&mut self, off: u64, val: u16) { if let Some(m) = self.0 { m.write16(off, val); } }
    #[inline]
    fn read32(&mut self, off: u64) -> u32 { self.0.map(|m| m.read32(off)).unwrap_or(0) }
    #[inline]
    fn write32(&mut self, off: u64, val: u32) { if let Some(m) = self.0 { m.write32(off, val); } }
}

/// Tegra210 `SDMMC1` microSDXC host controller driven by `BootStageConfig` (zero `dyn`).
#[derive(Clone, Copy)]
pub struct TegraSdmmc<B: SdhciBus = MmioSdhciBus> {
    bus: B,
    rca: u16,
    sdhc: bool,
    initialized: bool,
    writes: u64,
}

/// Default live-MMIO `SDMMC1` host controller alias.
pub type TegraSdmmc1 = TegraSdmmc<MmioSdhciBus>;

impl TegraSdmmc<MmioSdhciBus> {
    pub const fn new(mmio_base: u64) -> Self { Self::with_bus(MmioSdhciBus::new(mmio_base)) }
    pub const fn from_config(cfg: &BootStageConfig) -> Self { Self::new(cfg.sdmmc_base) }
}

impl<B: SdhciBus> TegraSdmmc<B> {
    pub const fn with_bus(bus: B) -> Self {
        Self { bus, rca: 0, sdhc: true, initialized: false, writes: 0 }
    }
    pub const fn bus(&self) -> &B { &self.bus }
    pub fn bus_mut(&mut self) -> &mut B { &mut self.bus }
    pub const fn is_initialized(&self) -> bool { self.initialized }
    pub const fn rca(&self) -> u16 { self.rca }
    pub const fn is_sdhc(&self) -> bool { self.sdhc }
    pub const fn writes(&self) -> u64 { self.writes }

    #[inline]
    fn wr8(&mut self, off: u64, val: u8) { self.bus.write8(off, val); self.writes = self.writes.saturating_add(1); }
    #[inline]
    fn wr16(&mut self, off: u64, val: u16) { self.bus.write16(off, val); self.writes = self.writes.saturating_add(1); }
    #[inline]
    fn wr32(&mut self, off: u64, val: u32) { self.bus.write32(off, val); self.writes = self.writes.saturating_add(1); }
    #[inline]
    fn rd8(&mut self, off: u64) -> u8 { self.bus.read8(off) }
    #[inline]
    fn rd16(&mut self, off: u64) -> u16 { self.bus.read16(off) }
    #[inline]
    fn rd32(&mut self, off: u64) -> u32 { self.bus.read32(off) }

    fn reset_cmd_dat(&mut self) {
        self.wr8(SDHCI_SW_RESET, SDHCI_RESET_CMD | SDHCI_RESET_DAT);
        if self.bus.is_live() {
            for _ in 0..4_000 {
                if (self.rd8(SDHCI_SW_RESET) & (SDHCI_RESET_CMD | SDHCI_RESET_DAT)) == 0 {
                    break;
                }
            }
        }
    }

    fn set_clock(&mut self, div: u16) {
        self.wr16(SDHCI_CLK_CTRL, (div << 8) | 0x0001);
        if self.bus.is_live() {
            for _ in 0..4_000 {
                if (self.rd16(SDHCI_CLK_CTRL) & 0x0002) != 0 {
                    break;
                }
            }
        }
        self.wr16(SDHCI_CLK_CTRL, (div << 8) | 0x0005);
        let _ = self.rd16(SDHCI_CLK_CTRL);
    }

    fn wait_int(&mut self, flag: u32, err_msg: &'static str) -> Result<u32, &'static str> {
        for _ in 0..100_000 {
            let st = self.rd32(SDHCI_INT_STATUS);
            if (st & SDHCI_INT_ERR_MASK) != 0 {
                self.wr32(SDHCI_INT_STATUS, st);
                self.reset_cmd_dat();
                return Err(err_msg);
            }
            if (st & flag) != 0 {
                return Ok(st);
            }
        }
        self.reset_cmd_dat();
        Err(err_msg)
    }

    fn send_cmd(
        &mut self,
        cmd_idx: u8,
        arg: u32,
        flags: u16,
        has_data: bool,
    ) -> Result<[u32; 4], &'static str> {
        if self.bus.is_live() {
            let inhibit = if has_data {
                SDHCI_CMD_INHIBIT | SDHCI_DATA_INHIBIT
            } else {
                SDHCI_CMD_INHIBIT
            };
            for _ in 0..50_000 {
                if (self.rd32(SDHCI_PRESENT_STATE) & inhibit) == 0 {
                    break;
                }
            }
        }
        let stale_err = self.rd32(SDHCI_INT_STATUS) & SDHCI_INT_ERR_MASK;
        if stale_err != 0 {
            self.wr32(SDHCI_INT_STATUS, stale_err);
        }
        self.wr32(SDHCI_ARGUMENT, arg);
        self.wr16(SDHCI_CMD, (((cmd_idx as u16) & 0x3F) << 8) | (flags & 0xFF));

        if !self.bus.is_live() {
            let fake_r0 = match cmd_idx {
                8 => 0x0000_01AA,
                41 => 0xC0FF_8000,
                3 => 0x0001_0000,
                _ => 0,
            };
            return Ok([fake_r0, 0, 0, 0]);
        }

        self.wait_int(SDHCI_INT_CMD_COMPLETE, "SDMMC1 command error")?;
        if !has_data {
            self.wr32(SDHCI_INT_STATUS, SDHCI_INT_CMD_COMPLETE);
        }
        Ok([
            self.rd32(SDHCI_RESPONSE_0),
            self.rd32(SDHCI_RESPONSE_1),
            self.rd32(SDHCI_RESPONSE_2),
            self.rd32(SDHCI_RESPONSE_3),
        ])
    }

    /// Initializes SDMMC1 using `storage_cfg.bus_width` and `storage_cfg.max_khz`.
    pub fn init_card(&mut self, storage_cfg: &BootStorageConfig) -> Result<(), &'static str> {
        self.wr8(SDHCI_SW_RESET, SDHCI_RESET_ALL);
        if self.bus.is_live() {
            for _ in 0..10_000 {
                if (self.rd8(SDHCI_SW_RESET) & SDHCI_RESET_ALL) == 0 {
                    break;
                }
            }
        }

        self.wr32(TEGRA_SDMMC_VENDOR_SYS_SW_CNTRL, 0x0000_0000);
        self.wr32(TEGRA_SDMMC_SDMEMCOMPPADCTRL, 0x0007_0007);
        self.wr32(TEGRA_SDMMC_AUTO_CAL_CONFIG, 0x2000_0000);
        self.wr32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL, 0x0000_0001);

        self.wr8(SDHCI_PWR_CTRL, SDHCI_PWR_ON_3V3);
        self.wr8(SDHCI_TIMEOUT_CTRL, 0x0E);
        self.set_clock(0x80);
        self.wr32(SDHCI_INT_STATUS_EN, 0xFFFF_FFFF);
        self.wr32(SDHCI_INT_SIG_EN, 0x0000_0000);

        let _ = self.send_cmd(0, 0, 0x00, false)?;
        let r8 = self.send_cmd(8, 0x0000_01AA, 0x1A, false)?;
        if self.bus.is_live() && (r8[0] & 0xFFF) != 0x1AA {
            return Err("SDMMC1 CMD8 voltage/pattern mismatch");
        }

        let mut ocr = 0u32;
        for _ in 0..2000 {
            let _ = self.send_cmd(55, 0, 0x1A, false)?;
            let r41 = self.send_cmd(41, 0x4030_0000, 0x02, false)?;
            if (r41[0] & (1 << 31)) != 0 {
                ocr = r41[0];
                break;
            }
        }
        if (ocr & (1 << 31)) == 0 {
            return Err("SDMMC1 ACMD41 card power-up timeout");
        }
        self.sdhc = (ocr & (1 << 30)) != 0;

        let _ = self.send_cmd(2, 0, 0x09, false)?;
        let r3 = self.send_cmd(3, 0, 0x1A, false)?;
        self.rca = ((r3[0] >> 16) & 0xFFFF) as u16;
        let rca_arg = (self.rca as u32) << 16;

        let _ = self.send_cmd(7, rca_arg, 0x1B, false)?;
        let use_4bit = storage_cfg.bus_width >= 4;
        if use_4bit {
            let _ = self.send_cmd(55, rca_arg, 0x1A, false)?;
            let _ = self.send_cmd(6, 0x02, 0x1A, false)?;
        }
        let _ = self.send_cmd(16, 512, 0x1A, false)?;

        let mut host_ctrl = 0u8;
        if use_4bit {
            host_ctrl |= SDHCI_HOST_4BIT;
        }
        if storage_cfg.max_khz >= 25_000 {
            host_ctrl |= SDHCI_HOST_HIGHSPEED;
        }
        self.wr8(SDHCI_HOST_CTRL, host_ctrl);

        let clk_div: u16 = if storage_cfg.max_khz >= 50_000 {
            0x02
        } else if storage_cfg.max_khz >= 25_000 {
            0x04
        } else {
            0x10
        };
        self.set_clock(clk_div);

        self.initialized = true;
        Ok(())
    }

    /// Reads `count` contiguous 512-byte sectors starting at `lba` using `CMD17` (1 sector)
    /// or `CMD18` + Auto-CMD12 (`count > 1`). Clears `INT_BRR` **before** draining each
    /// 128-word FIFO block so block `N+1`'s `INT_BRR` assertion is never erased.
    pub fn read_sectors(&mut self, lba: u64, count: u16, buf: &mut [u8]) -> Result<(), &'static str> {
        let expected_bytes = (count as usize).saturating_mul(512);
        if buf.len() != expected_bytes {
            return Err("SDMMC1 read_sectors buffer length mismatch");
        }
        if !self.initialized {
            return Err("SDMMC1 read_sectors called before init_card");
        }
        if count == 0 {
            return Ok(());
        }

        let addr_arg = if self.sdhc {
            lba as u32
        } else {
            (lba as u32).saturating_mul(512)
        };
        let (cmd_idx, xfer_mode) = if count == 1 {
            (17u8, SDHCI_XFER_SINGLE_READ)
        } else {
            (18u8, SDHCI_XFER_MULTI_READ_ACMD12)
        };
        self.wr16(SDHCI_BLOCK_SIZE, 512);
        self.wr16(SDHCI_BLOCK_COUNT, count);
        self.wr16(SDHCI_XFER_MODE, xfer_mode);
        let _ = self.send_cmd(cmd_idx, addr_arg, 0x3A, true)?;

        if !self.bus.is_live() {
            buf.fill(0);
            return Ok(());
        }

        let mut xfer_done_seen = false;
        for blk in 0..(count as usize) {
            let st = self.wait_int(SDHCI_BUFFER_READ_READY, "SDMMC1 data read error")?;
            if blk + 1 == count as usize && (st & SDHCI_INT_XFER_COMPLETE) != 0 {
                xfer_done_seen = true;
            }
            // Clear INT_BRR BEFORE draining 128 words so hardware asserting INT_BRR for block N+1
            // on the 128th word read is preserved.
            self.wr32(SDHCI_INT_STATUS, SDHCI_BUFFER_READ_READY);
            let base = blk * 512;
            for i in 0..128 {
                let word = self.rd32(SDHCI_BUF_DATA_PORT);
                buf[base + i * 4..base + i * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        if !xfer_done_seen {
            self.wait_int(SDHCI_INT_XFER_COMPLETE, "SDMMC1 transfer complete timeout")?;
        }
        self.wr32(
            SDHCI_INT_STATUS,
            SDHCI_INT_CMD_COMPLETE | SDHCI_BUFFER_READ_READY | SDHCI_INT_XFER_COMPLETE,
        );
        Ok(())
    }
}

impl<B: SdhciBus> BlockSource for TegraSdmmc<B> {
    fn sector_size(&self) -> usize {
        512
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        if buf.len() != 512 {
            return Err("SDMMC1 read_sector requires 512-byte buffer");
        }
        self.read_sectors(lba, 1, buf)
    }
}
