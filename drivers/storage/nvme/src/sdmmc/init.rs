//! SDHCI v3 controller bringup and cold SD card initialization (`CMD0`..`CMD16`).

use super::TegraSdmmcCore;
use super::regs::*;
use super::tuning::SdmmcSpeedMode;
use crate::rootfs_backing::RootfsBacking;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::HalError;

impl<B: SdhciBus> TegraSdmmcCore<B> {
    /// Initializes the SDHCI v3 controller and preserves Stage-0/Stage-1 card state when already
    /// powered and clocked, or runs cold SD card initialization (`CMD0`..`CMD16`) when needed.
    /// Safe in detached (`None`), passive mock MMIO, no-card, and live hardware modes.
    pub fn init_controller(&mut self) -> Result<(), HalError> {
        if !self.bus.is_attached() {
            self.live_card = false;
            self.initialized = true;
            self.sync_clock_from_boot(SdmmcSpeedMode::DefaultSpeed25, false);
            self.backing = RootfsBacking::raw(self.total_blocks);
            return Ok(());
        }

        let present = self.bus.read32(SDHCI_PRESENT_STATE);
        let pwr8 = self.bus.read8(SDHCI_PWR_CTRL);
        let pwr = if pwr8 != 0 {
            pwr8
        } else {
            ((self.bus.read32(SDHCI_HOST_CTRL) >> 8) & 0xFF) as u8
        };
        let clk16 = self.bus.read16(SDHCI_CLK_CTRL);
        let clk = if clk16 != 0 {
            clk16
        } else {
            (self.bus.read32(SDHCI_CLK_CTRL) & 0xFFFF) as u16
        };
        self.diag.init_present = present;
        self.diag.init_pwr = pwr;
        self.diag.init_clk = clk;
        self.diag.init_host_ctrl = self.read_host_ctrl();
        self.diag.init_ctrl2 = self.bus.read16(SDHCI_HOST_CTRL2);
        self.init_diag = (present as u64 & 0xFF)
            | ((pwr as u64) << 8)
            | ((clk as u64) << 16)
            | (((present as u64 >> 16) & 0xFF) << 32);

        // Passive mock MMIO (e.g. unpopulated host RAM test buffer): program standard regs only.
        if present == 0 && pwr == 0 && clk == 0 {
            self.bus
                .write16(SDHCI_CLK_CTRL, SDHCI_CLK_INT_EN | SDHCI_CLK_CARD_EN);
            let host_ctrl = match self.slot {
                TegraSdmmcSlot::MicroSd1 => SDHCI_HOST_4BIT | SDHCI_HOST_HIGH_SPEED,
                TegraSdmmcSlot::Emmc4 => SDHCI_HOST_8BIT | SDHCI_HOST_HIGH_SPEED,
            };
            self.bus.write8(SDHCI_HOST_CTRL, host_ctrl);
            self.bus.write16(SDHCI_BLK_SIZE, SDMMC_SECTOR_SIZE as u16);
            self.bus.write32(
                SDHCI_INT_ENABLE,
                SDHCI_INT_CMD_COMPLETE | SDHCI_INT_XFER_COMPLETE | SDHCI_INT_DMA_INT,
            );
            fence(Ordering::SeqCst);
            self.live_card = false;
            self.initialized = true;
            self.sync_clock_from_boot(SdmmcSpeedMode::HighSpeed50, false);
            self.backing = RootfsBacking::raw(self.total_blocks);
            return Ok(());
        }

        let already_running = (pwr & SDHCI_PWR_ON) != 0
            && (clk & (SDHCI_CLK_INT_EN | SDHCI_CLK_CARD_EN))
                == (SDHCI_CLK_INT_EN | SDHCI_CLK_CARD_EN);

        if already_running {
            // Reuse Stage-0/Stage-1 initialized SD card cleanly without issuing SW_RESET_ALL.
            // Note: on Tegra210 SDMMC1 (Switch 1), card detect is wired to GPIO_Z1 rather than
            // SDHCI PRESENT_STATE bit 16, so never reject an already-running controller on CD bit 16.
            self.bus.write16(SDHCI_BLK_SIZE, SDMMC_SECTOR_SIZE as u16);
            self.bus.write8(SDHCI_TIMEOUT_CTRL, 0x0E);
            self.bus.write32(SDHCI_INT_ENABLE, SDHCI_INT_ST_MASK);
            self.bus.write32(SDHCI_INT_SIG_ENABLE, 0);
            let stale = self.bus.read32(SDHCI_INT_STATUS);
            if stale != 0 {
                self.bus.write32(SDHCI_INT_STATUS, stale);
            }
            fence(Ordering::SeqCst);
            self.sdhc = true;
            self.live_card = true;
            self.initialized = true;
            let inherited = self.detect_inherited_speed_mode();
            // Inherit Stage-1's already-working bus mode directly. If Stage-1 handed off 1.8V
            // UHS-I SDR50/SDR104 without hardware `TUNED_CLK` (`hc2 = 0x000b`), step down the
            // internal SDHCI clock divider safely (div 2 -> ~51 MHz) instead of running untuned
            // at 204 MHz or issuing destructive CMD19 re-tuning.
            if matches!(inherited.mode, SdmmcSpeedMode::UhsSdr50 | SdmmcSpeedMode::UhsSdr104)
                && !inherited.tuning_passed
            {
                let _ = self.step_down_sdclk_divider(2, false);
            }
            return Ok(());
        }

        // Live controller with no card inserted and not yet powered/clocked: fall back safely.
        if (present & SDHCI_PRESENT_CARD_INSERTED) == 0 {
            self.live_card = false;
            self.initialized = true;
            self.backing = RootfsBacking::detached_ram(self.total_blocks.max(2048));
            return Ok(());
        }

        match self.init_sd_card_cold() {
            Ok(()) => {
                self.live_card = true;
                self.initialized = true;
                let _ = self.train_high_speed_or_uhs();
                Ok(())
            }
            Err(e) => {
                self.live_card = false;
                self.initialized = true;
                self.backing = RootfsBacking::detached_ram(self.total_blocks.max(2048));
                Err(e)
            }
        }
    }

    fn init_sd_card_cold(&mut self) -> Result<(), HalError> {
        self.bus.write8(SDHCI_SW_RESET, SDHCI_RESET_ALL);
        for _ in 0..10_000 {
            if (self.bus.read8(SDHCI_SW_RESET) & SDHCI_RESET_ALL) == 0 {
                break;
            }
        }

        self.bus.write8(SDHCI_PWR_CTRL, SDHCI_PWR_3V3);
        self.bus.write8(SDHCI_TIMEOUT_CTRL, 0x0E);
        self.bus.write16(SDHCI_CLK_CTRL, (0x80 << 8) | SDHCI_CLK_INT_EN);
        for _ in 0..10_000 {
            if (self.bus.read16(SDHCI_CLK_CTRL) & SDHCI_CLK_INT_STABLE) != 0 {
                break;
            }
        }
        self.bus.write16(
            SDHCI_CLK_CTRL,
            (0x80 << 8) | SDHCI_CLK_INT_EN | SDHCI_CLK_CARD_EN,
        );
        self.bus.write32(SDHCI_INT_ENABLE, SDHCI_INT_ST_MASK);
        self.bus.write32(SDHCI_INT_SIG_ENABLE, 0);

        self.send_live_nodata_cmd(CMD0_GO_IDLE_STATE, SDHCI_CMD_RESP_NONE, 0)?;
        let r8 = self.send_live_nodata_cmd(
            CMD8_SEND_IF_COND,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX,
            0x0000_01AA,
        )?;
        if (r8 & 0xFFF) != 0x1AA {
            return Err(HalError::Unsupported);
        }

        let mut ocr = 0u32;
        for _ in 0..2000 {
            self.send_live_nodata_cmd(
                CMD55_APP_CMD,
                SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX,
                0,
            )?;
            let r41 = self.send_live_nodata_cmd(
                CMD41_SD_SEND_OP_COND,
                SDHCI_CMD_RESP_48,
                0x4030_0000,
            )?;
            if (r41 & (1 << 31)) != 0 {
                ocr = r41;
                break;
            }
        }
        if (ocr & (1 << 31)) == 0 {
            return Err(HalError::Unsupported);
        }
        self.sdhc = (ocr & (1 << 30)) != 0;

        self.send_live_nodata_cmd(CMD2_ALL_SEND_CID, SDHCI_CMD_RESP_136 | SDHCI_CMD_CRC, 0)?;
        let r3 = self.send_live_nodata_cmd(
            CMD3_SEND_RELATIVE_ADDR,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX,
            0,
        )?;
        self.rca = ((r3 >> 16) & 0xFFFF) as u16;
        let rca_arg = (self.rca as u32) << 16;

        self.send_live_nodata_cmd(
            CMD7_SELECT_CARD,
            SDHCI_CMD_RESP_48_BUSY | SDHCI_CMD_CRC | SDHCI_CMD_INDEX,
            rca_arg,
        )?;
        if self.slot == TegraSdmmcSlot::MicroSd1 {
            self.send_live_nodata_cmd(
                CMD55_APP_CMD,
                SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX,
                rca_arg,
            )?;
            self.send_live_nodata_cmd(
                CMD6_SET_BUS_WIDTH,
                SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX,
                0x02,
            )?;
        }
        self.send_live_nodata_cmd(
            CMD16_SET_BLOCKLEN,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX,
            SDMMC_SECTOR_SIZE,
        )?;

        // Start in 4-bit 3.3V Default Speed (25 MHz) for MicroSd1 so `train_high_speed_or_uhs()`
        // negotiates SD CMD6 High-Speed 50 MHz cleanly with card handshake and DS fallback.
        let host_ctrl = match self.slot {
            TegraSdmmcSlot::MicroSd1 => SDHCI_HOST_4BIT,
            TegraSdmmcSlot::Emmc4 => SDHCI_HOST_8BIT | SDHCI_HOST_HIGH_SPEED,
        };
        self.bus.write8(SDHCI_HOST_CTRL, host_ctrl);
        self.bus.write16(
            SDHCI_CLK_CTRL,
            (0x02 << 8) | SDHCI_CLK_INT_EN | SDHCI_CLK_CARD_EN,
        );
        for _ in 0..10_000 {
            if (self.bus.read16(SDHCI_CLK_CTRL) & SDHCI_CLK_INT_STABLE) != 0 {
                break;
            }
        }
        self.bus.write16(SDHCI_BLK_SIZE, SDMMC_SECTOR_SIZE as u16);
        fence(Ordering::SeqCst);
        Ok(())
    }
}
