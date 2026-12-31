//! Tegra210 SDMMC1 speed-mode inheritance, SD `CMD6` High-Speed switching, and UHS-I `CMD19`
//! 128-tap sampling-clock tuning (`#![no_std]`, zero `alloc`, zero `dyn`).

use super::TegraSdmmcCore;
use super::regs::*;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::HalError;

const TUNING_INHIBIT_POLL: u32 = 4_000;
const TUNING_BRR_POLL: u32 = 4_000;
const TUNING_NUM_ITER: usize = 128;
const TUNING_MIN_WINDOW: usize = 8;
const CMD6_POLL_LIMIT: u32 = 50_000;

/// SD `CMD6` (SWITCH_FUNC) arguments: Mode 0 = check, Mode 1 = switch; Group 1 = Function 1 (HS).
const CMD6_CHECK_HIGH_SPEED_ARG: u32 = 0x00FF_FFF1;
const CMD6_SWITCH_HIGH_SPEED_ARG: u32 = 0x80FF_FFF1;

/// SD R1 status error bits (excludes `CURRENT_STATE`, `READY_FOR_DATA`, `APP_CMD`).
const R1_ERROR_MASK: u32 = 0xFDF9_0000;

/// Negotiated or inherited SDMMC1 bus speed tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SdmmcSpeedMode {
    DefaultSpeed25 = 0,
    HighSpeed50 = 1,
    UhsSdr50 = 2,
    UhsSdr104 = 3,
}

/// Active Tegra210 SDMMC1 speed mode and sampling tap state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdmmcTuningState {
    pub mode: SdmmcSpeedMode,
    pub tuned_tap: u8,
    pub tuning_passed: bool,
}

impl SdmmcTuningState {
    pub const fn default_speed() -> Self {
        Self { mode: SdmmcSpeedMode::DefaultSpeed25, tuned_tap: 0, tuning_passed: false }
    }
}

/// Scans a 128-tap tuning result bitmap (`results[i / 32] & (1 << (i % 32))`) over `0..num_iter`
/// and returns `(midpoint_tap, window_len)` for the longest contiguous passing tap window,
/// rejecting any window narrower than `min_window`.
pub fn select_best_tuning_tap(
    results: &[u32; 4],
    num_iter: usize,
    min_window: usize,
) -> Option<(u8, u8)> {
    let limit = num_iter.min(128);
    if limit == 0 {
        return None;
    }
    let (mut best_start, mut best_len, mut cur_start, mut cur_len) = (0usize, 0usize, 0usize, 0usize);
    for i in 0..limit {
        if (results[i / 32] & (1u32 << (i % 32))) != 0 {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
        } else {
            if cur_len > best_len {
                (best_start, best_len) = (cur_start, cur_len);
            }
            cur_len = 0;
        }
    }
    if cur_len > best_len {
        (best_start, best_len) = (cur_start, cur_len);
    }
    if best_len == 0 || best_len < min_window {
        return None;
    }
    let midpoint = (best_start + best_start + best_len - 1) / 2;
    Some((midpoint as u8, best_len as u8))
}

impl<B: SdhciBus> TegraSdmmcCore<B> {
    /// Inspects an already-running controller's `SDHCI_HOST_CTRL`, `SDHCI_HOST_CTRL2`, and
    /// `TEGRA_SDMMC_VENDOR_CLOCK_CNTRL` so the kernel inherits Stage-1's already-trained
    /// UHS-I SDR104 / HS50 speed mode and sampling tap without downgrading.
    pub fn detect_inherited_speed_mode(&mut self) -> SdmmcTuningState {
        if !self.bus.is_attached() {
            self.tuning = SdmmcTuningState::default_speed();
            return self.tuning;
        }
        let host_ctrl = self.read_host_ctrl();
        let ctrl2 = self.bus.read16(SDHCI_HOST_CTRL2);
        let tap = self.read_vendor_tap();
        let vdd_180 = (ctrl2 & SDHCI_CTRL2_VDD_180) != 0;
        let tuned_clk = (ctrl2 & SDHCI_CTRL2_TUNED_CLK) != 0;
        let hispd = (host_ctrl & SDHCI_HOST_HIGH_SPEED) != 0;

        let mode = if vdd_180 {
            match ctrl2 & SDHCI_CTRL2_UHS_MASK {
                SDHCI_CTRL2_UHS_SDR104 => SdmmcSpeedMode::UhsSdr104,
                SDHCI_CTRL2_UHS_SDR50 => SdmmcSpeedMode::UhsSdr50,
                SDHCI_CTRL2_UHS_SDR25 | SDHCI_CTRL2_UHS_DDR50 => SdmmcSpeedMode::HighSpeed50,
                _ if hispd => SdmmcSpeedMode::HighSpeed50,
                _ => SdmmcSpeedMode::DefaultSpeed25,
            }
        } else if hispd {
            SdmmcSpeedMode::HighSpeed50
        } else {
            SdmmcSpeedMode::DefaultSpeed25
        };

        self.tuning = SdmmcTuningState { mode, tuned_tap: tap, tuning_passed: tuned_clk };
        self.sync_clock_from_boot(mode, vdd_180);
        self.tuning
    }

    /// Negotiates High-Speed 50 MHz via SD `CMD6` (when running in 3.3V Default Speed) or runs
    /// Tegra210 `CMD19` 128-tap tuning (when 1.8V UHS-I signaling is active without `TUNED_CLK`).
    /// Preserves already-trained UHS-I / HS50 states and falls back cleanly on rejection.
    pub fn train_high_speed_or_uhs(&mut self) -> SdmmcTuningState {
        if !self.bus.is_attached() || !self.live_card || self.slot != TegraSdmmcSlot::MicroSd1 {
            return self.tuning;
        }
        let host_ctrl = self.read_host_ctrl();
        let ctrl2 = self.bus.read16(SDHCI_HOST_CTRL2);
        let vdd_180 = (ctrl2 & SDHCI_CTRL2_VDD_180) != 0;
        let tuned_clk = (ctrl2 & SDHCI_CTRL2_TUNED_CLK) != 0;
        let hispd = (host_ctrl & SDHCI_HOST_HIGH_SPEED) != 0;

        if vdd_180 {
            return if tuned_clk {
                self.detect_inherited_speed_mode()
            } else {
                self.execute_tegra_uhs_tuning(ctrl2)
            };
        }
        if hispd {
            return self.detect_inherited_speed_mode();
        }
        self.tuning = self
            .try_cmd6_high_speed(host_ctrl)
            .unwrap_or_else(SdmmcTuningState::default_speed);
        self.sync_clock_from_boot(self.tuning.mode, false);
        self.tuning
    }

    pub(super) fn read_host_ctrl(&mut self) -> u8 {
        match self.bus.read8(SDHCI_HOST_CTRL) {
            0 => (self.bus.read32(SDHCI_HOST_CTRL) & 0xFF) as u8,
            v => v,
        }
    }

    fn read_vendor_tap(&mut self) -> u8 {
        ((self.bus.read32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL) >> 16) & 0xFF) as u8
    }

    fn try_cmd6_high_speed(&mut self, host_ctrl: u8) -> Option<SdmmcTuningState> {
        let check = self.exec_cmd6_switch(CMD6_CHECK_HIGH_SPEED_ARG).ok()?;
        let max_current = u16::from_be_bytes([check[0], check[1]]);
        if (check[13] & 0x02) == 0 || (check[16] & 0x0F) != 1 || max_current > 800 {
            return None;
        }
        let switched = self.exec_cmd6_switch(CMD6_SWITCH_HIGH_SPEED_ARG).ok()?;
        if (switched[16] & 0x0F) != 1 {
            return None;
        }
        self.bus.write8(SDHCI_HOST_CTRL, host_ctrl | SDHCI_HOST_HIGH_SPEED);
        fence(Ordering::SeqCst);
        Some(SdmmcTuningState {
            mode: SdmmcSpeedMode::HighSpeed50,
            tuned_tap: self.read_vendor_tap(),
            tuning_passed: false,
        })
    }

    pub(super) fn exec_cmd6_switch(&mut self, arg: u32) -> Result<[u8; 64], HalError> {
        let res = self.exec_cmd6_switch_inner(arg);
        if res.is_err() {
            self.recover_tuning_lines();
        }
        res
    }

    fn exec_cmd6_switch_inner(&mut self, arg: u32) -> Result<[u8; 64], HalError> {
        self.wait_inhibit_clear(SDHCI_PRESENT_CMD_INHIBIT | SDHCI_PRESENT_DAT_INHIBIT)?;
        let stale = self.bus.read32(SDHCI_INT_STATUS);
        if stale != 0 {
            self.bus.write32(SDHCI_INT_STATUS, stale);
        }

        let cmd_reg = sdhci_make_cmd(
            CMD6_SWITCH_FUNC,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX | SDHCI_CMD_DATA,
        );
        self.bus.write16(SDHCI_BLK_SIZE, 64);
        self.bus.write16(SDHCI_BLK_COUNT, 1);
        self.bus.write32(SDHCI_ARGUMENT, arg);
        self.bus.write16(SDHCI_TRANSFER_MODE, SDHCI_TRNS_READ);
        fence(Ordering::Release);
        self.bus.write16(SDHCI_COMMAND, cmd_reg);
        fence(Ordering::SeqCst);

        self.poll_int_bits(SDHCI_INT_CMD_COMPLETE, CMD6_POLL_LIMIT)?;
        self.bus.write32(SDHCI_INT_STATUS, SDHCI_INT_CMD_COMPLETE);
        let resp0 = self.bus.read32(SDHCI_RESPONSE0);
        self.record_cmd(CMD6_SWITCH_FUNC, cmd_reg, arg, SDHCI_TRNS_READ, 1, resp0);
        if (resp0 & R1_ERROR_MASK) != 0 {
            return Err(HalError::Unsupported);
        }

        self.poll_int_bits(SDHCI_INT_BRR, CMD6_POLL_LIMIT)?;
        // CRITICAL SDHCI ordering: clear INT_BRR BEFORE draining the 16 FIFO words (64 bytes).
        self.bus.write32(SDHCI_INT_STATUS, SDHCI_INT_BRR);
        let mut status = [0u8; 64];
        for w in 0..16 {
            let word = self.bus.read32(SDHCI_BUFFER_DATA);
            status[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }

        self.poll_int_bits(SDHCI_INT_XFER_COMPLETE, CMD6_POLL_LIMIT)?;
        self.bus.write32(SDHCI_INT_STATUS, SDHCI_INT_CMD_COMPLETE | SDHCI_INT_BRR | SDHCI_INT_XFER_COMPLETE);
        self.bus.write16(SDHCI_BLK_SIZE, SDMMC_SECTOR_SIZE as u16);
        fence(Ordering::SeqCst);
        Ok(status)
    }

    fn execute_tegra_uhs_tuning(&mut self, ctrl2: u16) -> SdmmcTuningState {
        self.bus.write32(TEGRA_SDMMC_VENDOR_TUNING_CTRL1, 0); // step_size = 1
        let mut tun0 = self.bus.read32(TEGRA_SDMMC_VENDOR_TUNING_CTRL0);
        tun0 = ((tun0 & 0xFFFF_1FFF) | (2 << 13)) & 0xFFFF_E03F | (1 << 6); // 128 tries, 1x mult
        self.bus.write32(TEGRA_SDMMC_VENDOR_TUNING_CTRL0, tun0 | TEGRA_SDMMC_TUNING_TAP_HW_UPDATED);
        self.bus.write16(SDHCI_HOST_CTRL2, ctrl2 | SDHCI_CTRL2_EXEC_TUNING);
        fence(Ordering::SeqCst);

        let cmd19 = sdhci_make_cmd(
            CMD19_SEND_TUNING_BLOCK,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX | SDHCI_CMD_DATA,
        );
        let mut results = [0u32; 4];
        let mut iters_run = 0usize;
        for i in 0..TUNING_NUM_ITER {
            iters_run = i + 1;
            if self.execute_tuning_step(cmd19) {
                results[i / 32] |= 1u32 << (i % 32);
            }
            if (self.bus.read16(SDHCI_HOST_CTRL2) & SDHCI_CTRL2_EXEC_TUNING) == 0 {
                break;
            }
        }

        let final_c2 = self.bus.read16(SDHCI_HOST_CTRL2);
        if (final_c2 & SDHCI_CTRL2_EXEC_TUNING) != 0 {
            self.bus
                .write16(SDHCI_HOST_CTRL2, final_c2 & !SDHCI_CTRL2_EXEC_TUNING);
        }
        self.recover_tuning_lines();
        let clk = self.bus.read16(SDHCI_CLK_CTRL);
        if (clk & SDHCI_CLK_CARD_EN) == 0 {
            self.bus.write16(SDHCI_CLK_CTRL, clk | SDHCI_CLK_CARD_EN);
        }
        fence(Ordering::SeqCst);

        let mode = if (final_c2 & SDHCI_CTRL2_UHS_MASK) == SDHCI_CTRL2_UHS_SDR104 {
            SdmmcSpeedMode::UhsSdr104
        } else {
            SdmmcSpeedMode::UhsSdr50
        };
        let (tuned_tap, tuning_passed) = if (final_c2 & SDHCI_CTRL2_TUNED_CLK) != 0 {
            (self.read_vendor_tap(), true)
        } else if let Some((tap, _)) =
            select_best_tuning_tap(&results, iters_run, TUNING_MIN_WINDOW)
        {
            self.apply_vendor_tap(tap);
            self.bus.write16(
                SDHCI_HOST_CTRL2,
                (final_c2 & !SDHCI_CTRL2_EXEC_TUNING) | SDHCI_CTRL2_TUNED_CLK,
            );
            (tap, true)
        } else {
            (self.read_vendor_tap(), false)
        };
        self.tuning = SdmmcTuningState { mode, tuned_tap, tuning_passed };
        self.sync_clock_from_boot(mode, true);
        self.tuning
    }

    fn execute_tuning_step(&mut self, cmd19: u16) -> bool {
        let ready = (0..TUNING_INHIBIT_POLL).any(|_| {
            (self.bus.read32(SDHCI_PRESENT_STATE)
                & (SDHCI_PRESENT_CMD_INHIBIT | SDHCI_PRESENT_DAT_INHIBIT))
                == 0
        });
        if !ready {
            self.pulse_cmd_dat_reset();
            return false;
        }
        self.bus.write16(SDHCI_BLK_SIZE, 64);
        self.bus.write16(SDHCI_BLK_COUNT, 1);
        self.bus.write16(SDHCI_TRANSFER_MODE, SDHCI_TRNS_READ);
        self.bus.write32(SDHCI_ARGUMENT, 0);

        let int_en = self.bus.read32(SDHCI_INT_ENABLE);
        if (int_en & SDHCI_INT_BRR) == 0 {
            self.bus.write32(SDHCI_INT_ENABLE, int_en | SDHCI_INT_BRR);
        }
        let stale = self.bus.read32(SDHCI_INT_STATUS);
        if stale != 0 {
            self.bus.write32(SDHCI_INT_STATUS, stale);
        }

        let clk = self.bus.read16(SDHCI_CLK_CTRL);
        self.bus.write16(SDHCI_CLK_CTRL, clk & !SDHCI_CLK_CARD_EN);
        fence(Ordering::Release);
        self.bus.write16(SDHCI_COMMAND, cmd19);
        fence(Ordering::SeqCst);
        let _ = self.bus.read16(SDHCI_CLK_CTRL);
        self.pulse_cmd_dat_reset();
        self.bus.write16(SDHCI_CLK_CTRL, clk | SDHCI_CLK_CARD_EN);
        fence(Ordering::SeqCst);

        let mut passed = false;
        for _ in 0..TUNING_BRR_POLL {
            let st = self.bus.read32(SDHCI_INT_STATUS);
            if (st & SDHCI_INT_ERR_MASK) != 0 {
                self.bus.write32(SDHCI_INT_STATUS, st);
                self.pulse_cmd_dat_reset();
                return false;
            }
            if (st & SDHCI_INT_BRR) != 0 {
                self.bus.write32(
                    SDHCI_INT_STATUS,
                    st & (SDHCI_INT_BRR | SDHCI_INT_CMD_COMPLETE | SDHCI_INT_XFER_COMPLETE),
                );
                passed = true;
                break;
            }
        }
        if !passed {
            self.pulse_cmd_dat_reset();
        }
        self.record_cmd(CMD19_SEND_TUNING_BLOCK, cmd19, 0, SDHCI_TRNS_READ, 1, 0);
        passed
    }

    fn apply_vendor_tap(&mut self, tap: u8) {
        let clk = self.bus.read16(SDHCI_CLK_CTRL);
        self.bus.write16(SDHCI_CLK_CTRL, clk & !SDHCI_CLK_CARD_EN);
        let tun0 = self.bus.read32(TEGRA_SDMMC_VENDOR_TUNING_CTRL0);
        self.bus.write32(TEGRA_SDMMC_VENDOR_TUNING_CTRL0, tun0 & !TEGRA_SDMMC_TUNING_TAP_HW_UPDATED);
        let venclk = self.bus.read32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL);
        self.bus.write32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL, (venclk & 0xFF00_FFFF) | ((tap as u32) << 16));
        self.bus.write32(TEGRA_SDMMC_VENDOR_TUNING_CTRL0, tun0 | TEGRA_SDMMC_TUNING_TAP_HW_UPDATED);
        self.bus.write16(SDHCI_CLK_CTRL, clk | SDHCI_CLK_CARD_EN);
        fence(Ordering::SeqCst);
    }

    fn poll_int_bits(&mut self, bits: u32, limit: u32) -> Result<u32, HalError> {
        for _ in 0..limit {
            let st = self.bus.read32(SDHCI_INT_STATUS);
            if (st & SDHCI_INT_ERR_MASK) != 0 { return Err(HalError::Unsupported); }
            if (st & bits) != 0 { return Ok(st); }
        }
        Err(HalError::Unsupported)
    }

    fn pulse_cmd_dat_reset(&mut self) {
        self.bus.write8(SDHCI_SW_RESET, SDHCI_RESET_CMD | SDHCI_RESET_DAT);
        for _ in 0..1_000 {
            if (self.bus.read8(SDHCI_SW_RESET) & (SDHCI_RESET_CMD | SDHCI_RESET_DAT)) == 0 { break; }
        }
    }

    fn recover_tuning_lines(&mut self) {
        let stale = self.bus.read32(SDHCI_INT_STATUS);
        if stale != 0 { self.bus.write32(SDHCI_INT_STATUS, stale); }
        self.pulse_cmd_dat_reset();
        self.bus.write16(SDHCI_BLK_SIZE, SDMMC_SECTOR_SIZE as u16);
    }

    /// Steps up the SDHCI internal `SDCLK` divider (halving/quartering card clock without
    /// touching CAR) to recover from untuned SDR104 or marginal CMD/DAT timing.
    pub(super) fn step_down_sdclk_divider(&mut self, min_div: u8, force_step: bool) -> bool {
        if !self.bus.is_attached() { return false; }
        let clk = self.bus.read16(SDHCI_CLK_CTRL);
        let cur_div = ((clk >> 8) & 0xFF) as u8;
        let next_div = if cur_div < min_div { min_div } else if force_step && cur_div < 4 { (cur_div * 2).min(4) } else { return false };
        self.bus.write16(SDHCI_CLK_CTRL, (clk & 0x00FF) & !SDHCI_CLK_CARD_EN);
        self.bus.write16(SDHCI_CLK_CTRL, ((next_div as u16) << 8) | SDHCI_CLK_INT_EN);
        for _ in 0..10_000 { if (self.bus.read16(SDHCI_CLK_CTRL) & SDHCI_CLK_INT_STABLE) != 0 { break; } }
        self.bus.write16(SDHCI_CLK_CTRL, ((next_div as u16) << 8) | SDHCI_CLK_INT_EN | SDHCI_CLK_CARD_EN);
        self.diag.init_clk = self.bus.read16(SDHCI_CLK_CTRL);
        fence(Ordering::SeqCst);
        true
    }
}
