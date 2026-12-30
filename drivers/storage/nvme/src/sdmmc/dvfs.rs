//! Tegra210 SDMMC1 Dynamic Frequency Scaling (DFS) and Idle `SDCLK` Clock Gating.
//!
//! - 1.8V UHS-I cards stay at `1.8V` (`SDHCI_CTRL2_VDD_180`) and step dynamically across
//!   `SDR104 (204 MHz) <-> SDR50 (102 MHz) <-> SDR25 (50 MHz) <-> SDR12 (25 MHz)` via SD `CMD6`,
//!   `SDHCI_HOST_CTRL2`, and SDHCI clock dividers, reusing the boot-cached `tuning.tuned_tap`
//!   when stepping back up to `SDR50`/`SDR104` without re-running 128-tap `CMD19` tuning.
//! - Non-UHS `3.3V` cards step `HS (50 MHz) <-> DS (25 MHz)`, strictly capped by the maximum speed
//!   mode negotiated at boot.
//! - `set_clock_gated(true)` clears `SDHCI_CLK_CARD_EN` (`1 << 2`) only when `CMD`/`DAT` lines are
//!   idle; `set_clock_gated(false)` (and every read/write automatically) re-enables `SDCLK` and
//!   waits for `SDHCI_CLK_INT_STABLE`.

use super::TegraSdmmcCore;
use super::regs::*;
use super::tuning::SdmmcSpeedMode;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::HalError;

const CLK_STABLE_POLL_LIMIT: u32 = 10_000;

/// Active SDMMC1 clock scaling and gating state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdmmcClockState {
    pub max_mode: SdmmcSpeedMode,
    pub vdd_180: bool,
    pub current_khz: u32,
    pub gated: bool,
}

impl SdmmcClockState {
    pub const fn default_speed() -> Self {
        Self {
            max_mode: SdmmcSpeedMode::DefaultSpeed25,
            vdd_180: false,
            current_khz: 25_000,
            gated: false,
        }
    }
}

impl SdmmcSpeedMode {
    /// Nominal SD bus clock frequency in kHz for this speed tier.
    #[inline]
    pub const fn freq_khz(self) -> u32 {
        match self {
            Self::DefaultSpeed25 => 25_000,
            Self::HighSpeed50 => 50_000,
            Self::UhsSdr50 => 102_000,
            Self::UhsSdr104 => 204_000,
        }
    }

    #[inline]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// SD `CMD6` Group 1 Access Mode function selector (`0=DS/SDR12, 1=HS/SDR25, 2=SDR50, 3=SDR104`).
    #[inline]
    const fn cmd6_group1_fn(self) -> u32 {
        self as u32
    }

    #[inline]
    const fn uhs_ctrl2_bits(self) -> u16 {
        match self {
            Self::DefaultSpeed25 => SDHCI_CTRL2_UHS_SDR12,
            Self::HighSpeed50 => SDHCI_CTRL2_UHS_SDR25,
            Self::UhsSdr50 => SDHCI_CTRL2_UHS_SDR50,
            Self::UhsSdr104 => SDHCI_CTRL2_UHS_SDR104,
        }
    }

    /// SDHCI 8-bit clock divider relative to the boot-inherited `base` source clock frequency.
    #[inline]
    const fn sdhci_div_from_base(self, base: Self) -> u16 {
        let base_khz = base.freq_khz();
        let target_khz = self.freq_khz();
        if target_khz >= base_khz || target_khz == 0 {
            return 0x00;
        }
        // SDHCI divides base clock by `2 * div` for `div >= 1`.
        let ratio = base_khz.div_ceil(target_khz);
        let div = ratio.div_ceil(2);
        if div > 0xFF { 0xFF } else { div as u16 }
    }
}

impl<B: SdhciBus> TegraSdmmcCore<B> {
    pub const fn current_clock_khz(&self) -> u32 {
        self.clock.current_khz
    }

    pub const fn is_clock_gated(&self) -> bool {
        self.clock.gated
    }

    pub const fn max_speed_mode(&self) -> SdmmcSpeedMode {
        self.clock.max_mode
    }

    pub const fn is_vdd_180(&self) -> bool {
        self.clock.vdd_180
    }

    pub(super) fn sync_clock_from_boot(&mut self, mode: SdmmcSpeedMode, vdd_180: bool) {
        self.clock = SdmmcClockState {
            max_mode: mode,
            vdd_180,
            current_khz: mode.freq_khz(),
            gated: false,
        };
    }

    #[inline]
    pub(super) fn ensure_clock_ungated(&mut self) {
        if self.clock.gated {
            self.set_clock_gated(false);
        }
    }

    /// Gates (`gated == true`, clearing `SDHCI_CLK_CARD_EN` only when `CMD`/`DAT` lines are idle)
    /// or ungates (`gated == false`, re-enabling `SDHCI_CLK_CARD_EN` and waiting for
    /// `SDHCI_CLK_INT_STABLE`) the Tegra SDMMC bus clock.
    pub fn set_clock_gated(&mut self, gated: bool) {
        if gated {
            if self.clock.gated {
                return;
            }
            if self.bus.is_attached() {
                let present = self.bus.read32(SDHCI_PRESENT_STATE);
                if (present & (SDHCI_PRESENT_CMD_INHIBIT | SDHCI_PRESENT_DAT_INHIBIT)) != 0 {
                    return;
                }
                let clk = self.bus.read16(SDHCI_CLK_CTRL);
                self.bus.write16(SDHCI_CLK_CTRL, clk & !SDHCI_CLK_CARD_EN);
                fence(Ordering::SeqCst);
            }
            self.clock.gated = true;
            return;
        }

        if self.bus.is_attached() {
            let clk = self.bus.read16(SDHCI_CLK_CTRL);
            if !self.clock.gated && (clk & SDHCI_CLK_CARD_EN) != 0 {
                return;
            }
            let int_en = clk | SDHCI_CLK_INT_EN;
            self.bus.write16(SDHCI_CLK_CTRL, int_en);
            self.wait_clk_int_stable();
            self.bus.write16(SDHCI_CLK_CTRL, int_en | SDHCI_CLK_CARD_EN);
            self.wait_clk_int_stable();
            fence(Ordering::SeqCst);
        }
        self.clock.gated = false;
    }

    /// Dynamically scales the SDMMC1 bus clock to the closest supported tier for `target_khz`,
    /// strictly bounded by the boot-negotiated signaling voltage and maximum speed mode.
    pub fn set_clock_khz(&mut self, target_khz: u32) -> Result<u32, HalError> {
        self.ensure_clock_ungated();

        let raw_mode = if self.clock.vdd_180 {
            if target_khz <= 25_000 {
                SdmmcSpeedMode::DefaultSpeed25
            } else if target_khz <= 50_000 {
                SdmmcSpeedMode::HighSpeed50
            } else if target_khz <= 102_000 {
                SdmmcSpeedMode::UhsSdr50
            } else {
                SdmmcSpeedMode::UhsSdr104
            }
        } else if target_khz <= 25_000 {
            SdmmcSpeedMode::DefaultSpeed25
        } else {
            SdmmcSpeedMode::HighSpeed50
        };

        let desired = if raw_mode.rank() > self.clock.max_mode.rank() {
            self.clock.max_mode
        } else {
            raw_mode
        };

        if desired == self.tuning.mode && self.clock.current_khz == desired.freq_khz() {
            return Ok(self.clock.current_khz);
        }

        if !self.bus.is_attached() || !self.live_card {
            self.tuning.mode = desired;
            self.clock.current_khz = desired.freq_khz();
            return Ok(self.clock.current_khz);
        }

        let func = desired.cmd6_group1_fn();
        let cmd6_arg = 0x80FF_FFF0u32 | func;
        let Ok(switched) = self.exec_cmd6_switch(cmd6_arg) else {
            return Ok(self.clock.current_khz);
        };
        if ((switched[16] & 0x0F) as u32) != func {
            return Ok(self.clock.current_khz);
        }

        self.wait_inhibit_clear(SDHCI_PRESENT_CMD_INHIBIT | SDHCI_PRESENT_DAT_INHIBIT)?;

        let cur_clk = self.bus.read16(SDHCI_CLK_CTRL);
        self.bus
            .write16(SDHCI_CLK_CTRL, cur_clk & !SDHCI_CLK_CARD_EN);
        fence(Ordering::SeqCst);

        if self.clock.vdd_180 {
            let mut ctrl2 = self.bus.read16(SDHCI_HOST_CTRL2);
            ctrl2 = (ctrl2 & !(SDHCI_CTRL2_UHS_MASK | SDHCI_CTRL2_TUNED_CLK))
                | SDHCI_CTRL2_VDD_180
                | desired.uhs_ctrl2_bits();
            let needs_tap = matches!(desired, SdmmcSpeedMode::UhsSdr50 | SdmmcSpeedMode::UhsSdr104);
            if needs_tap && self.tuning.tuning_passed {
                self.restore_cached_vendor_tap(self.tuning.tuned_tap);
                ctrl2 |= SDHCI_CTRL2_TUNED_CLK;
            }
            self.bus.write16(SDHCI_HOST_CTRL2, ctrl2);
        } else {
            let host_ctrl = self.read_host_ctrl();
            let updated = if desired == SdmmcSpeedMode::HighSpeed50 {
                host_ctrl | SDHCI_HOST_HIGH_SPEED
            } else {
                host_ctrl & !SDHCI_HOST_HIGH_SPEED
            };
            self.bus.write8(SDHCI_HOST_CTRL, updated);
        }

        let div_clk = ((desired.sdhci_div_from_base(self.clock.max_mode) & 0xFF) << 8) | SDHCI_CLK_INT_EN;
        self.bus.write16(SDHCI_CLK_CTRL, div_clk);
        self.wait_clk_int_stable();
        self.bus
            .write16(SDHCI_CLK_CTRL, div_clk | SDHCI_CLK_CARD_EN);
        self.wait_clk_int_stable();
        fence(Ordering::SeqCst);

        self.tuning.mode = desired;
        self.clock.current_khz = desired.freq_khz();
        self.clock.gated = false;
        Ok(self.clock.current_khz)
    }

    fn restore_cached_vendor_tap(&mut self, tap: u8) {
        let tun0 = self.bus.read32(TEGRA_SDMMC_VENDOR_TUNING_CTRL0);
        self.bus.write32(
            TEGRA_SDMMC_VENDOR_TUNING_CTRL0,
            tun0 & !TEGRA_SDMMC_TUNING_TAP_HW_UPDATED,
        );
        let venclk = self.bus.read32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL);
        self.bus.write32(
            TEGRA_SDMMC_VENDOR_CLOCK_CNTRL,
            (venclk & 0xFF00_FFFF) | ((tap as u32) << 16),
        );
        self.bus.write32(
            TEGRA_SDMMC_VENDOR_TUNING_CTRL0,
            tun0 | TEGRA_SDMMC_TUNING_TAP_HW_UPDATED,
        );
    }

    fn wait_clk_int_stable(&mut self) {
        for _ in 0..CLK_STABLE_POLL_LIMIT {
            if (self.bus.read16(SDHCI_CLK_CTRL) & SDHCI_CLK_INT_STABLE) != 0 {
                break;
            }
        }
    }
}
