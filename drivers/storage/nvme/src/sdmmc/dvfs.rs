//! Tegra210 SDMMC1 Dynamic Frequency Scaling (DFS) and Idle `SDCLK` Clock Gating.
//!
//! - Uses IRQ-safe `SDHCI_CLK_CTRL` divider scaling (`204 <-> 102 <-> 50 <-> 25 MHz` for 1.8V
//!   UHS-I cards; `50 <-> 25 MHz` for 3.3V High-Speed cards) strictly bounded by the boot-negotiated
//!   maximum speed mode, preserving the trained UHS-I / HS signaling mode, `SDHCI_CTRL2_TUNED_CLK`,
//!   and boot-cached `tuning.tuned_tap` with ZERO runtime `CMD6` / `CMD19` bus commands.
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

        // Non-blocking line-idle guard: never stall or issue SDHCI resets when called from a
        // timer-IRQ DVFS tick while a data transfer is active.
        let present = self.bus.read32(SDHCI_PRESENT_STATE);
        if (present & (SDHCI_PRESENT_CMD_INHIBIT | SDHCI_PRESENT_DAT_INHIBIT)) != 0 {
            return Ok(self.clock.current_khz);
        }

        // Pure IRQ-safe SDHCI clock-divider scaling: SD cards in UHS-I (SDR104/SDR50) or HS50
        // operate cleanly at any divided SDCLK <= max_mode without sending runtime CMD6 or
        // tearing down the hardware-tuned sampling tap / UHS mode bits in SDHCI_HOST_CTRL2.
        let cur_clk = self.bus.read16(SDHCI_CLK_CTRL);
        self.bus
            .write16(SDHCI_CLK_CTRL, cur_clk & !SDHCI_CLK_CARD_EN);
        fence(Ordering::SeqCst);

        if self.clock.vdd_180
            && matches!(desired, SdmmcSpeedMode::UhsSdr50 | SdmmcSpeedMode::UhsSdr104)
            && self.tuning.tuning_passed
        {
            self.restore_cached_vendor_tap(self.tuning.tuned_tap);
        }

        let div_clk =
            ((desired.sdhci_div_from_base(self.clock.max_mode) & 0xFF) << 8) | SDHCI_CLK_INT_EN;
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
