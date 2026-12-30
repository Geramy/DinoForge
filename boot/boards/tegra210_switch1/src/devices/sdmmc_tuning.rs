//! Tegra210 (`T210` / `T210B01`) SDMMC1 speed training, 1.8V UHS-I switch, and `CMD19` tuning.
//!
//! Implements real Tegra210 SD card clock-up and automatic fallback:
//! `UhsSdr104 (204 MHz) -> UhsSdr50 (102 MHz) -> UhsSdr25 / HighSpeed50 (51 MHz) -> DefaultSpeed25 (24.7 MHz)`.

use crate::devices::regs::*;
use crate::devices::sdmmc::{SdhciBus, TegraSdmmc};

// CAR_CLK_SOURCE_SDMMC1 (0x150) dividers from PLLP_OUT0 (408 MHz): f = 408 / ((div + 2) / 2)
pub const CAR_CLK_SRC_SDMMC1_DS25: u32 = 0x0000_001F; // 408 / 16.5 = 24.727 MHz
pub const CAR_CLK_SRC_SDMMC1_HS50: u32 = 0x0000_000F; // 408 / 8.5  = 48.0 MHz (<= 50 MHz SD HS spec)
pub const CAR_CLK_SRC_SDMMC1_SDR50: u32 = 0x0000_0006; // 408 / 4.0  = 102.0 MHz
pub const CAR_CLK_SRC_SDMMC1_SDR104: u32 = 0x0000_0002; // 408 / 2.0  = 204.0 MHz

/// Minimum contiguous passing tap window width required for manual 128-tap tuning.
pub const SDMMC_SAMPLE_WIN_SIZE_MIN: usize = 8;

/// Active SD card bus speed mode negotiated with the card and host controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdmmcSpeedMode {
    DefaultSpeed25,
    HighSpeed50,
    UhsSdr25,
    UhsSdr50,
    UhsSdr104,
}

impl SdmmcSpeedMode {
    /// Returns the Tegra210 `CAR_CLK_SOURCE_SDMMC1` (`0x150`) value for this speed mode.
    pub const fn car_clk_source(self) -> u32 {
        match self {
            Self::DefaultSpeed25 => CAR_CLK_SRC_SDMMC1_DS25,
            Self::HighSpeed50 | Self::UhsSdr25 => CAR_CLK_SRC_SDMMC1_HS50,
            Self::UhsSdr50 => CAR_CLK_SRC_SDMMC1_SDR50,
            Self::UhsSdr104 => CAR_CLK_SRC_SDMMC1_SDR104,
        }
    }

    /// Returns the nominal SD bus clock rate in kHz for this mode.
    pub const fn khz(self) -> u32 {
        match self {
            Self::DefaultSpeed25 => 24_728,
            Self::HighSpeed50 | Self::UhsSdr25 => 48_000,
            Self::UhsSdr50 => 102_000,
            Self::UhsSdr104 => 204_000,
        }
    }
}

/// Result of Tegra210 SDMMC1 speed negotiation and `CMD19` delay-line tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdmmcTuningResult {
    pub mode: SdmmcSpeedMode,
    pub tuned_tap: u8,
    pub window_size: u8,
}

/// Selects the midpoint tap and width of the widest contiguous passing window in a 128-tap
/// `CMD19` bitmap (`pass_mask[tap / 32] & (1 << (tap % 32))`), supporting circular wrap across
/// tap `127 -> 0` and rejecting windows narrower than `min_window`.
pub fn select_best_tuning_tap(pass_mask: &[u32; 4], min_window: usize) -> Option<(u8, u8)> {
    let min_req = min_window.max(1);
    if pass_mask.iter().all(|&w| w == u32::MAX) {
        return (128 >= min_req).then_some((63, 128));
    }

    let (mut best_start, mut best_len, mut cur_start, mut cur_len, mut head_len) =
        (0usize, 0usize, None::<usize>, 0usize, 0usize);
    for i in 0..128usize {
        if (pass_mask[i >> 5] & (1u32 << (i & 31))) != 0 {
            if cur_start.is_none() { cur_start = Some(i); }
            cur_len += 1;
        } else if let Some(st) = cur_start.take() {
            if st == 0 { head_len = cur_len; }
            if cur_len > best_len { best_start = st; best_len = cur_len; }
            cur_len = 0;
        }
    }
    if let Some(st) = cur_start {
        let total = if st > 0 && head_len > 0 { cur_len + head_len } else { cur_len };
        if total > best_len { best_start = st; best_len = total; }
    }
    if best_len < min_req { return None; }
    let mid = (best_start + (best_len - 1) / 2) & 0x7F;
    Some((mid as u8, best_len as u8))
}

#[inline]
pub(crate) fn default_tap(is_t210b01: bool) -> u8 { if is_t210b01 { 11 } else { 4 } }

/// Performs exact Tegra210 (`T210` / `T210B01`) vendor pad trim and auto-calibration.
pub fn calibrate_tegra_pads<B: SdhciBus>(sd: &mut TegraSdmmc<B>, is_1v8: bool) {
    let is_b01 = sd.bus().is_t210b01();
    let (trim, tap, vref_sel): (u32, u32, u32) =
        (if is_b01 { 14 } else { 2 }, default_tap(is_b01) as u32, if is_b01 { 0 } else { 7 });
    let (off_pd, off_pu): (u32, u32) = match (is_1v8, is_b01) {
        (true, false) => (0x7B, 0x7B), (true, true) => (6, 6),
        (false, false) => (0x7D, 0),   (false, true) => (0, 0),
    };

    let clk_was_on = (sd.rd16(SDHCI_CLK_CTRL) & 0x0004) != 0;
    if clk_was_on { let c = sd.rd16(SDHCI_CLK_CTRL) & !0x0004; sd.wr16(SDHCI_CLK_CTRL, c); }

    sd.wr32(TEGRA_SDMMC_VENDOR_SYS_SW_CNTRL, 0x0000_0000);
    let ios = sd.rd32(TEGRA_SDMMC_IOSPARE) | (1 << 19);
    sd.wr32(TEGRA_SDMMC_IOSPARE, ios);
    let trim_ctl = sd.rd32(TEGRA_SDMMC_VENIOTRIMCTL) & !(1 << 2);
    sd.wr32(TEGRA_SDMMC_VENIOTRIMCTL, trim_ctl);
    let vc = (sd.rd32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL) & 0xE000_FFFB) | (trim << 24) | (tap << 16);
    sd.wr32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL, vc);

    let pad = (sd.rd32(TEGRA_SDMMC_SDMEMCOMPPADCTRL) & !0x0F) | vref_sel | TEGRA_PADCTRL_E_INPUT_PWRD;
    sd.wr32(TEGRA_SDMMC_SDMEMCOMPPADCTRL, pad);
    let _ = sd.rd16(SDHCI_CLK_CTRL);
    sd.bus_mut().delay_us(1);

    let ac = (sd.rd32(TEGRA_SDMMC_AUTO_CAL_CONFIG) & 0xFFFF_8080) | (off_pd << 8) | off_pu;
    sd.wr32(TEGRA_SDMMC_AUTO_CAL_CONFIG, ac | TEGRA_AUTOCAL_ENABLE | TEGRA_AUTOCAL_START);
    let _ = sd.rd16(SDHCI_CLK_CTRL);
    sd.bus_mut().delay_us(2);

    let mut done = !sd.bus().is_live();
    if !done {
        for _ in 0..10_000u32 {
            if (sd.rd32(TEGRA_SDMMC_AUTO_CAL_STATUS) & TEGRA_AUTOCAL_ACTIVE) == 0 { done = true; break; }
            sd.bus_mut().delay_us(1);
        }
    }
    if !done {
        sd.wr32(TEGRA_SDMMC_AUTO_CAL_CONFIG, ac);
        sd.bus_mut().apb_pad_fallback(is_1v8, is_b01);
    }
    sd.wr32(TEGRA_SDMMC_SDMEMCOMPPADCTRL, pad & !TEGRA_PADCTRL_E_INPUT_PWRD);
    if clk_was_on { let c = sd.rd16(SDHCI_CLK_CTRL) | 0x0004; sd.wr16(SDHCI_CLK_CTRL, c); }
}

/// Executes `CMD6` (`SWITCH_FUNC`) and drains the 64-byte status block over PIO with strict
/// `INT_BRR` clear-before-drain ordering.
pub fn switch_func_64<B: SdhciBus>(sd: &mut TegraSdmmc<B>, arg: u32) -> Result<[u8; 64], &'static str> {
    if !sd.bus().is_live() { return Err("CMD6 requires live SDHCI bus"); }
    sd.wr16(SDHCI_BLOCK_SIZE, 64);
    sd.wr16(SDHCI_BLOCK_COUNT, 1);
    sd.wr16(SDHCI_XFER_MODE, SDHCI_XFER_SINGLE_READ);
    let _ = sd.send_cmd(6, arg, 0x3A, true)?;

    let st = sd.wait_int(SDHCI_BUFFER_READ_READY, "SDMMC1 CMD6 BRR timeout")?;
    let xfer_seen = (st & SDHCI_INT_XFER_COMPLETE) != 0;
    sd.wr32(SDHCI_INT_STATUS, SDHCI_BUFFER_READ_READY);

    let mut out = [0u8; 64];
    for i in 0..16usize {
        let word = sd.rd32(SDHCI_BUF_DATA_PORT);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    if !xfer_seen { sd.wait_int(SDHCI_INT_XFER_COMPLETE, "SDMMC1 CMD6 transfer timeout")?; }
    sd.wr32(SDHCI_INT_STATUS, SDHCI_INT_CMD_COMPLETE | SDHCI_BUFFER_READ_READY | SDHCI_INT_XFER_COMPLETE);
    Ok(out)
}

/// Performs the SD `CMD11` 1.8V signaling switch (`MAX77620 LDO2 = 0xD4`, `PMC_PWR_DET_VAL`
/// bit 12 clear, `SDHCI_HOST_CTRL2.VDD_180`, 1.8V pad autocal, and `DAT[3:0]` high verify).
pub fn switch_signal_voltage_1v8<B: SdhciBus>(sd: &mut TegraSdmmc<B>) -> Result<(), &'static str> {
    if !sd.bus().supports_1v8_switch() { return Err("SDMMC1 1.8V switch unsupported"); }
    let _ = sd.send_cmd(11, 0, 0x1A, false)?;

    let clk_off = sd.rd16(SDHCI_CLK_CTRL) & !0x0004;
    sd.wr16(SDHCI_CLK_CTRL, clk_off);
    let hc2 = (sd.rd16(SDHCI_HOST_CTRL2) & !SDHCI_CTRL2_UHS_MASK) | SDHCI_CTRL2_UHS_SDR12 | SDHCI_CTRL2_VDD_180;
    sd.wr16(SDHCI_HOST_CTRL2, hc2);
    let _ = sd.rd16(SDHCI_CLK_CTRL);

    if let Err(err) = sd.bus_mut().switch_vddio_1v8() {
        restore_3v3_on_switch_fail(sd);
        return Err(err);
    }

    calibrate_tegra_pads(sd, true);
    sd.wr8(SDHCI_PWR_CTRL, SDHCI_PWR_ON_1V8);
    let _ = sd.rd16(SDHCI_CLK_CTRL);
    sd.bus_mut().delay_us(5_000);

    if (sd.rd16(SDHCI_HOST_CTRL2) & SDHCI_CTRL2_VDD_180) != 0 {
        let clk_on = sd.rd16(SDHCI_CLK_CTRL) | 0x0004;
        sd.wr16(SDHCI_CLK_CTRL, clk_on);
        let _ = sd.rd16(SDHCI_CLK_CTRL);
        sd.bus_mut().delay_us(1_000);
        if (sd.rd32(SDHCI_PRESENT_STATE) & SDHCI_DATA_LVL_MASK) == SDHCI_DATA_LVL_MASK { return Ok(()); }
    }
    restore_3v3_on_switch_fail(sd);
    Err("SDMMC1 CMD11 DAT[3:0] did not return HIGH at 1.8V")
}

fn restore_3v3_on_switch_fail<B: SdhciBus>(sd: &mut TegraSdmmc<B>) {
    let hc2 = sd.rd16(SDHCI_HOST_CTRL2) & !(SDHCI_CTRL2_VDD_180 | SDHCI_CTRL2_UHS_MASK);
    sd.wr16(SDHCI_HOST_CTRL2, hc2);
    sd.wr8(SDHCI_PWR_CTRL, SDHCI_PWR_ON_3V3);
    let clk_on = sd.rd16(SDHCI_CLK_CTRL) | 0x0004;
    sd.wr16(SDHCI_CLK_CTRL, clk_on);
    sd.reset_cmd_dat();
}

/// Configures Tegra210 SDHCI timing registers, tap value, and `CAR_CLK_SOURCE_SDMMC1` for `mode`.
/// Applies Tegra210 Errata: both `UhsSdr50` and `UhsSdr104` use `UHS_SDR104` host mode.
pub fn apply_speed_clock<B: SdhciBus>(sd: &mut TegraSdmmc<B>, mode: SdmmcSpeedMode, is_1v8: bool) {
    let clk_off = sd.rd16(SDHCI_CLK_CTRL) & !0x0004;
    sd.wr16(SDHCI_CLK_CTRL, clk_off);

    let tap = default_tap(sd.bus().is_t210b01()) as u32;
    let t0 = sd.rd32(TEGRA_SDMMC_VENTUNCTL0) & !TEGRA_TUNING_TAP_HW_UPDATED;
    sd.wr32(TEGRA_SDMMC_VENTUNCTL0, t0);
    let vc = (sd.rd32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL) & !0x00FF_0000) | (tap << 16);
    sd.wr32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL, vc);
    sd.reset_cmd_dat();

    let mut hc = sd.rd8(SDHCI_HOST_CTRL);
    let mut hc2 = sd.rd16(SDHCI_HOST_CTRL2)
        & !(SDHCI_CTRL2_UHS_MASK | SDHCI_CTRL2_EXEC_TUNING | SDHCI_CTRL2_TUNED_CLK);
    match mode {
        SdmmcSpeedMode::DefaultSpeed25 => {
            hc &= !SDHCI_HOST_HIGHSPEED;
            if is_1v8 { hc2 |= SDHCI_CTRL2_UHS_SDR12 | SDHCI_CTRL2_VDD_180; }
            else { hc2 &= !SDHCI_CTRL2_VDD_180; }
        }
        SdmmcSpeedMode::HighSpeed50 => {
            hc |= SDHCI_HOST_HIGHSPEED;
            hc2 &= !SDHCI_CTRL2_VDD_180;
        }
        SdmmcSpeedMode::UhsSdr25 => { hc2 |= SDHCI_CTRL2_UHS_SDR25 | SDHCI_CTRL2_VDD_180; }
        // Tegra210 Errata: host must use UHS_SDR104 for both SDR50 and SDR104 to avoid CRC bugs.
        SdmmcSpeedMode::UhsSdr50 | SdmmcSpeedMode::UhsSdr104 => {
            hc2 |= SDHCI_CTRL2_UHS_SDR104 | SDHCI_CTRL2_VDD_180;
        }
    }
    sd.wr8(SDHCI_HOST_CTRL, hc);
    sd.wr16(SDHCI_HOST_CTRL2, hc2);
    let _ = sd.rd16(SDHCI_CLK_CTRL);

    sd.bus_mut().set_car_clk_source(mode.car_clk_source());
    sd.bus_mut().delay_us(2);
    sd.set_clock(0x00);
    sd.bus_mut().delay_us(10);
}

/// Runs Tegra210 `CMD19` (`SEND_TUNING_BLOCK`) 128-tap (SDR104) / 256-iter (SDR50) tuning.
pub fn execute_cmd19_tuning<B: SdhciBus>(
    sd: &mut TegraSdmmc<B>, mode: SdmmcSpeedMode,
) -> Result<SdmmcTuningResult, &'static str> {
    let (num_iter, iter_flag) = match mode {
        SdmmcSpeedMode::UhsSdr104 => (128usize, 2u32 << 13),
        SdmmcSpeedMode::UhsSdr50 => (256usize, 4u32 << 13),
        _ => return Ok(SdmmcTuningResult { mode, tuned_tap: default_tap(sd.bus().is_t210b01()), window_size: 0 }),
    };

    sd.wr32(TEGRA_SDMMC_VENTUNCTL1, 0);
    let t0 = ((sd.rd32(TEGRA_SDMMC_VENTUNCTL0) & 0xFFFF_1FFF) | iter_flag) & 0xFFFF_E03F;
    sd.wr32(TEGRA_SDMMC_VENTUNCTL0, t0 | (1 << 6) | TEGRA_TUNING_TAP_HW_UPDATED);
    let hc2 = sd.rd16(SDHCI_HOST_CTRL2) | SDHCI_CTRL2_EXEC_TUNING;
    sd.wr16(SDHCI_HOST_CTRL2, hc2);

    let mut pass_mask = [0u32; 4];
    for i in 0..num_iter {
        if execute_tuning_step(sd) && i < 128 { pass_mask[i >> 5] |= 1u32 << (i & 31); }
        if (sd.rd16(SDHCI_HOST_CTRL2) & SDHCI_CTRL2_EXEC_TUNING) == 0 { break; }
    }

    let final_hc2 = sd.rd16(SDHCI_HOST_CTRL2);
    if (final_hc2 & SDHCI_CTRL2_TUNED_CLK) != 0 && (final_hc2 & SDHCI_CTRL2_EXEC_TUNING) == 0 {
        let tap = ((sd.rd32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL) >> 16) & 0xFF) as u8;
        let win = select_best_tuning_tap(&pass_mask, 1).map_or(1, |(_, w)| w);
        return Ok(SdmmcTuningResult { mode, tuned_tap: tap, window_size: win });
    }

    sd.wr16(SDHCI_HOST_CTRL2, final_hc2 & !SDHCI_CTRL2_EXEC_TUNING);
    if let Some((tap, win)) = select_best_tuning_tap(&pass_mask, SDMMC_SAMPLE_WIN_SIZE_MIN) {
        let clk_off = sd.rd16(SDHCI_CLK_CTRL) & !0x0004;
        sd.wr16(SDHCI_CLK_CTRL, clk_off);
        let t0_clr = sd.rd32(TEGRA_SDMMC_VENTUNCTL0) & !TEGRA_TUNING_TAP_HW_UPDATED;
        sd.wr32(TEGRA_SDMMC_VENTUNCTL0, t0_clr);
        let vc = (sd.rd32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL) & !0x00FF_0000) | ((tap as u32) << 16);
        sd.wr32(TEGRA_SDMMC_VENDOR_CLOCK_CNTRL, vc);
        sd.wr32(TEGRA_SDMMC_VENTUNCTL0, t0_clr | TEGRA_TUNING_TAP_HW_UPDATED);
        let hc2_set = (sd.rd16(SDHCI_HOST_CTRL2) & !SDHCI_CTRL2_EXEC_TUNING) | SDHCI_CTRL2_TUNED_CLK;
        sd.wr16(SDHCI_HOST_CTRL2, hc2_set);
        sd.wr16(SDHCI_CLK_CTRL, clk_off | 0x0004);
        return Ok(SdmmcTuningResult { mode, tuned_tap: tap, window_size: win });
    }

    sd.wr16(SDHCI_HOST_CTRL2, final_hc2 & !(SDHCI_CTRL2_EXEC_TUNING | SDHCI_CTRL2_TUNED_CLK));
    sd.reset_cmd_dat();
    Err("SDMMC1 CMD19 tuning failed")
}

fn execute_tuning_step<B: SdhciBus>(sd: &mut TegraSdmmc<B>) -> bool {
    for _ in 0..10_000u32 {
        if (sd.rd32(SDHCI_PRESENT_STATE) & (SDHCI_CMD_INHIBIT | SDHCI_DATA_INHIBIT)) == 0 { break; }
    }
    sd.wr16(SDHCI_BLOCK_SIZE, 64);
    sd.wr16(SDHCI_BLOCK_COUNT, 1);
    sd.wr16(SDHCI_XFER_MODE, SDHCI_XFER_SINGLE_READ);
    let stale = sd.rd32(SDHCI_INT_STATUS);
    if stale != 0 { sd.wr32(SDHCI_INT_STATUS, stale); }
    let clk_off = sd.rd16(SDHCI_CLK_CTRL) & !0x0004;
    sd.wr16(SDHCI_CLK_CTRL, clk_off);
    sd.wr32(SDHCI_ARGUMENT, 0);
    sd.wr16(SDHCI_CMD, (19u16 << 8) | 0x3A);
    let _ = sd.rd16(SDHCI_CLK_CTRL);
    sd.bus_mut().delay_us(1);
    sd.reset_cmd_dat();
    sd.wr16(SDHCI_CLK_CTRL, clk_off | 0x0004);
    let _ = sd.rd16(SDHCI_CLK_CTRL);

    for _ in 0..4_000u32 {
        let st = sd.rd32(SDHCI_INT_STATUS);
        if (st & SDHCI_BUFFER_READ_READY) != 0 {
            sd.wr32(SDHCI_INT_STATUS, SDHCI_BUFFER_READ_READY);
            sd.bus_mut().delay_us(1);
            return true;
        }
        if (st & SDHCI_INT_ERR_MASK) != 0 { sd.wr32(SDHCI_INT_STATUS, st); break; }
    }
    sd.reset_cmd_dat();
    false
}

fn negotiate_cmd6_access_mode<B: SdhciBus>(sd: &mut TegraSdmmc<B>, mode_val: u8) -> bool {
    let Ok(check) = switch_func_64(sd, 0x00FF_FFF0u32 | (mode_val as u32)) else { return false };
    let bit = 1u8 << (mode_val & 7);
    if (check[13] & bit) == 0 || (check[16] & 0x0F) != mode_val || u16::from_be_bytes([check[0], check[1]]) > 800 {
        return false;
    }
    let Ok(set) = switch_func_64(sd, 0x80FF_FFF0u32 | (mode_val as u32)) else { return false };
    (set[16] & 0x0F) == mode_val
}

fn clear_stale_errors<B: SdhciBus>(sd: &mut TegraSdmmc<B>) {
    sd.reset_cmd_dat();
    let stale = sd.rd32(SDHCI_INT_STATUS);
    if stale != 0 { sd.wr32(SDHCI_INT_STATUS, stale); }
}

/// Runs full SD card speed negotiation with automatic fallback:
/// `UhsSdr104 -> UhsSdr50 -> UhsSdr25 -> DefaultSpeed25` (1.8V) or
/// `HighSpeed50 -> DefaultSpeed25` (3.3V). Never enables High-Speed without `CMD6` acceptance.
pub fn train_card_speed<B: SdhciBus>(
    sd: &mut TegraSdmmc<B>, max_khz: u32, use_4bit: bool, is_1v8: bool,
) -> SdmmcTuningResult {
    let base_tap = default_tap(sd.bus().is_t210b01());
    let ds = SdmmcTuningResult { mode: SdmmcSpeedMode::DefaultSpeed25, tuned_tap: base_tap, window_size: 0 };
    if !sd.bus().is_live() || !use_4bit || max_khz < 50_000 { return ds; }

    if is_1v8 {
        if let Ok(caps) = switch_func_64(sd, 0x00FF_FFFF) {
            let modes = caps[13];
            for (bit, mode_val, speed) in [
                (0x08u8, 3u8, SdmmcSpeedMode::UhsSdr104),
                (0x04u8, 2u8, SdmmcSpeedMode::UhsSdr50),
            ] {
                if (modes & bit) != 0 && negotiate_cmd6_access_mode(sd, mode_val) {
                    apply_speed_clock(sd, speed, true);
                    if let Ok(tuned) = execute_cmd19_tuning(sd, speed)
                        && sd.send_cmd(13, (sd.rca() as u32) << 16, 0x1A, false).is_ok()
                    {
                        return tuned;
                    }
                    clear_stale_errors(sd);
                    apply_speed_clock(sd, SdmmcSpeedMode::DefaultSpeed25, true);
                }
            }
            if (modes & 0x02) != 0 && negotiate_cmd6_access_mode(sd, 1) {
                apply_speed_clock(sd, SdmmcSpeedMode::UhsSdr25, true);
                return SdmmcTuningResult { mode: SdmmcSpeedMode::UhsSdr25, tuned_tap: base_tap, window_size: 0 };
            }
        }
        clear_stale_errors(sd);
        apply_speed_clock(sd, SdmmcSpeedMode::DefaultSpeed25, true);
        return ds;
    }

    if negotiate_cmd6_access_mode(sd, 1) {
        apply_speed_clock(sd, SdmmcSpeedMode::HighSpeed50, false);
        return SdmmcTuningResult { mode: SdmmcSpeedMode::HighSpeed50, tuned_tap: base_tap, window_size: 0 };
    }
    clear_stale_errors(sd);
    apply_speed_clock(sd, SdmmcSpeedMode::DefaultSpeed25, false);
    ds
}
