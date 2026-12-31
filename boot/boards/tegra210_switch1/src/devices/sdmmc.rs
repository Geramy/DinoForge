//! Profile-driven Tegra X1 `SDMMC1` SDHCI microSD controller implementing `boot_stage_core::BlockSource`.
//!
//! Supports Tegra210 vendor pad auto-calibration, `CMD11` 1.8V UHS-I switching, `CMD6` speed
//! negotiation + `CMD19` 128-tap tuning (`SDR104 -> SDR50 -> HS50 -> DS25`), and `CMD17`/`CMD18`
//! + Auto-CMD12 PIO reads with strict `INT_BRR` clear-before-FIFO-drain ordering.

use crate::devices::car_pmc::opt_mmio;
use crate::devices::pmic::{MAX77620_REG_LDO2_CFG, TegraI2cController};
pub use crate::devices::regs::{
    SDHCI_ARGUMENT, SDHCI_BLOCK_COUNT, SDHCI_BLOCK_SIZE, SDHCI_BUF_DATA_PORT,
    SDHCI_BUFFER_READ_READY, SDHCI_CLK_CTRL, SDHCI_CMD, SDHCI_CMD_INHIBIT, SDHCI_CTRL2_EXEC_TUNING,
    SDHCI_CTRL2_TUNED_CLK, SDHCI_CTRL2_UHS_MASK, SDHCI_CTRL2_UHS_SDR12, SDHCI_CTRL2_UHS_SDR25,
    SDHCI_CTRL2_UHS_SDR50, SDHCI_CTRL2_UHS_SDR104, SDHCI_CTRL2_VDD_180, SDHCI_DATA_INHIBIT,
    SDHCI_DATA_LVL_MASK, SDHCI_DMA_ADDR, SDHCI_HOST_4BIT, SDHCI_HOST_CTRL, SDHCI_HOST_CTRL2,
    SDHCI_HOST_HIGHSPEED, SDHCI_INT_CMD_COMPLETE, SDHCI_INT_ERR_MASK, SDHCI_INT_SIG_EN,
    SDHCI_INT_STATUS, SDHCI_INT_STATUS_EN, SDHCI_INT_XFER_COMPLETE, SDHCI_PRESENT_STATE,
    SDHCI_PWR_CTRL, SDHCI_PWR_ON_1V8, SDHCI_PWR_ON_3V3, SDHCI_RESET_ALL, SDHCI_RESET_CMD,
    SDHCI_RESET_DAT, SDHCI_RESPONSE_0, SDHCI_RESPONSE_1, SDHCI_RESPONSE_2, SDHCI_RESPONSE_3,
    SDHCI_SW_RESET, SDHCI_TIMEOUT_CTRL, SDHCI_XFER_MODE, SDHCI_XFER_MULTI_READ_ACMD12,
    SDHCI_XFER_SINGLE_READ, TEGRA_AUTOCAL_ACTIVE, TEGRA_AUTOCAL_ENABLE, TEGRA_AUTOCAL_START,
    TEGRA_PADCTRL_E_INPUT_PWRD, TEGRA_SDMMC_AUTO_CAL_CONFIG, TEGRA_SDMMC_AUTO_CAL_STATUS,
    TEGRA_SDMMC_IOSPARE, TEGRA_SDMMC_SDMEMCOMPPADCTRL, TEGRA_SDMMC_VENDOR_CLOCK_CNTRL,
    TEGRA_SDMMC_VENDOR_SYS_SW_CNTRL, TEGRA_SDMMC_VENIOTRIMCTL, TEGRA_SDMMC_VENTUNCTL0,
    TEGRA_SDMMC_VENTUNCTL1, TEGRA_TUNING_TAP_HW_UPDATED,
};
use crate::devices::regs::{
    APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL, CAR_CLK_SOURCE_SDMMC1, PINMUX_AUX_SDMMC1_CLK,
    PINMUX_AUX_SDMMC1_CMD, PINMUX_AUX_SDMMC1_DAT0, PINMUX_AUX_SDMMC1_DAT1,
    PINMUX_AUX_SDMMC1_DAT2, PINMUX_AUX_SDMMC1_DAT3, PMC_PWR_DET, PMC_PWR_DET_VAL,
    PMC_SDMMC1_IO_RAIL_BIT,
};
use crate::devices::sdmmc_tuning::{
    CAR_CLK_SRC_SDMMC1_DS25, SdmmcSpeedMode, SdmmcTuningResult, calibrate_tegra_pads, default_tap,
    switch_signal_voltage_1v8, train_card_speed,
};
use boot_stage_core::config::{BootStageConfig, BootStorageConfig, SocRevision};
use boot_stage_core::fat32::BlockSource;
use kernel_driver_kit::mmio::MmioRegion;

const TEGRA_SDMMC1_PHYS: u64 = 0x700B_0000;
const TEGRA_TMRUS_CNTR_1US: u64 = 0x6000_5010;
const MAX77620_LDO2_1V8_ENABLE: u8 = 0xD4; // 1.8V enabled (800 mV + 20 * 50 mV | 0xC0)
const PINMUX_SCHMT: u32 = 1 << 12;
const SDHCI_INT_ST_MASK: u32 = 0x027F_00FB; // Standard CMD/DATA/ERR bits (no reserved vendor bits)

/// Static register and platform-rail transport for SDHCI controllers (zero `dyn`).
pub trait SdhciBus {
    fn is_live(&self) -> bool;
    fn read8(&mut self, off: u64) -> u8;
    fn write8(&mut self, off: u64, val: u8);
    fn read16(&mut self, off: u64) -> u16;
    fn write16(&mut self, off: u64, val: u16);
    fn read32(&mut self, off: u64) -> u32;
    fn write32(&mut self, off: u64, val: u32);
    fn supports_1v8_switch(&self) -> bool { false }
    fn switch_vddio_1v8(&mut self) -> Result<(), &'static str> { Err("1.8V VDDIO switch unsupported") }
    fn set_car_clk_source(&mut self, _clk_src: u32) {}
    fn apb_pad_fallback(&mut self, _is_1v8: bool, _is_t210b01: bool) {}
    fn is_t210b01(&self) -> bool { false }
    fn delay_us(&mut self, _us: u32) {}
}

/// Auxiliary Tegra210 MMIO coordinates used by live `SDMMC1` (`0x700B_0000`) speed training.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TegraSdmmcAux {
    pub car_base: u64,
    pub pmc_base: u64,
    pub pmic_i2c_base: u64,
    pub pmic_addr: u8,
    pub pinmux_base: u64,
    pub apb_misc_base: u64,
    pub is_t210b01: bool,
    pub is_tegra_sdmmc1: bool,
}

impl TegraSdmmcAux {
    pub const fn detached() -> Self {
        Self {
            car_base: 0, pmc_base: 0, pmic_i2c_base: 0, pmic_addr: 0,
            pinmux_base: 0, apb_misc_base: 0, is_t210b01: false, is_tegra_sdmmc1: false,
        }
    }
}

/// Live `MmioRegion` (or `None` detached) SDHCI register bus with Tegra210 clock/rail hooks.
#[derive(Clone, Copy)]
pub struct MmioSdhciBus {
    mmio: Option<MmioRegion>,
    aux: TegraSdmmcAux,
}

impl MmioSdhciBus {
    pub const fn new(mmio_base: u64) -> Self {
        let aux = if mmio_base == TEGRA_SDMMC1_PHYS {
            TegraSdmmcAux {
                car_base: 0x6000_6000, pmc_base: 0x7000_E400, pmic_i2c_base: 0x7000_D000,
                pmic_addr: 0x3C, pinmux_base: 0x7000_3000, apb_misc_base: 0x7000_0000,
                is_t210b01: false, is_tegra_sdmmc1: true,
            }
        } else { TegraSdmmcAux::detached() };
        Self { mmio: opt_mmio(mmio_base), aux }
    }

    pub const fn from_config(cfg: &BootStageConfig) -> Self {
        let aux = if cfg.sdmmc_base == TEGRA_SDMMC1_PHYS {
            TegraSdmmcAux {
                car_base: cfg.car_base, pmc_base: cfg.pmc_base, pmic_i2c_base: cfg.pmic_i2c_base,
                pmic_addr: cfg.pmic_addr, pinmux_base: cfg.pinmux_base, apb_misc_base: 0x7000_0000,
                is_t210b01: matches!(cfg.soc_rev, SocRevision::T210B01), is_tegra_sdmmc1: true,
            }
        } else { TegraSdmmcAux::detached() };
        Self { mmio: opt_mmio(cfg.sdmmc_base), aux }
    }

    pub fn set_t210b01(&mut self, is_b01: bool) { self.aux.is_t210b01 = is_b01; }
}

impl SdhciBus for MmioSdhciBus {
    #[inline] fn is_live(&self) -> bool { self.mmio.is_some() }
    #[inline] fn read8(&mut self, off: u64) -> u8 { self.mmio.map(|m| m.read8(off)).unwrap_or(0) }
    #[inline] fn write8(&mut self, off: u64, val: u8) { if let Some(m) = self.mmio { m.write8(off, val); } }
    #[inline] fn read16(&mut self, off: u64) -> u16 { self.mmio.map(|m| m.read16(off)).unwrap_or(0) }
    #[inline] fn write16(&mut self, off: u64, val: u16) { if let Some(m) = self.mmio { m.write16(off, val); } }
    #[inline] fn read32(&mut self, off: u64) -> u32 { self.mmio.map(|m| m.read32(off)).unwrap_or(0) }
    #[inline] fn write32(&mut self, off: u64, val: u32) { if let Some(m) = self.mmio { m.write32(off, val); } }
    #[inline] fn is_t210b01(&self) -> bool { self.aux.is_t210b01 }

    fn supports_1v8_switch(&self) -> bool {
        self.mmio.is_some() && self.aux.is_tegra_sdmmc1 && self.aux.pmc_base != 0
            && self.aux.pmic_i2c_base != 0 && self.aux.pmic_addr != 0
    }

    fn switch_vddio_1v8(&mut self) -> Result<(), &'static str> {
        if !self.supports_1v8_switch() { return Err("SDMMC1 1.8V rail switch unavailable"); }
        let mut i2c = TegraI2cController::new(self.aux.pmic_i2c_base);
        i2c.write_reg(self.aux.pmic_addr, MAX77620_REG_LDO2_CFG, MAX77620_LDO2_1V8_ENABLE)?;
        self.delay_us(5_000);

        let pmc = MmioRegion::new(self.aux.pmc_base);
        pmc.write32(PMC_PWR_DET, pmc.read32(PMC_PWR_DET) | PMC_SDMMC1_IO_RAIL_BIT);
        pmc.write32(PMC_PWR_DET_VAL, pmc.read32(PMC_PWR_DET_VAL) & !PMC_SDMMC1_IO_RAIL_BIT);
        let _ = pmc.read32(PMC_PWR_DET_VAL);

        if self.aux.pinmux_base != 0 {
            let pmx = MmioRegion::new(self.aux.pinmux_base);
            for off in [
                PINMUX_AUX_SDMMC1_CLK, PINMUX_AUX_SDMMC1_CMD, PINMUX_AUX_SDMMC1_DAT3,
                PINMUX_AUX_SDMMC1_DAT2, PINMUX_AUX_SDMMC1_DAT1, PINMUX_AUX_SDMMC1_DAT0,
            ] { pmx.write32(off, pmx.read32(off) | PINMUX_SCHMT); }
        }
        Ok(())
    }

    fn set_car_clk_source(&mut self, clk_src: u32) {
        if self.aux.car_base != 0 {
            let car = MmioRegion::new(self.aux.car_base);
            // Gate SDMMC1 clock (CAR_CLK_ENB_L bit 14) while changing divider per Tegra210 clock.c.
            car.write32(0x324, 1 << 14); // CLK_ENB_L_CLR
            car.write32(CAR_CLK_SOURCE_SDMMC1, clk_src);
            car.write32(0x320, 1 << 14); // CLK_ENB_L_SET
            let _ = car.read32(0x300); // RST_DEV_L_SET commit readback
        }
    }

    fn apb_pad_fallback(&mut self, is_1v8: bool, is_t210b01: bool) {
        if self.aux.apb_misc_base != 0 {
            let apb = MmioRegion::new(self.aux.apb_misc_base);
            let code = if is_t210b01 { 0x808 } else if is_1v8 { 0xB0F } else { 0xC0C };
            let cur = apb.read32(APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL) & 0xF808_0FFF;
            apb.write32(APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL, cur | (code << 12));
            let _ = apb.read32(APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL);
        }
    }

    fn delay_us(&mut self, us: u32) {
        if !self.aux.is_tegra_sdmmc1 || us == 0 { return; }
        let tmr = MmioRegion::new(TEGRA_TMRUS_CNTR_1US);
        let (start, limit, mut ticked, mut spins) = (tmr.read32(0), us.saturating_mul(2048).saturating_add(65_536), false, 0u32);
        while tmr.read32(0).wrapping_sub(start) < us {
            if tmr.read32(0) != start { ticked = true; }
            spins = spins.wrapping_add(1);
            if (!ticked && spins >= 20_000) || spins >= limit { break; }
        }
    }
}

/// Tegra210 `SDMMC1` microSDXC host controller driven by `BootStageConfig` (zero `dyn`).
#[derive(Clone, Copy)]
pub struct TegraSdmmc<B: SdhciBus = MmioSdhciBus> {
    bus: B,
    rca: u16,
    sdhc: bool,
    initialized: bool,
    tuning: SdmmcTuningResult,
    writes: u64,
}

/// Default live-MMIO `SDMMC1` host controller alias.
pub type TegraSdmmc1 = TegraSdmmc<MmioSdhciBus>;

impl TegraSdmmc<MmioSdhciBus> {
    pub const fn new(mmio_base: u64) -> Self { Self::with_bus(MmioSdhciBus::new(mmio_base)) }
    pub const fn from_config(cfg: &BootStageConfig) -> Self { Self::with_bus(MmioSdhciBus::from_config(cfg)) }
    pub fn set_soc_rev(&mut self, rev: SocRevision) { self.bus.set_t210b01(rev == SocRevision::T210B01); }
}

impl<B: SdhciBus> TegraSdmmc<B> {
    pub const fn with_bus(bus: B) -> Self {
        Self {
            bus, rca: 0, sdhc: true, initialized: false, writes: 0,
            tuning: SdmmcTuningResult { mode: SdmmcSpeedMode::DefaultSpeed25, tuned_tap: 4, window_size: 0 },
        }
    }
    pub const fn bus(&self) -> &B { &self.bus }
    pub fn bus_mut(&mut self) -> &mut B { &mut self.bus }
    pub const fn is_initialized(&self) -> bool { self.initialized }
    pub const fn rca(&self) -> u16 { self.rca }
    pub const fn is_sdhc(&self) -> bool { self.sdhc }
    pub const fn speed_mode(&self) -> SdmmcSpeedMode { self.tuning.mode }
    pub const fn tuning_result(&self) -> SdmmcTuningResult { self.tuning }
    pub const fn writes(&self) -> u64 { self.writes }

    #[inline] pub(crate) fn wr8(&mut self, off: u64, val: u8) { self.bus.write8(off, val); self.writes = self.writes.saturating_add(1); }
    #[inline] pub(crate) fn wr16(&mut self, off: u64, val: u16) { self.bus.write16(off, val); self.writes = self.writes.saturating_add(1); }
    #[inline] pub(crate) fn wr32(&mut self, off: u64, val: u32) { self.bus.write32(off, val); self.writes = self.writes.saturating_add(1); }
    #[inline] pub(crate) fn rd8(&mut self, off: u64) -> u8 { self.bus.read8(off) }
    #[inline] pub(crate) fn rd16(&mut self, off: u64) -> u16 { self.bus.read16(off) }
    #[inline] pub(crate) fn rd32(&mut self, off: u64) -> u32 { self.bus.read32(off) }

    pub(crate) fn reset_cmd_dat(&mut self) {
        self.wr8(SDHCI_SW_RESET, SDHCI_RESET_CMD | SDHCI_RESET_DAT);
        if self.bus.is_live() {
            for _ in 0..4_000 { if (self.rd8(SDHCI_SW_RESET) & (SDHCI_RESET_CMD | SDHCI_RESET_DAT)) == 0 { break; } }
        }
    }

    pub(crate) fn set_clock(&mut self, div: u16) {
        let cur = self.rd16(SDHCI_CLK_CTRL) & !0x0004;
        self.wr16(SDHCI_CLK_CTRL, cur);
        self.wr16(SDHCI_CLK_CTRL, ((div & 0xFF) << 8) | 0x0001);
        if self.bus.is_live() {
            for _ in 0..4_000 { if (self.rd16(SDHCI_CLK_CTRL) & 0x0002) != 0 { break; } }
        }
        self.wr16(SDHCI_CLK_CTRL, ((div & 0xFF) << 8) | 0x0005);
        let _ = self.rd16(SDHCI_CLK_CTRL);
    }

    pub(crate) fn wait_int(&mut self, flag: u32, err_msg: &'static str) -> Result<u32, &'static str> {
        for _ in 0..100_000 {
            let st = self.rd32(SDHCI_INT_STATUS);
            if (st & SDHCI_INT_ERR_MASK) != 0 {
                self.wr32(SDHCI_INT_STATUS, st);
                self.reset_cmd_dat();
                return Err(err_msg);
            }
            if (st & flag) != 0 { return Ok(st); }
        }
        self.reset_cmd_dat();
        Err(err_msg)
    }

    pub(crate) fn send_cmd(
        &mut self, cmd_idx: u8, arg: u32, flags: u16, has_data: bool,
    ) -> Result<[u32; 4], &'static str> {
        let is_r1b = (flags & 0x03) == 0x03;
        if self.bus.is_live() {
            let inhibit = if has_data || is_r1b { SDHCI_CMD_INHIBIT | SDHCI_DATA_INHIBIT } else { SDHCI_CMD_INHIBIT };
            for _ in 0..50_000 { if (self.rd32(SDHCI_PRESENT_STATE) & inhibit) == 0 { break; } }
        }
        let stale = self.rd32(SDHCI_INT_STATUS);
        if stale != 0 { self.wr32(SDHCI_INT_STATUS, stale); }
        if !has_data { self.wr16(SDHCI_XFER_MODE, 0); }
        self.wr32(SDHCI_ARGUMENT, arg);
        self.wr16(SDHCI_CMD, (((cmd_idx as u16) & 0x3F) << 8) | (flags & 0xFF));

        if !self.bus.is_live() {
            let r0 = match cmd_idx { 8 => 0x0000_01AA, 41 => 0xC0FF_8000, 3 => 0x0001_0000, _ => 0 };
            return Ok([r0, 0, 0, 0]);
        }
        self.wait_int(SDHCI_INT_CMD_COMPLETE, "SDMMC1 command error")?;
        if is_r1b {
            for _ in 0..50_000 {
                if (self.rd32(SDHCI_INT_STATUS) & SDHCI_INT_XFER_COMPLETE) != 0 || (self.rd32(SDHCI_PRESENT_STATE) & SDHCI_DATA_INHIBIT) == 0 { break; }
            }
            self.wr32(SDHCI_INT_STATUS, SDHCI_INT_CMD_COMPLETE | SDHCI_INT_XFER_COMPLETE);
        } else if !has_data { self.wr32(SDHCI_INT_STATUS, SDHCI_INT_CMD_COMPLETE); }
        Ok([self.rd32(SDHCI_RESPONSE_0), self.rd32(SDHCI_RESPONSE_1), self.rd32(SDHCI_RESPONSE_2), self.rd32(SDHCI_RESPONSE_3)])
    }

    /// Initializes SDMMC1 with exact Tegra210 pad autocal and full speed negotiation
    /// (`UHS-I SDR104 -> SDR50 -> HS50 -> DS25`), never enabling High-Speed without `CMD6`.
    pub fn init_card(&mut self, storage_cfg: &BootStorageConfig) -> Result<(), &'static str> {
        self.wr8(SDHCI_SW_RESET, SDHCI_RESET_ALL);
        if self.bus.is_live() {
            for _ in 0..10_000 { if (self.rd8(SDHCI_SW_RESET) & SDHCI_RESET_ALL) == 0 { break; } }
        }
        calibrate_tegra_pads(self, false);

        self.wr8(SDHCI_PWR_CTRL, SDHCI_PWR_ON_3V3 & !1);
        self.wr8(SDHCI_PWR_CTRL, SDHCI_PWR_ON_3V3);
        self.wr8(SDHCI_TIMEOUT_CTRL, 0x0E);
        self.bus.set_car_clk_source(CAR_CLK_SRC_SDMMC1_DS25);
        self.set_clock(0x20); // 24.728 MHz / 64 = 386 kHz SD ID clock
        self.wr32(SDHCI_INT_STATUS_EN, SDHCI_INT_ST_MASK);
        self.wr32(SDHCI_INT_SIG_EN, 0x0000_0000);
        self.bus.delay_us(2_000);

        let _ = self.send_cmd(0, 0, 0x00, false)?;
        self.bus.delay_us(1_000);
        let r8 = self.send_cmd(8, 0x0000_01AA, 0x1A, false)?;
        if self.bus.is_live() && (r8[0] & 0xFFF) != 0x1AA {
            return Err("SDMMC1 CMD8 voltage/pattern mismatch");
        }

        let use_4bit = storage_cfg.bus_width >= 4;
        let offer_1v8 = self.bus.supports_1v8_switch() && use_4bit && storage_cfg.max_khz >= 50_000;
        let acmd41_arg = if offer_1v8 { 0x4130_0000 } else { 0x4030_0000 };
        let mut ocr = 0u32;
        for _ in 0..2000 {
            let _ = self.send_cmd(55, 0, 0x1A, false)?;
            let r41 = self.send_cmd(41, acmd41_arg, 0x02, false)?;
            if (r41[0] & (1 << 31)) != 0 { ocr = r41[0]; break; }
            self.bus.delay_us(1_000);
        }
        if (ocr & (1 << 31)) == 0 { return Err("SDMMC1 ACMD41 card power-up timeout"); }
        self.sdhc = (ocr & (1 << 30)) != 0;

        let is_1v8 = offer_1v8 && (ocr & (1 << 24)) != 0 && switch_signal_voltage_1v8(self).is_ok();

        let _ = self.send_cmd(2, 0, 0x09, false)?;
        let r3 = self.send_cmd(3, 0, 0x1A, false)?;
        self.rca = ((r3[0] >> 16) & 0xFFFF) as u16;
        let rca_arg = (self.rca as u32) << 16;

        self.set_clock(0x00); // 24.728 MHz Default Speed before SELECT_CARD
        let _ = self.send_cmd(7, rca_arg, 0x1B, false)?;
        let _ = self.send_cmd(16, 512, 0x1A, false)?;
        let _ = self.send_cmd(55, rca_arg, 0x1A, false).and_then(|_| self.send_cmd(42, 0, 0x1A, false));
        if use_4bit {
            let _ = self.send_cmd(55, rca_arg, 0x1A, false)?;
            let _ = self.send_cmd(6, 0x02, 0x1A, false)?;
        }
        self.wr8(SDHCI_HOST_CTRL, if use_4bit { SDHCI_HOST_4BIT } else { 0 });

        self.tuning = if self.bus.is_live() {
            train_card_speed(self, storage_cfg.max_khz, use_4bit, is_1v8)
        } else {
            SdmmcTuningResult {
                mode: SdmmcSpeedMode::DefaultSpeed25,
                tuned_tap: default_tap(self.bus.is_t210b01()),
                window_size: 0,
            }
        };
        self.initialized = true;
        Ok(())
    }

    /// Reads `count` contiguous 512-byte sectors starting at `lba` using `CMD17` (1 sector)
    /// or `CMD18` + Auto-CMD12 (`count > 1`). Clears `INT_BRR` **before** draining each block.
    pub fn read_sectors(&mut self, lba: u64, count: u16, buf: &mut [u8]) -> Result<(), &'static str> {
        if buf.len() != (count as usize).saturating_mul(512) { return Err("SDMMC1 read_sectors buffer length mismatch"); }
        if !self.initialized { return Err("SDMMC1 read_sectors called before init_card"); }
        if count == 0 { return Ok(()); }

        let addr_arg = if self.sdhc { lba as u32 } else { (lba as u32).saturating_mul(512) };
        let (cmd_idx, xfer_mode) = if count == 1 { (17u8, SDHCI_XFER_SINGLE_READ) } else { (18u8, SDHCI_XFER_MULTI_READ_ACMD12) };
        self.wr16(SDHCI_BLOCK_SIZE, 512);
        self.wr16(SDHCI_BLOCK_COUNT, count);
        self.wr16(SDHCI_XFER_MODE, xfer_mode);
        let _ = self.send_cmd(cmd_idx, addr_arg, 0x3A, true)?;

        if !self.bus.is_live() { buf.fill(0); return Ok(()); }

        let mut xfer_done_seen = false;
        for blk in 0..(count as usize) {
            let st = self.wait_int(SDHCI_BUFFER_READ_READY, "SDMMC1 data read error")?;
            if blk + 1 == count as usize && (st & SDHCI_INT_XFER_COMPLETE) != 0 { xfer_done_seen = true; }
            self.wr32(SDHCI_INT_STATUS, SDHCI_BUFFER_READ_READY);
            let base = blk * 512;
            for i in 0..128 {
                let word = self.rd32(SDHCI_BUF_DATA_PORT);
                buf[base + i * 4..base + i * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        if !xfer_done_seen { self.wait_int(SDHCI_INT_XFER_COMPLETE, "SDMMC1 transfer complete timeout")?; }
        self.wr32(SDHCI_INT_STATUS, SDHCI_INT_CMD_COMPLETE | SDHCI_BUFFER_READ_READY | SDHCI_INT_XFER_COMPLETE);
        Ok(())
    }
}

impl<B: SdhciBus> BlockSource for TegraSdmmc<B> {
    fn sector_size(&self) -> usize { 512 }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        if buf.len() != 512 { return Err("SDMMC1 read_sector requires 512-byte buffer"); }
        self.read_sectors(lba, 1, buf)
    }
    fn read_sectors(&mut self, lba: u64, count: u16, buf: &mut [u8]) -> Result<(), &'static str> {
        self.read_sectors(lba, count, buf)
    }
}
