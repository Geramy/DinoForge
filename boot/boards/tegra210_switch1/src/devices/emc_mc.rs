//! Profile-driven Tegra X1 (`T210` / `T210B01`) `MC` + `EMC` LPDDR4/LPDDR4X DRAM trainer.
//!
//! Consumes `BootStageConfig` (`mc_base`, `emc_base`, `memory_training`, `ram_profiles`),
//! resolves the matching `RamProfile` by hardware strap ID (`0..=6`) and `SocRevision`,
//! programs MC carveout/aperture/arbiter + EMC timing/pad-cal + LPDDR4/4X MRW + ZQCAL
//! registers, and latches shadow timings.

use crate::devices::car_pmc::opt_mmio;
use boot_stage_core::config::{
    BootStageConfig, DramType, DramVendor, RamProfile, RegWrite32, SocRevision,
};
use kernel_driver_kit::mmio::MmioRegion;

// Tegra210 MC register offsets (`< 0x200`)
pub const MC_EMEM_CFG: u64 = 0x050;
pub const MC_EMEM_ADR_CFG: u64 = 0x054;
pub const MC_EMEM_ADR_CFG_DEV0: u64 = 0x058;
pub const MC_EMEM_ADR_CFG_DEV1: u64 = 0x05C;
pub const MC_SECURITY_CFG0: u64 = 0x070;
pub const MC_SECURITY_CFG1: u64 = 0x074;
pub const MC_EMEM_ARB_CFG: u64 = 0x090;
pub const MC_EMEM_ARB_OUTSTANDING_REQ: u64 = 0x094;
pub const MC_EMEM_ARB_TIMING_RCD: u64 = 0x098;
pub const MC_EMEM_ARB_TIMING_RP: u64 = 0x09C;
pub const MC_EMEM_ARB_TIMING_RC: u64 = 0x0A0;
pub const MC_EMEM_ARB_TIMING_RAS: u64 = 0x0A4;
pub const MC_EMEM_ARB_TIMING_FAW: u64 = 0x0A8;
pub const MC_EMEM_ARB_TIMING_RRD: u64 = 0x0AC;
pub const MC_EMEM_ARB_TIMING_RAP2PRE: u64 = 0x0B0;
pub const MC_EMEM_ARB_TIMING_WAP2PRE: u64 = 0x0B4;
pub const MC_EMEM_ARB_TIMING_R2R: u64 = 0x0B8;
pub const MC_EMEM_ARB_TIMING_W2W: u64 = 0x0BC;
pub const MC_EMEM_ARB_TIMING_R2W: u64 = 0x0C0;
pub const MC_EMEM_ARB_TIMING_W2R: u64 = 0x0C4;
pub const MC_EMEM_ARB_DA_TURNS: u64 = 0x0D0;
pub const MC_EMEM_ARB_DA_COVERS: u64 = 0x0D4;
pub const MC_EMEM_ARB_MISC0: u64 = 0x0D8;
pub const MC_EMEM_ARB_MISC1: u64 = 0x0DC;
pub const MC_EMEM_ARB_OVERRIDE: u64 = 0x0E8;
pub const MC_TIMING_CONTROL: u64 = 0x0F8;

// Tegra210 MC high-offset registers (`>= 0x200`)
pub const MC_VIDEO_PROTECT_BOM: u64 = 0x648;
pub const MC_VIDEO_PROTECT_SIZE_MB: u64 = 0x64C;
pub const MC_VIDEO_PROTECT_REG_CTRL: u64 = 0x650;
pub const MC_EMEM_CFG_ACCESS_CTRL: u64 = 0x664;
pub const MC_EMEM_ADR_CFG_CHANNEL_MASK: u64 = 0x668;
pub const MC_SECURITY_CFG3: u64 = 0x9BC;

// Tegra210 EMC register offsets (`< 0x200`)
pub const EMC_CFG: u64 = 0x00C;
pub const EMC_ADR_CFG: u64 = 0x010;
pub const EMC_PIN: u64 = 0x024;
pub const EMC_TIMING_CONTROL: u64 = 0x028;
pub const EMC_RC: u64 = 0x02C;
pub const EMC_RFC: u64 = 0x030;
pub const EMC_RAS: u64 = 0x034;
pub const EMC_RP: u64 = 0x038;
pub const EMC_R2W: u64 = 0x03C;
pub const EMC_W2R: u64 = 0x040;
pub const EMC_R2P: u64 = 0x044;
pub const EMC_W2P: u64 = 0x048;
pub const EMC_RD_RCD: u64 = 0x04C;
pub const EMC_WR_RCD: u64 = 0x050;
pub const EMC_RRD: u64 = 0x054;
pub const EMC_REXT: u64 = 0x058;
pub const EMC_WDV: u64 = 0x05C;
pub const EMC_QUSE: u64 = 0x060;
pub const EMC_QRST: u64 = 0x064;
pub const EMC_QSAFE: u64 = 0x068;
pub const EMC_RDV: u64 = 0x06C;
pub const EMC_REFRESH: u64 = 0x070;
pub const EMC_BURST_REFRESH_NUM: u64 = 0x074;
pub const EMC_TXSR: u64 = 0x090;
pub const EMC_TCKE: u64 = 0x094;
pub const EMC_TFAW: u64 = 0x098;
pub const EMC_TRPAB: u64 = 0x09C;
pub const EMC_MRW: u64 = 0x0E8;
pub const EMC_FBIO_CFG5: u64 = 0x104;
pub const EMC_MRS_WAIT_CNT: u64 = 0x128;

// Tegra210 EMC high-offset registers (`>= 0x200`)
pub const EMC_AUTO_CAL_CONFIG: u64 = 0x2A4;
pub const EMC_ZCAL_INTERVAL: u64 = 0x2E0;
pub const EMC_ZCAL_WAIT_CNT: u64 = 0x2E4;
pub const EMC_ZQ_CAL: u64 = 0x2EC;
pub const EMC_CFG_UPDATE: u64 = 0x5F4;

pub const EMC_ZQ_CAL_START_LONG: u32 = 0x0000_0011;
pub const EMC_ZQ_CAL_LATCH: u32 = 0x0000_0003;

const TEGRA210_MC_PHYS: u64 = 0x7001_9000;
const TEGRA210_EMC_PHYS: u64 = 0x7001_B000;

/// Encodes a Tegra210 `EMC_MRW` broadcast command (DEV0 + DEV1) for Mode Register `mr_addr`.
pub const fn encode_mrw(mr_addr: u8, mr_val: u8) -> u32 {
    ((mr_addr as u32) << 16) | (mr_val as u32)
}

/// Decodes Switch 1 DRAM vendor and LPDDR4/LPDDR4X type from `(soc_rev, strap_id)`.
pub const fn dram_vendor_for_strap(soc_rev: SocRevision, strap_id: u8) -> (DramVendor, DramType) {
    let dram_type = match soc_rev {
        SocRevision::T210B01 => DramType::Lpddr4x,
        SocRevision::T210 | SocRevision::Generic => {
            if strap_id >= 4 {
                DramType::Lpddr4x
            } else {
                DramType::Lpddr4
            }
        }
    };
    let vendor = match strap_id {
        0 | 4 => DramVendor::Samsung,
        1 | 3 | 5 => DramVendor::Hynix,
        2 | 6 => DramVendor::Micron,
        _ => DramVendor::Unknown,
    };
    (vendor, dram_type)
}

/// Outcome returned by [`EmcMcController::init_from_config`] / [`EmcMcController::cold_boot_train`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DramInitResult {
    pub profile: RamProfile,
    pub dram_base: u64,
    pub dram_size_bytes: u64,
    pub mc_writes: usize,
    pub emc_writes: usize,
}

/// Initializes Tegra X1 `MC` + `EMC` for cold-boot Erista (`T210`) & Mariko (`T210B01`) LPDDR4/4X.
pub struct EmcMcController {
    mc: Option<MmioRegion>,
    emc: Option<MmioRegion>,
    initialized: bool,
    total_writes: u64,
}

impl EmcMcController {
    pub const fn from_config(cfg: &BootStageConfig) -> Self {
        Self {
            mc: opt_mmio(cfg.mc_base),
            emc: opt_mmio(cfg.emc_base),
            initialized: false,
            total_writes: 0,
        }
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn total_writes(&self) -> u64 {
        self.total_writes
    }

    #[inline]
    fn wr_mc(&mut self, off: u64, val: u32) {
        if let Some(m) = self.mc {
            m.write32(off, val);
        }
        self.total_writes = self.total_writes.saturating_add(1);
    }

    #[inline]
    fn wr_emc(&mut self, off: u64, val: u32) {
        if let Some(m) = self.emc {
            m.write32(off, val);
        }
        self.total_writes = self.total_writes.saturating_add(1);
    }

    fn apply_mc_table(&mut self, table: &[RegWrite32]) -> usize {
        for entry in table {
            self.wr_mc(entry.offset as u64, entry.value);
        }
        table.len()
    }

    fn apply_emc_table(&mut self, table: &[RegWrite32]) -> usize {
        for entry in table {
            self.wr_emc(entry.offset as u64, entry.value);
        }
        table.len()
    }

    /// Selects the [`RamProfile`] matching `(strap_id, soc_rev)` from `cfg` and runs cold-boot
    /// MC + EMC programming. Automatically includes high-offset VPR/ZCAL/ZQCAL registers on live
    /// Tegra210 hardware MMIO (`0x7001_9000` / `0x7001_B000`).
    pub fn init_from_config(
        &mut self,
        cfg: &BootStageConfig,
        strap_id: u8,
        soc_rev: SocRevision,
    ) -> Result<DramInitResult, &'static str> {
        let full_window = cfg.mc_base == TEGRA210_MC_PHYS && cfg.emc_base == TEGRA210_EMC_PHYS;
        self.train_internal(cfg, strap_id, soc_rev, full_window)
    }

    /// Executes full cold-boot Tegra210/T210B01 LPDDR4/LPDDR4X training including high-offset
    /// `MC_VIDEO_PROTECT_*`, `EMC_ZCAL_*`, `EMC_ZQ_CAL`, and `EMC_CFG_UPDATE` registers
    /// (requires `>= 0xA00`-byte MC/EMC MMIO windows).
    pub fn cold_boot_train(
        &mut self,
        cfg: &BootStageConfig,
        strap_id: u8,
        soc_rev: SocRevision,
    ) -> Result<DramInitResult, &'static str> {
        self.train_internal(cfg, strap_id, soc_rev, true)
    }

    fn train_internal(
        &mut self,
        cfg: &BootStageConfig,
        strap_id: u8,
        soc_rev: SocRevision,
        full_window: bool,
    ) -> Result<DramInitResult, &'static str> {
        let (fallback_vendor, fallback_type) = dram_vendor_for_strap(soc_rev, strap_id);
        let profile = cfg
            .select_ram_profile(strap_id, soc_rev)
            .copied()
            .unwrap_or_else(|| RamProfile {
                strap_id,
                soc_rev,
                vendor: fallback_vendor,
                dram_type: fallback_type,
                init_khz: cfg.memory_training.init_khz,
                target_khz: cfg.memory_training.target_khz,
                size_mib: cfg.memory_training.max_size_mib,
                ..RamProfile::empty()
            });

        let size_mib = if profile.size_mib != 0 {
            profile.size_mib
        } else {
            cfg.memory_training.max_size_mib
        };
        if cfg.memory_training.enabled && size_mib == 0 {
            return Err("memory_training enabled with zero DRAM size_mib");
        }

        let is_lpddr4x = profile.dram_type == DramType::Lpddr4x || soc_rev == SocRevision::T210B01;

        let mut mc_writes = self.program_mc_base(size_mib, full_window);
        mc_writes += self.apply_mc_table(profile.mc_timings);
        self.wr_mc(MC_EMEM_CFG, size_mib);
        mc_writes += 1;

        let mut emc_writes = self.program_emc_base(is_lpddr4x, full_window);
        emc_writes += self.issue_lpddr4_mrw(is_lpddr4x);
        emc_writes += self.apply_emc_table(profile.emc_timings);

        if full_window {
            self.wr_emc(EMC_ZQ_CAL, EMC_ZQ_CAL_START_LONG);
            self.wr_emc(EMC_ZQ_CAL, EMC_ZQ_CAL_LATCH);
            self.wr_emc(EMC_ZCAL_INTERVAL, 0x0000_0200);
            self.wr_emc(EMC_CFG_UPDATE, 0x0000_0000);
            emc_writes += 4;
        }

        self.wr_emc(EMC_TIMING_CONTROL, 0x0000_0001);
        self.wr_mc(MC_TIMING_CONTROL, 0x0000_0001);
        emc_writes += 1;
        mc_writes += 1;

        if full_window {
            self.wr_mc(MC_VIDEO_PROTECT_BOM, 0xFFF0_0000);
            self.wr_mc(MC_VIDEO_PROTECT_SIZE_MB, 0x0000_0000);
            self.wr_mc(MC_VIDEO_PROTECT_REG_CTRL, 0x0000_0000);
            mc_writes += 3;
        }

        self.initialized = true;
        Ok(DramInitResult {
            profile,
            dram_base: cfg.memory_training.dram_base,
            dram_size_bytes: (size_mib as u64).saturating_mul(1024 * 1024),
            mc_writes,
            emc_writes,
        })
    }

    fn program_mc_base(&mut self, size_mib: u32, full_window: bool) -> usize {
        let mut count = 0usize;
        if full_window {
            self.wr_mc(MC_EMEM_CFG_ACCESS_CTRL, 0x0000_0000);
            self.wr_mc(MC_SECURITY_CFG3, 0x0000_0000);
            self.wr_mc(MC_EMEM_ADR_CFG_CHANNEL_MASK, 0xFFFF_2400);
            count += 3;
        }
        let mc_base_regs: &[(u64, u32)] = &[
            (MC_SECURITY_CFG0, 0x0000_0000),
            (MC_SECURITY_CFG1, 0x0000_0000),
            (MC_EMEM_ADR_CFG, 0x0000_0001),
            (MC_EMEM_ADR_CFG_DEV0, 0x0008_0303),
            (MC_EMEM_ADR_CFG_DEV1, 0x0008_0303),
            (MC_EMEM_ARB_CFG, 0x0000_000C),
            (MC_EMEM_ARB_OUTSTANDING_REQ, 0x8000_0080),
            (MC_EMEM_ARB_TIMING_RCD, 0x0000_0006),
            (MC_EMEM_ARB_TIMING_RP, 0x0000_0007),
            (MC_EMEM_ARB_TIMING_RC, 0x0000_0016),
            (MC_EMEM_ARB_TIMING_RAS, 0x0000_000F),
            (MC_EMEM_ARB_TIMING_FAW, 0x0000_0010),
            (MC_EMEM_ARB_TIMING_RRD, 0x0000_0004),
            (MC_EMEM_ARB_TIMING_RAP2PRE, 0x0000_0003),
            (MC_EMEM_ARB_TIMING_WAP2PRE, 0x0000_000E),
            (MC_EMEM_ARB_TIMING_R2R, 0x0000_0004),
            (MC_EMEM_ARB_TIMING_W2W, 0x0000_0004),
            (MC_EMEM_ARB_TIMING_R2W, 0x0000_0008),
            (MC_EMEM_ARB_TIMING_W2R, 0x0000_000B),
            (MC_EMEM_ARB_DA_TURNS, 0x0505_0303),
            (MC_EMEM_ARB_DA_COVERS, 0x0013_0B16),
            (MC_EMEM_ARB_MISC0, 0x70EA_1D08),
            (MC_EMEM_ARB_MISC1, 0x2000_0000),
            (MC_EMEM_ARB_OVERRIDE, 0x0000_0001),
            (MC_EMEM_CFG, size_mib),
        ];
        for &(off, val) in mc_base_regs {
            self.wr_mc(off, val);
        }
        count + mc_base_regs.len()
    }

    fn program_emc_base(&mut self, is_lpddr4x: bool, full_window: bool) -> usize {
        let emc_cfg = if is_lpddr4x { 0x7320_0001 } else { 0x7320_0000 };
        let emc_base_regs: &[(u64, u32)] = &[
            (EMC_CFG, emc_cfg),
            (EMC_ADR_CFG, 0x0000_0000),
            (EMC_FBIO_CFG5, 0x0000_0003),
            (EMC_PIN, 0x0000_0107),
            (EMC_RC, 0x0000_0031),
            (EMC_RFC, 0x0000_00B4),
            (EMC_RAS, 0x0000_0018),
            (EMC_RP, 0x0000_000E),
            (EMC_R2W, 0x0000_000D),
            (EMC_W2R, 0x0000_0014),
            (EMC_R2P, 0x0000_0006),
            (EMC_W2P, 0x0000_001A),
            (EMC_RD_RCD, 0x0000_000D),
            (EMC_WR_RCD, 0x0000_000D),
            (EMC_RRD, 0x0000_0007),
            (EMC_REXT, 0x0000_0014),
            (EMC_WDV, 0x0000_0008),
            (EMC_QUSE, 0x0000_000B),
            (EMC_QRST, 0x0000_0006),
            (EMC_QSAFE, 0x0000_000C),
            (EMC_RDV, 0x0000_0013),
            (EMC_REFRESH, 0x0000_030F),
            (EMC_BURST_REFRESH_NUM, 0x0000_0000),
            (EMC_TXSR, 0x0000_00BA),
            (EMC_TCKE, 0x0000_0006),
            (EMC_TFAW, 0x0000_001C),
            (EMC_TRPAB, 0x0000_0011),
            (EMC_MRS_WAIT_CNT, 0x0010_0010),
        ];
        for &(off, val) in emc_base_regs {
            self.wr_emc(off, val);
        }
        let mut count = emc_base_regs.len();
        if full_window {
            self.wr_emc(EMC_AUTO_CAL_CONFIG, 0x2000_0000);
            self.wr_emc(EMC_ZCAL_INTERVAL, 0x0000_0000);
            self.wr_emc(EMC_ZCAL_WAIT_CNT, 0x0000_0100);
            count += 3;
        }
        count
    }

    fn issue_lpddr4_mrw(&mut self, is_lpddr4x: bool) -> usize {
        let (mr3, vref, mr22) = if is_lpddr4x {
            (0x33u8, 0x5Du8, 0x23u8)
        } else {
            (0x31u8, 0x4Du8, 0x00u8)
        };
        let mrws: [(u8, u8); 8] = [
            (13, 0x00),
            (1, 0x04),
            (2, 0x00),
            (3, mr3),
            (11, 0x00),
            (12, vref),
            (14, vref),
            (22, mr22),
        ];
        for &(mr, val) in &mrws {
            self.wr_emc(EMC_MRW, encode_mrw(mr, val));
        }
        mrws.len()
    }
}
