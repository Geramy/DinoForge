//! Profile-driven Tegra X1 `MC` + `EMC` LPDDR4/LPDDR4X DRAM trainer.
//!
//! Consumes `BootStageConfig` (`mc_base`, `emc_base`, `memory_training`, `ram_profiles`)
//! generically and selects the matching `RamProfile` by hardware strap ID and `SocRevision`.
//! Zero hardcoded Erista/Mariko RAM timing tables live in this crate.

use crate::devices::car_pmc::opt_mmio;
use boot_stage_core::config::{BootStageConfig, RamProfile, RegWrite32, SocRevision};
use kernel_driver_kit::mmio::MmioRegion;

// Tegra210 MC & EMC latch register offsets
pub const MC_EMEM_CFG: u64 = 0x050;
pub const MC_TIMING_CONTROL: u64 = 0x0F8;
pub const EMC_TIMING_CONTROL: u64 = 0x028;

/// Outcome returned by [`EmcMcController::init_from_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DramInitResult {
    pub profile: RamProfile,
    pub dram_base: u64,
    pub dram_size_bytes: u64,
    pub mc_writes: usize,
    pub emc_writes: usize,
}

/// Initializes Tegra X1 `MC` + `EMC` from profile-generated `RamProfile` tables.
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

    /// Reads the DRAM aperture established by BPMP Stage-0 without changing MC or EMC.
    /// Stage-1 runs from that DRAM, so it must never run `init_from_config` again.
    pub fn describe_initialized_dram(
        &self,
        cfg: &BootStageConfig,
        strap_id: u8,
        soc_rev: SocRevision,
    ) -> Result<DramInitResult, &'static str> {
        // Match Stage-0's profile fallback order. The MC aperture, when present, is
        // authoritative for the memory map; profile metadata alone cannot prove training.
        let profile = cfg
            .select_ram_profile(strap_id, soc_rev)
            .or_else(|| cfg.ram_profiles.iter().find(|p| p.soc_rev == soc_rev))
            .or_else(|| cfg.ram_profiles.first())
            .copied()
            .unwrap_or_else(|| RamProfile {
                strap_id,
                soc_rev,
                init_khz: cfg.memory_training.init_khz,
                target_khz: cfg.memory_training.target_khz,
                size_mib: cfg.memory_training.max_size_mib,
                ..RamProfile::empty()
            });
        let configured_size = if profile.size_mib != 0 {
            profile.size_mib
        } else {
            cfg.memory_training.max_size_mib
        };
        let size_mib = self.mc.map(|mc| mc.read32(MC_EMEM_CFG)).unwrap_or(configured_size);
        if size_mib == 0 || size_mib > cfg.memory_training.max_size_mib {
            return Err("initialized DRAM aperture is zero or exceeds board limit");
        }
        Ok(DramInitResult {
            profile,
            dram_base: cfg.memory_training.dram_base,
            dram_size_bytes: (size_mib as u64).saturating_mul(1024 * 1024),
            mc_writes: 0,
            emc_writes: 0,
        })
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

    /// Selects the [`RamProfile`] matching `(strap_id, soc_rev)` from `cfg` and executes its
    /// `mc_timings` + `emc_timings` tables, aperture size (`MC_EMEM_CFG`), and timing latch.
    pub fn init_from_config(
        &mut self,
        cfg: &BootStageConfig,
        strap_id: u8,
        soc_rev: SocRevision,
    ) -> Result<DramInitResult, &'static str> {
        let profile = cfg
            .select_ram_profile(strap_id, soc_rev)
            .copied()
            .unwrap_or_else(|| RamProfile {
                strap_id,
                soc_rev,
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

        let mut mc_writes = self.apply_mc_table(profile.mc_timings);
        self.wr_mc(MC_EMEM_CFG, size_mib);
        mc_writes += 1;

        let mut emc_writes = self.apply_emc_table(profile.emc_timings);
        self.wr_emc(EMC_TIMING_CONTROL, 0x0000_0001);
        self.wr_mc(MC_TIMING_CONTROL, 0x0000_0001);
        emc_writes += 1;
        mc_writes += 1;

        self.initialized = true;
        Ok(DramInitResult {
            profile,
            dram_base: cfg.memory_training.dram_base,
            dram_size_bytes: (size_mib as u64).saturating_mul(1024 * 1024),
            mc_writes,
            emc_writes,
        })
    }
}
