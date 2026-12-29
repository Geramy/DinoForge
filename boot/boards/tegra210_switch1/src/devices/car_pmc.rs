//! Tegra X1 (`T210` / `T210B01`) CAR, PMC, FLOW_CTLR, and SB controller.
//!
//! Consumes `BootStageConfig` controller bases and memory-training strap metadata
//! without hardcoding board constants.

use crate::devices::regs::*;
use boot_stage_core::config::{BootStageConfig, SocRevision};
use kernel_driver_kit::mmio::MmioRegion;

#[inline]
pub const fn opt_mmio(base: u64) -> Option<MmioRegion> {
    if base != 0 {
        Some(MmioRegion::new(base))
    } else {
        None
    }
}

/// Optional MMIO bindings for clock, power, reset, and strap hardware.
#[derive(Debug, Clone, Copy)]
pub struct CarPmcMmioConfig {
    pub car: Option<MmioRegion>,
    pub pmc: Option<MmioRegion>,
    pub flow: Option<MmioRegion>,
    pub sb: Option<MmioRegion>,
    pub apb_misc: Option<MmioRegion>,
    pub fuse: Option<MmioRegion>,
    pub strap_gpio: Option<MmioRegion>,
    pub strap_mask: u8,
    pub configured_soc: SocRevision,
}

impl CarPmcMmioConfig {
    /// Builds MMIO windows directly from `BootStageConfig` and auxiliary FDT/platform bases.
    pub const fn from_boot_config(
        cfg: &BootStageConfig,
        flow_base: u64,
        sb_base: u64,
        apb_misc_base: u64,
        fuse_base: u64,
    ) -> Self {
        Self {
            car: opt_mmio(cfg.car_base),
            pmc: opt_mmio(cfg.pmc_base),
            flow: opt_mmio(flow_base),
            sb: opt_mmio(sb_base),
            apb_misc: opt_mmio(apb_misc_base),
            fuse: opt_mmio(fuse_base),
            strap_gpio: opt_mmio(cfg.memory_training.strap_gpio_base),
            strap_mask: cfg.memory_training.strap_mask,
            configured_soc: cfg.soc_rev,
        }
    }

    pub const fn detached(configured_soc: SocRevision) -> Self {
        Self {
            car: None,
            pmc: None,
            flow: None,
            sb: None,
            apb_misc: None,
            fuse: None,
            strap_gpio: None,
            strap_mask: 0x0F,
            configured_soc,
        }
    }
}

/// Controls Tegra X1 clocks, resets, powergates, SoC/strap probing, and CCPLEX launch.
pub struct CarPmcController {
    mmio: CarPmcMmioConfig,
    soc_rev: SocRevision,
    strap_id: u8,
    reg_writes: u64,
}

impl CarPmcController {
    pub fn new(mmio: CarPmcMmioConfig) -> Self {
        let soc_rev = Self::probe_soc_rev(&mmio);
        let strap_id = Self::probe_strap_id(&mmio);
        Self {
            mmio,
            soc_rev,
            strap_id,
            reg_writes: 0,
        }
    }

    fn probe_soc_rev(mmio: &CarPmcMmioConfig) -> SocRevision {
        if let Some(apb) = mmio.apb_misc {
            let hidrev = apb.read32(APB_MISC_GP_HIDREV);
            let chip_id = (hidrev >> HIDREV_CHIP_ID_SHIFT) & HIDREV_CHIP_ID_MASK;
            let major = (hidrev >> HIDREV_MAJOR_REV_SHIFT) & HIDREV_MAJOR_REV_MASK;
            if chip_id == HIDREV_CHIP_ID_T210 {
                if major == HIDREV_MAJOR_MARIKO {
                    return SocRevision::T210B01;
                }
                if major == HIDREV_MAJOR_ERISTA {
                    return SocRevision::T210;
                }
            }
        }
        if let Some(fuse) = mmio.fuse {
            let sku = fuse.read32(FUSE_SKU_INFO) & 0xFF;
            if sku == FUSE_SKU_T210B01_MARIKO {
                return SocRevision::T210B01;
            }
        }
        mmio.configured_soc
    }

    fn probe_strap_id(mmio: &CarPmcMmioConfig) -> u8 {
        let mask = if mmio.strap_mask == 0 { 0x0F } else { mmio.strap_mask };
        if let Some(gpio) = mmio.strap_gpio {
            let raw = gpio.read32(0);
            return (raw as u8) & mask;
        }
        if let Some(pmc) = mmio.pmc {
            let raw = pmc.read32(PMC_STRAPPING_OPT_A);
            return ((raw >> PMC_STRAPPING_SDRAM_SHIFT) as u8) & mask;
        }
        0
    }

    pub const fn soc_rev(&self) -> SocRevision {
        self.soc_rev
    }

    pub const fn strap_id(&self) -> u8 {
        self.strap_id
    }

    pub const fn reg_writes(&self) -> u64 {
        self.reg_writes
    }

    #[inline]
    fn wr(&mut self, region: Option<MmioRegion>, off: u64, val: u32) {
        if let Some(m) = region {
            m.write32(off, val);
        }
        self.reg_writes = self.reg_writes.saturating_add(1);
    }

    #[inline]
    fn rd(&self, region: Option<MmioRegion>, off: u64) -> u32 {
        region.map(|m| m.read32(off)).unwrap_or(0)
    }

    /// Ungates a PMC power partition if currently powered down.
    pub fn ungate_partition(&mut self, partid: u32) -> bool {
        let bit = 1u32 << (partid & 31);
        if (self.rd(self.mmio.pmc, PMC_PWRGATE_STATUS) & bit) != 0 {
            return true;
        }
        self.wr(self.mmio.pmc, PMC_PWRGATE_TOGGLE, PMC_PWRGATE_START | partid);
        if self.mmio.pmc.is_none() {
            return true;
        }
        for _ in 0..10_000 {
            if (self.rd(self.mmio.pmc, PMC_PWRGATE_STATUS) & bit) != 0 {
                return true;
            }
        }
        false
    }

    /// Enables PLLP/PLLX and peripheral clocks/resets for UART, I2C1/I2C5, SDMMC1, MC/EMC, DC0/DSI.
    pub fn enable_peripheral_clocks(&mut self) {
        self.wr(self.mmio.car, CAR_PLLP_BASE, CAR_PLL_ENABLE | (0x15 << 8) | 0x01);
        self.wr(self.mmio.car, CAR_PLLX_BASE, CAR_PLL_ENABLE | (0x35 << 8) | 0x01);
        self.wr(self.mmio.car, CAR_SCLK_BURST_POLICY, 0x2000_3333);
        self.wr(self.mmio.car, CAR_SUPER_SCLK_DIVIDER, 0x8000_0000);

        let dev_l = CAR_DEV_L_UARTA | CAR_DEV_L_I2C1 | CAR_DEV_L_SDMMC1 | CAR_DEV_L_DISP1;
        let dev_h = CAR_DEV_H_MC | CAR_DEV_H_EMC | CAR_DEV_H_I2C5 | CAR_DEV_H_DSI;

        self.wr(self.mmio.car, CAR_RST_DEV_L_SET, dev_l);
        self.wr(self.mmio.car, CAR_RST_DEV_H_SET, dev_h);
        self.wr(self.mmio.car, CAR_CLK_ENB_L_SET, dev_l);
        self.wr(self.mmio.car, CAR_CLK_ENB_H_SET, dev_h);

        self.wr(self.mmio.car, CAR_CLK_SOURCE_UARTA, 0x0000_0000);
        self.wr(self.mmio.car, CAR_CLK_SOURCE_I2C1, 0x0000_0004);
        self.wr(self.mmio.car, CAR_CLK_SOURCE_I2C5, 0x0000_0004);
        self.wr(self.mmio.car, CAR_CLK_SOURCE_SDMMC1, 0x0000_0008);
        self.wr(self.mmio.car, CAR_CLK_SOURCE_DISP1, 0x0000_0000);

        self.wr(self.mmio.car, CAR_RST_DEV_L_CLR, dev_l);
        self.wr(self.mmio.car, CAR_RST_DEV_H_CLR, dev_h);

        let _ = self.ungate_partition(PMC_PARTID_DISA);
        let _ = self.ungate_partition(PMC_PARTID_SOR);
    }

    /// Enables only the display domains that BPMP Stage-0 leaves gated.
    /// Safe for Stage-1 in DRAM: no PLL, MC, EMC, or DRAM clock/reset writes.
    pub fn enable_stage1_display_clocks(&mut self) -> Result<(), &'static str> {
        self.wr(self.mmio.car, CAR_RST_DEV_L_SET, CAR_DEV_L_DISP1);
        self.wr(self.mmio.car, CAR_RST_DEV_H_SET, CAR_DEV_H_DSI);
        self.wr(self.mmio.car, CAR_CLK_ENB_L_SET, CAR_DEV_L_DISP1);
        self.wr(self.mmio.car, CAR_CLK_ENB_H_SET, CAR_DEV_H_DSI);
        self.wr(self.mmio.car, CAR_CLK_SOURCE_DISP1, 0x0000_0000);
        self.wr(self.mmio.car, CAR_RST_DEV_L_CLR, CAR_DEV_L_DISP1);
        self.wr(self.mmio.car, CAR_RST_DEV_H_CLR, CAR_DEV_H_DSI);
        if !self.ungate_partition(PMC_PARTID_DISA) || !self.ungate_partition(PMC_PARTID_SOR) {
            return Err("display PMC partition ungate timeout");
        }
        Ok(())
    }

    /// Programs `SB_AA64_RESET_{LOW,HIGH}` and releases CCPLEX Cortex-A57 Core 0 in AArch64 EL3.
    pub fn reset_and_launch_ccplex(&mut self, entry_phys: u64) -> Result<(), &'static str> {
        if entry_phys == 0 || (entry_phys & 0x3) != 0 {
            return Err("invalid CCPLEX AArch64 reset vector alignment");
        }
        self.wr(self.mmio.sb, SB_AA64_RESET_LOW, (entry_phys as u32) | 0x1);
        self.wr(self.mmio.sb, SB_AA64_RESET_HIGH, (entry_phys >> 32) as u32);
        self.wr(self.mmio.car, CAR_CCLK_BURST_POLICY, 0x2000_8888);
        self.wr(self.mmio.car, CAR_SUPER_CCLK_DIVIDER, 0x8000_0000);

        self.wr(self.mmio.car, CAR_RST_CPUG_CMPLX_SET, 0x2000_000F);
        if !self.ungate_partition(PMC_PARTID_CRAIL) {
            return Err("PMC CRAIL ungate timeout");
        }
        if !self.ungate_partition(PMC_PARTID_CE0) {
            return Err("PMC CE0 ungate timeout");
        }
        self.wr(self.mmio.car, CAR_CLK_CPUG_CMPLX_SET, 0x2000_0001);
        self.wr(self.mmio.car, CAR_CPU_SOFTRST_CTRL2, 0x0000_0000);
        self.wr(self.mmio.car, CAR_RST_CPUG_CMPLX_CLR, 0x2000_0001);

        self.wr(self.mmio.flow, FLOW_CTLR_CPU0_CSR, 0x0000_0000);
        self.wr(self.mmio.flow, FLOW_CTLR_HALT_CPU0_EVENTS, 0x0000_0000);
        Ok(())
    }

    /// Powers up and releases secondary Cortex-A57 core `core_id` (`1..=3`).
    pub fn launch_secondary_core(&mut self, core_id: u8) -> Result<(), &'static str> {
        let (partid, halt_off, csr_off) = match core_id {
            1 => (PMC_PARTID_CE1, FLOW_CTLR_HALT_CPU1_EVENTS, FLOW_CTLR_CPU1_CSR),
            2 => (PMC_PARTID_CE2, FLOW_CTLR_HALT_CPU2_EVENTS, FLOW_CTLR_CPU2_CSR),
            3 => (PMC_PARTID_CE3, FLOW_CTLR_HALT_CPU3_EVENTS, FLOW_CTLR_CPU3_CSR),
            _ => return Err("invalid secondary core id (expected 1..=3)"),
        };
        if !self.ungate_partition(partid) {
            return Err("PMC secondary core ungate timeout");
        }
        let bit = 1u32 << core_id;
        self.wr(self.mmio.car, CAR_CLK_CPUG_CMPLX_SET, bit);
        self.wr(self.mmio.car, CAR_RST_CPUG_CMPLX_CLR, bit);
        self.wr(self.mmio.flow, csr_off, 0);
        self.wr(self.mmio.flow, halt_off, 0);
        Ok(())
    }
}
