use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

// --- Exact Probed Physical MMIO Bases on SM7635 (`marvel`) ---
pub const CAM_CPAS_BASE: u64 = 0x0AC1_3000;
pub const CAM_TFE_CSID0_BASE: u64 = 0x0AC6_2000;
pub const CAM_TFE_CSID1_BASE: u64 = 0x0AC7_1000;
pub const CAM_TFE_CSID2_BASE: u64 = 0x0AC8_0000;
pub const CAM_CSIPHY0_BASE: u64 = 0x0ACE_4000;
pub const CAM_CSIPHY1_BASE: u64 = 0x0ACE_6000;
pub const CAM_CSIPHY2_BASE: u64 = 0x0ACE_8000;
pub const CAM_CSIPHY3_BASE: u64 = 0x0ACE_A000;

// ============================================================================
// 1. CAM CPAS (Camera Peripheral Access Subsystem — AHB/AXI Bridge + QoS)
// ============================================================================
pub const CPAS_HW_VERSION: u64 = 0x0000;
pub const CPAS_CAMNOC_QOSGEN_MAINCTL_LOW: u64 = 0x0088;
pub const CPAS_CAMNOC_QOSGEN_SHAPER_LOW: u64 = 0x0090;
pub const CPAS_AHB_ARB_CTRL: u64 = 0x0100;
pub const CPAS_AXI_VOTE_BW_LO: u64 = 0x0110;
pub const CPAS_AXI_VOTE_BW_HI: u64 = 0x0114;
pub const CPAS_CAMNOC_URGENCY_LOW: u64 = 0x0120;

/// CamNOC QoS priority presets (priority level + shaper bypass for real-time ISP).
pub const CPAS_QOS_REALTIME_SINGLE: u32 = 0x0000_0303;
pub const CPAS_QOS_REALTIME_DUAL_FUSION: u32 = 0x0000_0606;
pub const CPAS_AHB_ARB_ENABLE: u32 = 0x0000_0001;

/// Qualcomm Camera Peripheral Access Subsystem (CPAS) bridge & CamNOC QoS controller.
#[derive(Debug, Clone, Copy)]
pub struct CamCpas {
    regs: MmioRegion,
    voted_bw_mbps: u32,
    initialized: bool,
}

impl CamCpas {
    pub const fn new(mmio_virt: u64) -> Self {
        Self {
            regs: MmioRegion::new(mmio_virt),
            voted_bw_mbps: 0,
            initialized: false,
        }
    }

    pub const fn mmio_base(&self) -> u64 {
        self.regs.base()
    }

    pub const fn voted_bandwidth_mbps(&self) -> u32 {
        self.voted_bw_mbps
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub fn hw_version(&self) -> u32 {
        self.regs.read32(CPAS_HW_VERSION)
    }

    /// Initializes the CPAS AHB/AXI bridge and programs real-time CamNOC QoS urgency.
    pub fn init_bridge(&mut self, initial_bw_mbps: u32) -> Result<(), HalError> {
        self.regs.write32(CPAS_AHB_ARB_CTRL, CPAS_AHB_ARB_ENABLE);
        self.regs
            .write32(CPAS_CAMNOC_QOSGEN_MAINCTL_LOW, CPAS_QOS_REALTIME_SINGLE);
        self.regs.write32(CPAS_CAMNOC_QOSGEN_SHAPER_LOW, 0x0000_0000);
        self.vote_bandwidth(initial_bw_mbps, false);
        self.initialized = true;
        Ok(())
    }

    /// Updates AXI memory bandwidth vote and CamNOC QoS priority (boosted for Dual-Back fusion).
    pub fn vote_bandwidth(&mut self, bw_mbps: u32, dual_back_fusion: bool) {
        let bw_bps = (bw_mbps as u64) * 1_000_000;
        self.regs.write32(CPAS_AXI_VOTE_BW_LO, bw_bps as u32);
        self.regs
            .write32(CPAS_AXI_VOTE_BW_HI, (bw_bps >> 32) as u32);
        let qos = if dual_back_fusion {
            CPAS_QOS_REALTIME_DUAL_FUSION
        } else {
            CPAS_QOS_REALTIME_SINGLE
        };
        self.regs.write32(CPAS_CAMNOC_QOSGEN_MAINCTL_LOW, qos);
        let urgency = if dual_back_fusion { 0x3333_3333 } else { 0x2222_2222 };
        self.regs.write32(CPAS_CAMNOC_URGENCY_LOW, urgency);
        self.voted_bw_mbps = bw_mbps;
    }
}

// ============================================================================
// 2. MIPI CSI-2 3-Phase / 4-Lane PHY (`csiphy0..3`)
// ============================================================================

/// Physical CSIPHY index on SM7635 (`csiphy0..3`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsiPhyIndex {
    Phy0 = 0,
    Phy1 = 1,
    Phy2 = 2,
    Phy3 = 3,
}

impl CsiPhyIndex {
    pub const fn phys_base(self) -> u64 {
        match self {
            CsiPhyIndex::Phy0 => CAM_CSIPHY0_BASE,
            CsiPhyIndex::Phy1 => CAM_CSIPHY1_BASE,
            CsiPhyIndex::Phy2 => CAM_CSIPHY2_BASE,
            CsiPhyIndex::Phy3 => CAM_CSIPHY3_BASE,
        }
    }
}

/// MIPI CSI-2 physical signaling mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MipiPhyMode {
    /// 4 data lanes + 1 clock lane (1.5–2.5 Gbps/lane)
    DPhy4Lane,
    /// 3-phase C-PHY trios (up to 3 trios × 2.28 bits/symbol)
    CPhy3Phase,
}

// CSIPHY per-lane register offsets (lane stride = 0x100 for lanes 0..=4)
pub const CSIPHY_LN_STRIDE: u64 = 0x0100;
pub const CSIPHY_LN_CFG0: u64 = 0x0000;
pub const CSIPHY_LN_CFG1: u64 = 0x0004;
pub const CSIPHY_LN_CFG2: u64 = 0x0008;
pub const CSIPHY_LN_CFG3_SETTLE: u64 = 0x000C;
pub const CSIPHY_LN_CFG4: u64 = 0x0010;
pub const CSIPHY_LN_CFG5_SKEW_CAL: u64 = 0x0014;
pub const CSIPHY_LN_CFG6: u64 = 0x0018;
pub const CSIPHY_LN_CFG7: u64 = 0x001C;
pub const CSIPHY_LN_CFG8: u64 = 0x0020;

// CSIPHY common control block
pub const CSIPHY_CMN_CTRL0_RESET: u64 = 0x0800;
pub const CSIPHY_CMN_CTRL1: u64 = 0x0804;
pub const CSIPHY_CMN_CTRL2: u64 = 0x0808;
pub const CSIPHY_CMN_CTRL5_LANE_MASK: u64 = 0x0814;
pub const CSIPHY_CMN_CTRL6_MODE: u64 = 0x0818;
pub const CSIPHY_CMN_STATUS0: u64 = 0x0820;

pub const CSIPHY_MODE_DPHY_ENABLE: u32 = 0x0000_0001;
pub const CSIPHY_MODE_CPHY_3PH_ENABLE: u32 = 0x0000_0003;
pub const CSIPHY_SKEW_CAL_ENABLE: u32 = 0x0000_0017;
pub const CSIPHY_SKEW_CAL_BYPASS: u32 = 0x0000_0000;

/// Calibration & link configuration for one Qualcomm MIPI CSI-2 PHY.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsiPhyConfig {
    pub mode: MipiPhyMode,
    /// Bitmask of enabled lanes (e.g., `0x1F` = 4 data lanes + clock lane; `0x07` = 3 C-PHY trios)
    pub lane_mask: u8,
    /// Physical lane-to-logical-lane routing map (4 bits per lane, default `0x3210`)
    pub lane_assign: u16,
    /// Per-lane link rate in Mbps (typically `1500..=2500` Mbps/lane)
    pub data_rate_mbps: u32,
    /// CSIPHY timer clock frequency in MHz (200 MHz on SM7635)
    pub timer_clk_mhz: u32,
}

impl CsiPhyConfig {
    pub const fn dphy_4lane(data_rate_mbps: u32) -> Self {
        Self {
            mode: MipiPhyMode::DPhy4Lane,
            lane_mask: 0x1F,
            lane_assign: 0x3210,
            data_rate_mbps,
            timer_clk_mhz: 200,
        }
    }

    pub const fn cphy_3phase(data_rate_mbps: u32) -> Self {
        Self {
            mode: MipiPhyMode::CPhy3Phase,
            lane_mask: 0x07,
            lane_assign: 0x0210,
            data_rate_mbps,
            timer_clk_mhz: 200,
        }
    }
}

/// Qualcomm MIPI CSI-2 PHY Hardware Controller (`csiphy0..3`).
#[derive(Debug, Clone, Copy)]
pub struct CsiPhy {
    regs: MmioRegion,
    index: CsiPhyIndex,
    enabled: bool,
    active_settle_cnt: u8,
    active_rate_mbps: u32,
}

impl CsiPhy {
    pub const fn new(mmio_virt: u64, index: CsiPhyIndex) -> Self {
        Self {
            regs: MmioRegion::new(mmio_virt),
            index,
            enabled: false,
            active_settle_cnt: 0,
            active_rate_mbps: 0,
        }
    }

    pub const fn index(&self) -> CsiPhyIndex {
        self.index
    }

    pub const fn mmio_base(&self) -> u64 {
        self.regs.base()
    }

    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub const fn active_settle_cnt(&self) -> u8 {
        self.active_settle_cnt
    }

    pub const fn active_rate_mbps(&self) -> u32 {
        self.active_rate_mbps
    }

    /// Computes MIPI `THS-SETTLE` / `T3-PREBEGIN` settle tick count from link data rate and timer clock.
    ///
    /// MIPI D-PHY spec: `85 ns + 6*UI < THS-SETTLE < 145 ns + 10*UI`; midpoint `~115 ns + 8*UI`.
    /// For 1.5–2.5 Gbps/lane at `timer_clk = 200 MHz` (5 ns/tick), yields ~24–25 ticks.
    pub const fn compute_settle_count(
        data_rate_mbps: u32,
        timer_clk_mhz: u32,
        mode: MipiPhyMode,
    ) -> u8 {
        if data_rate_mbps == 0 || timer_clk_mhz == 0 {
            return 20;
        }
        // UI in picoseconds = 1_000_000 / data_rate_mbps
        let ui_ps = 1_000_000u64 / (data_rate_mbps as u64);
        let settle_ps = match mode {
            MipiPhyMode::DPhy4Lane => 115_000u64 + 8 * ui_ps,
            MipiPhyMode::CPhy3Phase => 105_000u64 + 7 * ui_ps,
        };
        // ticks = settle_ps * timer_clk_mhz / 1_000_000
        let ticks = (settle_ps * (timer_clk_mhz as u64) + 500_000) / 1_000_000;
        if ticks < 8 {
            8
        } else if ticks > 0x7F {
            0x7F
        } else {
            ticks as u8
        }
    }

    /// Resets, calibrates, and enables the MIPI CSI-2 PHY for the requested lane mask & link rate.
    pub fn calibrate_and_enable(&mut self, cfg: &CsiPhyConfig) -> Result<u8, HalError> {
        if cfg.lane_mask == 0 || cfg.data_rate_mbps < 200 || cfg.data_rate_mbps > 4500 {
            return Err(HalError::InvalidAlignment);
        }

        // 1. Assert and release CSIPHY common soft reset
        self.regs.write32(CSIPHY_CMN_CTRL0_RESET, 0x01);
        self.regs.write32(CSIPHY_CMN_CTRL0_RESET, 0x00);

        // 2. Program lane mask & physical lane mapping
        self.regs.write32(CSIPHY_CMN_CTRL5_LANE_MASK, cfg.lane_mask as u32);
        self.regs.write32(CSIPHY_CMN_CTRL1, cfg.lane_assign as u32);

        // 3. Compute settle count & skew-calibration (mandatory for D-PHY >= 1.5 Gbps/lane)
        let settle = Self::compute_settle_count(cfg.data_rate_mbps, cfg.timer_clk_mhz, cfg.mode);
        let skew_cal = if cfg.data_rate_mbps >= 1500 {
            CSIPHY_SKEW_CAL_ENABLE
        } else {
            CSIPHY_SKEW_CAL_BYPASS
        };
        let eq_gain: u32 = if cfg.data_rate_mbps >= 2000 { 0x35 } else { 0x23 };

        // 4. Program per-lane analog front-end & calibration registers
        let lane_slots = match cfg.mode {
            MipiPhyMode::DPhy4Lane => 5usize, // 4 data lanes + 1 clock lane
            MipiPhyMode::CPhy3Phase => 3usize, // 3 C-PHY 3-phase trios
        };
        for lane in 0..lane_slots {
            if (cfg.lane_mask & (1u8 << lane)) == 0 {
                continue;
            }
            let lbase = (lane as u64) * CSIPHY_LN_STRIDE;
            let cfg0 = match cfg.mode {
                MipiPhyMode::DPhy4Lane => 0x0000_0001,
                MipiPhyMode::CPhy3Phase => 0x0000_0005, // 3-phase differential trio termination
            };
            let cfg4 = match cfg.mode {
                MipiPhyMode::DPhy4Lane if lane == 4 => 0x0000_0080, // clock lane selector
                MipiPhyMode::CPhy3Phase => 0x0000_0040,             // C-PHY trio clock recovery
                _ => 0x0000_0000,
            };
            self.regs.write32(lbase + CSIPHY_LN_CFG0, cfg0);
            self.regs.write32(lbase + CSIPHY_LN_CFG1, 0x0000_0017);
            self.regs.write32(lbase + CSIPHY_LN_CFG2, eq_gain);
            self.regs.write32(lbase + CSIPHY_LN_CFG3_SETTLE, settle as u32);
            self.regs.write32(lbase + CSIPHY_LN_CFG4, cfg4);
            self.regs.write32(lbase + CSIPHY_LN_CFG5_SKEW_CAL, skew_cal);
            self.regs.write32(lbase + CSIPHY_LN_CFG6, 0x0000_0002);
            self.regs.write32(lbase + CSIPHY_LN_CFG7, 0x0000_0001);
            self.regs.write32(lbase + CSIPHY_LN_CFG8, 0x0000_0001);
        }

        // 5. Enable PHY common mode (D-PHY vs 3-Phase C-PHY)
        let mode_val = match cfg.mode {
            MipiPhyMode::DPhy4Lane => CSIPHY_MODE_DPHY_ENABLE,
            MipiPhyMode::CPhy3Phase => CSIPHY_MODE_CPHY_3PH_ENABLE,
        };
        self.regs.write32(CSIPHY_CMN_CTRL2, 0x0000_0001);
        self.regs.write32(CSIPHY_CMN_CTRL6_MODE, mode_val);

        self.enabled = true;
        self.active_settle_cnt = settle;
        self.active_rate_mbps = cfg.data_rate_mbps;
        Ok(settle)
    }

    /// Powers down all lanes and disables the MIPI CSI-2 PHY.
    pub fn disable(&mut self) {
        self.regs.write32(CSIPHY_CMN_CTRL6_MODE, 0);
        self.regs.write32(CSIPHY_CMN_CTRL5_LANE_MASK, 0);
        self.regs.write32(CSIPHY_CMN_CTRL0_RESET, 0x01);
        self.enabled = false;
        self.active_rate_mbps = 0;
    }
}

// ============================================================================
// 3. TFE CSID (`tfe_csid0..2`) + DMA Write Master Ping-Pong Ring
// ============================================================================

