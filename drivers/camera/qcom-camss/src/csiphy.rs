//! Qualcomm Spectra CPAS, MIPI CSI-2 PHY (`csiphy0..3`), and TFE CSID (`tfe_csid0..2`) Driver.
//!
//! Exact probed physical MMIO bases on Motorola Edge 70 Fusion (`marvel`, Qualcomm `SM7635`):
//! - `CAM_CPAS_BASE      = 0x0AC1_3000` (AHB/AXI bridge + CamNOC QoS)
//! - `CAM_TFE_CSID0_BASE = 0x0AC6_2000` (Rear Main 50 MP ISP front-end)
//! - `CAM_TFE_CSID1_BASE = 0x0AC7_1000` (Rear Ultrawide/Macro 13 MP ISP front-end)
//! - `CAM_TFE_CSID2_BASE = 0x0AC8_0000` (Front Selfie 32 MP ISP front-end)
//! - `CAM_CSIPHY0_BASE   = 0x0ACE_4000` (Rear Main 4-lane MIPI CSI-2 PHY)
//! - `CAM_CSIPHY1_BASE   = 0x0ACE_6000` (Rear Ultrawide 4-lane MIPI CSI-2 PHY)
//! - `CAM_CSIPHY2_BASE   = 0x0ACE_8000` (Front Selfie 4-lane MIPI CSI-2 PHY)
//! - `CAM_CSIPHY3_BASE   = 0x0ACE_A000` (Aux/Depth CSI-2 PHY)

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

/// Physical TFE CSID front-end index on SM7635 (`tfe_csid0..2`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TfeCsidIndex {
    Csid0 = 0,
    Csid1 = 1,
    Csid2 = 2,
}

impl TfeCsidIndex {
    pub const fn phys_base(self) -> u64 {
        match self {
            TfeCsidIndex::Csid0 => CAM_TFE_CSID0_BASE,
            TfeCsidIndex::Csid1 => CAM_TFE_CSID1_BASE,
            TfeCsidIndex::Csid2 => CAM_TFE_CSID2_BASE,
        }
    }
}

/// MIPI CSI-2 RAW Bayer pixel packing formats supported by TFE CSID RDI + Bus Write Master.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawPixelFormat {
    /// MIPI CSI-2 packed RAW10 (DT=0x2B, 5 bytes per 4 pixels)
    Raw10MipiPacked,
    /// MIPI CSI-2 packed RAW12 (DT=0x2C, 3 bytes per 2 pixels)
    Raw12MipiPacked,
    /// Unpacked 16-bit container RAW10 (DT=0x2B, 2 bytes per pixel)
    Raw10Plain16,
    /// Unpacked 16-bit container RAW12 (DT=0x2C, 2 bytes per pixel)
    Raw12Plain16,
}

impl RawPixelFormat {
    /// MIPI CSI-2 Data Type (DT) byte for packet header filtering.
    pub const fn mipi_data_type(self) -> u8 {
        match self {
            RawPixelFormat::Raw10MipiPacked | RawPixelFormat::Raw10Plain16 => 0x2B,
            RawPixelFormat::Raw12MipiPacked | RawPixelFormat::Raw12Plain16 => 0x2C,
        }
    }

    /// TFE CSID RDI decode format code (`DECODE_FORMAT`).
    pub const fn decode_format_code(self) -> u32 {
        match self {
            RawPixelFormat::Raw10MipiPacked => 0x1,
            RawPixelFormat::Raw12MipiPacked => 0x2,
            RawPixelFormat::Raw10Plain16 => 0x1,
            RawPixelFormat::Raw12Plain16 => 0x2,
        }
    }

    /// TFE Bus Write Master packer format code (`PACKER_CFG`).
    pub const fn packer_cfg(self) -> u32 {
        match self {
            RawPixelFormat::Raw10MipiPacked => 0x1,
            RawPixelFormat::Raw12MipiPacked => 0x2,
            RawPixelFormat::Raw10Plain16 => 0x6,
            RawPixelFormat::Raw12Plain16 => 0x6,
        }
    }

    /// Exact active row payload bytes (before 16-byte DMA stride alignment).
    pub const fn raw_row_bytes(self, width: u16) -> u32 {
        let w = width as u32;
        match self {
            RawPixelFormat::Raw10MipiPacked => (w * 5).div_ceil(4),
            RawPixelFormat::Raw12MipiPacked => (w * 3).div_ceil(2),
            RawPixelFormat::Raw10Plain16 | RawPixelFormat::Raw12Plain16 => w * 2,
        }
    }

    /// 16-byte aligned DMA row stride in bytes for TFE Bus Write Master.
    pub const fn dma_stride_bytes(self, width: u16) -> u32 {
        let b = self.raw_row_bytes(width);
        (b + 15) & !15
    }

    /// Total DMA frame buffer size in bytes.
    pub const fn frame_bytes(self, width: u16, height: u16) -> usize {
        (self.dma_stride_bytes(width) as usize) * (height as usize)
    }
}

// --- TFE CSID Register Offsets ---
pub const CSID_HW_VERSION: u64 = 0x0000;
pub const CSID_CFG0: u64 = 0x0004;
pub const CSID_RST_STROBES: u64 = 0x0010;
pub const CSID_IRQ_CMD: u64 = 0x0014;
pub const CSID_TOP_IRQ_STATUS: u64 = 0x007C;
pub const CSID_TOP_IRQ_MASK: u64 = 0x0080;
pub const CSID_TOP_IRQ_CLEAR: u64 = 0x0084;

pub const CSID_CSI2_RX_CFG0: u64 = 0x0100;
pub const CSID_CSI2_RX_CFG1: u64 = 0x0104;
pub const CSID_CSI2_RX_IRQ_STATUS: u64 = 0x0108;
pub const CSID_CSI2_RX_IRQ_MASK: u64 = 0x010C;
pub const CSID_CSI2_RX_IRQ_CLEAR: u64 = 0x0110;

pub const CSID_RDI0_CFG0: u64 = 0x0300;
pub const CSID_RDI0_CFG1: u64 = 0x0304;
pub const CSID_RDI0_CTRL: u64 = 0x0308;
pub const CSID_RDI0_FRM_DROP_PATTERN: u64 = 0x030C;
pub const CSID_RDI0_FRM_DROP_PERIOD: u64 = 0x0310;
pub const CSID_RDI0_H_CROP: u64 = 0x0318;
pub const CSID_RDI0_V_CROP: u64 = 0x031C;
pub const CSID_RDI0_TS_CURR0_SOF: u64 = 0x0320;
pub const CSID_RDI0_TS_CURR1_SOF: u64 = 0x0324;
pub const CSID_RDI0_TS_PREV0_EOF: u64 = 0x0328;
pub const CSID_RDI0_TS_PREV1_EOF: u64 = 0x032C;
pub const CSID_RDI0_IRQ_STATUS: u64 = 0x0330;
pub const CSID_RDI0_IRQ_MASK: u64 = 0x0334;
pub const CSID_RDI0_IRQ_CLEAR: u64 = 0x0338;

// --- TFE Bus Write Master (WM0) Ping-Pong DMA Registers ---
pub const TFE_BUS_WR_IRQ_STATUS: u64 = 0x0818;
pub const TFE_BUS_WR_IRQ_MASK: u64 = 0x081C;
pub const TFE_BUS_WR_IRQ_CLEAR: u64 = 0x0820;
pub const TFE_BUS_WR_WM0_CFG: u64 = 0x0900;
pub const TFE_BUS_WR_WM0_IMAGE_ADDR: u64 = 0x0904;
pub const TFE_BUS_WR_WM0_IMAGE_ADDR_HI: u64 = 0x0908;
pub const TFE_BUS_WR_WM0_FRAME_INCR: u64 = 0x090C;
pub const TFE_BUS_WR_WM0_IMAGE_CFG_0: u64 = 0x0910;
pub const TFE_BUS_WR_WM0_IMAGE_CFG_1: u64 = 0x0914;
pub const TFE_BUS_WR_WM0_IMAGE_CFG_2: u64 = 0x0918;
pub const TFE_BUS_WR_WM0_PACKER_CFG: u64 = 0x091C;
pub const TFE_BUS_WR_WM0_PING_ADDR: u64 = 0x0920;
pub const TFE_BUS_WR_WM0_PONG_ADDR: u64 = 0x0924;
pub const TFE_BUS_WR_WM0_PING_PONG_STATUS: u64 = 0x0928;

// --- Bitmasks ---
pub const CSID_TOP_IRQ_RST_DONE: u32 = 1 << 0;
pub const CSID_RDI_IRQ_SOF: u32 = 1 << 2;
pub const CSID_RDI_IRQ_EOF: u32 = 1 << 3;
pub const CSID_RDI_IRQ_OVERFLOW: u32 = 1 << 6;
pub const TFE_BUS_WR_IRQ_COMP_BUF_DONE: u32 = 1 << 0;
pub const TFE_BUS_WR_IRQ_WM0_EOF: u32 = 1 << 4;

pub const CSID_RDI_CTRL_HALT_IMMEDIATE: u32 = 0x0;
pub const CSID_RDI_CTRL_RESUME_FRAME_BOUNDARY: u32 = 0x3;
pub const TFE_WM0_CFG_ENABLE_PING_PONG: u32 = (1 << 0) | (1 << 1); // EN | PING_PONG_MODE

/// Number of DMA frame buffer slots in a zero-alloc `PingPongFrameRing`.
pub const PING_PONG_RING_SLOTS: usize = 4;

/// Configuration for one TFE CSID RAW Bayer capture pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TfeCsidConfig {
    pub phy_idx: CsiPhyIndex,
    pub phy_mode: MipiPhyMode,
    pub num_lanes: u8,
    pub virtual_channel: u8,
    pub width: u16,
    pub height: u16,
    pub format: RawPixelFormat,
}

/// Completed DMA frame metadata emitted on each TFE CSID / Bus Write Master EOF interrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletedFrame {
    pub csid: TfeCsidIndex,
    pub slot: u8,
    pub phys_addr: u64,
    pub frame_seq: u64,
    pub sof_timestamp_ns: u64,
    pub eof_timestamp_ns: u64,
    pub width: u16,
    pub height: u16,
    pub stride_bytes: u32,
    pub format: RawPixelFormat,
}

/// Static function pointer hook invoked on EOF IRQ (zero `dyn`, `#![no_std]`).
pub type EofCallback = fn(TfeCsidIndex, &CompletedFrame);

/// Fixed-capacity DMA Write Master Ping-Pong Frame Buffer Ring.
#[derive(Debug, Clone, Copy)]
pub struct PingPongFrameRing {
    pub addrs: [u64; PING_PONG_RING_SLOTS],
    pub count: usize,
    pub ping_slot: usize,
    pub pong_slot: usize,
    pub next_slot: usize,
    pub active_is_pong: bool,
    pub frame_seq: u64,
    pub overflow_drops: u64,
}

impl PingPongFrameRing {
    pub const fn empty() -> Self {
        Self {
            addrs: [0; PING_PONG_RING_SLOTS],
            count: 0,
            ping_slot: 0,
            pong_slot: 1,
            next_slot: 0,
            active_is_pong: false,
            frame_seq: 0,
            overflow_drops: 0,
        }
    }

    /// Initializes the ring with 2..=4 16-byte-aligned physical DMA buffer addresses.
    pub fn init(&mut self, addrs: &[u64]) -> Result<(u64, u64), HalError> {
        if addrs.len() < 2 || addrs.len() > PING_PONG_RING_SLOTS {
            return Err(HalError::InvalidAlignment);
        }
        for &a in addrs {
            if a == 0 || (a & 0xF) != 0 {
                return Err(HalError::InvalidAlignment);
            }
        }
        self.addrs = [0; PING_PONG_RING_SLOTS];
        for (i, &a) in addrs.iter().enumerate() {
            self.addrs[i] = a;
        }
        self.count = addrs.len();
        self.ping_slot = 0;
        self.pong_slot = 1;
        self.next_slot = 2 % self.count;
        self.active_is_pong = false;
        self.frame_seq = 0;
        self.overflow_drops = 0;
        Ok((self.addrs[0], self.addrs[1]))
    }

    /// Advances the ping-pong ring on EOF, returning `(completed_slot, completed_addr, reloaded_is_pong, reload_addr)`.
    pub fn advance_on_eof(&mut self) -> Option<(u8, u64, bool, u64)> {
        if self.count < 2 {
            return None;
        }
        let completed_is_pong = self.active_is_pong;
        let completed_slot = if completed_is_pong {
            self.pong_slot
        } else {
            self.ping_slot
        };
        let completed_addr = self.addrs[completed_slot];

        // Queue next free ring slot into the just-completed ping or pong register
        let reload_slot = self.next_slot;
        let reload_addr = self.addrs[reload_slot];
        if completed_is_pong {
            self.pong_slot = reload_slot;
        } else {
            self.ping_slot = reload_slot;
        }
        self.next_slot = (self.next_slot + 1) % self.count;
        self.active_is_pong = !completed_is_pong;
        self.frame_seq = self.frame_seq.wrapping_add(1);

        Some((
            completed_slot as u8,
            completed_addr,
            completed_is_pong,
            reload_addr,
        ))
    }
}

/// Qualcomm Spectra TFE CSID + DMA Write Master hardware controller (`tfe_csid0..2`).
#[derive(Clone, Copy)]
pub struct TfeCsid {
    regs: MmioRegion,
    index: TfeCsidIndex,
    cfg: Option<TfeCsidConfig>,
    ring: PingPongFrameRing,
    streaming: bool,
    eof_hook: Option<EofCallback>,
    last_frame: Option<CompletedFrame>,
}

impl TfeCsid {
    pub const fn new(mmio_virt: u64, index: TfeCsidIndex) -> Self {
        Self {
            regs: MmioRegion::new(mmio_virt),
            index,
            cfg: None,
            ring: PingPongFrameRing::empty(),
            streaming: false,
            eof_hook: None,
            last_frame: None,
        }
    }

    pub const fn index(&self) -> TfeCsidIndex {
        self.index
    }

    pub const fn mmio_base(&self) -> u64 {
        self.regs.base()
    }

    pub const fn is_streaming(&self) -> bool {
        self.streaming
    }

    pub const fn config(&self) -> Option<TfeCsidConfig> {
        self.cfg
    }

    pub const fn ring(&self) -> &PingPongFrameRing {
        &self.ring
    }

    pub const fn last_frame(&self) -> Option<CompletedFrame> {
        self.last_frame
    }

    pub fn set_eof_hook(&mut self, hook: Option<EofCallback>) {
        self.eof_hook = hook;
    }

    pub fn hw_version(&self) -> u32 {
        self.regs.read32(CSID_HW_VERSION)
    }

    /// Performs a TFE CSID top-level software reset.
    pub fn reset(&mut self) -> Result<(), HalError> {
        self.regs.write32(CSID_TOP_IRQ_MASK, CSID_TOP_IRQ_RST_DONE);
        self.regs.write32(CSID_RST_STROBES, 0x0000_0001);
        for _ in 0..10_000u32 {
            if (self.regs.read32(CSID_TOP_IRQ_STATUS) & CSID_TOP_IRQ_RST_DONE) != 0 {
                self.regs.write32(CSID_TOP_IRQ_CLEAR, CSID_TOP_IRQ_RST_DONE);
                self.regs.write32(CSID_IRQ_CMD, 1);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    /// Configures CSI-2 RX packet decoder, RDI0 RAW10/RAW12 Bayer formatter, and WM0 Ping-Pong DMA.
    pub fn configure(
        &mut self,
        cfg: &TfeCsidConfig,
        dma_ring_addrs: &[u64],
    ) -> Result<(), HalError> {
        if cfg.width == 0 || cfg.height == 0 || cfg.num_lanes == 0 || cfg.num_lanes > 4 {
            return Err(HalError::InvalidAlignment);
        }
        let (ping_addr, pong_addr) = self.ring.init(dma_ring_addrs)?;

        // 1. Top-level CSID config (PHY routing + timestamp latch enable)
        let cfg0 = ((cfg.phy_idx as u32) & 0x7) | (1 << 8);
        self.regs.write32(CSID_CFG0, cfg0);

        // 2. MIPI CSI-2 RX decoder config
        let phy_type_bit = match cfg.phy_mode {
            MipiPhyMode::DPhy4Lane => 0u32,
            MipiPhyMode::CPhy3Phase => 1u32 << 4,
        };
        let rx_cfg0 = (((cfg.num_lanes - 1) as u32) & 0x3)
            | phy_type_bit
            | (((cfg.phy_idx as u32) & 0x7) << 20);
        // Enable ECC + CRC packet verification & virtual channel filtering
        let rx_cfg1 = (1 << 0) | (1 << 1) | (((cfg.virtual_channel as u32) & 0x3) << 4);
        self.regs.write32(CSID_CSI2_RX_CFG0, rx_cfg0);
        self.regs.write32(CSID_CSI2_RX_CFG1, rx_cfg1);

        // 3. RDI0 Bayer RAW10 / RAW12 packet decoder + crop window
        let dt = cfg.format.mipi_data_type() as u32;
        let dec = cfg.format.decode_format_code();
        let plain_bit = match cfg.format {
            RawPixelFormat::Raw10Plain16 | RawPixelFormat::Raw12Plain16 => 1u32 << 16,
            _ => 0,
        };
        let rdi_cfg0 = (1 << 31) // RDI0_ENABLE
            | (dt << 16)
            | (dec << 12)
            | plain_bit
            | (((cfg.virtual_channel as u32) & 0x3) << 22);
        let rdi_cfg1 = (1 << 0) | (1 << 2); // TIMESTAMP_EN | DROP_H_EN
        self.regs.write32(CSID_RDI0_CFG0, rdi_cfg0);
        self.regs.write32(CSID_RDI0_CFG1, rdi_cfg1);
        self.regs.write32(CSID_RDI0_FRM_DROP_PATTERN, 0);
        self.regs.write32(CSID_RDI0_FRM_DROP_PERIOD, 0);
        self.regs
            .write32(CSID_RDI0_H_CROP, (cfg.width as u32) << 16);
        self.regs
            .write32(CSID_RDI0_V_CROP, (cfg.height as u32) << 16);

        // 4. TFE Bus Write Master WM0 Ping-Pong DMA geometry
        let stride = cfg.format.dma_stride_bytes(cfg.width);
        let row_bytes = cfg.format.raw_row_bytes(cfg.width);
        let frame_bytes = cfg.format.frame_bytes(cfg.width, cfg.height) as u32;

        self.regs
            .write32(TFE_BUS_WR_WM0_IMAGE_ADDR, ping_addr as u32);
        self.regs
            .write32(TFE_BUS_WR_WM0_IMAGE_ADDR_HI, (ping_addr >> 32) as u32);
        self.regs.write32(TFE_BUS_WR_WM0_FRAME_INCR, frame_bytes);
        self.regs.write32(
            TFE_BUS_WR_WM0_IMAGE_CFG_0,
            ((cfg.height as u32) << 16) | (row_bytes & 0xFFFF),
        );
        self.regs.write32(TFE_BUS_WR_WM0_IMAGE_CFG_1, 0);
        self.regs.write32(TFE_BUS_WR_WM0_IMAGE_CFG_2, stride);
        self.regs
            .write32(TFE_BUS_WR_WM0_PACKER_CFG, cfg.format.packer_cfg());
        self.regs
            .write32(TFE_BUS_WR_WM0_PING_ADDR, ping_addr as u32);
        self.regs
            .write32(TFE_BUS_WR_WM0_PONG_ADDR, pong_addr as u32);

        // 5. Unmask SOF/EOF/Overflow & Bus Write Master EOF IRQs
        self.regs.write32(
            CSID_RDI0_IRQ_MASK,
            CSID_RDI_IRQ_SOF | CSID_RDI_IRQ_EOF | CSID_RDI_IRQ_OVERFLOW,
        );
        self.regs.write32(
            TFE_BUS_WR_IRQ_MASK,
            TFE_BUS_WR_IRQ_COMP_BUF_DONE | TFE_BUS_WR_IRQ_WM0_EOF,
        );

        self.cfg = Some(*cfg);
        Ok(())
    }

    /// Starts RDI0 packet capture and enables the WM0 Ping-Pong DMA Write Master.
    pub fn start_stream(&mut self) -> Result<(), HalError> {
        if self.cfg.is_none() || self.ring.count < 2 {
            return Err(HalError::Unsupported);
        }
        self.regs
            .write32(TFE_BUS_WR_WM0_CFG, TFE_WM0_CFG_ENABLE_PING_PONG);
        self.regs
            .write32(CSID_RDI0_CTRL, CSID_RDI_CTRL_RESUME_FRAME_BOUNDARY);
        self.streaming = true;
        Ok(())
    }

    /// Halts RDI0 packet capture and disables the WM0 DMA Write Master.
    pub fn stop_stream(&mut self) {
        self.regs
            .write32(CSID_RDI0_CTRL, CSID_RDI_CTRL_HALT_IMMEDIATE);
        self.regs.write32(TFE_BUS_WR_WM0_CFG, 0);
        self.streaming = false;
    }

    /// Reads the hardware 64-bit QTimer SOF/EOF timestamps latched by TFE CSID RDI0.
    ///
    /// Qualcomm QTimer runs at 19.2 MHz (`52.083 ns/tick`, exact: `ticks * 125 / 2400` * 1000 = `ticks * 625 / 12`).
    pub fn read_hw_timestamps_ns(&self, fallback_ts_ns: u64) -> (u64, u64) {
        let sof_lo = self.regs.read32(CSID_RDI0_TS_CURR0_SOF) as u64;
        let sof_hi = self.regs.read32(CSID_RDI0_TS_CURR1_SOF) as u64;
        let eof_lo = self.regs.read32(CSID_RDI0_TS_PREV0_EOF) as u64;
        let eof_hi = self.regs.read32(CSID_RDI0_TS_PREV1_EOF) as u64;

        let sof_ticks = (sof_hi << 32) | sof_lo;
        let eof_ticks = (eof_hi << 32) | eof_lo;

        let sof_ns = if sof_ticks != 0 {
            ((sof_ticks as u128 * 625) / 12) as u64
        } else {
            fallback_ts_ns
        };
        let eof_ns = if eof_ticks != 0 {
            ((eof_ticks as u128 * 625) / 12) as u64
        } else {
            fallback_ts_ns
        };
        (sof_ns, eof_ns)
    }

    /// TFE CSID / DMA Write Master End-Of-Frame (EOF) IRQ handler.
    ///
    /// Acknowledges RDI0 + Bus WR interrupts, latches SOF/EOF timestamps, rotates the
    /// ping-pong DMA ring buffer, invokes any registered `eof_hook`, and returns the completed frame.
    pub fn handle_eof_irq(&mut self, fallback_ts_ns: u64) -> Option<CompletedFrame> {
        let cfg = self.cfg?;
        if !self.streaming {
            return None;
        }
        let rdi_irq = self.regs.read32(CSID_RDI0_IRQ_STATUS);
        let bus_irq = self.regs.read32(TFE_BUS_WR_IRQ_STATUS);

        if (rdi_irq & CSID_RDI_IRQ_OVERFLOW) != 0 {
            self.ring.overflow_drops = self.ring.overflow_drops.wrapping_add(1);
        }

        let is_eof = (rdi_irq & CSID_RDI_IRQ_EOF) != 0
            || (bus_irq & (TFE_BUS_WR_IRQ_WM0_EOF | TFE_BUS_WR_IRQ_COMP_BUF_DONE)) != 0;

        if rdi_irq != 0 {
            self.regs.write32(CSID_RDI0_IRQ_CLEAR, rdi_irq);
            self.regs.write32(CSID_IRQ_CMD, 1);
        }
        if bus_irq != 0 {
            self.regs.write32(TFE_BUS_WR_IRQ_CLEAR, bus_irq);
        }

        if !is_eof {
            return None;
        }

        let (sof_ns, eof_ns) = self.read_hw_timestamps_ns(fallback_ts_ns);
        let (slot, phys_addr, reload_pong, reload_addr) = self.ring.advance_on_eof()?;

        // Program the next buffer into the ping or pong register that just completed
        if reload_pong {
            self.regs
                .write32(TFE_BUS_WR_WM0_PONG_ADDR, reload_addr as u32);
        } else {
            self.regs
                .write32(TFE_BUS_WR_WM0_PING_ADDR, reload_addr as u32);
        }
        self.regs
            .write32(TFE_BUS_WR_WM0_IMAGE_ADDR, reload_addr as u32);
        self.regs
            .write32(TFE_BUS_WR_WM0_IMAGE_ADDR_HI, (reload_addr >> 32) as u32);

        let completed = CompletedFrame {
            csid: self.index,
            slot,
            phys_addr,
            frame_seq: self.ring.frame_seq,
            sof_timestamp_ns: sof_ns,
            eof_timestamp_ns: eof_ns,
            width: cfg.width,
            height: cfg.height,
            stride_bytes: cfg.format.dma_stride_bytes(cfg.width),
            format: cfg.format,
        };
        self.last_frame = Some(completed);

        if let Some(hook) = self.eof_hook {
            hook(self.index, &completed);
        }
        Some(completed)
    }
}
