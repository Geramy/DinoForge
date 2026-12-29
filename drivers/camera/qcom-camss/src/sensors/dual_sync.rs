use super::ops::*;
use super::tables::*;
use super::types::*;
use crate::cci::{CciController, CciMaster, CciQueue};
use crate::csiphy::{
    CamCpas, CompletedFrame, CsiPhy, CsiPhyConfig, 
    TfeCsid, TfeCsidConfig, 
};
use crate::isp::{PipCorner};
use kernel_hal::HalError;

/// High-level fusion operating mode for synchronized Rear Main + Rear Ultrawide capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualBackMode {
    /// Seamless zoom handoff (`0.50x..10.0x`), keeping both rear pipelines phase-locked
    /// across the `0.90x..1.10x` optical crossover window.
    SeamlessZoomHandoff { zoom_x100: u16 },
    /// Timestamp-locked stereo pair for real-time disparity / depth map computation.
    StereoDepthMap,
    /// Simultaneous Main + Ultrawide Picture-in-Picture live view & dual capture.
    DualViewPip { corner: PipCorner },
}

/// Timestamp-synchronized pair of Rear Main + Rear Ultrawide frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncedDualFramePair {
    pub pair_seq: u64,
    pub main: CompletedFrame,
    pub ultrawide: CompletedFrame,
    pub timestamp_skew_ns: u64,
    pub active_zoom_x100: u16,
    /// Blend weight in Q8 (`0` = 100% Ultrawide, `256` = 100% Rear Main)
    pub handoff_weight_main_q8: u16,
}

/// Synchronized **Double Back Camera** session controller for Motorola Edge 70 Fusion (`marvel`).
///
/// Simultaneously drives `CSIPHY0 + TFE_CSID0` (Sony LYT-710 50 MP on `CCI0/Master0`) AND
/// `CSIPHY1 + TFE_CSID1` (13 MP 120° Ultrawide on `CCI0/Master1`), phase-locks frame cadence,
/// and aligns SOF/EOF hardware timestamps within `max_skew_ns` (default 2 ms).
#[derive(Debug, Clone, Copy)]
pub struct DualBackCameraSession {
    active: bool,
    mode: DualBackMode,
    main_mode: Option<SensorModeDesc>,
    uw_mode: Option<SensorModeDesc>,
    zoom_x100: u16,
    max_skew_ns: u64,
    pending_main: Option<CompletedFrame>,
    pending_uw: Option<CompletedFrame>,
    synced_pairs: u64,
    dropped_skew_pairs: u64,
}

impl DualBackCameraSession {
    /// Default timestamp alignment window: 2.0 ms (2_000_000 ns).
    pub const DEFAULT_MAX_SKEW_NS: u64 = 2_000_000;

    pub const fn new() -> Self {
        Self {
            active: false,
            mode: DualBackMode::SeamlessZoomHandoff { zoom_x100: 100 },
            main_mode: None,
            uw_mode: None,
            zoom_x100: 100,
            max_skew_ns: Self::DEFAULT_MAX_SKEW_NS,
            pending_main: None,
            pending_uw: None,
            synced_pairs: 0,
            dropped_skew_pairs: 0,
        }
    }

    pub const fn is_active(&self) -> bool {
        self.active
    }

    pub const fn mode(&self) -> DualBackMode {
        self.mode
    }

    pub const fn zoom_x100(&self) -> u16 {
        self.zoom_x100
    }

    pub const fn synced_pairs(&self) -> u64 {
        self.synced_pairs
    }

    pub const fn dropped_skew_pairs(&self) -> u64 {
        self.dropped_skew_pairs
    }

    pub fn set_max_skew_ns(&mut self, max_skew_ns: u64) {
        self.max_skew_ns = max_skew_ns;
    }

    /// Computes seamless zoom handoff weight (`0` = 100% Ultrawide, `256` = 100% Main).
    ///
    /// - `zoom <= 90` (`<= 0.90x`): 0 (Ultrawide)
    /// - `90 < zoom < 110`: smooth linear cross-fade (`0..256`)
    /// - `zoom >= 110` (`>= 1.10x`): 256 (Main 50 MP / in-sensor crop)
    pub const fn zoom_handoff_weight_main_q8(zoom_x100: u16) -> u16 {
        if zoom_x100 <= 90 {
            0
        } else if zoom_x100 >= 110 {
            256
        } else {
            (((zoom_x100 - 90) as u32 * 256) / 20) as u16
        }
    }

    /// Updates active zoom ratio (`50` = 0.5x Ultrawide .. `1000` = 10.0x Main digital/crop).
    pub fn set_zoom_ratio(&mut self, zoom_x100: u16) -> u16 {
        let clamped = zoom_x100.clamp(50, 1000);
        self.zoom_x100 = clamped;
        if let DualBackMode::SeamlessZoomHandoff { .. } = self.mode {
            self.mode = DualBackMode::SeamlessZoomHandoff { zoom_x100: clamped };
        }
        Self::zoom_handoff_weight_main_q8(clamped)
    }

    /// Simultaneously brings up `csiphy0 + tfe_csid0` (Rear Main) AND `csiphy1 + tfe_csid1`
    /// (Rear Ultrawide) on `cci0`, boosts CPAS QoS for dual-stream fusion, phase-locks both
    /// sensors, and starts synchronized streaming.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        &mut self,
        cpas: &mut CamCpas,
        cci0: &CciController,
        phy0: &mut CsiPhy,
        phy1: &mut CsiPhy,
        csid0: &mut TfeCsid,
        csid1: &mut TfeCsid,
        main_dma_ring: &[u64],
        uw_dma_ring: &[u64],
        main_mode_id: SensorModeId,
        uw_mode_id: SensorModeId,
        dual_mode: DualBackMode,
    ) -> Result<(SensorModeDesc, SensorModeDesc), HalError> {
        let main_desc = &SONY_LYT710_DESC;
        let uw_desc = &REAR_ULTRAWIDE_13MP_DESC;

        let main_m = init_sensor(cci0, main_desc, main_mode_id)?;
        let uw_m = init_sensor(cci0, uw_desc, uw_mode_id)?;

        // Boost CPAS AXI bandwidth vote & CamNOC urgency for simultaneous dual-back capture
        let total_bw_mbps = (main_m.data_rate_mbps + uw_m.data_rate_mbps) / 2;
        cpas.vote_bandwidth(total_bw_mbps, true);

        // Calibrate both MIPI CSI-2 PHYs (CSIPHY0 & CSIPHY1)
        let phy0_cfg = CsiPhyConfig {
            mode: main_desc.phy_mode,
            lane_mask: main_desc.lane_mask,
            lane_assign: 0x3210,
            data_rate_mbps: main_m.data_rate_mbps,
            timer_clk_mhz: 200,
        };
        let phy1_cfg = CsiPhyConfig {
            mode: uw_desc.phy_mode,
            lane_mask: uw_desc.lane_mask,
            lane_assign: 0x3210,
            data_rate_mbps: uw_m.data_rate_mbps,
            timer_clk_mhz: 200,
        };
        phy0.calibrate_and_enable(&phy0_cfg)?;
        phy1.calibrate_and_enable(&phy1_cfg)?;

        // Configure both TFE CSID front-ends + ping-pong DMA rings
        let csid0_cfg = TfeCsidConfig {
            phy_idx: main_desc.csiphy_idx,
            phy_mode: main_desc.phy_mode,
            num_lanes: main_desc.num_lanes,
            virtual_channel: 0,
            width: main_m.width,
            height: main_m.height,
            format: main_m.format,
        };
        let csid1_cfg = TfeCsidConfig {
            phy_idx: uw_desc.csiphy_idx,
            phy_mode: uw_desc.phy_mode,
            num_lanes: uw_desc.num_lanes,
            virtual_channel: 0,
            width: uw_m.width,
            height: uw_m.height,
            format: uw_m.format,
        };
        csid0.configure(&csid0_cfg, main_dma_ring)?;
        csid1.configure(&csid1_cfg, uw_dma_ring)?;

        // Arm both TFE CSID DMA masters before sensors emit first SOF
        csid0.start_stream()?;
        csid1.start_stream()?;

        // Emit CCI0 hardware sync trigger and enable streaming on both rear sensors back-to-back
        cci0.emit_sync_trigger(CciMaster::Master0, CciQueue::Queue1)?;
        set_streaming(cci0, main_desc, true)?;
        set_streaming(cci0, uw_desc, true)?;

        self.active = true;
        self.mode = dual_mode;
        if let DualBackMode::SeamlessZoomHandoff { zoom_x100 } = dual_mode {
            self.zoom_x100 = zoom_x100.clamp(50, 1000);
        }
        self.main_mode = Some(main_m);
        self.uw_mode = Some(uw_m);
        self.pending_main = None;
        self.pending_uw = None;
        Ok((main_m, uw_m))
    }

    /// Harmonizes exposure between Main (f/1.8) and Ultrawide (f/2.2) so brightness matches
    /// seamlessly across zoom handoffs (`EV compensation = (2.2 / 1.8)^2 ≈ 1.49x`).
    pub fn sync_exposure_and_gain(
        &self,
        cci0: &CciController,
        main_exposure_us: u32,
        main_iso_x100: u32,
    ) -> Result<(ExposureApplied, ExposureApplied), HalError> {
        let main_m = self.main_mode.ok_or(HalError::Unsupported)?;
        let uw_m = self.uw_mode.ok_or(HalError::Unsupported)?;
        let main_applied = set_exposure_and_gain(
            cci0,
            &SONY_LYT710_DESC,
            &main_m,
            main_exposure_us,
            main_iso_x100,
        )?;
        // Compensate Ultrawide aperture f/2.2 vs Main f/1.8 via ISO (+49%) while keeping shutter synced
        let f_main = SONY_LYT710_DESC.aperture_f_x100 as u64;
        let f_uw = REAR_ULTRAWIDE_13MP_DESC.aperture_f_x100 as u64;
        let uw_iso_x100 = ((main_iso_x100 as u64) * f_uw * f_uw / (f_main * f_main)) as u32;
        let uw_applied = set_exposure_and_gain(
            cci0,
            &REAR_ULTRAWIDE_13MP_DESC,
            &uw_m,
            main_exposure_us,
            uw_iso_x100.max(100),
        )?;
        Ok((main_applied, uw_applied))
    }

    /// Halts both rear camera pipelines cleanly.
    pub fn stop(
        &mut self,
        cci0: &CciController,
        phy0: &mut CsiPhy,
        phy1: &mut CsiPhy,
        csid0: &mut TfeCsid,
        csid1: &mut TfeCsid,
    ) -> Result<(), HalError> {
        let _ = set_streaming(cci0, &SONY_LYT710_DESC, false);
        let _ = set_streaming(cci0, &REAR_ULTRAWIDE_13MP_DESC, false);
        csid0.stop_stream();
        csid1.stop_stream();
        phy0.disable();
        phy1.disable();
        self.active = false;
        self.pending_main = None;
        self.pending_uw = None;
        Ok(())
    }

    /// Feeds a Rear Main (`tfe_csid0`) completed frame into the timestamp alignment engine.
    pub fn push_main_frame(&mut self, frame: CompletedFrame) -> Option<SyncedDualFramePair> {
        self.pending_main = Some(frame);
        self.try_match_synced_pair()
    }

    /// Feeds a Rear Ultrawide (`tfe_csid1`) completed frame into the timestamp alignment engine.
    pub fn push_ultrawide_frame(&mut self, frame: CompletedFrame) -> Option<SyncedDualFramePair> {
        self.pending_uw = Some(frame);
        self.try_match_synced_pair()
    }

    /// Attempts to pair pending Main + Ultrawide frames if their SOF timestamps fall within `max_skew_ns`.
    pub fn try_match_synced_pair(&mut self) -> Option<SyncedDualFramePair> {
        let (main, uw) = (self.pending_main?, self.pending_uw?);
        let skew = main.sof_timestamp_ns.abs_diff(uw.sof_timestamp_ns);
        if skew <= self.max_skew_ns {
            self.pending_main = None;
            self.pending_uw = None;
            self.synced_pairs = self.synced_pairs.wrapping_add(1);
            Some(SyncedDualFramePair {
                pair_seq: self.synced_pairs,
                main,
                ultrawide: uw,
                timestamp_skew_ns: skew,
                active_zoom_x100: self.zoom_x100,
                handoff_weight_main_q8: Self::zoom_handoff_weight_main_q8(self.zoom_x100),
            })
        } else {
            // Discard whichever frame is older so the matcher catches up cleanly
            self.dropped_skew_pairs = self.dropped_skew_pairs.wrapping_add(1);
            if main.sof_timestamp_ns < uw.sof_timestamp_ns {
                self.pending_main = None;
            } else {
                self.pending_uw = None;
            }
            None
        }
    }
}
