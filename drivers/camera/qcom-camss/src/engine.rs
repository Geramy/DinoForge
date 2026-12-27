//! CRTP Camera Driver Framework (`CameraHw` + `CameraEngine<H>`) for DinoForgeOS.

use crate::csiphy::{CompletedFrame, TfeCsidIndex};
use crate::isp::{
    AwbGains, IspConfig, PipCorner, composite_pip_rgba, compute_stereo_disparity_sad,
    demosaic_raw10_to_rgba_scaled, demosaic_raw12_to_rgba_scaled,
};
use crate::sensors::{
    CameraId, DualBackCameraSession, DualBackMode, ExposureApplied, FlashChannelState, FlashLedId,
    FlashMode, OisMode, SensorModeDesc, SensorModeId, SyncedDualFramePair, descriptor_for,
};
use kernel_driver_kit::DriverMeta;
use kernel_hal::HalError;

/// High-level pipeline state tracked by `CameraEngine<H>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraEngineState {
    Uninitialized,
    Idle,
    SingleStreaming(CameraId),
    DualBackStreaming,
}

/// Zero-cost CRTP hardware leaf trait implemented by silicon camera subsystems.
pub trait CameraHw: DriverMeta {
    fn hw_init_subsystem(&mut self) -> Result<(), HalError>;
    fn hw_probe_camera(&mut self, cam: CameraId) -> Result<u16, HalError>;
    fn hw_start_single(
        &mut self,
        cam: CameraId,
        mode: SensorModeId,
        dma_ring_addrs: &[u64],
    ) -> Result<SensorModeDesc, HalError>;
    fn hw_stop_single(&mut self, cam: CameraId) -> Result<(), HalError>;
    fn hw_start_dual_back(
        &mut self,
        main_mode: SensorModeId,
        uw_mode: SensorModeId,
        dual_mode: DualBackMode,
        main_dma_ring: &[u64],
        uw_dma_ring: &[u64],
    ) -> Result<(SensorModeDesc, SensorModeDesc), HalError>;
    fn hw_stop_dual_back(&mut self) -> Result<(), HalError>;
    fn hw_set_exposure_gain(
        &mut self,
        cam: CameraId,
        exposure_us: u32,
        iso_x100: u32,
    ) -> Result<ExposureApplied, HalError>;
    fn hw_set_focus(&mut self, cam: CameraId, vcm_pos_10bit: u16) -> Result<(), HalError>;
    fn hw_set_ois(
        &mut self,
        cam: CameraId,
        mode: OisMode,
        target_x: i16,
        target_y: i16,
    ) -> Result<(), HalError>;
    fn hw_set_flash(
        &mut self,
        led: FlashLedId,
        mode: FlashMode,
        current_ma: u16,
    ) -> Result<FlashChannelState, HalError>;
    fn hw_handle_eof_irq(
        &mut self,
        csid: TfeCsidIndex,
        fallback_ts_ns: u64,
    ) -> Option<CompletedFrame>;
    fn hw_dual_session(&self) -> &DualBackCameraSession;
    fn hw_dual_session_mut(&mut self) -> &mut DualBackCameraSession;
}

/// CRTP Camera Pipeline Engine (`CameraEngine<H: CameraHw>`) — owns unified session state,
/// telemetry counters, ISP demosaic/AWB/gamma config, and dual-back fusion coordination.
pub struct CameraEngine<H: CameraHw> {
    pub hw: H,
    state: CameraEngineState,
    isp_cfg: IspConfig,
    last_awb: AwbGains,
    frames_captured: u64,
    synced_pairs_captured: u64,
    last_frame: Option<CompletedFrame>,
    last_synced_pair: Option<SyncedDualFramePair>,
}

impl<H: CameraHw> CameraEngine<H> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            state: CameraEngineState::Uninitialized,
            isp_cfg: IspConfig::default_rggb(),
            last_awb: AwbGains::UNITY,
            frames_captured: 0,
            synced_pairs_captured: 0,
            last_frame: None,
            last_synced_pair: None,
        }
    }

    pub const fn state(&self) -> CameraEngineState {
        self.state
    }

    pub const fn frames_captured(&self) -> u64 {
        self.frames_captured
    }

    pub const fn synced_pairs_captured(&self) -> u64 {
        self.synced_pairs_captured
    }

    pub const fn last_awb(&self) -> AwbGains {
        self.last_awb
    }

    pub const fn last_frame(&self) -> Option<CompletedFrame> {
        self.last_frame
    }

    pub const fn last_synced_pair(&self) -> Option<SyncedDualFramePair> {
        self.last_synced_pair
    }

    pub fn set_isp_config(&mut self, cfg: IspConfig) {
        self.isp_cfg = cfg;
    }

    pub fn init(&mut self) -> Result<(), HalError> {
        self.hw.hw_init_subsystem()?;
        self.state = CameraEngineState::Idle;
        Ok(())
    }

    pub fn probe_camera(&mut self, cam: CameraId) -> Result<u16, HalError> {
        self.hw.hw_probe_camera(cam)
    }

    pub fn start_single_camera(
        &mut self,
        cam: CameraId,
        mode: SensorModeId,
        dma_ring_addrs: &[u64],
    ) -> Result<SensorModeDesc, HalError> {
        if self.state == CameraEngineState::Uninitialized {
            self.init()?;
        }
        let mode_desc = self.hw.hw_start_single(cam, mode, dma_ring_addrs)?;
        self.isp_cfg.pattern = descriptor_for(cam).bayer_pattern;
        self.state = CameraEngineState::SingleStreaming(cam);
        Ok(mode_desc)
    }

    pub fn stop_active(&mut self) -> Result<(), HalError> {
        match self.state {
            CameraEngineState::SingleStreaming(cam) => {
                self.hw.hw_stop_single(cam)?;
                self.state = CameraEngineState::Idle;
                Ok(())
            }
            CameraEngineState::DualBackStreaming => {
                self.hw.hw_stop_dual_back()?;
                self.state = CameraEngineState::Idle;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn start_dual_back(
        &mut self,
        main_mode: SensorModeId,
        uw_mode: SensorModeId,
        dual_mode: DualBackMode,
        main_dma_ring: &[u64],
        uw_dma_ring: &[u64],
    ) -> Result<(SensorModeDesc, SensorModeDesc), HalError> {
        if self.state == CameraEngineState::Uninitialized {
            self.init()?;
        }
        let modes = self.hw.hw_start_dual_back(
            main_mode,
            uw_mode,
            dual_mode,
            main_dma_ring,
            uw_dma_ring,
        )?;
        self.state = CameraEngineState::DualBackStreaming;
        Ok(modes)
    }

    pub fn set_exposure_gain(
        &mut self,
        cam: CameraId,
        exposure_us: u32,
        iso_x100: u32,
    ) -> Result<ExposureApplied, HalError> {
        self.hw.hw_set_exposure_gain(cam, exposure_us, iso_x100)
    }

    pub fn set_focus(&mut self, cam: CameraId, vcm_pos_10bit: u16) -> Result<(), HalError> {
        self.hw.hw_set_focus(cam, vcm_pos_10bit)
    }

    pub fn set_ois(
        &mut self,
        cam: CameraId,
        mode: OisMode,
        target_x: i16,
        target_y: i16,
    ) -> Result<(), HalError> {
        self.hw.hw_set_ois(cam, mode, target_x, target_y)
    }

    pub fn set_flash(
        &mut self,
        led: FlashLedId,
        mode: FlashMode,
        current_ma: u16,
    ) -> Result<FlashChannelState, HalError> {
        self.hw.hw_set_flash(led, mode, current_ma)
    }

    pub fn set_dual_zoom_ratio(&mut self, zoom_x100: u16) -> u16 {
        self.hw.hw_dual_session_mut().set_zoom_ratio(zoom_x100)
    }

    /// Processes a TFE CSID End-Of-Frame IRQ; in `DualBackStreaming` mode automatically feeds
    /// the completed frame into `DualBackCameraSession` timestamp alignment!
    pub fn on_eof_irq(
        &mut self,
        csid: TfeCsidIndex,
        fallback_ts_ns: u64,
    ) -> Option<CompletedFrame> {
        let frame = self.hw.hw_handle_eof_irq(csid, fallback_ts_ns)?;
        self.frames_captured = self.frames_captured.wrapping_add(1);
        self.last_frame = Some(frame);

        if self.state == CameraEngineState::DualBackStreaming {
            let synced = match csid {
                TfeCsidIndex::Csid0 => self.hw.hw_dual_session_mut().push_main_frame(frame),
                TfeCsidIndex::Csid1 => self.hw.hw_dual_session_mut().push_ultrawide_frame(frame),
                TfeCsidIndex::Csid2 => None,
            };
            if let Some(pair) = synced {
                self.synced_pairs_captured = self.synced_pairs_captured.wrapping_add(1);
                self.last_synced_pair = Some(pair);
            }
        }
        Some(frame)
    }

    /// Runs the `#![no_std]` ISP pipeline on a captured RAW10 frame directly into an RGBA8888 surface.
    #[allow(clippy::too_many_arguments)]
    pub fn render_raw10_preview(
        &mut self,
        raw10: &[u8],
        src_w: usize,
        src_h: usize,
        src_stride: usize,
        dst_rgba: &mut [u8],
        dst_w: usize,
        dst_h: usize,
        dst_stride_px: usize,
    ) -> Result<AwbGains, HalError> {
        let wb = demosaic_raw10_to_rgba_scaled(
            raw10,
            src_w,
            src_h,
            src_stride,
            dst_rgba,
            dst_w,
            dst_h,
            dst_stride_px,
            &self.isp_cfg,
        )?;
        self.last_awb = wb;
        Ok(wb)
    }

    /// Runs the `#![no_std]` ISP pipeline on a captured RAW12 frame directly into an RGBA8888 surface.
    #[allow(clippy::too_many_arguments)]
    pub fn render_raw12_preview(
        &mut self,
        raw12: &[u8],
        src_w: usize,
        src_h: usize,
        src_stride: usize,
        dst_rgba: &mut [u8],
        dst_w: usize,
        dst_h: usize,
        dst_stride_px: usize,
    ) -> Result<AwbGains, HalError> {
        let wb = demosaic_raw12_to_rgba_scaled(
            raw12,
            src_w,
            src_h,
            src_stride,
            dst_rgba,
            dst_w,
            dst_h,
            dst_stride_px,
            &self.isp_cfg,
        )?;
        self.last_awb = wb;
        Ok(wb)
    }

    /// Composites a synchronized Dual-View PiP preview into `dst_rgba` (Main + Ultrawide overlay).
    #[allow(clippy::too_many_arguments)]
    pub fn render_dual_pip(
        &mut self,
        primary_rgba: &mut [u8],
        prim_w: usize,
        prim_h: usize,
        prim_stride_px: usize,
        pip_rgba: &[u8],
        pip_w: usize,
        pip_h: usize,
        corner: PipCorner,
        margin_px: usize,
    ) -> Result<(), HalError> {
        composite_pip_rgba(
            primary_rgba,
            prim_w,
            prim_h,
            prim_stride_px,
            pip_rgba,
            pip_w,
            pip_h,
            corner,
            margin_px,
        )
    }

    /// Computes a Stereo Depth Map (horizontal disparity) from aligned Rear Main + Ultrawide views.
    pub fn compute_dual_stereo_depth(
        &self,
        main_rgba: &[u8],
        uw_rgba: &[u8],
        width: usize,
        height: usize,
        max_disparity: u8,
        disparity_out: &mut [u8],
    ) -> Result<(), HalError> {
        compute_stereo_disparity_sad(
            main_rgba,
            uw_rgba,
            width,
            height,
            max_disparity,
            disparity_out,
        )
    }
}
