//! Qualcomm SM7635 Spectra CamSS Hardware Leaf (`QcomCamssHw`) & MMIO map.

use crate::cci::{CAM_CCI0_BASE, CAM_CCI1_BASE, CciClockFreq, CciController};
use crate::csiphy::{
    CAM_CPAS_BASE, CAM_CSIPHY0_BASE, CAM_CSIPHY1_BASE, CAM_CSIPHY2_BASE, CAM_CSIPHY3_BASE,
    CAM_TFE_CSID0_BASE, CAM_TFE_CSID1_BASE, CAM_TFE_CSID2_BASE, CamCpas, CompletedFrame, CsiPhy,
    CsiPhyConfig, CsiPhyIndex, EofCallback, TfeCsid, TfeCsidConfig, TfeCsidIndex,
};
use crate::engine::CameraHw;
use crate::sensors::{
    CameraId, DualBackCameraSession, DualBackMode, ExposureApplied, FlashChannelState,
    FlashController, FlashLedId, FlashMode, OisMode, SensorModeDesc, SensorModeId, descriptor_for,
    init_sensor, probe_sensor_id, set_exposure_and_gain, set_ois_mode, set_streaming,
    set_vcm_focus,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Complete MMIO address map for Motorola Edge 70 Fusion (`marvel`, SM7635) Spectra CamSS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CamssMmioMap {
    pub cpas: u64,
    pub cci0: u64,
    pub cci1: u64,
    pub tfe_csid: [u64; 3],
    pub csiphy: [u64; 4],
}

impl CamssMmioMap {
    /// Returns the exact probed physical MMIO base addresses on Motorola Edge 70 Fusion (`marvel`).
    pub const fn marvel_phys() -> Self {
        Self {
            cpas: CAM_CPAS_BASE,
            cci0: CAM_CCI0_BASE,
            cci1: CAM_CCI1_BASE,
            tfe_csid: [CAM_TFE_CSID0_BASE, CAM_TFE_CSID1_BASE, CAM_TFE_CSID2_BASE],
            csiphy: [
                CAM_CSIPHY0_BASE,
                CAM_CSIPHY1_BASE,
                CAM_CSIPHY2_BASE,
                CAM_CSIPHY3_BASE,
            ],
        }
    }

    /// Translates all probed physical bases by an HHDM / kernel MMIO virtual offset.
    pub const fn marvel_with_offset(virt_offset: u64) -> Self {
        let p = Self::marvel_phys();
        Self {
            cpas: p.cpas + virt_offset,
            cci0: p.cci0 + virt_offset,
            cci1: p.cci1 + virt_offset,
            tfe_csid: [
                p.tfe_csid[0] + virt_offset,
                p.tfe_csid[1] + virt_offset,
                p.tfe_csid[2] + virt_offset,
            ],
            csiphy: [
                p.csiphy[0] + virt_offset,
                p.csiphy[1] + virt_offset,
                p.csiphy[2] + virt_offset,
                p.csiphy[3] + virt_offset,
            ],
        }
    }
}

/// Concrete Qualcomm SM7635 Spectra CamSS hardware driver leaf for `CameraEngine<QcomCamssHw>`.
pub struct QcomCamssHw {
    pub cpas: CamCpas,
    pub cci0: CciController,
    pub cci1: CciController,
    pub csiphy: [CsiPhy; 4],
    pub tfe_csid: [TfeCsid; 3],
    pub flash: FlashController,
    pub dual_session: DualBackCameraSession,
    active_modes: [Option<SensorModeDesc>; 3],
}

impl DriverMeta for QcomCamssHw {
    const NAME: &'static str = "qcom-camss-sm7635";
    const KIND: DriverKind = DriverKind::Input;
}

impl QcomCamssHw {
    pub const fn new(map: CamssMmioMap) -> Self {
        Self {
            cpas: CamCpas::new(map.cpas),
            cci0: CciController::new(map.cci0, 0),
            cci1: CciController::new(map.cci1, 1),
            csiphy: [
                CsiPhy::new(map.csiphy[0], CsiPhyIndex::Phy0),
                CsiPhy::new(map.csiphy[1], CsiPhyIndex::Phy1),
                CsiPhy::new(map.csiphy[2], CsiPhyIndex::Phy2),
                CsiPhy::new(map.csiphy[3], CsiPhyIndex::Phy3),
            ],
            tfe_csid: [
                TfeCsid::new(map.tfe_csid[0], TfeCsidIndex::Csid0),
                TfeCsid::new(map.tfe_csid[1], TfeCsidIndex::Csid1),
                TfeCsid::new(map.tfe_csid[2], TfeCsidIndex::Csid2),
            ],
            flash: FlashController::new(),
            dual_session: DualBackCameraSession::new(),
            active_modes: [None; 3],
        }
    }

    pub const fn cci_for(&self, cam: CameraId) -> &CciController {
        match descriptor_for(cam).cci_bus_idx {
            0 => &self.cci0,
            _ => &self.cci1,
        }
    }

    pub fn set_eof_hook(&mut self, csid: TfeCsidIndex, hook: Option<EofCallback>) {
        self.tfe_csid[csid as usize].set_eof_hook(hook);
    }

    /// Synchronizes Rear Main + Rear Ultrawide exposure & aperture-compensated ISO during Dual-Back mode.
    pub fn sync_dual_back_exposure(
        &self,
        main_exposure_us: u32,
        main_iso_x100: u32,
    ) -> Result<(ExposureApplied, ExposureApplied), HalError> {
        self.dual_session
            .sync_exposure_and_gain(&self.cci0, main_exposure_us, main_iso_x100)
    }
}

impl CameraHw for QcomCamssHw {
    fn hw_init_subsystem(&mut self) -> Result<(), HalError> {
        self.cpas.init_bridge(1200)?;
        self.cci0.init(CciClockFreq::FastPlus1MHz)?;
        self.cci1.init(CciClockFreq::Fast400kHz)?;
        for csid in self.tfe_csid.iter_mut() {
            csid.reset()?;
        }
        Ok(())
    }

    fn hw_probe_camera(&mut self, cam: CameraId) -> Result<u16, HalError> {
        let desc = descriptor_for(cam);
        let cci = self.cci_for(cam);
        probe_sensor_id(cci, desc)
    }

    fn hw_start_single(
        &mut self,
        cam: CameraId,
        mode: SensorModeId,
        dma_ring_addrs: &[u64],
    ) -> Result<SensorModeDesc, HalError> {
        let desc = descriptor_for(cam);
        let cci = match desc.cci_bus_idx {
            0 => &self.cci0,
            _ => &self.cci1,
        };
        let mode_desc = init_sensor(cci, desc, mode)?;

        self.cpas.vote_bandwidth(mode_desc.data_rate_mbps, false);

        let phy_cfg = CsiPhyConfig {
            mode: desc.phy_mode,
            lane_mask: desc.lane_mask,
            lane_assign: 0x3210,
            data_rate_mbps: mode_desc.data_rate_mbps,
            timer_clk_mhz: 200,
        };
        self.csiphy[desc.csiphy_idx as usize].calibrate_and_enable(&phy_cfg)?;

        let csid_cfg = TfeCsidConfig {
            phy_idx: desc.csiphy_idx,
            phy_mode: desc.phy_mode,
            num_lanes: desc.num_lanes,
            virtual_channel: 0,
            width: mode_desc.width,
            height: mode_desc.height,
            format: mode_desc.format,
        };
        let csid = &mut self.tfe_csid[desc.tfe_csid_idx as usize];
        csid.configure(&csid_cfg, dma_ring_addrs)?;
        csid.start_stream()?;

        let cci = match desc.cci_bus_idx {
            0 => &self.cci0,
            _ => &self.cci1,
        };
        set_streaming(cci, desc, true)?;
        self.active_modes[cam as usize] = Some(mode_desc);
        Ok(mode_desc)
    }

    fn hw_stop_single(&mut self, cam: CameraId) -> Result<(), HalError> {
        let desc = descriptor_for(cam);
        let cci = match desc.cci_bus_idx {
            0 => &self.cci0,
            _ => &self.cci1,
        };
        let _ = set_streaming(cci, desc, false);
        self.tfe_csid[desc.tfe_csid_idx as usize].stop_stream();
        self.csiphy[desc.csiphy_idx as usize].disable();
        self.active_modes[cam as usize] = None;
        Ok(())
    }

    fn hw_start_dual_back(
        &mut self,
        main_mode: SensorModeId,
        uw_mode: SensorModeId,
        dual_mode: DualBackMode,
        main_dma_ring: &[u64],
        uw_dma_ring: &[u64],
    ) -> Result<(SensorModeDesc, SensorModeDesc), HalError> {
        let [phy0, phy1, ..] = &mut self.csiphy;
        let [csid0, csid1, ..] = &mut self.tfe_csid;
        let (m0, m1) = self.dual_session.start(
            &mut self.cpas,
            &self.cci0,
            phy0,
            phy1,
            csid0,
            csid1,
            main_dma_ring,
            uw_dma_ring,
            main_mode,
            uw_mode,
            dual_mode,
        )?;
        self.active_modes[CameraId::RearMain as usize] = Some(m0);
        self.active_modes[CameraId::RearUltrawide as usize] = Some(m1);
        Ok((m0, m1))
    }

    fn hw_stop_dual_back(&mut self) -> Result<(), HalError> {
        let [phy0, phy1, ..] = &mut self.csiphy;
        let [csid0, csid1, ..] = &mut self.tfe_csid;
        self.dual_session
            .stop(&self.cci0, phy0, phy1, csid0, csid1)?;
        self.active_modes[CameraId::RearMain as usize] = None;
        self.active_modes[CameraId::RearUltrawide as usize] = None;
        Ok(())
    }

    fn hw_set_exposure_gain(
        &mut self,
        cam: CameraId,
        exposure_us: u32,
        iso_x100: u32,
    ) -> Result<ExposureApplied, HalError> {
        let desc = descriptor_for(cam);
        let mode = self.active_modes[cam as usize]
            .or_else(|| desc.find_mode(SensorModeId::Preview1080p))
            .ok_or(HalError::Unsupported)?;
        let cci = self.cci_for(cam);
        set_exposure_and_gain(cci, desc, &mode, exposure_us, iso_x100)
    }

    fn hw_set_focus(&mut self, cam: CameraId, vcm_pos_10bit: u16) -> Result<(), HalError> {
        let desc = descriptor_for(cam);
        let cci = self.cci_for(cam);
        set_vcm_focus(cci, desc, vcm_pos_10bit)
    }

    fn hw_set_ois(
        &mut self,
        cam: CameraId,
        mode: OisMode,
        target_x: i16,
        target_y: i16,
    ) -> Result<(), HalError> {
        let desc = descriptor_for(cam);
        let cci = self.cci_for(cam);
        set_ois_mode(cci, desc, mode, target_x, target_y)
    }

    fn hw_set_flash(
        &mut self,
        led: FlashLedId,
        mode: FlashMode,
        current_ma: u16,
    ) -> Result<FlashChannelState, HalError> {
        self.flash.set_led(led, mode, current_ma)
    }

    fn hw_handle_eof_irq(
        &mut self,
        csid: TfeCsidIndex,
        fallback_ts_ns: u64,
    ) -> Option<CompletedFrame> {
        self.tfe_csid[csid as usize].handle_eof_irq(fallback_ts_ns)
    }

    fn hw_dual_session(&self) -> &DualBackCameraSession {
        &self.dual_session
    }

    fn hw_dual_session_mut(&mut self) -> &mut DualBackCameraSession {
        &mut self.dual_session
    }
}
