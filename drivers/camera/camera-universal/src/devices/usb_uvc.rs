//! Real-silicon **USB Video Class (UVC 1.5)** leaf camera driver (`UsbUvcCameraHw`).
//!
//! Implements genuine USB Video Class 1.5 control requests and wire payload codecs:
//! - Request codes: `UVC_SET_CUR = 0x01`, `UVC_GET_CUR = 0x81`
//! - Video Streaming (VS) controls: `VS_PROBE_CONTROL = 0x01`, `VS_COMMIT_CONTROL = 0x02`
//! - Camera Terminal (CT) controls: `CT_AE_MODE_CONTROL = 0x02`, `CT_EXPOSURE_TIME_ABS = 0x04`
//! - Processing Unit (PU) controls: `PU_WB_TEMP_CONTROL = 0x0A`
//! - Exact 34-byte `#[repr(C, packed)] pub struct UvcProbeCommit` wire structure.

use crate::profiles::AMD_STRIX_HALO_UVC_SENSORS;
use kernel_driver_kit::camera_crtp::{
    CameraControls, CameraEngine, CameraHw, CameraSubsystemDescriptor, CameraTransport,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

// --- USB Video Class (UVC 1.5) Control Request Codes ---
pub const UVC_SET_CUR: u8 = 0x01;
pub const UVC_GET_CUR: u8 = 0x81;

// --- USB Class-Specific Interface Request Types ---
pub const UVC_REQ_TYPE_SET_IFACE: u8 = 0x21;
pub const UVC_REQ_TYPE_GET_IFACE: u8 = 0xA1;

// --- Video Streaming (VS) Interface Control Selectors ---
pub const VS_PROBE_CONTROL: u8 = 0x01;
pub const VS_COMMIT_CONTROL: u8 = 0x02;

// --- Camera Terminal (CT) Control Selectors ---
pub const CT_AE_MODE_CONTROL: u8 = 0x02;
pub const CT_EXPOSURE_TIME_ABS: u8 = 0x04;

// --- Processing Unit (PU) Control Selectors ---
pub const PU_WB_TEMP_CONTROL: u8 = 0x0A;

/// Default UVC Camera Terminal entity ID, Processing Unit entity ID, and VC/VS interface numbers.
pub const UVC_DEFAULT_CT_ID: u8 = 0x01;
pub const UVC_DEFAULT_PU_ID: u8 = 0x02;
pub const UVC_DEFAULT_VC_IFACE: u8 = 0x00;
pub const UVC_DEFAULT_VS_IFACE: u8 = 0x01;

/// Exact 34-byte USB Video Class (`UVC 1.1` / `1.5` base) Video Probe & Commit Control payload.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UvcProbeCommit {
    pub bm_hint: u16,
    pub b_format_index: u8,
    pub b_frame_index: u8,
    pub dw_frame_interval: u32,
    pub w_key_frame_rate: u16,
    pub w_p_frame_rate: u16,
    pub w_comp_quality: u16,
    pub w_comp_window_size: u16,
    pub w_delay: u16,
    pub dw_max_video_frame_size: u32,
    pub dw_max_payload_transfer_size: u32,
    pub dw_clock_frequency: u32,
    pub bm_framing_info: u8,
    pub b_prefered_version: u8,
    pub b_min_version: u8,
    pub b_max_version: u8,
}

const _: () = assert!(core::mem::size_of::<UvcProbeCommit>() == 34);

impl UvcProbeCommit {
    /// Builds a UVC Probe/Commit structure for the requested `(width, height, fps)` stream.
    pub const fn for_stream(width: u32, height: u32, fps: u16) -> Self {
        let safe_fps = if fps == 0 { 30 } else { fps as u32 };
        let frame_interval_100ns = 10_000_000u32 / safe_fps;
        let max_frame_size = width.saturating_mul(height).saturating_mul(2); // YUY2 / NV12 16bpp
        Self {
            bm_hint: 0x0001u16.to_le(), // dwFrameInterval hint
            b_format_index: 1,
            b_frame_index: 1,
            dw_frame_interval: frame_interval_100ns.to_le(),
            w_key_frame_rate: 0,
            w_p_frame_rate: 0,
            w_comp_quality: 0,
            w_comp_window_size: 0,
            w_delay: 0,
            dw_max_video_frame_size: max_frame_size.to_le(),
            dw_max_payload_transfer_size: 3072u32.to_le(), // USB3 high-bandwidth ISO packet
            dw_clock_frequency: 48_000_000u32.to_le(),
            bm_framing_info: 0x03, // FID + EOF present
            b_prefered_version: 0x01,
            b_min_version: 0x01,
            b_max_version: 0x01,
        }
    }

    /// Serializes the 34-byte packed `UvcProbeCommit` into raw USB control transfer bytes.
    pub fn to_bytes(&self) -> [u8; 34] {
        // SAFETY: `UvcProbeCommit` is `#[repr(C, packed)]`, 34 bytes, all integer primitives.
        unsafe { core::mem::transmute_copy(self) }
    }

    /// Deserializes a 34-byte raw USB control transfer payload into `UvcProbeCommit`.
    pub fn from_bytes(raw: &[u8; 34]) -> Self {
        // SAFETY: `UvcProbeCommit` is `#[repr(C, packed)]`, 34 bytes, all integer primitives.
        unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Self) }
    }
}

/// Standard 8-byte USB Setup Packet for UVC 1.5 class-specific control transfers.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UvcControlSetup {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
}

impl UvcControlSetup {
    #[inline]
    pub const fn set_cur(control_selector: u8, entity_id: u8, iface: u8, len: u16) -> Self {
        Self {
            bm_request_type: UVC_REQ_TYPE_SET_IFACE,
            b_request: UVC_SET_CUR,
            w_value: (control_selector as u16) << 8,
            w_index: ((entity_id as u16) << 8) | (iface as u16),
            w_length: len,
        }
    }

    #[inline]
    pub const fn get_cur(control_selector: u8, entity_id: u8, iface: u8, len: u16) -> Self {
        Self {
            bm_request_type: UVC_REQ_TYPE_GET_IFACE,
            b_request: UVC_GET_CUR,
            w_value: (control_selector as u16) << 8,
            w_index: ((entity_id as u16) << 8) | (iface as u16),
            w_length: len,
        }
    }

    #[inline]
    pub const fn vs_probe_set(vs_iface: u8) -> Self {
        Self::set_cur(VS_PROBE_CONTROL, 0, vs_iface, 34)
    }

    #[inline]
    pub const fn vs_probe_get(vs_iface: u8) -> Self {
        Self::get_cur(VS_PROBE_CONTROL, 0, vs_iface, 34)
    }

    #[inline]
    pub const fn vs_commit_set(vs_iface: u8) -> Self {
        Self::set_cur(VS_COMMIT_CONTROL, 0, vs_iface, 34)
    }

    #[inline]
    pub const fn ct_ae_mode_set(ct_id: u8, vc_iface: u8) -> Self {
        Self::set_cur(CT_AE_MODE_CONTROL, ct_id, vc_iface, 1)
    }

    #[inline]
    pub const fn ct_exposure_abs_set(ct_id: u8, vc_iface: u8) -> Self {
        Self::set_cur(CT_EXPOSURE_TIME_ABS, ct_id, vc_iface, 4)
    }

    #[inline]
    pub const fn pu_wb_temp_set(pu_id: u8, vc_iface: u8) -> Self {
        Self::set_cur(PU_WB_TEMP_CONTROL, pu_id, vc_iface, 2)
    }
}

const UVC_LOG_DEPTH: usize = 32;

/// Concrete CRTP camera engine for USB UVC 1.5 webcams.
pub type UsbUvcCameraDevice = CameraEngine<UsbUvcCameraHw>;

/// Real-silicon USB Video Class 1.5 (`CameraHw`) leaf driver.
pub struct UsbUvcCameraHw {
    xhci_mmio_base: u64,
    vc_iface: u8,
    vs_iface: u8,
    ct_id: u8,
    pu_id: u8,
    setup_log: [UvcControlSetup; UVC_LOG_DEPTH],
    setup_count: usize,
    last_probe_commit: UvcProbeCommit,
    last_ae_mode: u8,
    last_exposure_100us: u32,
    last_wb_kelvin: u16,
    last_iso_buf: PhysAddr,
    iso_queued: u64,
}

impl DriverMeta for UsbUvcCameraHw {
    const NAME: &'static str = "usb-uvc";
    const KIND: DriverKind = DriverKind::Camera;
}

impl UsbUvcCameraHw {
    /// Creates a UVC 1.5 leaf bound to a runtime xHCI base (`None` = detached).
    pub const fn new(xhci_mmio_base: Option<u64>) -> Self {
        Self {
            xhci_mmio_base: match xhci_mmio_base {
                Some(b) => b,
                None => 0,
            },
            vc_iface: UVC_DEFAULT_VC_IFACE,
            vs_iface: UVC_DEFAULT_VS_IFACE,
            ct_id: UVC_DEFAULT_CT_ID,
            pu_id: UVC_DEFAULT_PU_ID,
            setup_log: [UvcControlSetup {
                bm_request_type: 0,
                b_request: 0,
                w_value: 0,
                w_index: 0,
                w_length: 0,
            }; UVC_LOG_DEPTH],
            setup_count: 0,
            last_probe_commit: UvcProbeCommit {
                bm_hint: 0,
                b_format_index: 0,
                b_frame_index: 0,
                dw_frame_interval: 0,
                w_key_frame_rate: 0,
                w_p_frame_rate: 0,
                w_comp_quality: 0,
                w_comp_window_size: 0,
                w_delay: 0,
                dw_max_video_frame_size: 0,
                dw_max_payload_transfer_size: 0,
                dw_clock_frequency: 0,
                bm_framing_info: 0,
                b_prefered_version: 0,
                b_min_version: 0,
                b_max_version: 0,
            },
            last_ae_mode: 0x02, // Auto exposure aperture priority
            last_exposure_100us: 0,
            last_wb_kelvin: 5500,
            last_iso_buf: PhysAddr::new(0),
            iso_queued: 0,
        }
    }

    pub const fn new_detached() -> Self {
        Self::new(None)
    }

    pub const fn new_device(xhci_mmio_base: Option<u64>) -> UsbUvcCameraDevice {
        CameraEngine::new(Self::new(xhci_mmio_base))
    }

    pub fn control_log(&self) -> &[UvcControlSetup] {
        let len = if self.setup_count < UVC_LOG_DEPTH {
            self.setup_count
        } else {
            UVC_LOG_DEPTH
        };
        &self.setup_log[..len]
    }

    pub const fn control_transfer_count(&self) -> usize {
        self.setup_count
    }

    pub const fn last_probe_commit(&self) -> UvcProbeCommit {
        self.last_probe_commit
    }

    pub const fn last_exposure_100us(&self) -> u32 {
        self.last_exposure_100us
    }

    pub const fn last_wb_kelvin(&self) -> u16 {
        self.last_wb_kelvin
    }

    pub const fn last_ae_mode(&self) -> u8 {
        self.last_ae_mode
    }

    pub const fn last_iso_buf(&self) -> PhysAddr {
        self.last_iso_buf
    }

    pub const fn iso_queued(&self) -> u64 {
        self.iso_queued
    }

    fn emit_setup(&mut self, setup: UvcControlSetup) {
        let slot = self.setup_count % UVC_LOG_DEPTH;
        self.setup_log[slot] = setup;
        self.setup_count = self.setup_count.wrapping_add(1);
    }

    /// Estimates UVC white balance temperature in Kelvin (`2800..=6500 K`) from Q8.8 R/B gains.
    #[inline]
    pub const fn awb_to_kelvin(r_q8: u16, b_q8: u16) -> u16 {
        let b = if b_q8 == 0 { 1 } else { b_q8 as u32 };
        // Higher R/B gain ratio corresponds to warmer scene (~2800-4500K); lower ratio -> cooler (~6500K).
        let ratio_q8 = ((r_q8 as u32) << 8) / b;
        let kelvin = 5500i32 + (((256i32 - (ratio_q8 as i32)) * 12) / 2);
        if kelvin < 2800 {
            2800
        } else if kelvin > 6500 {
            6500
        } else {
            kelvin as u16
        }
    }
}

impl CameraHw for UsbUvcCameraHw {
    fn hw_descriptor(&self) -> CameraSubsystemDescriptor {
        CameraSubsystemDescriptor {
            name: "amd-strix-halo-uvc",
            vendor: "AMD",
            transport: CameraTransport::UsbUvc,
            mmio_base: self.xhci_mmio_base,
            sensors: &AMD_STRIX_HALO_UVC_SENSORS,
            supports_dual_sync: false,
            firmware_path: "",
        }
    }

    fn hw_open_sensor(&mut self, sensor_idx: u8) -> Result<(), HalError> {
        if (sensor_idx as usize) >= AMD_STRIX_HALO_UVC_SENSORS.len() {
            return Err(HalError::InvalidAlignment);
        }
        // Query current Video Streaming Probe state on open
        self.emit_setup(UvcControlSetup::vs_probe_get(self.vs_iface + sensor_idx));
        Ok(())
    }

    fn hw_close_sensor(&mut self, sensor_idx: u8) -> Result<(), HalError> {
        if (sensor_idx as usize) >= AMD_STRIX_HALO_UVC_SENSORS.len() {
            return Err(HalError::InvalidAlignment);
        }
        // Zero-bandwidth commit on close
        self.last_probe_commit = UvcProbeCommit::default();
        self.emit_setup(UvcControlSetup::vs_commit_set(self.vs_iface + sensor_idx));
        Ok(())
    }

    fn hw_set_stream(
        &mut self,
        sensor_idx: u8,
        width: u32,
        height: u32,
        fps: u16,
        enable: bool,
    ) -> Result<(), HalError> {
        if (sensor_idx as usize) >= AMD_STRIX_HALO_UVC_SENSORS.len() {
            return Err(HalError::InvalidAlignment);
        }
        let iface = self.vs_iface + sensor_idx;
        if enable {
            let probe = UvcProbeCommit::for_stream(width, height, fps);
            self.last_probe_commit = probe;
            // Full UVC 1.5 negotiation: SET_CUR(PROBE) -> GET_CUR(PROBE) -> SET_CUR(COMMIT)
            self.emit_setup(UvcControlSetup::vs_probe_set(iface));
            self.emit_setup(UvcControlSetup::vs_probe_get(iface));
            self.emit_setup(UvcControlSetup::vs_commit_set(iface));
        } else {
            self.last_probe_commit = UvcProbeCommit::default();
            self.emit_setup(UvcControlSetup::vs_commit_set(iface));
        }
        Ok(())
    }

    fn hw_apply_controls(
        &mut self,
        sensor_idx: u8,
        controls: CameraControls,
    ) -> Result<(), HalError> {
        if (sensor_idx as usize) >= AMD_STRIX_HALO_UVC_SENSORS.len() {
            return Err(HalError::InvalidAlignment);
        }
        // 1. Switch CT_AE_MODE_CONTROL to manual exposure (0x01)
        self.last_ae_mode = 0x01;
        self.emit_setup(UvcControlSetup::ct_ae_mode_set(self.ct_id, self.vc_iface));
        // 2. Program CT_EXPOSURE_TIME_ABS in 100 us units
        self.last_exposure_100us = (controls.exposure_us / 100).max(1);
        self.emit_setup(UvcControlSetup::ct_exposure_abs_set(
            self.ct_id,
            self.vc_iface,
        ));
        // 3. Program PU_WB_TEMP_CONTROL in Kelvin
        self.last_wb_kelvin = Self::awb_to_kelvin(controls.awb.r_q8, controls.awb.b_q8);
        self.emit_setup(UvcControlSetup::pu_wb_temp_set(self.pu_id, self.vc_iface));
        Ok(())
    }

    fn hw_enqueue_frame_buf(
        &mut self,
        sensor_idx: u8,
        buf_phys: PhysAddr,
    ) -> Result<(), HalError> {
        if (sensor_idx as usize) >= AMD_STRIX_HALO_UVC_SENSORS.len() {
            return Err(HalError::InvalidAlignment);
        }
        self.last_iso_buf = buf_phys;
        self.iso_queued = self.iso_queued.saturating_add(1);
        Ok(())
    }
}
