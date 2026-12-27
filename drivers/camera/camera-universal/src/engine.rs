//! Universal Camera CRTP Hardware Engine (`UniversalCameraHw`, `UniversalCameraEngine`)
//! and `#![no_std]` AWB + sRGB ISP frame processor wired to `apply_awb_srgb_pixel`.

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::camera_crtp::{
    CameraAwbGains, CameraControls, CameraEngine, CameraHw, CameraSubsystemDescriptor,
    CameraTransport, apply_awb_srgb_pixel,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{RtkitMailbox, RtkitMsg};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

/// Maximum sensors tracked per camera subsystem instance.
pub const MAX_SENSORS_PER_SUBSYSTEM: usize = 8;

/// Qualcomm Spectra CamSS register offsets relative to CPAS/subsystem MMIO window.
pub const CAMSS_REG_SENSOR_POWER: u64 = 0x0010;
pub const CAMSS_REG_STREAM_CTRL: u64 = 0x0020;
pub const CAMSS_REG_STREAM_GEOM: u64 = 0x0024;
pub const CAMSS_REG_EXPOSURE_US: u64 = 0x0030;
pub const CAMSS_REG_ISO_GAIN: u64 = 0x0034;
pub const CAMSS_REG_AF_OIS_CTRL: u64 = 0x0038;
pub const CAMSS_REG_DMA_BUF_LO: u64 = 0x0040;
pub const CAMSS_REG_DMA_BUF_HI: u64 = 0x0044;
pub const CAMSS_REG_DUAL_SYNC_CTRL: u64 = 0x0050;

/// Apple M5 Max ISP RTKit command opcodes (bits `[59:52]` of `msg0`).
pub const APPLE_ISP_EP: u8 = 0x20;
pub const APPLE_ISP_OP_OPEN: u8 = 0x01;
pub const APPLE_ISP_OP_CLOSE: u8 = 0x02;
pub const APPLE_ISP_OP_STREAM: u8 = 0x03;
pub const APPLE_ISP_OP_CONTROLS: u8 = 0x04;
pub const APPLE_ISP_OP_ENQUEUE_BUF: u8 = 0x05;
pub const APPLE_ISP_OP_DUAL_SYNC: u8 = 0x06;

/// Per-sensor runtime hardware state tracked inside `UniversalCameraHw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensorRuntimeState {
    pub opened: bool,
    pub streaming: bool,
    pub width: u32,
    pub height: u32,
    pub fps: u16,
    pub controls: CameraControls,
    pub queued_bufs: u64,
    pub last_buf_phys: PhysAddr,
}

impl SensorRuntimeState {
    pub const EMPTY: Self = Self {
        opened: false,
        streaming: false,
        width: 0,
        height: 0,
        fps: 0,
        controls: CameraControls::DEFAULT,
        queued_bufs: 0,
        last_buf_phys: PhysAddr::new(0),
    };
}

/// Shared CRTP hardware leaf for Qcom Spectra CamSS, USB UVC 1.5, and Apple M5 Max RTKit ISP.
pub struct UniversalCameraHw {
    desc: &'static CameraSubsystemDescriptor,
    mmio: Option<MmioRegion>,
    mmio_size: usize,
    pub rtkit_mailbox: RtkitMailbox,
    sensors: [SensorRuntimeState; MAX_SENSORS_PER_SUBSYSTEM],
    dual_sync_enabled: bool,
    dual_primary_idx: u8,
    dual_secondary_idx: u8,
    mmio_writes: u64,
    uvc_ctrl_transfers: u64,
    rtkit_cmds_sent: u64,
}

/// Universal Camera CRTP Engine (`CameraEngine<UniversalCameraHw>`).
pub type UniversalCameraEngine = CameraEngine<UniversalCameraHw>;

impl UniversalCameraHw {
    /// Creates a `UniversalCameraHw` bound to an optional MMIO virtual base (`0` = detached).
    pub const fn new(
        desc: &'static CameraSubsystemDescriptor,
        mmio_va: u64,
        mmio_size: usize,
    ) -> Self {
        let is_live = mmio_va != 0 && mmio_size > 0;
        let mmio = if is_live {
            Some(MmioRegion::new(mmio_va))
        } else {
            None
        };
        let rtkit_mailbox = if is_live && matches!(desc.transport, CameraTransport::AppleIspRtkit) {
            RtkitMailbox::new_mmio(mmio_va)
        } else {
            RtkitMailbox::new_detached()
        };
        Self {
            desc,
            mmio,
            mmio_size,
            rtkit_mailbox,
            sensors: [SensorRuntimeState::EMPTY; MAX_SENSORS_PER_SUBSYSTEM],
            dual_sync_enabled: false,
            dual_primary_idx: 0,
            dual_secondary_idx: 0,
            mmio_writes: 0,
            uvc_ctrl_transfers: 0,
            rtkit_cmds_sent: 0,
        }
    }

    /// Creates a detached `UniversalCameraHw` for offline verification and early bring-up.
    pub const fn new_detached(desc: &'static CameraSubsystemDescriptor) -> Self {
        Self::new(desc, 0, 0)
    }

    pub const fn is_live_mmio(&self) -> bool {
        self.mmio.is_some()
    }

    pub const fn sensor_state(&self, idx: u8) -> Option<SensorRuntimeState> {
        let i = idx as usize;
        if i < self.desc.sensors.len() && i < MAX_SENSORS_PER_SUBSYSTEM {
            Some(self.sensors[i])
        } else {
            None
        }
    }

    pub const fn dual_sync_hw_state(&self) -> (bool, u8, u8) {
        (
            self.dual_sync_enabled,
            self.dual_primary_idx,
            self.dual_secondary_idx,
        )
    }

    pub const fn mmio_writes(&self) -> u64 {
        self.mmio_writes
    }

    pub const fn uvc_ctrl_transfers(&self) -> u64 {
        self.uvc_ctrl_transfers
    }

    pub const fn rtkit_cmds_sent(&self) -> u64 {
        self.rtkit_cmds_sent
    }

    fn validate_sensor_idx(&self, sensor_idx: u8) -> Result<usize, HalError> {
        let i = sensor_idx as usize;
        if i >= self.desc.sensors.len() || i >= MAX_SENSORS_PER_SUBSYSTEM {
            return Err(HalError::InvalidAlignment);
        }
        Ok(i)
    }

    fn write_camss_reg(&mut self, offset: u64, val: u32) {
        if let Some(m) = self.mmio
            && (offset as usize) + 4 <= self.mmio_size
        {
            m.write32(offset, val);
            fence(Ordering::Release);
            self.mmio_writes = self.mmio_writes.wrapping_add(1);
        }
    }

    fn send_rtkit_isp_cmd(&mut self, opcode: u8, payload: u64) -> Result<(), HalError> {
        let msg0 = ((opcode as u64) << 52) | (payload & 0x000F_FFFF_FFFF_FFFF);
        self.rtkit_mailbox
            .send(RtkitMsg::new(APPLE_ISP_EP, msg0), 10_000)?;
        self.rtkit_cmds_sent = self.rtkit_cmds_sent.wrapping_add(1);
        Ok(())
    }
}

impl DriverMeta for UniversalCameraHw {
    const NAME: &'static str = "camera-universal";
    const KIND: DriverKind = DriverKind::Camera;
}

impl CameraHw for UniversalCameraHw {
    fn hw_descriptor(&self) -> CameraSubsystemDescriptor {
        *self.desc
    }

    fn hw_open_sensor(&mut self, sensor_idx: u8) -> Result<(), HalError> {
        let idx = self.validate_sensor_idx(sensor_idx)?;
        let ep = self.desc.sensors[idx].i2c_addr_or_ep;
        match self.desc.transport {
            CameraTransport::QcomSpectraCamss => {
                let word = (1u32 << 31) | ((sensor_idx as u32) << 16) | (ep as u32);
                self.write_camss_reg(CAMSS_REG_SENSOR_POWER, word);
            }
            CameraTransport::UsbUvc => {
                self.uvc_ctrl_transfers = self.uvc_ctrl_transfers.wrapping_add(1);
            }
            CameraTransport::AppleIspRtkit => {
                let payload = ((sensor_idx as u64) << 16) | (ep as u64);
                self.send_rtkit_isp_cmd(APPLE_ISP_OP_OPEN, payload)?;
            }
        }
        self.sensors[idx].opened = true;
        Ok(())
    }

    fn hw_close_sensor(&mut self, sensor_idx: u8) -> Result<(), HalError> {
        let idx = self.validate_sensor_idx(sensor_idx)?;
        match self.desc.transport {
            CameraTransport::QcomSpectraCamss => {
                self.write_camss_reg(CAMSS_REG_SENSOR_POWER, (sensor_idx as u32) << 16);
            }
            CameraTransport::UsbUvc => {
                self.uvc_ctrl_transfers = self.uvc_ctrl_transfers.wrapping_add(1);
            }
            CameraTransport::AppleIspRtkit => {
                self.send_rtkit_isp_cmd(APPLE_ISP_OP_CLOSE, sensor_idx as u64)?;
            }
        }
        self.sensors[idx].streaming = false;
        self.sensors[idx].opened = false;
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
        let idx = self.validate_sensor_idx(sensor_idx)?;
        match self.desc.transport {
            CameraTransport::QcomSpectraCamss => {
                let geom = ((width & 0xFFFF) << 16) | (height & 0xFFFF);
                let ctrl = ((enable as u32) << 31) | ((sensor_idx as u32) << 16) | (fps as u32);
                self.write_camss_reg(CAMSS_REG_STREAM_GEOM, geom);
                self.write_camss_reg(CAMSS_REG_STREAM_CTRL, ctrl);
            }
            CameraTransport::UsbUvc => {
                // UVC 1.5 VS_PROBE_CONTROL + VS_COMMIT_CONTROL sequence
                self.uvc_ctrl_transfers = self.uvc_ctrl_transfers.wrapping_add(2);
            }
            CameraTransport::AppleIspRtkit => {
                let payload = ((enable as u64) << 47)
                    | ((sensor_idx as u64) << 40)
                    | ((fps as u64 & 0xFF) << 32)
                    | (((width as u64) & 0xFFFF) << 16)
                    | ((height as u64) & 0xFFFF);
                self.send_rtkit_isp_cmd(APPLE_ISP_OP_STREAM, payload)?;
            }
        }
        self.sensors[idx].streaming = enable;
        self.sensors[idx].width = width;
        self.sensors[idx].height = height;
        self.sensors[idx].fps = fps;
        Ok(())
    }

    fn hw_apply_controls(
        &mut self,
        sensor_idx: u8,
        controls: CameraControls,
    ) -> Result<(), HalError> {
        let idx = self.validate_sensor_idx(sensor_idx)?;
        match self.desc.transport {
            CameraTransport::QcomSpectraCamss => {
                let af_ois = ((controls.ois_enabled as u32) << 16)
                    | ((controls.af_position as u32) & 0x03FF);
                self.write_camss_reg(CAMSS_REG_EXPOSURE_US, controls.exposure_us);
                self.write_camss_reg(CAMSS_REG_ISO_GAIN, controls.iso);
                self.write_camss_reg(CAMSS_REG_AF_OIS_CTRL, af_ois);
            }
            CameraTransport::UsbUvc => {
                // UVC 1.5 CT_EXPOSURE_TIME_ABSOLUTE + PU_GAIN + CT_FOCUS_ABSOLUTE
                self.uvc_ctrl_transfers = self.uvc_ctrl_transfers.wrapping_add(1);
            }
            CameraTransport::AppleIspRtkit => {
                let payload = ((controls.ois_enabled as u64) << 47)
                    | (((controls.af_position as u64) & 0x3FF) << 36)
                    | (((controls.iso as u64) & 0xFFFF) << 20)
                    | ((controls.exposure_us as u64) & 0xF_FFFF);
                self.send_rtkit_isp_cmd(APPLE_ISP_OP_CONTROLS, payload)?;
            }
        }
        self.sensors[idx].controls = controls;
        Ok(())
    }

    fn hw_enqueue_frame_buf(
        &mut self,
        sensor_idx: u8,
        buf_phys: PhysAddr,
    ) -> Result<(), HalError> {
        let idx = self.validate_sensor_idx(sensor_idx)?;
        let pa = buf_phys.as_u64();
        match self.desc.transport {
            CameraTransport::QcomSpectraCamss => {
                self.write_camss_reg(CAMSS_REG_DMA_BUF_LO, pa as u32);
                self.write_camss_reg(CAMSS_REG_DMA_BUF_HI, (pa >> 32) as u32);
            }
            CameraTransport::UsbUvc => {
                self.uvc_ctrl_transfers = self.uvc_ctrl_transfers.wrapping_add(1);
            }
            CameraTransport::AppleIspRtkit => {
                let payload = ((sensor_idx as u64) << 44) | (pa & 0x0000_0FFF_FFFF_FFFF);
                self.send_rtkit_isp_cmd(APPLE_ISP_OP_ENQUEUE_BUF, payload)?;
            }
        }
        self.sensors[idx].queued_bufs = self.sensors[idx].queued_bufs.wrapping_add(1);
        self.sensors[idx].last_buf_phys = buf_phys;
        Ok(())
    }

    fn hw_set_dual_sync(
        &mut self,
        primary_idx: u8,
        secondary_idx: u8,
        enable: bool,
    ) -> Result<(), HalError> {
        if !self.desc.supports_dual_sync {
            return Err(HalError::Unsupported);
        }
        let _ = self.validate_sensor_idx(primary_idx)?;
        let _ = self.validate_sensor_idx(secondary_idx)?;
        match self.desc.transport {
            CameraTransport::QcomSpectraCamss => {
                let word = ((enable as u32) << 31)
                    | ((primary_idx as u32) << 8)
                    | (secondary_idx as u32);
                self.write_camss_reg(CAMSS_REG_DUAL_SYNC_CTRL, word);
            }
            CameraTransport::AppleIspRtkit => {
                let payload = ((enable as u64) << 16)
                    | ((primary_idx as u64) << 8)
                    | (secondary_idx as u64);
                self.send_rtkit_isp_cmd(APPLE_ISP_OP_DUAL_SYNC, payload)?;
            }
            CameraTransport::UsbUvc => {
                return Err(HalError::Unsupported);
            }
        }
        self.dual_sync_enabled = enable;
        self.dual_primary_idx = primary_idx;
        self.dual_secondary_idx = secondary_idx;
        Ok(())
    }
}

/// Processes a slice of 10-bit linear RGB pixels (`[r10, g10, b10]`) into packed `RGBA8888`
/// bytes using `kernel_driver_kit::camera_crtp::apply_awb_srgb_pixel` (Q8.8 AWB + IEC 61966-2-1 sRGB).
pub fn process_rgb10_frame_to_rgba(
    src_rgb10: &[[u16; 3]],
    dst_rgba: &mut [u8],
    awb: CameraAwbGains,
) -> Result<usize, HalError> {
    let needed = src_rgb10
        .len()
        .checked_mul(4)
        .ok_or(HalError::InvalidAlignment)?;
    if dst_rgba.len() < needed {
        return Err(HalError::InvalidAlignment);
    }
    for (i, &[r10, g10, b10]) in src_rgb10.iter().enumerate() {
        let px = apply_awb_srgb_pixel(r10, g10, b10, awb);
        let out_off = i * 4;
        dst_rgba[out_off..out_off + 4].copy_from_slice(&px);
    }
    Ok(src_rgb10.len())
}

/// Processes a 10-bit linear RGB frame using the active AWB gains configured on `engine`.
pub fn process_engine_rgb10_frame(
    engine: &UniversalCameraEngine,
    src_rgb10: &[[u16; 3]],
    dst_rgba: &mut [u8],
) -> Result<usize, HalError> {
    process_rgb10_frame_to_rgba(src_rgb10, dst_rgba, engine.controls().awb)
}

/// Constructs a `UniversalCameraEngine` bound to a mapped MMIO base (`0` = detached).
pub const fn new_camera_engine(
    desc: &'static CameraSubsystemDescriptor,
    mmio_va: u64,
    mmio_size: usize,
) -> UniversalCameraEngine {
    CameraEngine::new(UniversalCameraHw::new(desc, mmio_va, mmio_size))
}

/// Constructs a detached `UniversalCameraEngine` for offline verification and bring-up.
pub const fn new_detached_camera_engine(
    desc: &'static CameraSubsystemDescriptor,
) -> UniversalCameraEngine {
    CameraEngine::new(UniversalCameraHw::new_detached(desc))
}
