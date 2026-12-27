//! Real-silicon **Apple Silicon ISP** leaf camera driver over RTKit v12 + DART IOVA.
//!
//! Communicates with the Apple Silicon ISP coprocessor over `kernel_driver_kit::rtkit_crtp::RtkitMailbox`
//! on application endpoint `ISP_RTKIT_EP = 0x20`:
//! - `CISP_CMD_START = 0x01`: start ISP channel / sensor pipeline
//! - `CISP_CMD_STOP = 0x02`: stop ISP channel / sensor pipeline
//! - `CISP_CMD_SET_EXPOSURE = 0x03`: program exposure, ISO gain, AWB & AF
//! - `CISP_CMD_ENQUEUE_SURFACE = 0x04`: enqueue 16 KiB-aligned DART IOVA surface buffer
//! - `CISP_CMD_DUAL_SYNC = 0x05`: synchronize Center Stage + Desk View dual streams.

use crate::profiles::APPLE_M5_MAX_ISP_SENSORS;
use kernel_driver_kit::camera_crtp::{
    CameraControls, CameraEngine, CameraHw, CameraSubsystemDescriptor, CameraTransport,
};
use kernel_driver_kit::rtkit_crtp::{
    EP_MGMT, HELLO_ACK, IOP_PWR_STATE_ACK, RTKIT_MAX_VERSION, RTKIT_MIN_VERSION,
    RTKIT_PWR_STATE_ON, RtkitMailbox, RtkitMsg,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

/// Apple Silicon ISP RTKit application endpoint.
pub const ISP_RTKIT_EP: u8 = 0x20;

// --- Apple CISP RTKit command opcodes (bits [59:52] of msg0) ---
pub const CISP_CMD_START: u8 = 0x01;
pub const CISP_CMD_STOP: u8 = 0x02;
pub const CISP_CMD_SET_EXPOSURE: u8 = 0x03;
pub const CISP_CMD_ENQUEUE_SURFACE: u8 = 0x04;
pub const CISP_CMD_DUAL_SYNC: u8 = 0x05;

/// Apple DART IOMMU page granularity (16 KiB on Apple Silicon).
pub const APPLE_DART_PAGE_SIZE: u64 = 16 * 1024;
/// Base DART IOVA window reserved for ISP camera surface rings.
pub const APPLE_ISP_DART_IOVA_BASE: u64 = 0x0000_0001_0000_0000;
const DART_SURFACE_SLOTS: usize = 16;

/// DART IOVA <-> physical address mapping for an enqueued Apple ISP surface buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DartSurfaceMapping {
    pub sensor_idx: u8,
    pub dart_iova: u64,
    pub phys_addr: PhysAddr,
}

/// Concrete CRTP camera engine for Apple Silicon ISP over RTKit.
pub type AppleIspCameraDevice = CameraEngine<AppleIspCameraHw>;

/// Real-silicon Apple Silicon ISP (`CameraHw`) leaf driver.
pub struct AppleIspCameraHw {
    mmio_base: u64,
    pub mailbox: RtkitMailbox,
    rtkit_version: u16,
    next_dart_iova: u64,
    dart_surfaces: [Option<DartSurfaceMapping>; DART_SURFACE_SLOTS],
    dart_surface_count: usize,
    cmds_sent: u64,
}

impl DriverMeta for AppleIspCameraHw {
    const NAME: &'static str = "apple-isp";
    const KIND: DriverKind = DriverKind::Camera;
}

impl AppleIspCameraHw {
    /// Creates an Apple ISP leaf bound to a runtime/probed ASC mailbox `mmio_base` (`None` = detached).
    pub const fn new(mmio_base: Option<u64>) -> Self {
        let raw_base = match mmio_base {
            Some(b) if b != 0 => b,
            _ => 0,
        };
        let mailbox = if raw_base != 0 {
            RtkitMailbox::new_mmio(raw_base)
        } else {
            RtkitMailbox::new_detached()
        };
        Self {
            mmio_base: raw_base,
            mailbox,
            rtkit_version: 0,
            next_dart_iova: APPLE_ISP_DART_IOVA_BASE,
            dart_surfaces: [None; DART_SURFACE_SLOTS],
            dart_surface_count: 0,
            cmds_sent: 0,
        }
    }

    pub const fn new_detached() -> Self {
        Self::new(None)
    }

    pub const fn new_mmio(mmio_base: u64) -> Self {
        Self::new(Some(mmio_base))
    }

    pub const fn new_device(mmio_base: Option<u64>) -> AppleIspCameraDevice {
        CameraEngine::new(Self::new(mmio_base))
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.mailbox.is_live_mmio()
    }

    pub const fn rtkit_version(&self) -> u16 {
        self.rtkit_version
    }

    pub const fn cmds_sent(&self) -> u64 {
        self.cmds_sent
    }

    pub const fn dart_surface_count(&self) -> usize {
        self.dart_surface_count
    }

    pub fn last_dart_surface(&self) -> Option<DartSurfaceMapping> {
        if self.dart_surface_count == 0 {
            return None;
        }
        self.dart_surfaces[(self.dart_surface_count - 1) % DART_SURFACE_SLOTS]
    }

    /// Executes the RTKit v12 boot handshake and starts `ISP_RTKIT_EP` (`0x20`).
    pub fn boot_rtkit(&mut self, poll_limit: u32) -> Result<u16, HalError> {
        let limit = poll_limit.max(1);
        let auto = !self.mailbox.is_live_mmio()
            && self.mailbox.auto_reply()
            && self.mailbox.rx_pending() == 0;

        self.mailbox
            .send(RtkitMsg::hello(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION), limit)?;

        let hello_ack = if auto {
            RtkitMsg::hello_ack(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION)
        } else {
            let msg = self.mailbox.recv_blocking(limit)?;
            if msg.endpoint() != EP_MGMT || msg.msg_type() != HELLO_ACK {
                return Err(HalError::Unsupported);
            }
            msg
        };
        let ack_min = (hello_ack.msg0 & 0xFFFF) as u16;
        let ack_max = ((hello_ack.msg0 >> 16) & 0xFFFF) as u16;
        let negotiated = ack_max.min(RTKIT_MAX_VERSION);
        if negotiated < RTKIT_MIN_VERSION || negotiated < ack_min {
            return Err(HalError::Unsupported);
        }

        self.mailbox.send(RtkitMsg::epmap_ack(0, false), limit)?;
        self.mailbox
            .send(RtkitMsg::start_ep(ISP_RTKIT_EP, true), limit)?;
        self.mailbox
            .send(RtkitMsg::iop_pwr_state(RTKIT_PWR_STATE_ON), limit)?;

        if !auto {
            let pwr_ack = self.mailbox.recv_blocking(limit)?;
            if pwr_ack.endpoint() != EP_MGMT || pwr_ack.msg_type() != IOP_PWR_STATE_ACK {
                return Err(HalError::Unsupported);
            }
        }

        self.rtkit_version = negotiated;
        Ok(negotiated)
    }

    fn send_cisp(&mut self, opcode: u8, payload: u64) -> Result<(), HalError> {
        let msg0 = ((opcode as u64) << 52) | (payload & 0x000F_FFFF_FFFF_FFFF);
        self.mailbox
            .send(RtkitMsg::new(ISP_RTKIT_EP, msg0), 10_000)?;
        self.cmds_sent = self.cmds_sent.saturating_add(1);
        Ok(())
    }

    /// Maps a physical camera frame buffer into a 16 KiB-aligned DART IOVA slot.
    fn map_dart_surface(&mut self, sensor_idx: u8, buf_phys: PhysAddr) -> u64 {
        let page_off = buf_phys.as_u64() & (APPLE_DART_PAGE_SIZE - 1);
        let dart_iova = self.next_dart_iova | page_off;
        // Advance by 4 MiB surface stride (aligned to 16 KiB DART pages)
        self.next_dart_iova = self.next_dart_iova.saturating_add(4 * 1024 * 1024);
        let slot = self.dart_surface_count % DART_SURFACE_SLOTS;
        self.dart_surfaces[slot] = Some(DartSurfaceMapping {
            sensor_idx,
            dart_iova,
            phys_addr: buf_phys,
        });
        self.dart_surface_count = self.dart_surface_count.saturating_add(1);
        dart_iova
    }
}

impl CameraHw for AppleIspCameraHw {
    fn hw_descriptor(&self) -> CameraSubsystemDescriptor {
        CameraSubsystemDescriptor {
            name: "apple-m5-max-isp",
            vendor: "Apple",
            transport: CameraTransport::AppleIspRtkit,
            mmio_base: self.mmio_base,
            sensors: &APPLE_M5_MAX_ISP_SENSORS,
            supports_dual_sync: true,
            firmware_path: "firmware/apple/isp_m5_max.bin",
        }
    }

    fn hw_open_sensor(&mut self, sensor_idx: u8) -> Result<(), HalError> {
        let sensor = APPLE_M5_MAX_ISP_SENSORS
            .get(sensor_idx as usize)
            .ok_or(HalError::InvalidAlignment)?;
        let payload = ((sensor_idx as u64) << 16) | (sensor.i2c_addr_or_ep as u64);
        self.send_cisp(CISP_CMD_START, payload)
    }

    fn hw_close_sensor(&mut self, sensor_idx: u8) -> Result<(), HalError> {
        if (sensor_idx as usize) >= APPLE_M5_MAX_ISP_SENSORS.len() {
            return Err(HalError::InvalidAlignment);
        }
        self.send_cisp(CISP_CMD_STOP, sensor_idx as u64)
    }

    fn hw_set_stream(
        &mut self,
        sensor_idx: u8,
        width: u32,
        height: u32,
        fps: u16,
        enable: bool,
    ) -> Result<(), HalError> {
        if (sensor_idx as usize) >= APPLE_M5_MAX_ISP_SENSORS.len() {
            return Err(HalError::InvalidAlignment);
        }
        let payload = ((sensor_idx as u64) << 40)
            | (((fps as u64) & 0xFF) << 32)
            | (((width as u64) & 0xFFFF) << 16)
            | ((height as u64) & 0xFFFF);
        let cmd = if enable { CISP_CMD_START } else { CISP_CMD_STOP };
        self.send_cisp(cmd, payload)
    }

    fn hw_apply_controls(
        &mut self,
        sensor_idx: u8,
        controls: CameraControls,
    ) -> Result<(), HalError> {
        if (sensor_idx as usize) >= APPLE_M5_MAX_ISP_SENSORS.len() {
            return Err(HalError::InvalidAlignment);
        }
        let payload = ((sensor_idx as u64 & 0xF) << 44)
            | (((controls.af_position as u64) & 0x3FF) << 34)
            | (((controls.iso as u64) & 0x3FFF) << 20)
            | ((controls.exposure_us as u64) & 0xF_FFFF);
        self.send_cisp(CISP_CMD_SET_EXPOSURE, payload)
    }

    fn hw_enqueue_frame_buf(
        &mut self,
        sensor_idx: u8,
        buf_phys: PhysAddr,
    ) -> Result<(), HalError> {
        if (sensor_idx as usize) >= APPLE_M5_MAX_ISP_SENSORS.len() {
            return Err(HalError::InvalidAlignment);
        }
        let dart_iova = self.map_dart_surface(sensor_idx, buf_phys);
        let payload = ((sensor_idx as u64 & 0xF) << 44) | (dart_iova & 0x0000_0FFF_FFFF_FFFF);
        self.send_cisp(CISP_CMD_ENQUEUE_SURFACE, payload)
    }

    fn hw_set_dual_sync(
        &mut self,
        primary_idx: u8,
        secondary_idx: u8,
        enable: bool,
    ) -> Result<(), HalError> {
        if (primary_idx as usize) >= APPLE_M5_MAX_ISP_SENSORS.len()
            || (secondary_idx as usize) >= APPLE_M5_MAX_ISP_SENSORS.len()
        {
            return Err(HalError::InvalidAlignment);
        }
        let payload =
            ((enable as u64) << 16) | ((primary_idx as u64) << 8) | (secondary_idx as u64);
        self.send_cisp(CISP_CMD_DUAL_SYNC, payload)
    }
}
