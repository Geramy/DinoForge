//! Shared Camera & ISP Pipeline CRTP Base Core (`CameraEngine<H: CameraHw>`).
//!
//! Unifies multi-sensor lifecycle (open/close/stream), exposure/ISO/AWB/AF/OIS controls,
//! synchronized dual-camera sessions, frame buffer ring accounting, and a shared `#![no_std]`
//! IEC 61966-2-1 AWB + sRGB pixel converter across:
//! - Qualcomm Spectra CAMSS (`QcomSpectraCamss`), USB UVC (`UsbUvc`), and Apple ISP over RTKit
//!   (`AppleIspRtkit`).
//!
//! Zero `alloc`, zero `dyn` vtables, arch-neutral (`#![no_std]`).

use crate::DriverMeta;
use kernel_hal::{HalError, PhysAddr};

pub mod srgb;
pub mod types;
pub use srgb::{SRGB_GAMMA_LUT_10BIT, apply_awb_srgb_pixel};
pub use types::*;

use types::FRAME_RING_CAPACITY;

/// Silicon-specific CRTP leaf trait for camera / ISP controllers.
pub trait CameraHw: DriverMeta {
    fn hw_descriptor(&self) -> CameraSubsystemDescriptor;

    fn hw_open_sensor(&mut self, sensor_idx: u8) -> Result<(), HalError>;

    fn hw_close_sensor(&mut self, sensor_idx: u8) -> Result<(), HalError>;

    fn hw_set_stream(
        &mut self,
        sensor_idx: u8,
        width: u32,
        height: u32,
        fps: u16,
        enable: bool,
    ) -> Result<(), HalError>;

    fn hw_apply_controls(
        &mut self,
        sensor_idx: u8,
        controls: CameraControls,
    ) -> Result<(), HalError>;

    fn hw_enqueue_frame_buf(
        &mut self,
        sensor_idx: u8,
        buf_phys: PhysAddr,
    ) -> Result<(), HalError>;

    fn hw_set_dual_sync(
        &mut self,
        _primary_idx: u8,
        _secondary_idx: u8,
        _enable: bool,
    ) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
}

/// Zero-cost CRTP Camera & ISP Pipeline Engine (`CameraEngine<H>`).
pub struct CameraEngine<H: CameraHw> {
    pub hw: H,
    active_sensor: Option<u8>,
    state: CameraSessionState,
    stream_width: u32,
    stream_height: u32,
    stream_fps: u16,
    controls: CameraControls,
    dual_sync: DualSyncSession,
    frame_ring: [PhysAddr; FRAME_RING_CAPACITY],
    ring_head: usize,
    ring_count: usize,
    frames_captured: u64,
    frames_dropped: u64,
}

impl<H: CameraHw> CameraEngine<H> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            active_sensor: None,
            state: CameraSessionState::Closed,
            stream_width: 0,
            stream_height: 0,
            stream_fps: 0,
            controls: CameraControls::DEFAULT,
            dual_sync: DualSyncSession {
                active: false,
                primary_idx: 0,
                secondary_idx: 0,
                synced_frames: 0,
            },
            frame_ring: [PhysAddr::new(0); FRAME_RING_CAPACITY],
            ring_head: 0,
            ring_count: 0,
            frames_captured: 0,
            frames_dropped: 0,
        }
    }

    pub fn descriptor(&self) -> CameraSubsystemDescriptor {
        self.hw.hw_descriptor()
    }

    pub fn find_sensor_by_facing(&self, facing: CameraFacing) -> Option<u8> {
        let desc = self.hw.hw_descriptor();
        for (idx, sensor) in desc.sensors.iter().enumerate() {
            if sensor.facing == facing {
                return Some(idx as u8);
            }
        }
        None
    }

    pub const fn state(&self) -> CameraSessionState {
        self.state
    }

    pub const fn active_sensor(&self) -> Option<u8> {
        self.active_sensor
    }

    pub const fn stream_geometry(&self) -> (u32, u32, u16) {
        (self.stream_width, self.stream_height, self.stream_fps)
    }

    pub const fn controls(&self) -> CameraControls {
        self.controls
    }

    pub const fn dual_sync(&self) -> DualSyncSession {
        self.dual_sync
    }

    pub const fn queued_buffers(&self) -> usize {
        self.ring_count
    }

    pub const fn frames_captured(&self) -> u64 {
        self.frames_captured
    }

    pub const fn frames_dropped(&self) -> u64 {
        self.frames_dropped
    }

    pub fn open(&mut self, sensor_idx: u8) -> Result<CameraSensorDescriptor, HalError> {
        if self.state != CameraSessionState::Closed {
            return Err(HalError::AlreadyMapped);
        }
        let desc = self.hw.hw_descriptor();
        let sensor = *desc
            .sensors
            .get(sensor_idx as usize)
            .ok_or(HalError::InvalidAlignment)?;
        self.hw.hw_open_sensor(sensor_idx)?;
        self.active_sensor = Some(sensor_idx);
        self.state = CameraSessionState::Open;
        self.controls.ois_enabled = sensor.has_ois;
        Ok(sensor)
    }

    pub fn close(&mut self) -> Result<(), HalError> {
        let Some(idx) = self.active_sensor else {
            return Ok(());
        };
        if self.dual_sync.active {
            let _ = self.stop_dual_sync();
        }
        if self.state == CameraSessionState::Streaming {
            self.stop_stream()?;
        }
        self.hw.hw_close_sensor(idx)?;
        self.active_sensor = None;
        self.state = CameraSessionState::Closed;
        self.ring_head = 0;
        self.ring_count = 0;
        Ok(())
    }

    pub fn start_stream(&mut self, width: u32, height: u32, fps: u16) -> Result<(), HalError> {
        if self.state != CameraSessionState::Open {
            return Err(HalError::Unsupported);
        }
        let idx = self.active_sensor.ok_or(HalError::Unsupported)?;
        let sensor = self.hw.hw_descriptor().sensors[idx as usize];
        if width == 0
            || height == 0
            || fps == 0
            || width > sensor.max_width
            || height > sensor.max_height
            || fps > sensor.max_fps
        {
            return Err(HalError::InvalidAlignment);
        }
        self.hw.hw_set_stream(idx, width, height, fps, true)?;
        self.stream_width = width;
        self.stream_height = height;
        self.stream_fps = fps;
        self.state = CameraSessionState::Streaming;
        Ok(())
    }

    pub fn stop_stream(&mut self) -> Result<(), HalError> {
        if self.state != CameraSessionState::Streaming {
            return Ok(());
        }
        let idx = self.active_sensor.ok_or(HalError::Unsupported)?;
        self.hw
            .hw_set_stream(idx, self.stream_width, self.stream_height, self.stream_fps, false)?;
        self.state = CameraSessionState::Open;
        Ok(())
    }

    pub fn set_exposure_iso(&mut self, exposure_us: u32, iso: u32) -> Result<(), HalError> {
        let idx = self.active_sensor.ok_or(HalError::Unsupported)?;
        let mut next = self.controls;
        next.exposure_us = exposure_us.clamp(10, 1_000_000);
        next.iso = iso.clamp(50, 25_600);
        self.hw.hw_apply_controls(idx, next)?;
        self.controls = next;
        Ok(())
    }

    pub fn set_awb(&mut self, awb: CameraAwbGains) -> Result<(), HalError> {
        let idx = self.active_sensor.ok_or(HalError::Unsupported)?;
        let mut next = self.controls;
        next.awb = CameraAwbGains {
            r_q8: awb.r_q8.clamp(64, 1024),
            g_q8: awb.g_q8.clamp(64, 1024),
            b_q8: awb.b_q8.clamp(64, 1024),
        };
        self.hw.hw_apply_controls(idx, next)?;
        self.controls = next;
        Ok(())
    }

    pub fn set_af_ois(&mut self, af_position: u16, ois_enabled: bool) -> Result<(), HalError> {
        let idx = self.active_sensor.ok_or(HalError::Unsupported)?;
        let sensor = self.hw.hw_descriptor().sensors[idx as usize];
        let mut next = self.controls;
        if sensor.has_af {
            next.af_position = af_position.min(1023);
        }
        next.ois_enabled = sensor.has_ois && ois_enabled;
        self.hw.hw_apply_controls(idx, next)?;
        self.controls = next;
        Ok(())
    }

    pub fn start_dual_sync(&mut self, primary_idx: u8, secondary_idx: u8) -> Result<(), HalError> {
        let desc = self.hw.hw_descriptor();
        if !desc.supports_dual_sync {
            return Err(HalError::Unsupported);
        }
        let n = desc.sensors.len();
        if primary_idx == secondary_idx
            || (primary_idx as usize) >= n
            || (secondary_idx as usize) >= n
        {
            return Err(HalError::InvalidAlignment);
        }
        self.hw.hw_set_dual_sync(primary_idx, secondary_idx, true)?;
        self.dual_sync = DualSyncSession {
            active: true,
            primary_idx,
            secondary_idx,
            synced_frames: 0,
        };
        Ok(())
    }

    pub fn stop_dual_sync(&mut self) -> Result<(), HalError> {
        if !self.dual_sync.active {
            return Ok(());
        }
        self.hw
            .hw_set_dual_sync(self.dual_sync.primary_idx, self.dual_sync.secondary_idx, false)?;
        self.dual_sync.active = false;
        Ok(())
    }

    pub fn enqueue_frame_buffer(&mut self, buf_phys: PhysAddr) -> Result<(), HalError> {
        let idx = self.active_sensor.ok_or(HalError::Unsupported)?;
        if buf_phys.as_u64() == 0 || (buf_phys.as_u64() & 0x3F) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        if self.ring_count >= FRAME_RING_CAPACITY {
            return Err(HalError::Exhausted);
        }
        self.hw.hw_enqueue_frame_buf(idx, buf_phys)?;
        let tail = (self.ring_head + self.ring_count) % FRAME_RING_CAPACITY;
        self.frame_ring[tail] = buf_phys;
        self.ring_count += 1;
        Ok(())
    }

    /// Marks the oldest queued DMA frame buffer completed and increments frame counters.
    pub fn complete_frame(&mut self) -> Option<PhysAddr> {
        if self.ring_count == 0 {
            return None;
        }
        let phys = self.frame_ring[self.ring_head];
        self.ring_head = (self.ring_head + 1) % FRAME_RING_CAPACITY;
        self.ring_count -= 1;
        self.frames_captured = self.frames_captured.saturating_add(1);
        if self.dual_sync.active {
            self.dual_sync.synced_frames = self.dual_sync.synced_frames.saturating_add(1);
        }
        Some(phys)
    }

    pub fn record_dropped_frame(&mut self) {
        self.frames_dropped = self.frames_dropped.saturating_add(1);
    }
}
