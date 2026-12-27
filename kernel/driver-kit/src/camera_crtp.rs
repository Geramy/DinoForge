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

const FRAME_RING_CAPACITY: usize = 8;

/// Hardware camera / ISP transport family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraTransport {
    QcomSpectraCamss,
    UsbUvc,
    AppleIspRtkit,
}

/// Physical lens / sensor mounting position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraFacing {
    BackMain,
    BackUltrawide,
    BackTele3x,
    BackPeriscope5x,
    Front,
}

/// Static descriptor for one physical camera sensor module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraSensorDescriptor {
    pub name: &'static str,
    pub facing: CameraFacing,
    pub megapixels: u16,
    pub max_width: u32,
    pub max_height: u32,
    pub max_fps: u16,
    pub has_ois: bool,
    pub has_af: bool,
    pub i2c_addr_or_ep: u16,
    pub firmware_path: &'static str,
}

/// Static descriptor for a platform camera/ISP subsystem and its attached sensors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraSubsystemDescriptor {
    pub name: &'static str,
    pub vendor: &'static str,
    pub transport: CameraTransport,
    pub mmio_base: u64,
    pub sensors: &'static [CameraSensorDescriptor],
    pub supports_dual_sync: bool,
    pub firmware_path: &'static str,
}

/// Active camera session lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraSessionState {
    Closed,
    Open,
    Streaming,
}

/// Fixed-point Q8.8 Auto White Balance channel gains (`256 == 1.00x`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraAwbGains {
    pub r_q8: u16,
    pub g_q8: u16,
    pub b_q8: u16,
}

impl CameraAwbGains {
    pub const UNITY: Self = Self {
        r_q8: 256,
        g_q8: 256,
        b_q8: 256,
    };
}

/// Active exposure, gain, white-balance, autofocus, and OIS control parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraControls {
    pub exposure_us: u32,
    pub iso: u32,
    pub awb: CameraAwbGains,
    pub af_position: u16,
    pub ois_enabled: bool,
}

impl CameraControls {
    pub const DEFAULT: Self = Self {
        exposure_us: 16_666,
        iso: 100,
        awb: CameraAwbGains::UNITY,
        af_position: 512,
        ois_enabled: true,
    };
}

/// Synchronized dual-camera capture session state (e.g. BackMain + BackUltrawide or Dual-View).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DualSyncSession {
    pub active: bool,
    pub primary_idx: u8,
    pub secondary_idx: u8,
    pub synced_frames: u64,
}

// --- Compile-time exact IEC 61966-2-1 sRGB Gamma LUT (10-bit linear -> 8-bit sRGB) ---

const fn isqrt_u128(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

const fn icbrt_u128(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(3));
    loop {
        let x2 = x * x;
        let next = (2 * x + n / x2) / 3;
        if next >= x {
            return x;
        }
        x = next;
    }
}

const fn srgb_10bit_to_8bit_const(v: usize) -> u8 {
    if v == 0 {
        return 0;
    }
    if v >= 1023 {
        return 255;
    }
    if v <= 3 {
        let num = (v as u128) * 1292 * 255 + (1023 * 50);
        return (num / (1023 * 100)) as u8;
    }
    const Q: u32 = 24;
    let x_q24 = ((v as u128) << Q) / 1023;
    let x_half = isqrt_u128(x_q24 << Q);
    let x_quarter = isqrt_u128(x_half << Q);
    let x_twelfth = icbrt_u128(x_quarter << (2 * Q));

    let p2 = (x_twelfth * x_twelfth) >> Q;
    let p4 = (p2 * p2) >> Q;
    let p5 = (p4 * x_twelfth) >> Q;

    let scaled = (1055 * p5) / 1000;
    let offset = (55u128 << Q) / 1000;
    let srgb_q24 = scaled.saturating_sub(offset);
    let out = (srgb_q24 * 255 + (1u128 << (Q - 1))) >> Q;
    if out > 255 { 255 } else { out as u8 }
}

const fn build_srgb_lut() -> [u8; 1024] {
    let mut lut = [0u8; 1024];
    let mut i = 0;
    while i < 1024 {
        lut[i] = srgb_10bit_to_8bit_const(i);
        i += 1;
    }
    lut
}

/// Precomputed 1 KiB IEC 61966-2-1 sRGB Gamma LUT (`10-bit linear 0..=1023 -> 8-bit sRGB 0..=255`).
pub const SRGB_GAMMA_LUT_10BIT: [u8; 1024] = build_srgb_lut();

/// Fast `#![no_std]` helper applying fixed-point Q8.8 Auto White Balance gains and IEC 61966-2-1
/// sRGB gamma to a 10-bit linear RGB pixel, returning packed `RGBA8888` (`[r, g, b, 0xFF]`).
#[inline(always)]
pub fn apply_awb_srgb_pixel(r10: u16, g10: u16, b10: u16, awb: CameraAwbGains) -> [u8; 4] {
    let r = ((((r10.min(1023) as u32) * (awb.r_q8 as u32)) + 128) >> 8).min(1023) as usize;
    let g = ((((g10.min(1023) as u32) * (awb.g_q8 as u32)) + 128) >> 8).min(1023) as usize;
    let b = ((((b10.min(1023) as u32) * (awb.b_q8 as u32)) + 128) >> 8).min(1023) as usize;
    [
        SRGB_GAMMA_LUT_10BIT[r],
        SRGB_GAMMA_LUT_10BIT[g],
        SRGB_GAMMA_LUT_10BIT[b],
        0xFF,
    ]
}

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
