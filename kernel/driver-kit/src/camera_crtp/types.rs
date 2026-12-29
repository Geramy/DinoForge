//! Camera descriptors, session state, AWB gains, and control types.

pub(super) const FRAME_RING_CAPACITY: usize = 8;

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

