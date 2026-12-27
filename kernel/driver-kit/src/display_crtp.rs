//! Shared Modesetting / Framebuffer / VRR Display CRTP Base Core (`DisplayEngine<H: DisplayHw>`).
//!
//! Unifies display mode validation, Variable Refresh Rate (VRR / ProMotion / LTPO) switching,
//! atomic page flips + vblank tracking, brightness-to-nit mapping, and DPMS power states across:
//! - UEFI GOP (`UefiGop`), VirtIO-GPU (`VirtioGpu`), AMD DCN (`AmdDcn`),
//!   Apple Silicon DCP over RTKit (`AppleDcpRtkit`), and Qualcomm MDSS/DSI (`QcomMdssDsi`).
//!
//! Zero `alloc`, zero `dyn` vtables, arch-neutral (`#![no_std]`).

use crate::DriverMeta;
use kernel_hal::{HalError, PhysAddr};

/// Maximum 12-bit brightness input level (`0..=4095`).
pub const DISPLAY_BRIGHTNESS_MAX: u16 = 4095;

/// Hardware display pipeline transport / backend family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayTransport {
    UefiGop,
    VirtioGpu,
    AmdDcn,
    AppleDcpRtkit,
    QcomMdssDsi,
}

/// Framebuffer scanout pixel format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Xrgb8888,
    Argb8888,
    Xbgr2101010,
}

impl PixelFormat {
    #[inline]
    pub const fn bytes_per_pixel(self) -> u32 {
        match self {
            Self::Xrgb8888 | Self::Argb8888 | Self::Xbgr2101010 => 4,
        }
    }

    #[inline]
    pub const fn is_hdr_capable(self) -> bool {
        matches!(self, Self::Xbgr2101010)
    }
}

/// Display Power Management Signaling (DPMS) state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpmsState {
    On,
    Standby,
    Suspend,
    Off,
}

/// Modesetting timing and VRR / HDR capability descriptor for one display mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub min_vrr_hz: u32,
    pub max_vrr_hz: u32,
    pub hdr_supported: bool,
    pub bpc: u8,
}

impl DisplayMode {
    #[inline]
    pub const fn min_stride_bytes(&self, format: PixelFormat) -> u32 {
        self.width.saturating_mul(format.bytes_per_pixel())
    }

    #[inline]
    pub const fn supports_vrr(&self) -> bool {
        self.max_vrr_hz > self.min_vrr_hz && self.min_vrr_hz > 0
    }
}

/// Static hardware descriptor supplied by a display controller leaf driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayChipDescriptor {
    pub name: &'static str,
    pub vendor: &'static str,
    pub transport: DisplayTransport,
    pub mmio_base: u64,
    pub max_pipes: u8,
    pub max_width: u32,
    pub max_height: u32,
    pub max_refresh_hz: u32,
    pub supports_vrr: bool,
    pub supports_hdr: bool,
    pub firmware_path: &'static str,
}

/// Maps a 12-bit brightness slider (`0..=4095`) onto `[min_nits, max_nits]` using integer math.
pub const fn brightness_level_to_nits(level_12bit: u16, min_nits: u16, max_nits: u16) -> u16 {
    if level_12bit == 0 {
        return 0;
    }
    let clamped = if level_12bit > DISPLAY_BRIGHTNESS_MAX {
        DISPLAY_BRIGHTNESS_MAX
    } else {
        level_12bit
    };
    if max_nits <= min_nits {
        return max_nits;
    }
    let span = (max_nits - min_nits) as u32;
    let delta = ((clamped as u32 * span) + (DISPLAY_BRIGHTNESS_MAX as u32 / 2))
        / DISPLAY_BRIGHTNESS_MAX as u32;
    min_nits + delta as u16
}

/// Silicon-specific CRTP leaf trait for display controllers.
pub trait DisplayHw: DriverMeta {
    fn hw_descriptor(&self) -> DisplayChipDescriptor;

    fn hw_supported_modes(&self) -> &'static [DisplayMode];

    fn hw_set_mode(
        &mut self,
        pipe: u8,
        mode: DisplayMode,
        format: PixelFormat,
    ) -> Result<(), HalError>;

    fn hw_set_vrr_refresh(&mut self, pipe: u8, refresh_hz: u32) -> Result<(), HalError>;

    fn hw_page_flip(
        &mut self,
        pipe: u8,
        fb_phys: PhysAddr,
        stride_bytes: u32,
    ) -> Result<(), HalError>;

    fn hw_set_brightness_nits(&mut self, nits: u16) -> Result<(), HalError>;

    fn hw_set_dpms(&mut self, state: DpmsState) -> Result<(), HalError>;
}

/// Zero-cost CRTP Modesetting / VRR / Scanout Display Engine (`DisplayEngine<H>`).
pub struct DisplayEngine<H: DisplayHw> {
    pub hw: H,
    active_pipe: u8,
    active_mode: Option<DisplayMode>,
    pixel_format: PixelFormat,
    active_refresh_hz: u32,
    vrr_enabled: bool,
    hdr_enabled: bool,
    current_fb_phys: PhysAddr,
    stride_bytes: u32,
    vblank_count: u64,
    page_flip_count: u64,
    min_nits: u16,
    max_nits: u16,
    brightness_level: u16,
    brightness_nits: u16,
    dpms: DpmsState,
}

impl<H: DisplayHw> DisplayEngine<H> {
    pub const fn new(hw: H) -> Self {
        Self::with_nit_range(hw, 2, 1000)
    }

    pub const fn with_nit_range(hw: H, min_nits: u16, max_nits: u16) -> Self {
        Self {
            hw,
            active_pipe: 0,
            active_mode: None,
            pixel_format: PixelFormat::Xrgb8888,
            active_refresh_hz: 60,
            vrr_enabled: false,
            hdr_enabled: false,
            current_fb_phys: PhysAddr::new(0),
            stride_bytes: 0,
            vblank_count: 0,
            page_flip_count: 0,
            min_nits,
            max_nits,
            brightness_level: 2048,
            brightness_nits: 0,
            dpms: DpmsState::On,
        }
    }

    pub fn descriptor(&self) -> DisplayChipDescriptor {
        self.hw.hw_descriptor()
    }

    pub fn supported_modes(&self) -> &'static [DisplayMode] {
        self.hw.hw_supported_modes()
    }

    pub const fn active_pipe(&self) -> u8 {
        self.active_pipe
    }

    pub const fn active_mode(&self) -> Option<DisplayMode> {
        self.active_mode
    }

    pub const fn pixel_format(&self) -> PixelFormat {
        self.pixel_format
    }

    pub const fn active_refresh_hz(&self) -> u32 {
        self.active_refresh_hz
    }

    pub const fn is_vrr_enabled(&self) -> bool {
        self.vrr_enabled
    }

    pub const fn is_hdr_enabled(&self) -> bool {
        self.hdr_enabled
    }

    pub const fn current_fb_phys(&self) -> PhysAddr {
        self.current_fb_phys
    }

    pub const fn stride_bytes(&self) -> u32 {
        self.stride_bytes
    }

    pub const fn vblank_count(&self) -> u64 {
        self.vblank_count
    }

    pub const fn page_flip_count(&self) -> u64 {
        self.page_flip_count
    }

    pub const fn brightness_level(&self) -> u16 {
        self.brightness_level
    }

    pub const fn brightness_nits(&self) -> u16 {
        self.brightness_nits
    }

    pub const fn dpms(&self) -> DpmsState {
        self.dpms
    }

    /// Validates and programs a display mode and pixel format onto `pipe`.
    pub fn select_mode(
        &mut self,
        pipe: u8,
        mode: DisplayMode,
        format: PixelFormat,
    ) -> Result<(), HalError> {
        let desc = self.hw.hw_descriptor();
        if pipe >= desc.max_pipes
            || mode.width == 0
            || mode.height == 0
            || mode.width > desc.max_width
            || mode.height > desc.max_height
            || mode.refresh_hz == 0
            || mode.refresh_hz > desc.max_refresh_hz
        {
            return Err(HalError::InvalidAlignment);
        }
        if format.is_hdr_capable() && !(desc.supports_hdr && mode.hdr_supported) {
            return Err(HalError::Unsupported);
        }
        self.hw.hw_set_mode(pipe, mode, format)?;
        self.active_pipe = pipe;
        self.active_mode = Some(mode);
        self.pixel_format = format;
        self.active_refresh_hz = mode.refresh_hz;
        self.vrr_enabled = desc.supports_vrr && mode.supports_vrr();
        self.hdr_enabled = format.is_hdr_capable() && desc.supports_hdr && mode.hdr_supported;
        self.stride_bytes = mode.min_stride_bytes(format);
        Ok(())
    }

    /// Selects a mode by index from `hw_supported_modes()`.
    pub fn select_mode_index(
        &mut self,
        pipe: u8,
        index: usize,
        format: PixelFormat,
    ) -> Result<DisplayMode, HalError> {
        let modes = self.hw.hw_supported_modes();
        let mode = *modes.get(index).ok_or(HalError::InvalidAlignment)?;
        self.select_mode(pipe, mode, format)?;
        Ok(mode)
    }

    /// Dynamically updates the active VRR refresh rate within the mode's `[min_vrr_hz, max_vrr_hz]` window.
    pub fn set_vrr_refresh(&mut self, target_hz: u32) -> Result<u32, HalError> {
        let desc = self.hw.hw_descriptor();
        let mode = self.active_mode.ok_or(HalError::Unsupported)?;
        if !desc.supports_vrr || !mode.supports_vrr() {
            return Err(HalError::Unsupported);
        }
        let clamped = target_hz.clamp(mode.min_vrr_hz, mode.max_vrr_hz.min(desc.max_refresh_hz));
        self.hw.hw_set_vrr_refresh(self.active_pipe, clamped)?;
        self.active_refresh_hz = clamped;
        self.vrr_enabled = true;
        Ok(clamped)
    }

    /// Submits an atomic framebuffer page flip and advances vblank / flip counters.
    pub fn page_flip(&mut self, fb_phys: PhysAddr, stride_bytes: u32) -> Result<u64, HalError> {
        if self.dpms != DpmsState::On {
            return Err(HalError::Unsupported);
        }
        let mode = self.active_mode.ok_or(HalError::Unsupported)?;
        if fb_phys.as_u64() == 0 || (fb_phys.as_u64() & 0x3F) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let min_stride = mode.min_stride_bytes(self.pixel_format);
        if stride_bytes < min_stride {
            return Err(HalError::InvalidAlignment);
        }
        self.hw.hw_page_flip(self.active_pipe, fb_phys, stride_bytes)?;
        self.current_fb_phys = fb_phys;
        self.stride_bytes = stride_bytes;
        self.page_flip_count = self.page_flip_count.saturating_add(1);
        self.vblank_count = self.vblank_count.saturating_add(1);
        Ok(self.vblank_count)
    }

    /// Advances the hardware vblank counter on vertical blanking IRQ.
    pub fn on_vblank_irq(&mut self) -> u64 {
        self.vblank_count = self.vblank_count.saturating_add(1);
        self.vblank_count
    }

    /// Maps a 12-bit brightness level (`0..=4095`) to nits and programs the panel.
    pub fn set_brightness_level(&mut self, level_12bit: u16) -> Result<u16, HalError> {
        let clamped = level_12bit.min(DISPLAY_BRIGHTNESS_MAX);
        let nits = brightness_level_to_nits(clamped, self.min_nits, self.max_nits);
        self.hw.hw_set_brightness_nits(nits)?;
        self.brightness_level = clamped;
        self.brightness_nits = nits;
        Ok(nits)
    }

    /// Directly programs brightness in nits (clamped to `0..=max_nits`).
    pub fn set_brightness_nits(&mut self, nits: u16) -> Result<u16, HalError> {
        let clamped = nits.min(self.max_nits);
        self.hw.hw_set_brightness_nits(clamped)?;
        self.brightness_nits = clamped;
        self.brightness_level = if self.max_nits == 0 {
            0
        } else {
            ((clamped as u32 * DISPLAY_BRIGHTNESS_MAX as u32) / self.max_nits as u32) as u16
        };
        Ok(clamped)
    }

    /// Transitions the display panel DPMS power state (`On`, `Standby`, `Suspend`, `Off`).
    pub fn set_dpms(&mut self, state: DpmsState) -> Result<(), HalError> {
        self.hw.hw_set_dpms(state)?;
        self.dpms = state;
        Ok(())
    }
}
