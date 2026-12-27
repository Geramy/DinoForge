//! Clean **UEFI GOP Linear Framebuffer** leaf display driver (`UefiGopDisplayHw`).
//!
//! Provides a runtime-configured linear scanout fallback over the boot framebuffer handed off by
//! UEFI Graphics Output Protocol (GOP). Supports single-pipe SDR modesetting, linear framebuffer
//! scanout flips, and software DPMS/backlight tracking without hardware VRR or HDR.

use crate::profiles::UEFI_GOP_MODES;
use kernel_driver_kit::display_crtp::{
    DisplayChipDescriptor, DisplayEngine, DisplayHw, DisplayMode, DisplayTransport, DpmsState,
    PixelFormat,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

/// Concrete CRTP display engine for UEFI GOP linear framebuffers.
pub type UefiGopDisplayDevice = DisplayEngine<UefiGopDisplayHw>;

/// Clean UEFI GOP linear framebuffer (`DisplayHw`) leaf driver.
pub struct UefiGopDisplayHw {
    fb_base: Option<u64>,
    fb_size_bytes: usize,
    active_fb: PhysAddr,
    stride_bytes: u32,
    width: u32,
    height: u32,
    format: PixelFormat,
    brightness_nits: u16,
    dpms: DpmsState,
    flip_count: u64,
}

impl DriverMeta for UefiGopDisplayHw {
    const NAME: &'static str = "uefi-gop";
    const KIND: DriverKind = DriverKind::Display;
}

impl UefiGopDisplayHw {
    /// Creates a UEFI GOP leaf from the runtime boot framebuffer base and byte length (`None` = detached).
    pub const fn new(fb_base: Option<u64>, fb_size_bytes: usize) -> Self {
        let base_addr = match fb_base {
            Some(b) if b != 0 => b,
            _ => 0,
        };
        let opt_base = if base_addr != 0 {
            Some(base_addr)
        } else {
            None
        };
        Self {
            fb_base: opt_base,
            fb_size_bytes,
            active_fb: PhysAddr::new(base_addr),
            stride_bytes: 0,
            width: 0,
            height: 0,
            format: PixelFormat::Xrgb8888,
            brightness_nits: 0,
            dpms: DpmsState::On,
            flip_count: 0,
        }
    }

    pub const fn new_detached() -> Self {
        Self::new(None, 0)
    }

    /// Instantiates a `UefiGopDisplayDevice` (10–400 nits SDR software backlight range).
    pub const fn new_device(fb_base: Option<u64>, fb_size_bytes: usize) -> UefiGopDisplayDevice {
        DisplayEngine::with_nit_range(Self::new(fb_base, fb_size_bytes), 10, 400)
    }

    pub const fn fb_base(&self) -> Option<u64> {
        self.fb_base
    }

    pub const fn fb_size_bytes(&self) -> usize {
        self.fb_size_bytes
    }

    pub const fn active_fb(&self) -> PhysAddr {
        self.active_fb
    }

    pub const fn stride_bytes(&self) -> u32 {
        self.stride_bytes
    }

    pub const fn geometry(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub const fn brightness_nits(&self) -> u16 {
        self.brightness_nits
    }

    pub const fn dpms(&self) -> DpmsState {
        self.dpms
    }

    pub const fn flip_count(&self) -> u64 {
        self.flip_count
    }

    /// Blits a single 32-bit `XRGB8888` pixel at `(x, y)` into the mapped linear GOP framebuffer.
    pub fn write_pixel_xrgb(&mut self, x: u32, y: u32, xrgb: u32) -> Result<(), HalError> {
        let base = self.fb_base.ok_or(HalError::Unsupported)?;
        if x >= self.width || y >= self.height || self.stride_bytes < self.width * 4 {
            return Err(HalError::InvalidAlignment);
        }
        let byte_off = (y as usize)
            .saturating_mul(self.stride_bytes as usize)
            .saturating_add((x as usize).saturating_mul(4));
        if byte_off + 4 > self.fb_size_bytes {
            return Err(HalError::Exhausted);
        }
        unsafe {
            core::ptr::write_volatile((base + byte_off as u64) as *mut u32, xrgb);
        }
        Ok(())
    }
}

impl DisplayHw for UefiGopDisplayHw {
    fn hw_descriptor(&self) -> DisplayChipDescriptor {
        DisplayChipDescriptor {
            name: "uefi-gop-generic",
            vendor: "UEFI",
            transport: DisplayTransport::UefiGop,
            mmio_base: self.fb_base.unwrap_or(0),
            max_pipes: 1,
            max_width: 3840,
            max_height: 2160,
            max_refresh_hz: 60,
            supports_vrr: false,
            supports_hdr: false,
            firmware_path: "",
        }
    }

    fn hw_supported_modes(&self) -> &'static [DisplayMode] {
        UEFI_GOP_MODES
    }

    fn hw_set_mode(
        &mut self,
        pipe: u8,
        mode: DisplayMode,
        format: PixelFormat,
    ) -> Result<(), HalError> {
        if pipe != 0 {
            return Err(HalError::InvalidAlignment);
        }
        if format.is_hdr_capable() {
            return Err(HalError::Unsupported);
        }
        self.width = mode.width;
        self.height = mode.height;
        self.format = format;
        self.stride_bytes = mode.min_stride_bytes(format);
        Ok(())
    }

    fn hw_set_vrr_refresh(&mut self, _pipe: u8, _refresh_hz: u32) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }

    fn hw_page_flip(
        &mut self,
        pipe: u8,
        fb_phys: PhysAddr,
        stride_bytes: u32,
    ) -> Result<(), HalError> {
        if pipe != 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.active_fb = fb_phys;
        self.stride_bytes = stride_bytes;
        self.flip_count = self.flip_count.saturating_add(1);
        Ok(())
    }

    fn hw_set_brightness_nits(&mut self, nits: u16) -> Result<(), HalError> {
        self.brightness_nits = nits;
        Ok(())
    }

    fn hw_set_dpms(&mut self, state: DpmsState) -> Result<(), HalError> {
        self.dpms = state;
        Ok(())
    }
}
