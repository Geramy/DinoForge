//! Real-silicon **NVIDIA Tegra X1 Display Controller (DC0 Handheld DSI / DC1 Docked SOR HDMI)**
//! leaf display driver (`TegraDcHw`).
//!
//! Supports Nintendo Switch 1 (`HAC-001` T210 & Mariko `T210B01` / OLED `HEG-001`):
//! - **DC0 (`0x5420_0000`)**: Handheld `1280×720 @ 60 Hz` MIPI-DSI 6.2" LCD / 7" OLED panel
//! - **DC1 (`0x5424_0000`)**: Docked `1920×1080 @ 60 Hz` HDMI output via SOR/DisplayPort bridge
//! - **Real Tegra210 DC MMIO registers**: `DC_CMD_DISPLAY_COMMAND`, `DC_CMD_STATE_CONTROL`
//!   (`GENERAL_ACT_REQ | WIN_A_ACT_REQ | GENERAL_UPDATE | WIN_A_UPDATE`), `DC_DISP_DISP_ACTIVE`,
//!   `DC_PWM_BACKLIGHT_DUTY`, `DC_WIN_WIN_OPTIONS` (`WIN_ENABLE`), `DC_WIN_COLOR_DEPTH`,
//!   `DC_WIN_LINE_STRIDE`, `DC_WIN_SIZE`, and `DC_WINBUF_START_ADDR`.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::display_crtp::{
    DisplayChipDescriptor, DisplayEngine, DisplayHw, DisplayMode, DisplayTransport, DpmsState,
    PixelFormat,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

/// Default Tegra X1 DC0 physical MMIO base (Handheld MIPI-DSI panel).
pub const TEGRA_DC0_PHYS_BASE: u64 = 0x5420_0000;
/// Default Tegra X1 DC1 physical MMIO base (Docked SOR HDMI bridge).
pub const TEGRA_DC1_PHYS_BASE: u64 = 0x5424_0000;

// --- Real Tegra X1 Display Controller MMIO Register Offsets ---

/// Display command mode control (`STOP` / `C_DISPLAY` continuous scanout).
pub const DC_CMD_DISPLAY_COMMAND: u64 = 0x00C8;
/// Atomic shadow-register update & activate state control.
pub const DC_CMD_STATE_CONTROL: u64 = 0x0104;
/// Active display raster dimensions (`(height << 16) | width`).
pub const DC_DISP_DISP_ACTIVE: u64 = 0x1024;
/// Switch 6.2" LCD / 7" OLED backlight PWM duty cycle register.
pub const DC_PWM_BACKLIGHT_DUTY: u64 = 0x1080;
/// Window A scanout options (`WIN_ENABLE = 1 << 30`).
pub const DC_WIN_WIN_OPTIONS: u64 = 0x1C00;
/// Window A color depth / pixel format code.
pub const DC_WIN_COLOR_DEPTH: u64 = 0x1C0C;
/// Window A line stride in bytes.
pub const DC_WIN_LINE_STRIDE: u64 = 0x1C28;
/// Window A active size (`(height << 16) | width`).
pub const DC_WIN_SIZE: u64 = 0x1C38;
/// Window A framebuffer physical start address.
pub const DC_WINBUF_START_ADDR: u64 = 0x2000;

// --- Tegra DC Register Bitfields ---

/// `DC_CMD_DISPLAY_COMMAND`: Stop scanout.
pub const DC_CMD_DISPLAY_CTRL_MODE_STOP: u32 = 0x00;
/// `DC_CMD_DISPLAY_COMMAND`: Continuous display refresh mode (`C_DISPLAY`).
pub const DC_CMD_DISPLAY_CTRL_MODE_C_DISPLAY: u32 = 0x01 << 5;

/// `DC_CMD_STATE_CONTROL`: Activate staged general display registers at next vblank.
pub const GENERAL_ACT_REQ: u32 = 1 << 0;
/// `DC_CMD_STATE_CONTROL`: Activate staged Window A registers at next vblank.
pub const WIN_A_ACT_REQ: u32 = 1 << 1;
/// `DC_CMD_STATE_CONTROL`: Stage general display register updates.
pub const GENERAL_UPDATE: u32 = 1 << 8;
/// `DC_CMD_STATE_CONTROL`: Stage Window A register updates.
pub const WIN_A_UPDATE: u32 = 1 << 9;

/// `DC_WIN_WIN_OPTIONS`: Enable Window A scanout plane.
pub const WIN_ENABLE: u32 = 1 << 30;

/// `DC_WIN_COLOR_DEPTH`: Tegra T210 32-bit `B8G8R8A8` / `X8R8G8B8` format encodings.
pub const DC_COLOR_DEPTH_X8R8G8B8: u32 = 12;
pub const DC_COLOR_DEPTH_A8R8G8B8: u32 = 13;

/// Maximum PWM duty cycle value for Switch panel backlight (`0..=0x0FFF`).
pub const TEGRA_DC_BACKLIGHT_MAX_DUTY: u32 = 0x0FFF;

/// Supported Nintendo Switch 1 display modes (Handheld 720p DSI + Docked 1080p SOR HDMI).
pub const TEGRA_DC_MODES: &[DisplayMode] = &[
    // Index 0: Handheld 6.2" LCD / 7" OLED via DC0 MIPI-DSI
    DisplayMode {
        width: 1280,
        height: 720,
        refresh_hz: 60,
        min_vrr_hz: 60,
        max_vrr_hz: 60,
        hdr_supported: false,
        bpc: 8,
    },
    // Index 1: Docked TV output via DC1 SOR/DP-to-HDMI bridge
    DisplayMode {
        width: 1920,
        height: 1080,
        refresh_hz: 60,
        min_vrr_hz: 60,
        max_vrr_hz: 60,
        hdr_supported: false,
        bpc: 8,
    },
];

/// Active Tegra X1 output pipeline (Handheld DC0 DSI vs Docked DC1 SOR HDMI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TegraDcOutput {
    /// DC0 (`0x5420_0000`) internal MIPI-DSI 720p panel.
    HandheldDsi,
    /// DC1 (`0x5424_0000`) external SOR/DP-to-HDMI 1080p dock output.
    DockedSorHdmi,
}

/// Concrete CRTP display engine for NVIDIA Tegra X1 Display Controller.
pub type TegraDcDevice = DisplayEngine<TegraDcHw>;

/// Real-silicon NVIDIA Tegra X1 (`T210` / `T210B01`) Display Controller leaf (`impl DisplayHw`).
pub struct TegraDcHw {
    mmio: Option<MmioRegion>,
    docked: bool,
    active_output: TegraDcOutput,
    active_pipe: u8,
    window_enabled: bool,
    backlight_duty: u32,
    saved_handheld_duty: u32,
    dpms: DpmsState,
    reg_writes: u64,
}

impl DriverMeta for TegraDcHw {
    const NAME: &'static str = "tegra-dc";
    const KIND: DriverKind = DriverKind::Display;
}

impl TegraDcHw {
    /// Creates a Tegra X1 Display Controller leaf bound to a runtime/probed `mmio_base` (`None` = detached).
    pub const fn new(mmio_base: Option<u64>) -> Self {
        let mmio = match mmio_base {
            Some(base) if base != 0 => Some(MmioRegion::new(base)),
            _ => None,
        };
        Self {
            mmio,
            docked: false,
            active_output: TegraDcOutput::HandheldDsi,
            active_pipe: 0,
            window_enabled: false,
            backlight_duty: TEGRA_DC_BACKLIGHT_MAX_DUTY / 2,
            saved_handheld_duty: TEGRA_DC_BACKLIGHT_MAX_DUTY / 2,
            dpms: DpmsState::On,
            reg_writes: 0,
        }
    }

    pub const fn new_detached() -> Self {
        Self::new(None)
    }

    pub const fn new_mmio(mmio_base: u64) -> Self {
        Self::new(Some(mmio_base))
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.mmio.is_some()
    }

    pub const fn is_docked(&self) -> bool {
        self.docked
    }

    pub const fn active_output(&self) -> TegraDcOutput {
        self.active_output
    }

    pub const fn is_window_enabled(&self) -> bool {
        self.window_enabled
    }

    pub const fn backlight_duty(&self) -> u32 {
        self.backlight_duty
    }

    pub const fn dpms(&self) -> DpmsState {
        self.dpms
    }

    pub const fn reg_writes(&self) -> u64 {
        self.reg_writes
    }

    #[inline]
    fn write_reg(&mut self, offset: u64, val: u32) {
        if let Some(m) = self.mmio {
            m.write32(offset, val);
        }
        self.reg_writes = self.reg_writes.saturating_add(1);
    }

    #[inline]
    fn commit_state(&mut self, flags: u32) {
        fence(Ordering::Release);
        self.write_reg(DC_CMD_STATE_CONTROL, flags);
    }

    /// Transitions Nintendo Switch dock state between Handheld (DC0 DSI 720p) and
    /// Docked (DC1 SOR HDMI 1080p). Automatically blanks internal panel backlight while docked
    /// and restores it when undocked.
    pub fn set_docked(&mut self, docked: bool) {
        self.docked = docked;
        if docked {
            self.active_output = TegraDcOutput::DockedSorHdmi;
            self.active_pipe = 1;
            self.saved_handheld_duty = self.backlight_duty;
            self.backlight_duty = 0;
            self.write_reg(DC_PWM_BACKLIGHT_DUTY, 0);
        } else {
            self.active_output = TegraDcOutput::HandheldDsi;
            self.active_pipe = 0;
            self.backlight_duty = self.saved_handheld_duty;
            self.write_reg(DC_PWM_BACKLIGHT_DUTY, self.backlight_duty);
        }
        self.commit_state(GENERAL_UPDATE | GENERAL_ACT_REQ);
    }

    #[inline]
    const fn color_depth_code(format: PixelFormat) -> Result<u32, HalError> {
        match format {
            PixelFormat::Xrgb8888 => Ok(DC_COLOR_DEPTH_X8R8G8B8),
            PixelFormat::Argb8888 => Ok(DC_COLOR_DEPTH_A8R8G8B8),
            PixelFormat::Xbgr2101010 => Err(HalError::Unsupported),
        }
    }
}

impl DisplayHw for TegraDcHw {
    fn hw_descriptor(&self) -> DisplayChipDescriptor {
        let mmio_base = match self.mmio {
            Some(m) => m.base(),
            None => 0,
        };
        DisplayChipDescriptor {
            name: "tegra-dc",
            vendor: "NVIDIA",
            // Uses existing MIPI-DSI transport variant (DC0 DSI + DC1 SOR HDMI bridge).
            transport: DisplayTransport::QcomMdssDsi,
            mmio_base,
            max_pipes: 2,
            max_width: 1920,
            max_height: 1080,
            max_refresh_hz: 60,
            supports_vrr: false,
            supports_hdr: false,
            firmware_path: "",
        }
    }

    fn hw_supported_modes(&self) -> &'static [DisplayMode] {
        TEGRA_DC_MODES
    }

    fn hw_set_mode(
        &mut self,
        pipe: u8,
        mode: DisplayMode,
        format: PixelFormat,
    ) -> Result<(), HalError> {
        if pipe >= 2 {
            return Err(HalError::InvalidAlignment);
        }
        let color_depth = Self::color_depth_code(format)?;
        self.active_pipe = pipe;
        self.active_output = if pipe == 1 || mode.width > 1280 {
            self.docked = true;
            TegraDcOutput::DockedSorHdmi
        } else {
            self.docked = false;
            TegraDcOutput::HandheldDsi
        };

        let active_dim = ((mode.height & 0xFFFF) << 16) | (mode.width & 0xFFFF);
        self.write_reg(DC_DISP_DISP_ACTIVE, active_dim);
        self.write_reg(DC_WIN_SIZE, active_dim);
        self.write_reg(DC_WIN_COLOR_DEPTH, color_depth);
        self.write_reg(DC_WIN_LINE_STRIDE, mode.min_stride_bytes(format));
        self.write_reg(DC_WIN_WIN_OPTIONS, WIN_ENABLE);
        self.window_enabled = true;

        self.write_reg(DC_CMD_DISPLAY_COMMAND, DC_CMD_DISPLAY_CTRL_MODE_C_DISPLAY);
        self.commit_state(GENERAL_UPDATE | WIN_A_UPDATE | GENERAL_ACT_REQ | WIN_A_ACT_REQ);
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
        if pipe >= 2 {
            return Err(HalError::InvalidAlignment);
        }
        self.write_reg(DC_WINBUF_START_ADDR, fb_phys.as_u64() as u32);
        self.write_reg(DC_WIN_LINE_STRIDE, stride_bytes);
        self.write_reg(DC_WIN_WIN_OPTIONS, WIN_ENABLE);
        self.window_enabled = true;
        self.commit_state(WIN_A_UPDATE | WIN_A_ACT_REQ);
        Ok(())
    }

    fn hw_set_brightness_nits(&mut self, nits: u16) -> Result<(), HalError> {
        // Map 0..=400 nits onto 12-bit PWM duty (0..=0x0FFF)
        let clamped = nits.min(400) as u32;
        let duty = (clamped * TEGRA_DC_BACKLIGHT_MAX_DUTY + 200) / 400;
        self.saved_handheld_duty = duty;
        if !self.docked {
            self.backlight_duty = duty;
            self.write_reg(DC_PWM_BACKLIGHT_DUTY, duty);
        }
        Ok(())
    }

    fn hw_set_dpms(&mut self, state: DpmsState) -> Result<(), HalError> {
        self.dpms = state;
        match state {
            DpmsState::On => {
                self.write_reg(DC_WIN_WIN_OPTIONS, WIN_ENABLE);
                self.write_reg(DC_CMD_DISPLAY_COMMAND, DC_CMD_DISPLAY_CTRL_MODE_C_DISPLAY);
                if !self.docked {
                    self.write_reg(DC_PWM_BACKLIGHT_DUTY, self.backlight_duty);
                }
                self.window_enabled = true;
                self.commit_state(GENERAL_UPDATE | WIN_A_UPDATE | GENERAL_ACT_REQ | WIN_A_ACT_REQ);
            }
            DpmsState::Standby | DpmsState::Suspend | DpmsState::Off => {
                self.write_reg(DC_WIN_WIN_OPTIONS, 0);
                self.write_reg(DC_CMD_DISPLAY_COMMAND, DC_CMD_DISPLAY_CTRL_MODE_STOP);
                self.write_reg(DC_PWM_BACKLIGHT_DUTY, 0);
                self.window_enabled = false;
                self.commit_state(GENERAL_UPDATE | WIN_A_UPDATE | GENERAL_ACT_REQ | WIN_A_ACT_REQ);
            }
        }
        Ok(())
    }
}

/// Instantiates a calibrated Nintendo Switch 1 Tegra X1 Display Controller `DisplayEngine`
/// (10–400 nits Switch 6.2" LCD / 7" OLED backlight range).
pub const fn open_tegra_dc(mmio_base: Option<u64>) -> TegraDcDevice {
    DisplayEngine::with_nit_range(TegraDcHw::new(mmio_base), 10, 400)
}
