//! Rotation-aware linear framebuffer early-boot console over `CharSinkHw`.

use kernel_driver_kit::console_crtp::{CharSinkHw, ConsoleEngine};
use kernel_driver_kit::{DriverKind, DriverMeta};
use runtime_abi::{FramebufferInfo, PixelFormat};

use crate::font;

const SCALE: u32 = 2;
const GLYPH_W: u32 = 8 * SCALE;
const GLYPH_H: u32 = 8 * SCALE;
const LINE_H: u32 = GLYPH_H + 4;
const MARGIN_X: u32 = 16;
const MARGIN_Y: u32 = 16;
const HEADER_H: u32 = 44;
const HEADER_BG_RGB: u32 = 0x0010_2340;
const HEADER_FG_RGB: u32 = 0x0038_BDF8;

/// Hardware scanout rotation applied when mapping logical console coordinates to physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FbRotation {
    Deg0,
    Deg90,
    Deg180,
    Deg270,
}

impl FbRotation {
    pub const fn from_degrees(deg: u16) -> Self {
        match deg % 360 {
            90 => Self::Deg90,
            180 => Self::Deg180,
            270 => Self::Deg270,
            _ => Self::Deg0,
        }
    }
}

/// Platform configuration for the early-kernel framebuffer console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GopConsoleConfig {
    pub bg_rgb: u32,
    pub rotation: FbRotation,
    pub preserve_existing: bool,
    pub draw_header: bool,
}

/// Linear GOP / DC framebuffer leaf implementing CRTP `CharSinkHw`.
pub struct GopHw {
    fb: FramebufferInfo,
    rotation: FbRotation,
    enabled: bool,
    cursor_x: u32,
    cursor_y: u32,
    top_y: u32,
    fg_rgb: u32,
    bg_rgb: u32,
}

pub type GopConsole = ConsoleEngine<GopHw>;

impl GopHw {
    pub const fn new(fb: FramebufferInfo) -> Self {
        Self::with_config(
            fb,
            GopConsoleConfig {
                bg_rgb: 0x000D_1520,
                rotation: FbRotation::Deg0,
                preserve_existing: false,
                draw_header: false,
            },
        )
    }

    pub const fn with_config(fb: FramebufferInfo, cfg: GopConsoleConfig) -> Self {
        let top_y = if cfg.draw_header { HEADER_H + 12 } else { MARGIN_Y };
        Self {
            fb,
            rotation: cfg.rotation,
            enabled: true,
            cursor_x: MARGIN_X,
            cursor_y: top_y,
            top_y,
            fg_rgb: 0x00E2_F3FF,
            bg_rgb: cfg.bg_rgb,
        }
    }

    pub const fn is_enabled(&self) -> bool { self.enabled }
    pub fn set_enabled(&mut self, enabled: bool) { self.enabled = enabled; }
    pub const fn rotation(&self) -> FbRotation { self.rotation }

    pub const fn logical_width(&self) -> u32 {
        match self.rotation {
            FbRotation::Deg90 | FbRotation::Deg270 => self.fb.height,
            FbRotation::Deg0 | FbRotation::Deg180 => self.fb.width,
        }
    }

    pub const fn logical_height(&self) -> u32 {
        match self.rotation {
            FbRotation::Deg90 | FbRotation::Deg270 => self.fb.width,
            FbRotation::Deg0 | FbRotation::Deg180 => self.fb.height,
        }
    }

    pub fn clear(&mut self, bg_rgb: u32) {
        self.bg_rgb = bg_rgb;
        self.cursor_x = MARGIN_X;
        self.cursor_y = self.top_y;
        if self.fb.virt_base == 0 || self.fb.size_bytes < 4 {
            return;
        }
        let pixel = self.encode_pixel(bg_rgb);
        let ptr = self.fb.virt_base as *mut u32;
        let total_pixels = (self.fb.stride_pixels as usize).saturating_mul(self.fb.height as usize);
        let max_pixels = (self.fb.size_bytes as usize) / 4;
        let count = total_pixels.min(max_pixels);
        for i in 0..count {
            unsafe { core::ptr::write_volatile(ptr.add(i), pixel) };
        }
    }

    /// Paints a top header bar matching DinoBoot Stage-0/Stage-1 styling and positions cursor below.
    pub fn draw_header_bar(&mut self, title: &str) {
        if self.fb.virt_base == 0 || self.fb.size_bytes < 4 {
            return;
        }
        let lw = self.logical_width();
        let bg = self.encode_pixel(HEADER_BG_RGB);
        let fg = self.encode_pixel(HEADER_FG_RGB);
        self.fill_logical_rect(0, 0, lw, HEADER_H, bg);
        self.fill_logical_rect(0, HEADER_H.saturating_sub(2), lw, 2, fg);
        let mut x = MARGIN_X;
        for &b in title.as_bytes() {
            if x + GLYPH_W + MARGIN_X > lw {
                break;
            }
            self.draw_glyph_at(x, 14, b, fg, bg);
            x += GLYPH_W;
        }
        self.top_y = HEADER_H + 12;
        self.cursor_x = MARGIN_X;
        self.cursor_y = self.top_y;
    }

    fn encode_pixel(&self, rgb: u32) -> u32 {
        let r = (rgb >> 16) & 0xff;
        let g = (rgb >> 8) & 0xff;
        let b = rgb & 0xff;
        match self.fb.pixel_format {
            PixelFormat::Rgb888 => r | (g << 8) | (b << 16),
            PixelFormat::Bgr888 | PixelFormat::Bitmask => b | (g << 8) | (r << 16),
        }
    }

    #[inline]
    fn put_pixel(&mut self, lx: u32, ly: u32, encoded: u32) {
        if self.fb.virt_base == 0 || lx >= self.logical_width() || ly >= self.logical_height() {
            return;
        }
        let (px, py) = match self.rotation {
            FbRotation::Deg0 => (lx, ly),
            // 270° (Switch 1 landscape-on-portrait): matches bpmp-stage0/lcd.rs & fb_console.rs
            FbRotation::Deg270 => (self.fb.width.saturating_sub(1).saturating_sub(ly), lx),
            FbRotation::Deg90 => (ly, self.fb.height.saturating_sub(1).saturating_sub(lx)),
            FbRotation::Deg180 => (
                self.fb.width.saturating_sub(1).saturating_sub(lx),
                self.fb.height.saturating_sub(1).saturating_sub(ly),
            ),
        };
        if px >= self.fb.width || py >= self.fb.height {
            return;
        }
        let idx = (py as usize) * (self.fb.stride_pixels as usize) + (px as usize);
        if idx * 4 + 4 <= self.fb.size_bytes as usize {
            unsafe {
                core::ptr::write_volatile((self.fb.virt_base as *mut u32).add(idx), encoded);
            }
        }
    }

    fn fill_logical_rect(&mut self, x0: u32, y0: u32, w: u32, h: u32, encoded: u32) {
        let x1 = x0.saturating_add(w).min(self.logical_width());
        let y1 = y0.saturating_add(h).min(self.logical_height());
        for y in y0..y1 {
            for x in x0..x1 {
                self.put_pixel(x, y, encoded);
            }
        }
    }

    fn draw_glyph_at(&mut self, x: u32, y: u32, ch: u8, fg: u32, bg: u32) {
        let glyph = font::glyph_8x8(ch);
        for (row, &bits) in glyph.iter().enumerate() {
            for col in 0..8u32 {
                let color = if ((bits >> (7 - col)) & 1) != 0 { fg } else { bg };
                let gx = x + col * SCALE;
                let gy = y + (row as u32) * SCALE;
                for dy in 0..SCALE {
                    for dx in 0..SCALE {
                        self.put_pixel(gx + dx, gy + dy, color);
                    }
                }
            }
        }
    }

    fn newline(&mut self) {
        self.cursor_x = MARGIN_X;
        self.cursor_y += LINE_H;
        if self.cursor_y + GLYPH_H + MARGIN_Y >= self.logical_height() {
            let bg = self.encode_pixel(self.bg_rgb);
            let lw = self.logical_width();
            let lh = self.logical_height();
            self.fill_logical_rect(0, self.top_y, lw, lh.saturating_sub(self.top_y), bg);
            self.cursor_y = self.top_y;
        }
    }
}

impl DriverMeta for GopHw {
    const NAME: &'static str = "uefi-gop";
    const KIND: DriverKind = DriverKind::Display;
}

impl CharSinkHw for GopHw {
    const CRLF_TRANSLATE: bool = false;

    fn hw_put_byte(&mut self, ch: u8) {
        if !self.enabled || self.fb.virt_base == 0 {
            return;
        }
        if ch == b'\n' {
            self.newline();
            return;
        }
        if ch == b'\r' {
            self.cursor_x = MARGIN_X;
            return;
        }
        if self.cursor_x + GLYPH_W + MARGIN_X >= self.logical_width() {
            self.newline();
        }
        let fg = self.encode_pixel(self.fg_rgb);
        let bg = self.encode_pixel(self.bg_rgb);
        self.draw_glyph_at(self.cursor_x, self.cursor_y, ch, fg, bg);
        self.cursor_x += GLYPH_W;
    }
}
