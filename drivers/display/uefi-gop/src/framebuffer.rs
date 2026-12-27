//! Linear UEFI GOP framebuffer console implementation over `CharSinkHw`.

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

/// Linear UEFI GOP framebuffer leaf implementing CRTP `CharSinkHw`.
pub struct GopHw {
    fb: FramebufferInfo,
    cursor_x: u32,
    cursor_y: u32,
    fg_rgb: u32,
    bg_rgb: u32,
}

pub type GopConsole = ConsoleEngine<GopHw>;

impl GopHw {
    pub const fn new(fb: FramebufferInfo) -> Self {
        Self {
            fb,
            cursor_x: MARGIN_X,
            cursor_y: MARGIN_Y,
            fg_rgb: 0x00E2_F3FF,
            bg_rgb: 0x000D_1520,
        }
    }

    pub fn clear(&mut self, bg_rgb: u32) {
        self.bg_rgb = bg_rgb;
        self.cursor_x = MARGIN_X;
        self.cursor_y = MARGIN_Y;
        let pixel = self.encode_pixel(bg_rgb);
        let ptr = self.fb.virt_base as *mut u32;
        let total_pixels = (self.fb.stride_pixels as usize) * (self.fb.height as usize);
        let max_pixels = (self.fb.size_bytes as usize) / 4;
        let count = total_pixels.min(max_pixels);
        for i in 0..count {
            unsafe { core::ptr::write_volatile(ptr.add(i), pixel) };
        }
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
    fn put_pixel(&mut self, x: u32, y: u32, encoded: u32) {
        if x >= self.fb.width || y >= self.fb.height {
            return;
        }
        let idx = (y as usize) * (self.fb.stride_pixels as usize) + (x as usize);
        if idx * 4 + 4 <= self.fb.size_bytes as usize {
            unsafe {
                core::ptr::write_volatile((self.fb.virt_base as *mut u32).add(idx), encoded);
            }
        }
    }

    fn newline(&mut self) {
        self.cursor_x = MARGIN_X;
        self.cursor_y += LINE_H;
        if self.cursor_y + GLYPH_H + MARGIN_Y >= self.fb.height {
            self.clear(self.bg_rgb);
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
        if ch == b'\n' {
            self.newline();
            return;
        }
        if ch == b'\r' {
            self.cursor_x = MARGIN_X;
            return;
        }
        if self.cursor_x + GLYPH_W + MARGIN_X >= self.fb.width {
            self.newline();
        }
        let glyph = font::glyph_8x8(ch);
        let fg = self.encode_pixel(self.fg_rgb);
        let bg = self.encode_pixel(self.bg_rgb);
        for (row, &bits) in glyph.iter().enumerate() {
            for col in 0..8u32 {
                let on = ((bits >> (7 - col)) & 1) != 0;
                let color = if on { fg } else { bg };
                let px = self.cursor_x + col * SCALE;
                let py = self.cursor_y + (row as u32) * SCALE;
                for dy in 0..SCALE {
                    for dx in 0..SCALE {
                        self.put_pixel(px + dx, py + dy, color);
                    }
                }
            }
        }
        self.cursor_x += GLYPH_W;
    }
}
