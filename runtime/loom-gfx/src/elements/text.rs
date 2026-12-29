//! Proportional anti-aliased `Plus Jakarta Sans` typography element (`Text`).

use crate::element::{DirtyRect, GfxElement};
use crate::font;
use crate::surface::HardwareSurface;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Text<'a> {
    pub x: u32,
    pub y: u32,
    pub rgba: u32,
    pub size_px: u32,
    pub bold: bool,
    pub text: &'a str,
}

impl<'a> Text<'a> {
    #[inline]
    pub const fn new(x: u32, y: u32, rgba: u32, text: &'a str) -> Self {
        Self {
            x,
            y,
            rgba,
            size_px: 14,
            bold: false,
            text,
        }
    }

    #[inline]
    pub const fn styled(
        x: u32,
        y: u32,
        rgba: u32,
        size_px: u32,
        bold: bool,
        text: &'a str,
    ) -> Self {
        Self {
            x,
            y,
            rgba,
            size_px,
            bold,
            text,
        }
    }

    #[inline]
    pub fn measure_width(&self) -> u32 {
        font::measure_text(self.text, self.size_px, self.bold)
    }
}

impl<'a> GfxElement for Text<'a> {
    #[inline]
    fn bounds(&self) -> DirtyRect {
        if self.text.is_empty() || (self.rgba & 0xFF) == 0 {
            return DirtyRect::EMPTY;
        }
        let w = self.measure_width();
        let lines = self.text.bytes().filter(|&b| b == b'\n').count() as u32 + 1;
        let line_h = self.size_px.saturating_add(self.size_px / 2).max(16);
        DirtyRect::new(self.x, self.y, w.saturating_add(2), lines.saturating_mul(line_h))
    }

    #[inline]
    fn rasterize(&self, surface: &mut HardwareSurface) {
        font::draw_text_styled(
            surface,
            self.x,
            self.y,
            self.rgba,
            self.size_px,
            self.bold,
            self.text,
        );
    }
}
