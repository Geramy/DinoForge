//! Native 256-Level Anti-Aliased Typography Engine (`Plus Jakarta Sans`, SIL OFL)
//! for `runtime-loom-gfx` (`#![no_std]`, zero heap allocation).
//!
//! Renders pre-rasterized CoreText/CoreGraphics vector glyph alpha masks with exact
//! typographic baseline alignment and proportional kerning/advances across native UI sizes
//! (`12px`, `14px`, `16px`, `22px`, `46px` in Regular and SemiBold weights).

use crate::font_atlas::{
    AtlasFace, AtlasGlyph, FACE_12_BOLD, FACE_12_REG, FACE_14_BOLD, FACE_14_REG, FACE_16_BOLD,
    FACE_22_BOLD, FACE_46_BOLD,
};
use crate::surface::HardwareSurface;

/// Selects the closest native pre-rasterized `Plus Jakarta Sans` face for `(size_px, bold)`.
#[inline]
fn select_face(size_px: u32, bold: bool, text: &str) -> &'static AtlasFace {
    if size_px >= 34 && text.chars().all(|c| c.is_ascii_digit() || c == ':' || c == ' ') {
        return &FACE_46_BOLD;
    }
    if size_px >= 19 {
        return &FACE_22_BOLD;
    }
    if size_px >= 16 {
        return &FACE_16_BOLD;
    }
    if size_px >= 13 {
        return if bold { &FACE_14_BOLD } else { &FACE_14_REG };
    }
    if bold { &FACE_12_BOLD } else { &FACE_12_REG }
}

#[inline]
fn lookup_atlas_glyph(face: &AtlasFace, ch: char) -> Option<AtlasGlyph> {
    if face.clock_only {
        let idx = match ch {
            ' ' => 0,
            '0'..='9' => 1 + (ch as usize - '0' as usize),
            ':' => 11,
            _ => return None,
        };
        return face.glyphs.get(idx).copied();
    }
    let idx = if ch >= ' ' && ch <= '~' {
        (ch as usize) - 0x20
    } else {
        match ch {
            '·' => 95,
            '•' => 96,
            '—' | '–' => 97,
            '°' => 98,
            '×' => 99,
            '−' => 100,
            'ñ' | 'Ñ' => 101,
            'á' | 'Á' => 102,
            'é' | 'É' => 103,
            'í' | 'Í' => 104,
            'ó' | 'Ó' => 105,
            'ú' | 'Ú' => 106,
            '¡' => 107,
            '¿' => 108,
            _ => 95,
        }
    };
    face.glyphs.get(idx).copied()
}

/// Measures the exact pixel width of `text` using the native `Plus Jakarta Sans` glyph advances.
pub fn measure_text(text: &str, size_px: u32, bold: bool) -> u32 {
    let face = select_face(size_px, bold, text);
    let mut max_w = 0u32;
    let mut cur_w = 0u32;
    for ch in text.chars() {
        if ch == '\n' {
            if cur_w > max_w {
                max_w = cur_w;
            }
            cur_w = 0;
            continue;
        }
        if let Some(g) = lookup_atlas_glyph(face, ch) {
            cur_w = cur_w.saturating_add(g.advance as u32);
        }
    }
    if cur_w > max_w { cur_w } else { max_w }
}

/// Renders crisp 256-level anti-aliased `Plus Jakarta Sans` text onto `surface` at `(x, y)`.
pub fn draw_text_styled(
    surface: &mut HardwareSurface,
    x: u32,
    y: u32,
    rgba: u32,
    size_px: u32,
    bold: bool,
    text: &str,
) {
    let base_a = (rgba & 0xFF) as u32;
    if base_a == 0 || text.is_empty() {
        return;
    }
    let face = select_face(size_px, bold, text);
    let rgb_top = rgba & 0xFFFF_FF00;
    let mut cx = x as i32;
    let mut baseline_y = (y as i32) + (face.ascent as i32);

    for ch in text.chars() {
        if ch == '\n' {
            cx = x as i32;
            baseline_y += face.line_height as i32;
            continue;
        }
        let Some(g) = lookup_atlas_glyph(face, ch) else {
            continue;
        };
        let gw = g.width as usize;
        let gh = g.height as usize;
        if gw > 0 && gh > 0 {
            let gx0 = cx + (g.bearing_x as i32);
            let gy0 = baseline_y - (g.bearing_y as i32);
            let off = g.offset as usize;
            let data = face.data;
            for row in 0..gh {
                let py = gy0 + (row as i32);
                if py < 0 || py >= surface.height as i32 {
                    continue;
                }
                let row_off = off + row * gw;
                for col in 0..gw {
                    let cov = data[row_off + col] as u32;
                    if cov < 4 {
                        continue;
                    }
                    let px = gx0 + (col as i32);
                    if px < 0 || px >= surface.width as i32 {
                        continue;
                    }
                    // Gentle gamma lift for crisp white-on-dark UI legibility
                    let lifted = if cov > 200 {
                        255.min(cov + ((255 - cov) >> 1))
                    } else {
                        cov
                    };
                    let a = (base_a * lifted + 127) / 255;
                    if a > 0 {
                        surface.blend_pixel_fast(px as u32, py as u32, rgb_top | a);
                    }
                }
            }
        }
        cx += g.advance as i32;
    }
}
