//! Focused single-responsibility 2D graphics primitives implementing `GfxElement`.

pub mod circle;
pub mod cursor;
pub mod frosted_glass;
pub mod gradient;
pub mod rounded_rect;
pub mod shadow;
pub mod sprite;
pub mod stroke;
pub mod text;

pub use circle::Circle;
pub use cursor::Cursor;
pub use frosted_glass::FrostedGlass;
pub use gradient::Gradient;
pub use rounded_rect::RoundedRect;
pub use shadow::Shadow;
pub use sprite::{Sprite, SpriteKind};
pub use stroke::Stroke;
pub use text::Text;

use crate::surface::HardwareSurface;

#[inline(always)]
pub(crate) fn lerp_rgba(c0: u32, c1: u32, t: u32) -> u32 {
    let inv = 255 - t;
    let r = (((c0 >> 24) & 0xFF) * inv + ((c1 >> 24) & 0xFF) * t) / 255;
    let g = (((c0 >> 16) & 0xFF) * inv + ((c1 >> 16) & 0xFF) * t) / 255;
    let b = (((c0 >> 8) & 0xFF) * inv + ((c1 >> 8) & 0xFF) * t) / 255;
    let a = ((c0 & 0xFF) * inv + (c1 & 0xFF) * t) / 255;
    (r << 24) | (g << 16) | (b << 8) | a
}

#[inline(always)]
pub(crate) fn isqrt64(n: i64) -> i64 {
    if n <= 0 {
        return 0;
    }
    (n as u64).isqrt() as i64
}

#[inline(always)]
pub(crate) fn blend_rgba_pixel(surface: &mut HardwareSurface, x: u32, y: u32, rgba: u32) {
    let a = rgba & 0xFF;
    if surface.fb_ptr.is_null() || x >= surface.width || y >= surface.height || a == 0 {
        return;
    }
    let (sr, sg, sb) = ((rgba >> 24) & 0xFF, (rgba >> 16) & 0xFF, (rgba >> 8) & 0xFF);
    let idx = (y as usize) * (surface.stride_pixels as usize) + (x as usize);
    unsafe {
        let slot = surface.fb_ptr.add(idx);
        *slot = if surface.preserve_alpha && a < 255 {
            let cur = *slot;
            let da = cur >> 24;
            if da == 0 {
                (a << 24) | surface.pack(sr as u8, sg as u8, sb as u8)
            } else {
                let (dr, dg, db) = surface.unpack(cur);
                let da_inv = (da * (255 - a) + 127) / 255;
                let out_a = a + da_inv;
                if out_a == 0 {
                    0
                } else {
                    let r = ((sr * a + (dr as u32) * da_inv + out_a / 2) / out_a).min(255) as u8;
                    let g = ((sg * a + (dg as u32) * da_inv + out_a / 2) / out_a).min(255) as u8;
                    let b = ((sb * a + (db as u32) * da_inv + out_a / 2) / out_a).min(255) as u8;
                    (out_a.min(255) << 24) | surface.pack(r, g, b)
                }
            }
        } else if a >= 255 {
            let alpha = if surface.preserve_alpha { 0xFF00_0000 } else { 0 };
            alpha | surface.pack(sr as u8, sg as u8, sb as u8)
        } else {
            let (dr, dg, db) = surface.unpack(*slot);
            let inv = 255 - a;
            surface.pack(
                ((sr * a + (dr as u32) * inv + 127) / 255) as u8,
                ((sg * a + (dg as u32) * inv + 127) / 255) as u8,
                ((sb * a + (db as u32) * inv + 127) / 255) as u8,
            )
        };
    }
}
