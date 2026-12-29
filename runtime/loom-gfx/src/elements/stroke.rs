//! Anti-aliased SDF capsule line segment & glow stroke primitive (`Stroke`).

use crate::element::{DirtyRect, GfxElement};
use crate::elements::isqrt64;
use crate::surface::HardwareSurface;
use runtime_abi::syscall::{GFX_OP_LINE, LoomGfxCmd};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stroke {
    pub x0: u32,
    pub y0: u32,
    pub x1: u32,
    pub y1: u32,
    pub thickness: u32,
    pub color: u32,
    pub glow_rgba: u32,
}

impl Stroke {
    #[inline]
    pub const fn new(
        x0: u32,
        y0: u32,
        x1: u32,
        y1: u32,
        thickness: u32,
        color: u32,
        glow_rgba: u32,
    ) -> Self {
        Self {
            x0,
            y0,
            x1,
            y1,
            thickness,
            color,
            glow_rgba,
        }
    }
}

impl GfxElement for Stroke {
    #[inline]
    fn bounds(&self) -> DirtyRect {
        let glow_a = self.glow_rgba & 0xFF;
        let pad = self.thickness.max(1) + if glow_a > 0 { 6 } else { 2 };
        let min_x = self.x0.min(self.x1).saturating_sub(pad);
        let min_y = self.y0.min(self.y1).saturating_sub(pad);
        let max_x = self.x0.max(self.x1).saturating_add(pad + 1);
        let max_y = self.y0.max(self.y1).saturating_add(pad + 1);
        DirtyRect::new(
            min_x,
            min_y,
            max_x.saturating_sub(min_x),
            max_y.saturating_sub(min_y),
        )
    }

    fn rasterize(&self, surface: &mut HardwareSurface) {
        let base_a = self.color & 0xFF;
        let glow_a = self.glow_rgba & 0xFF;
        if (base_a == 0 && glow_a == 0) || surface.fb_ptr.is_null() {
            return;
        }
        let rad = (self.thickness.max(1) as i64) * 128;
        let pad = self.thickness.max(1) + if glow_a > 0 { 6 } else { 2 };
        let min_x = self.x0.min(self.x1).saturating_sub(pad).min(surface.width);
        let min_y = self.y0.min(self.y1).saturating_sub(pad).min(surface.height);
        let max_x = self
            .x0
            .max(self.x1)
            .saturating_add(pad + 1)
            .min(surface.width);
        let max_y = self
            .y0
            .max(self.y1)
            .saturating_add(pad + 1)
            .min(surface.height);
        if min_x >= max_x || min_y >= max_y {
            return;
        }

        let ax = (self.x0 as i64) * 256 + 128;
        let ay = (self.y0 as i64) * 256 + 128;
        let bx = (self.x1 as i64) * 256 + 128;
        let by = (self.y1 as i64) * 256 + 128;
        let bax = bx - ax;
        let bay = by - ay;
        let ba_len2 = (bax * bax + bay * bay).max(1);
        let glow_rad = rad + 5 * 256;

        for py in min_y..max_y {
            let p_y = (py as i64) * 256 + 128;
            let pay = p_y - ay;
            for px in min_x..max_x {
                let p_x = (px as i64) * 256 + 128;
                let pax = p_x - ax;
                let h_fp = ((pax * bax + pay * bay) * 256 / ba_len2).clamp(0, 256);
                let dx = pax - ((bax * h_fp) >> 8);
                let dy = pay - ((bay * h_fp) >> 8);
                let dist = isqrt64(dx * dx + dy * dy);

                if glow_a > 0 && dist < glow_rad {
                    let g_cov = (((glow_rad - dist) * 255) / glow_rad).clamp(0, 255) as u32;
                    let ga = (glow_a * g_cov * g_cov) / (255 * 255);
                    if ga > 0 {
                        surface.blend_pixel_fast(px, py, (self.glow_rgba & 0xFFFF_FF00) | ga);
                    }
                }
                let d_edge = dist - rad;
                if d_edge < 128 && base_a > 0 {
                    let cov = if d_edge <= -128 {
                        255u32
                    } else {
                        (128 - d_edge) as u32
                    };
                    let a = (base_a * cov) / 255;
                    if a > 0 {
                        surface.blend_pixel_fast(px, py, (self.color & 0xFFFF_FF00) | a);
                    }
                }
            }
        }
    }

    #[inline]
    fn emit_cmd(&self) -> Option<LoomGfxCmd> {
        Some(LoomGfxCmd {
            op: GFX_OP_LINE,
            x: self.x0,
            y: self.y0,
            w: self.x1,
            h: self.y1,
            radius: self.thickness,
            color0: self.color,
            color1: self.glow_rgba,
        })
    }
}
