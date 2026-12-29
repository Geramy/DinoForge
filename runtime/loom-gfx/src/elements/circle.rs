//! Anti-aliased SDF filled circle or ring primitive (`Circle`).

use crate::element::{DirtyRect, GfxElement};
use crate::elements::{isqrt64, lerp_rgba};
use crate::surface::HardwareSurface;
use runtime_abi::syscall::{GFX_OP_CIRCLE, LoomGfxCmd};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Circle {
    pub x: u32,
    pub y: u32,
    pub diameter: u32,
    pub stroke: u32,
    pub color0: u32,
    pub color1: u32,
}

impl Circle {
    #[inline]
    pub const fn new(
        x: u32,
        y: u32,
        diameter: u32,
        stroke: u32,
        color0: u32,
        color1: u32,
    ) -> Self {
        Self {
            x,
            y,
            diameter,
            stroke,
            color0,
            color1,
        }
    }
}

impl GfxElement for Circle {
    #[inline]
    fn bounds(&self) -> DirtyRect {
        DirtyRect::new(self.x, self.y, self.diameter, self.diameter)
    }

    fn rasterize(&self, surface: &mut HardwareSurface) {
        if self.diameter == 0 || surface.fb_ptr.is_null() {
            return;
        }
        let x0 = self.x.min(surface.width);
        let y0 = self.y.min(surface.height);
        let x1 = self.x.saturating_add(self.diameter).min(surface.width);
        let y1 = self.y.saturating_add(self.diameter).min(surface.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let cx_fp = (self.x as i64) * 256 + (self.diameter as i64) * 128;
        let cy_fp = (self.y as i64) * 256 + (self.diameter as i64) * 128;
        let r_fp = (self.diameter as i64) * 128;
        let inner_r_fp = if self.stroke > 0 {
            (r_fp - (self.stroke as i64) * 256).max(0)
        } else {
            -256
        };
        let has_grad = self.color1 != 0;

        for py in y0..y1 {
            let col = if has_grad {
                lerp_rgba(
                    self.color0,
                    self.color1,
                    (((py - self.y) * 255) / self.diameter.max(1)).min(255),
                )
            } else {
                self.color0
            };
            let base_a = col & 0xFF;
            if base_a == 0 {
                continue;
            }
            let dy = (py as i64) * 256 + 128 - cy_fp;
            for px in x0..x1 {
                let dx = (px as i64) * 256 + 128 - cx_fp;
                let dist = isqrt64(dx * dx + dy * dy);
                let outer = dist - r_fp;
                if outer >= 128 {
                    continue;
                }
                let outer_cov = if outer <= -128 {
                    255u32
                } else {
                    (128 - outer) as u32
                };
                let cov = if self.stroke > 0 {
                    let inner = inner_r_fp - dist;
                    if inner >= 128 {
                        continue;
                    }
                    let inner_cov = if inner <= -128 {
                        255u32
                    } else {
                        (128 - inner) as u32
                    };
                    (outer_cov * inner_cov) / 255
                } else {
                    outer_cov
                };
                let a = (base_a * cov) / 255;
                if a > 0 {
                    surface.blend_pixel_fast(px, py, (col & 0xFFFF_FF00) | a);
                }
            }
        }
    }

    #[inline]
    fn emit_cmd(&self) -> Option<LoomGfxCmd> {
        Some(LoomGfxCmd {
            op: GFX_OP_CIRCLE,
            x: self.x,
            y: self.y,
            w: self.diameter,
            h: self.diameter,
            radius: self.stroke,
            color0: self.color0,
            color1: self.color1,
        })
    }
}
