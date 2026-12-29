//! `GfxElement` SDF rasterizer and GPU command emission for `FrostedGlass`.

use super::FrostedGlass;
use crate::element::{DirtyRect, GfxElement};
use crate::elements::isqrt64;
use crate::surface::HardwareSurface;
use runtime_abi::syscall::{GFX_OP_GLASS_PANEL, LoomGfxCmd};

impl GfxElement for FrostedGlass {
    #[inline]
    fn bounds(&self) -> DirtyRect {
        DirtyRect::new(self.x, self.y, self.w, self.h)
    }

    fn rasterize(&self, surface: &mut HardwareSurface) {
        if self.w < 2 || self.h < 2 || surface.fb_ptr.is_null() {
            return;
        }
        let x0 = self.x.min(surface.width);
        let y0 = self.y.min(surface.height);
        let x1 = self.x.saturating_add(self.w).min(surface.width);
        let y1 = self.y.saturating_add(self.h).min(surface.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }

        let tint_a = self.tint_rgba & 0xFF;
        let rad = self.radius.min(self.w / 2).min(self.h / 2) as i64;
        if !surface.preserve_alpha && tint_a < 245 && (x1 - x0) >= 8 && (y1 - y0) >= 8 {
            Self::box_blur_rounded(surface, self.x, self.y, self.w, self.h, rad, x0, y0, x1, y1, 5);
        }

        let rw = self.w as i64;
        let rh = self.h as i64;
        let hx = (rw * 128) - (rad * 256);
        let hy = (rh * 128) - (rad * 256);
        let cx_fp = (self.x as i64) * 256 + rw * 128;
        let cy_fp = (self.y as i64) * 256 + rh * 128;
        let r_fp = rad * 256;
        let border_a = self.border_rgba & 0xFF;

        for py in y0..y1 {
            let py_fp = (py as i64) * 256 + 128;
            let qy = (py_fp - cy_fp).abs() - hy;
            let rel_y = py.saturating_sub(self.y);
            let rim_weight = 255u32.saturating_sub((rel_y * 170) / self.h.max(1));
            let eff_border_a = (border_a * rim_weight) / 255;

            if qy <= -384 {
                let left_edge = x0;
                let right_edge = x1.saturating_sub(1);
                if left_edge < x1 {
                    if tint_a > 0 {
                        surface.blend_pixel_fast(left_edge, py, self.tint_rgba);
                    }
                    surface.blend_pixel_fast(left_edge, py, 0x0000_0038);
                }
                let inner_l = left_edge.saturating_add(1);
                let inner_r = right_edge.saturating_sub(1);
                if inner_l < right_edge {
                    if tint_a > 0 {
                        surface.blend_pixel_fast(inner_l, py, self.tint_rgba);
                    }
                    if eff_border_a > 0 {
                        surface.blend_pixel_fast(
                            inner_l,
                            py,
                            (self.border_rgba & 0xFFFF_FF00) | eff_border_a,
                        );
                    }
                }
                let ix0 = inner_l.saturating_add(1);
                if tint_a > 0 && ix0 < inner_r {
                    for px in ix0..inner_r {
                        surface.blend_pixel_fast(px, py, self.tint_rgba);
                    }
                }
                if inner_r > inner_l {
                    if tint_a > 0 {
                        surface.blend_pixel_fast(inner_r, py, self.tint_rgba);
                    }
                    if eff_border_a > 0 {
                        surface.blend_pixel_fast(
                            inner_r,
                            py,
                            (self.border_rgba & 0xFFFF_FF00) | eff_border_a,
                        );
                    }
                }
                if right_edge > left_edge {
                    if tint_a > 0 {
                        surface.blend_pixel_fast(right_edge, py, self.tint_rgba);
                    }
                    surface.blend_pixel_fast(right_edge, py, 0x0000_0038);
                }
                continue;
            }

            let oy = qy.max(0);
            for px in x0..x1 {
                let px_fp = (px as i64) * 256 + 128;
                let qx = (px_fp - cx_fp).abs() - hx;
                let dist_fp = if qx > 0 && qy > 0 {
                    isqrt64(qx * qx + oy * oy) - r_fp
                } else {
                    qx.max(qy) - r_fp
                };

                if dist_fp >= 128 {
                    continue;
                }
                let outer_cov = if dist_fp <= -128 {
                    255u32
                } else {
                    (128 - dist_fp) as u32
                };

                let fa = (tint_a * outer_cov) / 255;
                if fa > 0 {
                    surface.blend_pixel_fast(px, py, (self.tint_rgba & 0xFFFF_FF00) | fa);
                }

                if dist_fp > -160 {
                    let dark_cov = if dist_fp >= -64 {
                        outer_cov
                    } else {
                        ((dist_fp + 160) * 255 / 96) as u32
                    };
                    let da = (0x38u32 * dark_cov) / 255;
                    if da > 0 {
                        surface.blend_pixel_fast(px, py, da);
                    }
                }

                if eff_border_a > 0 && dist_fp > -384 && dist_fp < -128 {
                    let d_center = (dist_fp + 256).abs();
                    let ring_cov = ((128 - d_center) * 255 / 128).clamp(0, 255) as u32;
                    let ba = (eff_border_a * ring_cov) / 255;
                    if ba > 0 {
                        surface.blend_pixel_fast(px, py, (self.border_rgba & 0xFFFF_FF00) | ba);
                    }
                }
            }
        }
    }

    #[inline]
    fn emit_cmd(&self) -> Option<LoomGfxCmd> {
        Some(LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: self.x,
            y: self.y,
            w: self.w,
            h: self.h,
            radius: self.radius,
            color0: self.tint_rgba,
            color1: self.border_rgba,
        })
    }
}
