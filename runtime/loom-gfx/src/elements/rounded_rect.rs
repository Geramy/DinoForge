//! True circular anti-aliased SDF rounded rectangle primitive (`RoundedRect`).

use crate::element::{DirtyRect, GfxElement};
use crate::elements::{isqrt64, lerp_rgba};
use crate::surface::HardwareSurface;
use runtime_abi::syscall::{GFX_OP_ROUNDED_RECT, LoomGfxCmd};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoundedRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub radius: u32,
    pub color0: u32,
    pub color1: u32,
}

impl RoundedRect {
    #[inline]
    pub const fn new(x: u32, y: u32, w: u32, h: u32, radius: u32, color: u32) -> Self {
        Self {
            x,
            y,
            w,
            h,
            radius,
            color0: color,
            color1: 0,
        }
    }

    #[inline]
    pub const fn gradient(
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        radius: u32,
        top_rgba: u32,
        bottom_rgba: u32,
    ) -> Self {
        Self {
            x,
            y,
            w,
            h,
            radius,
            color0: top_rgba,
            color1: bottom_rgba,
        }
    }
}

impl GfxElement for RoundedRect {
    #[inline]
    fn bounds(&self) -> DirtyRect {
        DirtyRect::new(self.x, self.y, self.w, self.h)
    }

    fn rasterize(&self, surface: &mut HardwareSurface) {
        if self.w == 0 || self.h == 0 || surface.fb_ptr.is_null() {
            return;
        }
        let x0 = self.x.min(surface.width);
        let y0 = self.y.min(surface.height);
        let x1 = self.x.saturating_add(self.w).min(surface.width);
        let y1 = self.y.saturating_add(self.h).min(surface.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }

        let rad = self.radius.min(self.w / 2).min(self.h / 2) as i64;
        let has_grad = self.color1 != 0;
        let rw = self.w as i64;
        let rh = self.h as i64;
        let hx = (rw * 128) - (rad * 256);
        let hy = (rh * 128) - (rad * 256);
        let cx_fp = (self.x as i64) * 256 + rw * 128;
        let cy_fp = (self.y as i64) * 256 + rh * 128;
        let r_fp = rad * 256;

        for py in y0..y1 {
            let col = if has_grad {
                lerp_rgba(
                    self.color0,
                    self.color1,
                    (((py - self.y) * 255) / self.h.max(1)).min(255),
                )
            } else {
                self.color0
            };
            let base_a = col & 0xFF;
            if base_a == 0 {
                continue;
            }
            let py_fp = (py as i64) * 256 + 128;
            let qy = (py_fp - cy_fp).abs() - hy;

            if qy <= -256 {
                if base_a == 255 {
                    let packed = if surface.preserve_alpha {
                        0xFF00_0000
                    } else {
                        0
                    } | surface.pack(
                        ((col >> 24) & 0xFF) as u8,
                        ((col >> 16) & 0xFF) as u8,
                        ((col >> 8) & 0xFF) as u8,
                    );
                    let row = (py as usize) * (surface.stride_pixels as usize);
                    for px in x0 as usize..x1 as usize {
                        unsafe { *surface.fb_ptr.add(row + px) = packed };
                    }
                } else {
                    for px in x0..x1 {
                        surface.blend_pixel_fast(px, py, col);
                    }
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

                if dist_fp <= -128 {
                    surface.blend_pixel_fast(px, py, col);
                } else if dist_fp < 128 {
                    let cov = (128 - dist_fp) as u32;
                    let a = (base_a * cov) / 256;
                    if a > 0 {
                        surface.blend_pixel_fast(px, py, (col & 0xFFFF_FF00) | a);
                    }
                }
            }
        }
    }

    #[inline]
    fn emit_cmd(&self) -> Option<LoomGfxCmd> {
        Some(LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: self.x,
            y: self.y,
            w: self.w,
            h: self.h,
            radius: self.radius,
            color0: self.color0,
            color1: self.color1,
        })
    }
}
