//! Soft feathered SDF elevation drop shadow (`Shadow`).

use crate::element::{DirtyRect, GfxElement};
use crate::elements::isqrt64;
use crate::surface::HardwareSurface;
use runtime_abi::syscall::{GFX_OP_SHADOW, LoomGfxCmd};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shadow {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub radius: u32,
    pub rgba: u32,
    pub spread: u32,
}

impl Shadow {
    #[inline]
    pub const fn new(
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        radius: u32,
        rgba: u32,
        spread: u32,
    ) -> Self {
        Self {
            x,
            y,
            w,
            h,
            radius,
            rgba,
            spread,
        }
    }
}

impl GfxElement for Shadow {
    #[inline]
    fn bounds(&self) -> DirtyRect {
        let sp = self.spread.clamp(4, 28);
        let sy = self.y.saturating_add(sp / 4);
        let x0 = self.x.saturating_sub(sp);
        let y0 = sy.saturating_sub(sp);
        let x1 = self.x.saturating_add(self.w).saturating_add(sp);
        let y1 = sy.saturating_add(self.h).saturating_add(sp);
        DirtyRect::new(x0, y0, x1.saturating_sub(x0), y1.saturating_sub(y0))
    }

    fn rasterize(&self, surface: &mut HardwareSurface) {
        let base_a = self.rgba & 0xFF;
        if base_a == 0 || self.w == 0 || self.h == 0 || surface.fb_ptr.is_null() {
            return;
        }
        let sp = self.spread.clamp(4, 28);
        let sy = self.y.saturating_add(sp / 4);
        let bx0 = self.x.saturating_sub(sp).min(surface.width);
        let by0 = sy.saturating_sub(sp).min(surface.height);
        let bx1 = self
            .x
            .saturating_add(self.w)
            .saturating_add(sp)
            .min(surface.width);
        let by1 = sy.saturating_add(self.h).saturating_add(sp).min(surface.height);
        if bx0 >= bx1 || by0 >= by1 {
            return;
        }

        let rad = self.radius.min(self.w / 2).min(self.h / 2) as i64;
        let hx = (self.w as i64 * 128) - (rad * 256);
        let hy = (self.h as i64 * 128) - (rad * 256);
        let cx_fp = (self.x as i64) * 256 + (self.w as i64) * 128;
        let cy_fp = (sy as i64) * 256 + (self.h as i64) * 128;
        let wcy_fp = (self.y as i64) * 256 + (self.h as i64) * 128;
        let r_fp = rad * 256;
        let sp_fp = (sp as i64) * 256;
        let rgb = self.rgba & 0xFFFF_FF00;

        let core_r = self.radius.min(self.w / 2).min(self.h / 2);
        let skip_x0 = self.x.saturating_add(core_r).min(bx1);
        let skip_x1 = self
            .x
            .saturating_add(self.w)
            .saturating_sub(core_r)
            .max(skip_x0);
        let skip_y0 = self.y.saturating_add(core_r).min(by1);
        let skip_y1 = self
            .y
            .saturating_add(self.h)
            .saturating_sub(core_r)
            .max(skip_y0);

        for py in by0..by1 {
            let py_fp = (py as i64) * 256 + 128;
            let qy = (py_fp - cy_fp).abs() - hy;
            let oy = qy.max(0);
            let wqy = (py_fp - wcy_fp).abs() - hy;
            let woy = wqy.max(0);
            let in_skip_y = py >= skip_y0 && py < skip_y1 && skip_x1 > skip_x0;
            let mut px = bx0;
            while px < bx1 {
                if in_skip_y && px == skip_x0 {
                    px = skip_x1;
                    continue;
                }
                let px_fp = (px as i64) * 256 + 128;
                let qx = (px_fp - cx_fp).abs() - hx;
                let wdist_fp = if qx > 0 && wqy > 0 {
                    isqrt64(qx * qx + woy * woy) - r_fp
                } else {
                    qx.max(wqy) - r_fp
                };
                if wdist_fp <= -128 {
                    px += 1;
                    continue;
                }

                let dist_fp = if qx > 0 && qy > 0 {
                    isqrt64(qx * qx + oy * oy) - r_fp
                } else {
                    qx.max(qy) - r_fp
                };

                if dist_fp < sp_fp {
                    let a = if dist_fp <= 0 {
                        base_a
                    } else {
                        let t = ((sp_fp - dist_fp) * 255) / sp_fp;
                        let t2 = (t * t) / 255;
                        let t3 = (t2 * t) / 255;
                        (base_a * t3 as u32) / 255
                    };
                    if a > 0 {
                        surface.blend_pixel_fast(px, py, rgb | a);
                    }
                }
                px += 1;
            }
        }
    }

    #[inline]
    fn emit_cmd(&self) -> Option<LoomGfxCmd> {
        Some(LoomGfxCmd {
            op: GFX_OP_SHADOW,
            x: self.x,
            y: self.y,
            w: self.w,
            h: self.h,
            radius: self.radius,
            color0: self.rgba,
            color1: self.spread,
        })
    }
}
