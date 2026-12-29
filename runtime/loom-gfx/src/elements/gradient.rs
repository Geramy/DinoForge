//! Linear gradient rectangle & multi-stop Aurora mesh wallpaper primitive (`Gradient`).

use crate::element::{DirtyRect, GfxElement};
use crate::elements::lerp_rgba;
use crate::surface::HardwareSurface;
use runtime_abi::syscall::{GFX_OP_CLEAR_GRADIENT, GFX_OP_RECT, LoomGfxCmd};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GradientKind {
    Rect,
    Aurora,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gradient {
    pub kind: GradientKind,
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub color0: u32,
    pub color1: u32,
}

impl Gradient {
    #[inline]
    pub const fn rect(x: u32, y: u32, w: u32, h: u32, color0: u32, color1: u32) -> Self {
        Self {
            kind: GradientKind::Rect,
            x,
            y,
            w,
            h,
            color0,
            color1,
        }
    }

    #[inline]
    pub const fn aurora(w: u32, h: u32, color0: u32, color1: u32) -> Self {
        Self {
            kind: GradientKind::Aurora,
            x: 0,
            y: 0,
            w,
            h,
            color0,
            color1,
        }
    }

    fn rasterize_rect(&self, surface: &mut HardwareSurface) {
        let x0 = self.x.min(surface.width);
        let y0 = self.y.min(surface.height);
        let x1 = self.x.saturating_add(self.w).min(surface.width);
        let y1 = self.y.saturating_add(self.h).min(surface.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let has_grad = self.color1 != 0;
        let span_y = (y1 - y0).max(1);
        for py in y0..y1 {
            let col = if has_grad {
                lerp_rgba(self.color0, self.color1, ((py - y0) * 255) / span_y)
            } else {
                self.color0
            };
            let a = col & 0xFF;
            if a == 255 {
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
            } else if a > 0 {
                for px in x0..x1 {
                    surface.blend_pixel_fast(px, py, col);
                }
            }
        }
    }

    fn rasterize_aurora(&self, surface: &mut HardwareSurface) {
        let w = surface.width as i64;
        let h = surface.height as i64;
        let w_max = w.max(1);
        let h_max = h.max(1);

        let r0 = ((self.color0 >> 24) & 0xFF) as i64;
        let g0 = ((self.color0 >> 16) & 0xFF) as i64;
        let b0 = ((self.color0 >> 8) & 0xFF) as i64;
        let r1 = ((self.color1 >> 24) & 0xFF) as i64;
        let g1 = ((self.color1 >> 16) & 0xFF) as i64;
        let b1 = ((self.color1 >> 8) & 0xFF) as i64;

        let (o1x, o1y, o1r2) = ((w * 78) / 100, (h * 18) / 100, ((w * 52) / 100).max(64).pow(2));
        let (o2x, o2y, o2r2) = ((w * 20) / 100, (h * 66) / 100, ((w * 50) / 100).max(64).pow(2));
        let (o3x, o3y, o3r2) = ((w * 56) / 100, (h * 88) / 100, ((w * 40) / 100).max(64).pow(2));
        let (o4x, o4y, o4r2) = ((w * 34) / 100, (h * 16) / 100, ((w * 34) / 100).max(64).pow(2));

        let mut y = 0u32;
        while y < surface.height {
            let yi = y as i64;
            let ty = (yi * 256) / h_max;
            let row0 = (y as usize) * (surface.stride_pixels as usize);
            let has_row1 = (y + 1) < surface.height;
            let row1 = ((y + 1) as usize) * (surface.stride_pixels as usize);
            let dy1 = (yi - o1y) * (yi - o1y);
            let dy2 = (yi - o2y) * (yi - o2y);
            let dy3 = (yi - o3y) * (yi - o3y);
            let dy4 = (yi - o4y) * (yi - o4y);

            let mut x = 0u32;
            while x < surface.width {
                let xi = x as i64;
                let t = (ty * 3 + (xi * 256) / w_max) >> 2;
                let mut r = r0 + (((r1 - r0) * t) >> 8);
                let mut g = g0 + (((g1 - g0) * t) >> 8);
                let mut b = b0 + (((b1 - b0) * t) >> 8);

                let d1 = (xi - o1x) * (xi - o1x) + dy1;
                if d1 < o1r2 {
                    let f = ((o1r2 - d1) * 256) / o1r2;
                    let f2 = (f * f) >> 8;
                    r += (74 * f2) >> 8;
                    g += (38 * f2) >> 8;
                    b += (142 * f2) >> 8;
                }
                let d2 = (xi - o2x) * (xi - o2x) + dy2;
                if d2 < o2r2 {
                    let f = ((o2r2 - d2) * 256) / o2r2;
                    let f2 = (f * f) >> 8;
                    r += (12 * f2) >> 8;
                    g += (92 * f2) >> 8;
                    b += (120 * f2) >> 8;
                }
                let d3 = (xi - o3x) * (xi - o3x) + dy3;
                if d3 < o3r2 {
                    let f = ((o3r2 - d3) * 256) / o3r2;
                    let f2 = (f * f) >> 8;
                    r += (16 * f2) >> 8;
                    g += (78 * f2) >> 8;
                    b += (84 * f2) >> 8;
                }
                let d4 = (xi - o4x) * (xi - o4x) + dy4;
                if d4 < o4r2 {
                    let f = ((o4r2 - d4) * 256) / o4r2;
                    let f2 = (f * f) >> 8;
                    r += (54 * f2) >> 8;
                    g += (20 * f2) >> 8;
                    b += (76 * f2) >> 8;
                }

                let px = surface.pack(
                    r.clamp(0, 255) as u8,
                    g.clamp(0, 255) as u8,
                    b.clamp(0, 255) as u8,
                );
                let xu = x as usize;
                let has_x1 = (x + 1) < surface.width;
                unsafe {
                    *surface.fb_ptr.add(row0 + xu) = px;
                    if has_x1 {
                        *surface.fb_ptr.add(row0 + xu + 1) = px;
                    }
                    if has_row1 {
                        *surface.fb_ptr.add(row1 + xu) = px;
                        if has_x1 {
                            *surface.fb_ptr.add(row1 + xu + 1) = px;
                        }
                    }
                }
                x += 2;
            }
            y += 2;
        }
    }
}

impl GfxElement for Gradient {
    #[inline]
    fn bounds(&self) -> DirtyRect {
        DirtyRect::new(self.x, self.y, self.w, self.h)
    }

    fn rasterize(&self, surface: &mut HardwareSurface) {
        if surface.fb_ptr.is_null() || surface.width == 0 || surface.height == 0 {
            return;
        }
        match self.kind {
            GradientKind::Rect => self.rasterize_rect(surface),
            GradientKind::Aurora => self.rasterize_aurora(surface),
        }
    }

    #[inline]
    fn emit_cmd(&self) -> Option<LoomGfxCmd> {
        Some(LoomGfxCmd {
            op: match self.kind {
                GradientKind::Rect => GFX_OP_RECT,
                GradientKind::Aurora => GFX_OP_CLEAR_GRADIENT,
            },
            x: self.x,
            y: self.y,
            w: self.w,
            h: self.h,
            radius: 0,
            color0: self.color0,
            color1: self.color1,
        })
    }
}
