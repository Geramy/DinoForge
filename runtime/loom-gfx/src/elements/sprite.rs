//! Surface blitting, alpha-clipped layer compositing, and vector icon sprites (`Sprite`).

use crate::element::{DirtyRect, GfxElement};
use crate::elements::frosted_glass::FrostedGlass;
use crate::icons;
use crate::surface::HardwareSurface;
use runtime_abi::syscall::{GFX_OP_ICON, LoomGfxCmd};

#[derive(Debug, Clone, Copy)]
pub enum SpriteKind<'a> {
    VectorIcon {
        icon_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        primary: u32,
        accent: u32,
    },
    AlphaLayer {
        src: &'a HardwareSurface,
        dst_x: i32,
        dst_y: i32,
        clip_x: u32,
        clip_y: u32,
        clip_w: u32,
        clip_h: u32,
        frosted_glass: bool,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct Sprite<'a> {
    pub kind: SpriteKind<'a>,
}

impl<'a> Sprite<'a> {
    #[inline]
    pub const fn vector_icon(
        icon_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        primary: u32,
        accent: u32,
    ) -> Self {
        Self {
            kind: SpriteKind::VectorIcon {
                icon_id,
                x,
                y,
                w,
                h,
                primary,
                accent,
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn alpha_layer(
        src: &'a HardwareSurface,
        dst_x: i32,
        dst_y: i32,
        clip_x: u32,
        clip_y: u32,
        clip_w: u32,
        clip_h: u32,
        frosted_glass: bool,
    ) -> Self {
        Self {
            kind: SpriteKind::AlphaLayer {
                src,
                dst_x,
                dst_y,
                clip_x,
                clip_y,
                clip_w,
                clip_h,
                frosted_glass,
            },
        }
    }

    /// Fast full-surface scanout copy in contiguous row spans.
    pub fn blit_surface(src: &HardwareSurface, dst: &mut HardwareSurface) {
        if src.fb_ptr.is_null() || dst.fb_ptr.is_null() {
            return;
        }
        let copy_w = src.width.min(dst.width) as usize;
        let copy_h = src.height.min(dst.height) as usize;
        if src.stride_pixels == dst.stride_pixels && copy_w == src.stride_pixels as usize {
            unsafe {
                core::ptr::copy_nonoverlapping(src.fb_ptr, dst.fb_ptr, copy_w * copy_h);
            }
        } else {
            for y in 0..copy_h {
                unsafe {
                    let src_row = src.fb_ptr.add(y * (src.stride_pixels as usize));
                    let dst_row = dst.fb_ptr.add(y * (dst.stride_pixels as usize));
                    core::ptr::copy_nonoverlapping(src_row, dst_row, copy_w);
                }
            }
        }
        dst.mark_dirty(DirtyRect::new(0, 0, copy_w as u32, copy_h as u32));
    }

    /// Fast sub-rectangle copy (`[x..x+w, y..y+h]`).
    pub fn blit_rect(src: &HardwareSurface, dst: &mut HardwareSurface, x: u32, y: u32, w: u32, h: u32) {
        if src.fb_ptr.is_null() || dst.fb_ptr.is_null() {
            return;
        }
        let max_w = src.width.min(dst.width);
        let max_h = src.height.min(dst.height);
        let x0 = x.min(max_w);
        let y0 = y.min(max_h);
        let x1 = x.saturating_add(w).min(max_w);
        let y1 = y.saturating_add(h).min(max_h);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let cw = (x1 - x0) as usize;
        for py in y0..y1 {
            unsafe {
                let src_row = src
                    .fb_ptr
                    .add((py as usize) * (src.stride_pixels as usize) + x0 as usize);
                let dst_row = dst
                    .fb_ptr
                    .add((py as usize) * (dst.stride_pixels as usize) + x0 as usize);
                core::ptr::copy_nonoverlapping(src_row, dst_row, cw);
            }
        }
        dst.mark_dirty(DirtyRect::new(x0, y0, x1 - x0, y1 - y0));
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn blit_alpha_clipped_impl(
        src: &HardwareSurface,
        dst: &mut HardwareSurface,
        dst_x: i32,
        dst_y: i32,
        clip_x: u32,
        clip_y: u32,
        clip_w: u32,
        clip_h: u32,
        frosted_glass: bool,
    ) {
        if src.fb_ptr.is_null() || dst.fb_ptr.is_null() || clip_w == 0 || clip_h == 0 {
            return;
        }
        let cx0 = (clip_x as i32).max(dst_x).max(0);
        let cy0 = (clip_y as i32).max(dst_y).max(0);
        let cx1 = (clip_x.saturating_add(clip_w) as i32)
            .min(dst_x.saturating_add(src.width as i32))
            .min(dst.width as i32);
        let cy1 = (clip_y.saturating_add(clip_h) as i32)
            .min(dst_y.saturating_add(src.height as i32))
            .min(dst.height as i32);
        if cx0 >= cx1 || cy0 >= cy1 {
            return;
        }

        if frosted_glass {
            FrostedGlass::blur_dst_under_glass(
                src,
                dst,
                dst_x,
                dst_y,
                cx0 as u32,
                cy0 as u32,
                cx1 as u32,
                cy1 as u32,
            );
        }

        let s_stride = src.stride_pixels as usize;
        let d_stride = dst.stride_pixels as usize;
        let is_bgr = dst.is_bgr;
        for py in cy0..cy1 {
            let sy = (py - dst_y) as usize;
            let dy = py as usize;
            let s_row = sy * s_stride;
            let d_row = dy * d_stride;
            for px in cx0..cx1 {
                let sx = (px - dst_x) as usize;
                let dx = px as usize;
                unsafe {
                    let spx = *src.fb_ptr.add(s_row + sx);
                    let a = spx >> 24;
                    if a == 0 {
                        continue;
                    }
                    let dslot = dst.fb_ptr.add(d_row + dx);
                    if a >= 255 {
                        *dslot = spx & 0x00FF_FFFF;
                    } else {
                        let dpx = *dslot;
                        let inv = 255 - a;
                        if is_bgr {
                            let (sr, sg, sb) = ((spx >> 16) & 0xFF, (spx >> 8) & 0xFF, spx & 0xFF);
                            let (dr, dg, db) = ((dpx >> 16) & 0xFF, (dpx >> 8) & 0xFF, dpx & 0xFF);
                            let r = (sr * a + dr * inv + 127) / 255;
                            let g = (sg * a + dg * inv + 127) / 255;
                            let b = (sb * a + db * inv + 127) / 255;
                            *dslot = (r << 16) | (g << 8) | b;
                        } else {
                            let (sb, sg, sr) = ((spx >> 16) & 0xFF, (spx >> 8) & 0xFF, spx & 0xFF);
                            let (db, dg, dr) = ((dpx >> 16) & 0xFF, (dpx >> 8) & 0xFF, dpx & 0xFF);
                            let r = (sr * a + dr * inv + 127) / 255;
                            let g = (sg * a + dg * inv + 127) / 255;
                            let b = (sb * a + db * inv + 127) / 255;
                            *dslot = (b << 16) | (g << 8) | r;
                        }
                    }
                }
            }
        }
        dst.mark_dirty(DirtyRect::new(
            cx0 as u32,
            cy0 as u32,
            (cx1 - cx0) as u32,
            (cy1 - cy0) as u32,
        ));
    }
}

impl<'a> GfxElement for Sprite<'a> {
    #[inline]
    fn bounds(&self) -> DirtyRect {
        match self.kind {
            SpriteKind::VectorIcon { x, y, w, h, .. } => DirtyRect::new(x, y, w, h),
            SpriteKind::AlphaLayer {
                src,
                dst_x,
                dst_y,
                clip_x,
                clip_y,
                clip_w,
                clip_h,
                ..
            } => {
                let cx0 = (clip_x as i32).max(dst_x).max(0);
                let cy0 = (clip_y as i32).max(dst_y).max(0);
                let cx1 = (clip_x.saturating_add(clip_w) as i32)
                    .min(dst_x.saturating_add(src.width as i32));
                let cy1 = (clip_y.saturating_add(clip_h) as i32)
                    .min(dst_y.saturating_add(src.height as i32));
                if cx0 >= cx1 || cy0 >= cy1 {
                    DirtyRect::EMPTY
                } else {
                    DirtyRect::new(
                        cx0 as u32,
                        cy0 as u32,
                        (cx1 - cx0) as u32,
                        (cy1 - cy0) as u32,
                    )
                }
            }
        }
    }

    #[inline]
    fn rasterize(&self, surface: &mut HardwareSurface) {
        match self.kind {
            SpriteKind::VectorIcon {
                icon_id,
                x,
                y,
                w,
                h,
                primary,
                accent,
            } => icons::draw_vector_icon(surface, icon_id, x, y, w, h, primary, accent),
            SpriteKind::AlphaLayer {
                src,
                dst_x,
                dst_y,
                clip_x,
                clip_y,
                clip_w,
                clip_h,
                frosted_glass,
            } => Self::blit_alpha_clipped_impl(
                src,
                surface,
                dst_x,
                dst_y,
                clip_x,
                clip_y,
                clip_w,
                clip_h,
                frosted_glass,
            ),
        }
    }

    #[inline]
    fn emit_cmd(&self) -> Option<LoomGfxCmd> {
        match self.kind {
            SpriteKind::VectorIcon {
                icon_id,
                x,
                y,
                w,
                h,
                primary,
                accent,
            } => Some(LoomGfxCmd {
                op: GFX_OP_ICON,
                x,
                y,
                w,
                h,
                radius: icon_id,
                color0: primary,
                color1: accent,
            }),
            SpriteKind::AlphaLayer { .. } => None,
        }
    }
}
