//! High-Performance Modern 2D Hardware Rasterizer for `runtime-loom-gfx`.
//!
//! Features:
//! - Multi-stop Aurora Mesh Wallpaper with soft atmospheric radial light blooms
//! - Sub-pixel Anti-Aliased SDF Rounded Rectangles (solid or vertical linear gradient)
//! - True Frosted Glass Compositor (fast separable 2-pass backdrop blur + translucent tint +
//!   top specular highlight + crisp anti-aliased 1px SDF hairline border)
//! - Soft Elevation Drop Shadows with smooth quadratic SDF falloff
//! - Anti-Aliased SDF Circles/Rings, Capsule Line Segments (with optional neon glow),
//!   20 procedural Vector Icons, macOS-style Anti-Aliased Arrow Cursor, and Proportional AA Text.

use crate::font;
use crate::icons;
use runtime_abi::syscall::{
    GFX_OP_CIRCLE, GFX_OP_CLEAR_GRADIENT, GFX_OP_CURSOR, GFX_OP_GLASS_PANEL, GFX_OP_ICON,
    GFX_OP_LINE, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, GFX_OP_SHADOW, LoomGfxCmd,
};

#[derive(Debug, Clone, Copy)]
pub struct HardwareSurface {
    pub fb_ptr: *mut u32,
    pub fb_phys: u64,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub is_bgr: bool,
    /// When `true`, top 8 bits of every pixel store exact coverage alpha (`0..=255`) so this
    /// surface can act as a retained offscreen compositor layer (`GFX_OP_LAYER_BEGIN/PLACE`).
    pub preserve_alpha: bool,
}

impl HardwareSurface {
    #[inline]
    pub const fn new(
        fb_ptr: *mut u32,
        fb_phys: u64,
        width: u32,
        height: u32,
        stride_pixels: u32,
        is_bgr: bool,
    ) -> Self {
        Self {
            fb_ptr,
            fb_phys,
            width,
            height,
            stride_pixels,
            is_bgr,
            preserve_alpha: false,
        }
    }

    /// Creates an alpha-preserving retained offscreen layer surface (`0xAARRGGBB` / `0xAABBGGRR`).
    #[inline]
    pub const fn new_alpha_layer(
        fb_ptr: *mut u32,
        width: u32,
        height: u32,
        stride_pixels: u32,
        is_bgr: bool,
    ) -> Self {
        Self {
            fb_ptr,
            fb_phys: 0,
            width,
            height,
            stride_pixels,
            is_bgr,
            preserve_alpha: true,
        }
    }

    /// Clears the entire surface to fully transparent (`0x0000_0000`).
    pub fn clear_transparent(&mut self) {
        if self.fb_ptr.is_null() || self.width == 0 || self.height == 0 {
            return;
        }
        let total = (self.stride_pixels as usize).saturating_mul(self.height as usize);
        unsafe { core::ptr::write_bytes(self.fb_ptr, 0, total) };
    }

    #[inline(always)]
    pub(crate) fn pack(&self, r: u8, g: u8, b: u8) -> u32 {
        if self.is_bgr {
            ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
        } else {
            ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
        }
    }

    #[inline(always)]
    pub(crate) fn unpack(&self, px: u32) -> (u8, u8, u8) {
        if self.is_bgr {
            (
                ((px >> 16) & 0xFF) as u8,
                ((px >> 8) & 0xFF) as u8,
                (px & 0xFF) as u8,
            )
        } else {
            (
                (px & 0xFF) as u8,
                ((px >> 8) & 0xFF) as u8,
                ((px >> 16) & 0xFF) as u8,
            )
        }
    }

    #[inline(always)]
    fn read_px(&self, x: u32, y: u32) -> u32 {
        let idx = (y as usize) * (self.stride_pixels as usize) + (x as usize);
        unsafe { *self.fb_ptr.add(idx) }
    }

    /// Blits the entire surface to a destination scanout surface in fast contiguous row copies.
    pub fn blit_to(&self, dst: &mut HardwareSurface) {
        if self.fb_ptr.is_null() || dst.fb_ptr.is_null() {
            return;
        }
        let copy_w = self.width.min(dst.width) as usize;
        let copy_h = self.height.min(dst.height) as usize;
        if self.stride_pixels == dst.stride_pixels && copy_w == self.stride_pixels as usize {
            unsafe {
                core::ptr::copy_nonoverlapping(self.fb_ptr, dst.fb_ptr, copy_w * copy_h);
            }
        } else {
            for y in 0..copy_h {
                unsafe {
                    let src_row = self.fb_ptr.add(y * (self.stride_pixels as usize));
                    let dst_row = dst.fb_ptr.add(y * (dst.stride_pixels as usize));
                    core::ptr::copy_nonoverlapping(src_row, dst_row, copy_w);
                }
            }
        }
    }

    /// Fast sub-rectangle blit (`[x..x+w, y..y+h]`) used for <0.05ms hardware-style cursor restore.
    pub fn blit_rect_to(
        &self,
        dst: &mut HardwareSurface,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) {
        if self.fb_ptr.is_null() || dst.fb_ptr.is_null() {
            return;
        }
        let max_w = self.width.min(dst.width);
        let max_h = self.height.min(dst.height);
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
                let src_row = self
                    .fb_ptr
                    .add((py as usize) * (self.stride_pixels as usize) + x0 as usize);
                let dst_row = dst
                    .fb_ptr
                    .add((py as usize) * (dst.stride_pixels as usize) + x0 as usize);
                core::ptr::copy_nonoverlapping(src_row, dst_row, cw);
            }
        }
    }

    /// Composites this alpha-preserving retained layer onto `dst` at `(dst_x, dst_y)`,
    /// strictly clipped to dirty damage rectangle `(clip_x, clip_y, clip_w, clip_h)`.
    /// When `frosted_glass` is true, performs a fast saturated backdrop blur on `dst`
    /// strictly underneath pixels where this layer has translucent glass coverage (`160..=248`),
    /// giving retained windows, docks, and menus real Liquid Glass optical frosting!
    #[allow(clippy::too_many_arguments)]
    pub fn blit_alpha_clipped_ex(
        &self,
        dst: &mut HardwareSurface,
        dst_x: i32,
        dst_y: i32,
        clip_x: u32,
        clip_y: u32,
        clip_w: u32,
        clip_h: u32,
        frosted_glass: bool,
    ) {
        if self.fb_ptr.is_null() || dst.fb_ptr.is_null() || clip_w == 0 || clip_h == 0 {
            return;
        }
        let cx0 = (clip_x as i32).max(dst_x).max(0);
        let cy0 = (clip_y as i32).max(dst_y).max(0);
        let cx1 = ((clip_x.saturating_add(clip_w)) as i32)
            .min(dst_x.saturating_add(self.width as i32))
            .min(dst.width as i32);
        let cy1 = ((clip_y.saturating_add(clip_h)) as i32)
            .min(dst_y.saturating_add(self.height as i32))
            .min(dst.height as i32);
        if cx0 >= cx1 || cy0 >= cy1 {
            return;
        }

        if frosted_glass {
            self.blur_dst_under_glass(dst, dst_x, dst_y, cx0 as u32, cy0 as u32, cx1 as u32, cy1 as u32);
        }

        let s_stride = self.stride_pixels as usize;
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
                    let spx = *self.fb_ptr.add(s_row + sx);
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
                            let sr = (spx >> 16) & 0xFF;
                            let sg = (spx >> 8) & 0xFF;
                            let sb = spx & 0xFF;
                            let dr = (dpx >> 16) & 0xFF;
                            let dg = (dpx >> 8) & 0xFF;
                            let db = dpx & 0xFF;
                            let r = (sr * a + dr * inv + 127) / 255;
                            let g = (sg * a + dg * inv + 127) / 255;
                            let b = (sb * a + db * inv + 127) / 255;
                            *dslot = (r << 16) | (g << 8) | b;
                        } else {
                            let sb = (spx >> 16) & 0xFF;
                            let sg = (spx >> 8) & 0xFF;
                            let sr = spx & 0xFF;
                            let db = (dpx >> 16) & 0xFF;
                            let dg = (dpx >> 8) & 0xFF;
                            let dr = dpx & 0xFF;
                            let r = (sr * a + dr * inv + 127) / 255;
                            let g = (sg * a + dg * inv + 127) / 255;
                            let b = (sb * a + db * inv + 127) / 255;
                            *dslot = (b << 16) | (g << 8) | r;
                        }
                    }
                }
            }
        }
    }

    /// Standard alpha-preserving layer blit (preserves existing call sites).
    #[allow(clippy::too_many_arguments)]
    pub fn blit_alpha_clipped(
        &self,
        dst: &mut HardwareSurface,
        dst_x: i32,
        dst_y: i32,
        clip_x: u32,
        clip_y: u32,
        clip_w: u32,
        clip_h: u32,
    ) {
        self.blit_alpha_clipped_ex(dst, dst_x, dst_y, clip_x, clip_y, clip_w, clip_h, false);
    }

    /// Fast zero-heap separable frosted-glass backdrop blur on `dst`, strictly masked to pixels
    /// where this alpha layer has substantial glass coverage (`a >= 168 && a < 252`),
    /// with gentle Liquid Glass vibrancy boost so colors behind windows & docks stay lush.
    #[allow(clippy::too_many_arguments)]
    fn blur_dst_under_glass(
        &self,
        dst: &mut HardwareSurface,
        dst_x: i32,
        dst_y: i32,
        x0: u32,
        y0: u32,
        x1: u32,
        y1: u32,
    ) {
        let bw = (x1 - x0) as usize;
        let bh = (y1 - y0) as usize;
        if bw < 8 || bh < 8 || bw > 2048 || bh > 2048 {
            return;
        }
        let rad = 6usize.min(bw / 2).min(bh / 2).max(1);
        let klen = (rad * 2 + 1) as u32;
        let s_stride = self.stride_pixels as usize;
        let d_stride = dst.stride_pixels as usize;
        let mut line = [0u32; 2048];

        // Horizontal pass on `dst`, writing ONLY where layer pixel is frosted glass (`168..252`)
        for py in y0..y1 {
            let sy = (py as i32 - dst_y) as usize;
            let s_row = sy * s_stride;
            let d_row = (py as usize) * d_stride;
            let mut sr = 0u32;
            let mut sg = 0u32;
            let mut sb = 0u32;
            let first = unsafe { *dst.fb_ptr.add(d_row + x0 as usize) };
            let (fr, fg, fb) = dst.unpack(first);
            sr += (fr as u32) * (rad as u32 + 1);
            sg += (fg as u32) * (rad as u32 + 1);
            sb += (fb as u32) * (rad as u32 + 1);
            for i in 1..=rad {
                let p = unsafe { *dst.fb_ptr.add(d_row + x0 as usize + i.min(bw - 1)) };
                let (r, g, b) = dst.unpack(p);
                sr += r as u32;
                sg += g as u32;
                sb += b as u32;
            }
            for ix in 0..bw {
                line[ix] = dst.pack((sr / klen) as u8, (sg / klen) as u8, (sb / klen) as u8);
                let out_idx = ix.saturating_sub(rad);
                let in_idx = (ix + rad + 1).min(bw - 1);
                let p_out = unsafe { *dst.fb_ptr.add(d_row + x0 as usize + out_idx) };
                let p_in = unsafe { *dst.fb_ptr.add(d_row + x0 as usize + in_idx) };
                let (or, og, ob) = dst.unpack(p_out);
                let (ir, ig, ib) = dst.unpack(p_in);
                sr = sr + (ir as u32) - (or as u32);
                sg = sg + (ig as u32) - (og as u32);
                sb = sb + (ib as u32) - (ob as u32);
            }
            for ix in 0..bw {
                let sx = (x0 as i32 + ix as i32 - dst_x) as usize;
                let la = unsafe { *self.fb_ptr.add(s_row + sx) } >> 24;
                if la >= 168 && la < 252 {
                    unsafe { *dst.fb_ptr.add(d_row + x0 as usize + ix) = line[ix] };
                }
            }
        }

        // Vertical pass on `dst` + subtle Liquid Glass 125% vibrancy lift
        for px in x0..x1 {
            let sx = (px as i32 - dst_x) as usize;
            let col = px as usize;
            let mut sr = 0u32;
            let mut sg = 0u32;
            let mut sb = 0u32;
            let first = unsafe { *dst.fb_ptr.add((y0 as usize) * d_stride + col) };
            let (fr, fg, fb) = dst.unpack(first);
            sr += (fr as u32) * (rad as u32 + 1);
            sg += (fg as u32) * (rad as u32 + 1);
            sb += (fb as u32) * (rad as u32 + 1);
            for i in 1..=rad {
                let p = unsafe { *dst.fb_ptr.add((y0 as usize + i.min(bh - 1)) * d_stride + col) };
                let (r, g, b) = dst.unpack(p);
                sr += r as u32;
                sg += g as u32;
                sb += b as u32;
            }
            for iy in 0..bh {
                let mut r = (sr / klen) as i32;
                let mut g = (sg / klen) as i32;
                let mut b = (sb / klen) as i32;
                let luma = (r * 77 + g * 150 + b * 29) >> 8;
                // Gentle Liquid Glass vibrancy saturation boost (125%)
                r = (luma + ((r - luma) * 5) / 4).clamp(0, 255);
                g = (luma + ((g - luma) * 5) / 4).clamp(0, 255);
                b = (luma + ((b - luma) * 5) / 4).clamp(0, 255);
                line[iy] = dst.pack(r as u8, g as u8, b as u8);
                let out_idx = iy.saturating_sub(rad);
                let in_idx = (iy + rad + 1).min(bh - 1);
                let p_out = unsafe { *dst.fb_ptr.add((y0 as usize + out_idx) * d_stride + col) };
                let p_in = unsafe { *dst.fb_ptr.add((y0 as usize + in_idx) * d_stride + col) };
                let (or, og, ob) = dst.unpack(p_out);
                let (ir, ig, ib) = dst.unpack(p_in);
                sr = sr + (ir as u32) - (or as u32);
                sg = sg + (ig as u32) - (og as u32);
                sb = sb + (ib as u32) - (ob as u32);
            }
            for iy in 0..bh {
                let sy = (y0 as i32 + iy as i32 - dst_y) as usize;
                let la = unsafe { *self.fb_ptr.add(sy * s_stride + sx) } >> 24;
                if la >= 168 && la < 252 {
                    unsafe { *dst.fb_ptr.add((y0 as usize + iy) * d_stride + col) = line[iy] };
                }
            }
        }
    }

    #[inline(always)]
    pub(crate) fn blend_pixel_fast(&mut self, x: u32, y: u32, rgba: u32) {
        if self.fb_ptr.is_null() || x >= self.width || y >= self.height {
            return;
        }
        let a = (rgba & 0xFF) as u32;
        if a == 0 {
            return;
        }
        let sr = ((rgba >> 24) & 0xFF) as u32;
        let sg = ((rgba >> 16) & 0xFF) as u32;
        let sb = ((rgba >> 8) & 0xFF) as u32;
        let idx = (y as usize) * (self.stride_pixels as usize) + (x as usize);
        unsafe {
            let slot = self.fb_ptr.add(idx);
            let out = if self.preserve_alpha {
                if a >= 255 {
                    (255u32 << 24) | self.pack(sr as u8, sg as u8, sb as u8)
                } else {
                    let cur = *slot;
                    let da = cur >> 24;
                    if da == 0 {
                        (a << 24) | self.pack(sr as u8, sg as u8, sb as u8)
                    } else {
                        let (dr, dg, db) = self.unpack(cur);
                        let inv = 255 - a;
                        let out_a = a + ((da * inv + 127) / 255);
                        if out_a == 0 {
                            0
                        } else {
                            let da_inv = (da * inv + 127) / 255;
                            let r = ((sr * a + (dr as u32) * da_inv + (out_a / 2)) / out_a)
                                .min(255) as u8;
                            let g = ((sg * a + (dg as u32) * da_inv + (out_a / 2)) / out_a)
                                .min(255) as u8;
                            let b = ((sb * a + (db as u32) * da_inv + (out_a / 2)) / out_a)
                                .min(255) as u8;
                            (out_a.min(255) << 24) | self.pack(r, g, b)
                        }
                    }
                }
            } else if a >= 255 {
                self.pack(sr as u8, sg as u8, sb as u8)
            } else {
                let (dr, dg, db) = self.unpack(*slot);
                let inv = 255 - a;
                let r = ((sr * a + (dr as u32) * inv + 127) / 255) as u8;
                let g = ((sg * a + (dg as u32) * inv + 127) / 255) as u8;
                let b = ((sb * a + (db as u32) * inv + 127) / 255) as u8;
                self.pack(r, g, b)
            };
            *slot = out;
        }
    }

    #[inline]
    pub fn put_pixel_blend(&mut self, x: u32, y: u32, rgba: u32) {
        self.blend_pixel_fast(x, y, rgba);
    }

    /// Executes a `LoomGfxCmd` directly onto this surface.
    pub fn execute_cmd(&mut self, cmd: &LoomGfxCmd) {
        if self.fb_ptr.is_null() || self.width == 0 || self.height == 0 {
            return;
        }

        match cmd.op {
            GFX_OP_CLEAR_GRADIENT => self.draw_aurora_wallpaper(cmd.color0, cmd.color1),
            GFX_OP_RECT => self.draw_rect(cmd.x, cmd.y, cmd.w, cmd.h, cmd.color0, cmd.color1),
            GFX_OP_ROUNDED_RECT => self.draw_aa_rounded_rect(
                cmd.x,
                cmd.y,
                cmd.w,
                cmd.h,
                cmd.radius,
                cmd.color0,
                cmd.color1,
            ),
            GFX_OP_GLASS_PANEL => self.draw_frosted_glass_panel(
                cmd.x,
                cmd.y,
                cmd.w,
                cmd.h,
                cmd.radius,
                cmd.color0,
                cmd.color1,
            ),
            GFX_OP_SHADOW => self.draw_drop_shadow(
                cmd.x,
                cmd.y,
                cmd.w,
                cmd.h,
                cmd.radius,
                cmd.color0,
                cmd.color1.clamp(4, 32),
            ),
            GFX_OP_CIRCLE => {
                self.draw_aa_circle(cmd.x, cmd.y, cmd.w, cmd.radius, cmd.color0, cmd.color1)
            }
            GFX_OP_LINE => {
                self.draw_aa_line(cmd.x, cmd.y, cmd.w, cmd.h, cmd.radius, cmd.color0, cmd.color1)
            }
            GFX_OP_ICON => icons::draw_vector_icon(
                self,
                cmd.radius,
                cmd.x,
                cmd.y,
                cmd.w,
                cmd.h,
                cmd.color0,
                cmd.color1,
            ),
            GFX_OP_CURSOR => self.draw_arrow_cursor(cmd.x, cmd.y),
            _ => {}
        }
    }

    /// Lush deep-space Aurora Mesh Wallpaper: diagonal base gradient + 3 smooth radial light orbs.
    fn draw_aurora_wallpaper(&mut self, color0: u32, color1: u32) {
        let w = self.width as i64;
        let h = self.height as i64;
        let w_max = w.max(1);
        let h_max = h.max(1);

        let r0 = ((color0 >> 24) & 0xFF) as i64;
        let g0 = ((color0 >> 16) & 0xFF) as i64;
        let b0 = ((color0 >> 8) & 0xFF) as i64;
        let r1 = ((color1 >> 24) & 0xFF) as i64;
        let g1 = ((color1 >> 16) & 0xFF) as i64;
        let b1 = ((color1 >> 8) & 0xFF) as i64;

        // Four luminous atmospheric blooms for Liquid Glass refraction richness
        // Orb 1: Electric indigo-violet aura top-right
        let o1x = (w * 78) / 100;
        let o1y = (h * 18) / 100;
        let o1r2 = ((w * 52) / 100).max(64).pow(2);
        // Orb 2: Deep cyan-teal glow mid-left
        let o2x = (w * 20) / 100;
        let o2y = (h * 66) / 100;
        let o2r2 = ((w * 50) / 100).max(64).pow(2);
        // Orb 3: Soft emerald-aqua shimmer bottom-center
        let o3x = (w * 56) / 100;
        let o3y = (h * 88) / 100;
        let o3r2 = ((w * 40) / 100).max(64).pow(2);
        // Orb 4: Warm rose-magenta prism accent upper-left
        let o4x = (w * 34) / 100;
        let o4y = (h * 16) / 100;
        let o4r2 = ((w * 34) / 100).max(64).pow(2);

        // Compute ultra-smooth radial light blooms in fast 2x2 pixel tiles
        let mut y = 0u32;
        while y < self.height {
            let yi = y as i64;
            let ty = (yi * 256) / h_max;
            let row0 = (y as usize) * (self.stride_pixels as usize);
            let has_row1 = (y + 1) < self.height;
            let row1 = ((y + 1) as usize) * (self.stride_pixels as usize);
            let dy1 = (yi - o1y) * (yi - o1y);
            let dy2 = (yi - o2y) * (yi - o2y);
            let dy3 = (yi - o3y) * (yi - o3y);
            let dy4 = (yi - o4y) * (yi - o4y);

            let mut x = 0u32;
            while x < self.width {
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

                let px = self.pack(
                    r.clamp(0, 255) as u8,
                    g.clamp(0, 255) as u8,
                    b.clamp(0, 255) as u8,
                );
                let xu = x as usize;
                let has_x1 = (x + 1) < self.width;
                unsafe {
                    *self.fb_ptr.add(row0 + xu) = px;
                    if has_x1 {
                        *self.fb_ptr.add(row0 + xu + 1) = px;
                    }
                    if has_row1 {
                        *self.fb_ptr.add(row1 + xu) = px;
                        if has_x1 {
                            *self.fb_ptr.add(row1 + xu + 1) = px;
                        }
                    }
                }
                x += 2;
            }
            y += 2;
        }
    }

    fn draw_rect(&mut self, x: u32, y: u32, w: u32, h: u32, color0: u32, color1: u32) {
        let x0 = x.min(self.width);
        let y0 = y.min(self.height);
        let x1 = x.saturating_add(w).min(self.width);
        let y1 = y.saturating_add(h).min(self.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let has_grad = color1 != 0;
        let span_y = (y1 - y0).max(1);
        for py in y0..y1 {
            let col = if has_grad {
                lerp_rgba(color0, color1, ((py - y0) * 255) / span_y)
            } else {
                color0
            };
            let a = col & 0xFF;
            if a == 255 {
                let packed = if self.preserve_alpha { 0xFF00_0000 } else { 0 }
                    | self.pack(
                        ((col >> 24) & 0xFF) as u8,
                        ((col >> 16) & 0xFF) as u8,
                        ((col >> 8) & 0xFF) as u8,
                    );
                let row = (py as usize) * (self.stride_pixels as usize);
                for px in x0 as usize..x1 as usize {
                    unsafe { *self.fb_ptr.add(row + px) = packed };
                }
            } else if a > 0 {
                for px in x0..x1 {
                    self.blend_pixel_fast(px, py, col);
                }
            }
        }
    }

    /// Sub-pixel Anti-Aliased SDF Rounded Rectangle (solid `color0`, or smooth vertical gradient
    /// from `color0` to `color1` when `color1 != 0`).
    pub(crate) fn draw_aa_rounded_rect(
        &mut self,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        radius: u32,
        color0: u32,
        color1: u32,
    ) {
        if w == 0 || h == 0 {
            return;
        }
        let x0 = x.min(self.width);
        let y0 = y.min(self.height);
        let x1 = x.saturating_add(w).min(self.width);
        let y1 = y.saturating_add(h).min(self.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }

        let rad = radius.min(w / 2).min(h / 2) as i64;
        let has_grad = color1 != 0;
        let rw = w as i64;
        let rh = h as i64;
        // Half-extents in 8-bit fixed-point (256 = 1 pixel)
        let hx = (rw * 128) - (rad * 256);
        let hy = (rh * 128) - (rad * 256);
        let cx_fp = (x as i64) * 256 + rw * 128;
        let cy_fp = (y as i64) * 256 + rh * 128;
        let r_fp = rad * 256;

        for py in y0..y1 {
            let col = if has_grad {
                lerp_rgba(color0, color1, (((py - y) * 255) / h.max(1)).min(255))
            } else {
                color0
            };
            let base_a = col & 0xFF;
            if base_a == 0 {
                continue;
            }
            let py_fp = (py as i64) * 256 + 128;
            let qy = (py_fp - cy_fp).abs() - hy;

            // Fast interior horizontal span when outside corner Y-bands (no SDF math!)
            if qy <= -256 {
                if base_a == 255 {
                    let packed = if self.preserve_alpha { 0xFF00_0000 } else { 0 }
                        | self.pack(
                            ((col >> 24) & 0xFF) as u8,
                            ((col >> 16) & 0xFF) as u8,
                            ((col >> 8) & 0xFF) as u8,
                        );
                    let row = (py as usize) * (self.stride_pixels as usize);
                    for px in x0 as usize..x1 as usize {
                        unsafe { *self.fb_ptr.add(row + px) = packed };
                    }
                } else {
                    for px in x0..x1 {
                        self.blend_pixel_fast(px, py, col);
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

                // Smooth 1px anti-aliasing ramp across [-128..+128]
                if dist_fp <= -128 {
                    self.blend_pixel_fast(px, py, col);
                } else if dist_fp < 128 {
                    let cov = (128 - dist_fp) as u32; // 1..255
                    let a = (base_a * cov) / 256;
                    if a > 0 {
                        self.blend_pixel_fast(px, py, (col & 0xFFFF_FF00) | a);
                    }
                }
            }
        }
    }

    /// True Frosted-Glass Panel: fast separable 2-pass backdrop blur + translucent glass tint +
    /// top-edge subtle specular highlight + crisp anti-aliased 1px SDF hairline contour border.
    fn draw_frosted_glass_panel(
        &mut self,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        radius: u32,
        tint_rgba: u32,
        border_rgba: u32,
    ) {
        if w < 2 || h < 2 {
            return;
        }
        let x0 = x.min(self.width);
        let y0 = y.min(self.height);
        let x1 = x.saturating_add(w).min(self.width);
        let y1 = y.saturating_add(h).min(self.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }

        // Step 1: Fast separable backdrop blur ONLY when drawing directly onto an opaque backdrop
        // (offscreen alpha layers composite smoothly over the live Aurora wallpaper in LayerPool!).
        let tint_a = tint_rgba & 0xFF;
        let rad = radius.min(w / 2).min(h / 2) as i64;
        if !self.preserve_alpha && tint_a < 245 && (x1 - x0) >= 8 && (y1 - y0) >= 8 {
            self.box_blur_rounded(x, y, w, h, rad, x0, y0, x1, y1, 5);
        }

        // Step 2: SDF rounded-glass tint + top specular highlight + anti-aliased 1px hairline border
        let rw = w as i64;
        let rh = h as i64;
        let hx = (rw * 128) - (rad * 256);
        let hy = (rh * 128) - (rad * 256);
        let cx_fp = (x as i64) * 256 + rw * 128;
        let cy_fp = (y as i64) * 256 + rh * 128;
        let r_fp = rad * 256;
        let border_a = border_rgba & 0xFF;

        for py in y0..y1 {
            let py_fp = (py as i64) * 256 + 128;
            let qy = (py_fp - cy_fp).abs() - hy;
            // Subtle directional vertical lighting: gently brighter near the top edge,
            // fading smoothly toward the bottom so there is NEVER a harsh white bottom outline!
            let rel_y = py.saturating_sub(y);
            let h_safe = h.max(1);
            // Weight 255 at top -> 85 at bottom
            let rim_weight = 255u32.saturating_sub((rel_y * 170) / h_safe);
            let eff_border_a = (border_a * rim_weight) / 255;

            // Fast flat-interior scanline (between top and bottom rounded corners):
            // matches exact 1px outer dark micro-bezel + 1px inner subtle glass hairline!
            if qy <= -384 {
                let left_edge = x0;
                let right_edge = x1.saturating_sub(1);
                if left_edge < x1 {
                    if tint_a > 0 {
                        self.blend_pixel_fast(left_edge, py, tint_rgba);
                    }
                    // Clean 1px outer dark bevel prevents any light-halo fringe
                    self.blend_pixel_fast(left_edge, py, 0x00000038);
                }
                let inner_l = left_edge.saturating_add(1);
                let inner_r = right_edge.saturating_sub(1);
                if inner_l < right_edge {
                    if tint_a > 0 {
                        self.blend_pixel_fast(inner_l, py, tint_rgba);
                    }
                    if eff_border_a > 0 {
                        self.blend_pixel_fast(inner_l, py, (border_rgba & 0xFFFF_FF00) | eff_border_a);
                    }
                }
                let ix0 = inner_l.saturating_add(1);
                if tint_a > 0 && ix0 < inner_r {
                    for px in ix0..inner_r {
                        self.blend_pixel_fast(px, py, tint_rgba);
                    }
                }
                if inner_r > inner_l {
                    if tint_a > 0 {
                        self.blend_pixel_fast(inner_r, py, tint_rgba);
                    }
                    if eff_border_a > 0 {
                        self.blend_pixel_fast(inner_r, py, (border_rgba & 0xFFFF_FF00) | eff_border_a);
                    }
                }
                if right_edge > left_edge {
                    if tint_a > 0 {
                        self.blend_pixel_fast(right_edge, py, tint_rgba);
                    }
                    self.blend_pixel_fast(right_edge, py, 0x00000038);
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

                // 1. Base frosted dark-glass fill
                let fa = (tint_a * outer_cov) / 255;
                if fa > 0 {
                    self.blend_pixel_fast(px, py, (tint_rgba & 0xFFFF_FF00) | fa);
                }

                // 2. Crisp 1px outer dark micro-bezel right along the contour [-160..+128]
                //    eliminates any chalky/white fringe against bright wallpaper areas!
                if dist_fp > -160 {
                    let dark_cov = if dist_fp >= -64 {
                        outer_cov
                    } else {
                        ((dist_fp + 160) * 255 / 96) as u32
                    };
                    let da = (0x38u32 * dark_cov) / 255;
                    if da > 0 {
                        self.blend_pixel_fast(px, py, da);
                    }
                }

                // 3. Silky 1px INNER glass hairline strictly inside [-384..-128]
                //    (NEVER painted on the outer AA edge!), fading gently top -> bottom
                if eff_border_a > 0 && dist_fp > -384 && dist_fp < -128 {
                    // Smooth triangular 1px peak centered at dist_fp = -256
                    let d_center = (dist_fp + 256).abs();
                    let ring_cov = ((128 - d_center) * 255 / 128).clamp(0, 255) as u32;
                    let ba = (eff_border_a * ring_cov) / 255;
                    if ba > 0 {
                        self.blend_pixel_fast(px, py, (border_rgba & 0xFFFF_FF00) | ba);
                    }
                }
            }
        }
    }

    /// Fast zero-heap separable sliding-window box blur masked strictly to the rounded-rect interior.
    #[allow(clippy::too_many_arguments)]
    fn box_blur_rounded(
        &mut self,
        rx: u32,
        ry: u32,
        rw: u32,
        rh: u32,
        rad_corner: i64,
        x0: u32,
        y0: u32,
        x1: u32,
        y1: u32,
        radius: usize,
    ) {
        let bw = (x1 - x0) as usize;
        let bh = (y1 - y0) as usize;
        if bw > 2048 || bh > 2048 || bw < 4 || bh < 4 {
            return;
        }
        let rad = radius.min(bw / 2).min(bh / 2).max(1);
        let klen = (rad * 2 + 1) as u32;
        let hx = (rw as i64 * 128) - (rad_corner * 256);
        let hy = (rh as i64 * 128) - (rad_corner * 256);
        let cx_fp = (rx as i64) * 256 + (rw as i64) * 128;
        let cy_fp = (ry as i64) * 256 + (rh as i64) * 128;
        let r_fp = rad_corner * 256;

        let inside_rounded = |px: u32, py: u32| -> bool {
            if rad_corner <= 0 {
                return true;
            }
            let qx = ((px as i64) * 256 + 128 - cx_fp).abs() - hx;
            let qy = ((py as i64) * 256 + 128 - cy_fp).abs() - hy;
            if qx <= 0 || qy <= 0 {
                return true;
            }
            qx * qx + qy * qy <= r_fp * r_fp
        };

        // Horizontal pass (per-row stack buffer)
        let mut line = [0u32; 2048];
        for py in y0..y1 {
            let row = (py as usize) * (self.stride_pixels as usize);
            let mut sr = 0u32;
            let mut sg = 0u32;
            let mut sb = 0u32;
            let first = unsafe { *self.fb_ptr.add(row + x0 as usize) };
            let (fr, fg, fb) = self.unpack(first);
            sr += (fr as u32) * (rad as u32 + 1);
            sg += (fg as u32) * (rad as u32 + 1);
            sb += (fb as u32) * (rad as u32 + 1);
            for i in 1..=rad {
                let p = unsafe { *self.fb_ptr.add(row + (x0 as usize + i.min(bw - 1))) };
                let (r, g, b) = self.unpack(p);
                sr += r as u32;
                sg += g as u32;
                sb += b as u32;
            }
            for ix in 0..bw {
                line[ix] = self.pack((sr / klen) as u8, (sg / klen) as u8, (sb / klen) as u8);
                let out_idx = ix.saturating_sub(rad);
                let in_idx = (ix + rad + 1).min(bw - 1);
                let p_out = unsafe { *self.fb_ptr.add(row + x0 as usize + out_idx) };
                let p_in = unsafe { *self.fb_ptr.add(row + x0 as usize + in_idx) };
                let (or, og, ob) = self.unpack(p_out);
                let (ir, ig, ib) = self.unpack(p_in);
                sr = sr + (ir as u32) - (or as u32);
                sg = sg + (ig as u32) - (og as u32);
                sb = sb + (ib as u32) - (ob as u32);
            }
            for ix in 0..bw {
                let px = x0 + ix as u32;
                if inside_rounded(px, py) {
                    unsafe { *self.fb_ptr.add(row + x0 as usize + ix) = line[ix] };
                }
            }
        }

        // Vertical pass (per-column stack buffer)
        let stride = self.stride_pixels as usize;
        for px in x0..x1 {
            let col = px as usize;
            let mut sr = 0u32;
            let mut sg = 0u32;
            let mut sb = 0u32;
            let first = unsafe { *self.fb_ptr.add((y0 as usize) * stride + col) };
            let (fr, fg, fb) = self.unpack(first);
            sr += (fr as u32) * (rad as u32 + 1);
            sg += (fg as u32) * (rad as u32 + 1);
            sb += (fb as u32) * (rad as u32 + 1);
            for i in 1..=rad {
                let p = unsafe { *self.fb_ptr.add((y0 as usize + i.min(bh - 1)) * stride + col) };
                let (r, g, b) = self.unpack(p);
                sr += r as u32;
                sg += g as u32;
                sb += b as u32;
            }
            for iy in 0..bh {
                line[iy] = self.pack((sr / klen) as u8, (sg / klen) as u8, (sb / klen) as u8);
                let out_idx = iy.saturating_sub(rad);
                let in_idx = (iy + rad + 1).min(bh - 1);
                let p_out = unsafe { *self.fb_ptr.add((y0 as usize + out_idx) * stride + col) };
                let p_in = unsafe { *self.fb_ptr.add((y0 as usize + in_idx) * stride + col) };
                let (or, og, ob) = self.unpack(p_out);
                let (ir, ig, ib) = self.unpack(p_in);
                sr = sr + (ir as u32) - (or as u32);
                sg = sg + (ig as u32) - (og as u32);
                sb = sb + (ib as u32) - (ob as u32);
            }
            for iy in 0..bh {
                let py = y0 + iy as u32;
                if inside_rounded(px, py) {
                    unsafe { *self.fb_ptr.add((y0 as usize + iy) * stride + col) = line[iy] };
                }
            }
        }
    }

    /// Soft feathered SDF elevation drop shadow around `(x, y, w, h)` with smooth cubic falloff
    /// reaching exact 0 alpha strictly inside the bounding box (zero rectangular edge cutoff!).
    fn draw_drop_shadow(
        &mut self,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        radius: u32,
        shadow_rgba: u32,
        spread: u32,
    ) {
        let base_a = shadow_rgba & 0xFF;
        if base_a == 0 || w == 0 || h == 0 {
            return;
        }
        let sp = spread.clamp(4, 28);
        // Offset shadow slightly downward for realistic top-down lighting
        let sy = y.saturating_add(sp / 4);
        // Bounding box covers FULL spread on ALL 4 sides around (x, sy, w, h) so alpha hits 0
        // smoothly before reaching any edge (zero hard rectangle artifact!).
        let bx0 = x.saturating_sub(sp).min(self.width);
        let by0 = sy.saturating_sub(sp).min(self.height);
        let bx1 = x.saturating_add(w).saturating_add(sp).min(self.width);
        let by1 = sy.saturating_add(h).saturating_add(sp).min(self.height);
        if bx0 >= bx1 || by0 >= by1 {
            return;
        }

        let rad = radius.min(w / 2).min(h / 2) as i64;
        let hx = (w as i64 * 128) - (rad * 256);
        let hy = (h as i64 * 128) - (rad * 256);
        let cx_fp = (x as i64) * 256 + (w as i64) * 128;
        let cy_fp = (sy as i64) * 256 + (h as i64) * 128;
        let wcy_fp = (y as i64) * 256 + (h as i64) * 128;
        let r_fp = rad * 256;
        let sp_fp = (sp as i64) * 256;
        let rgb = shadow_rgba & 0xFFFF_FF00;

        // Skip the covered rectangular core of the casting widget (cuts pixel work by >90%
        // AND prevents shadow from darkening translucent frosted glass interiors!)
        let skip_x0 = x.saturating_add(radius.min(w / 2)).min(bx1);
        let skip_x1 = x.saturating_add(w).saturating_sub(radius.min(w / 2)).max(skip_x0);
        let skip_y0 = y.saturating_add(radius.min(h / 2)).min(by1);
        let skip_y1 = y.saturating_add(h).saturating_sub(radius.min(h / 2)).max(skip_y0);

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
                // Skip pixels strictly inside the casting widget's rounded silhouette so
                // shadows never muddy translucent glass, while keeping 100% contact shadow
                // immediately outside ALL 4 edges (zero bright gap beneath bottom edge!).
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
                        // Smooth cubic Gaussian-like falloff -> vanishes smoothly well before sp_fp
                        let t = ((sp_fp - dist_fp) * 255) / sp_fp;
                        let t2 = (t * t) / 255;
                        let t3 = (t2 * t) / 255;
                        (base_a * t3 as u32) / 255
                    };
                    if a > 0 {
                        self.blend_pixel_fast(px, py, rgb | a);
                    }
                }
                px += 1;
            }
        }
    }

    /// Anti-aliased SDF filled circle (`stroke == 0`) or crisp ring (`stroke > 0`).
    pub(crate) fn draw_aa_circle(
        &mut self,
        x: u32,
        y: u32,
        diameter: u32,
        stroke: u32,
        color0: u32,
        color1: u32,
    ) {
        if diameter == 0 {
            return;
        }
        let x0 = x.min(self.width);
        let y0 = y.min(self.height);
        let x1 = x.saturating_add(diameter).min(self.width);
        let y1 = y.saturating_add(diameter).min(self.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let cx_fp = (x as i64) * 256 + (diameter as i64) * 128;
        let cy_fp = (y as i64) * 256 + (diameter as i64) * 128;
        let r_fp = (diameter as i64) * 128;
        let inner_r_fp = if stroke > 0 {
            (r_fp - (stroke as i64) * 256).max(0)
        } else {
            -256
        };
        let has_grad = color1 != 0;

        for py in y0..y1 {
            let col = if has_grad {
                lerp_rgba(color0, color1, (((py - y) * 255) / diameter.max(1)).min(255))
            } else {
                color0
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
                let cov = if stroke > 0 {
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
                    self.blend_pixel_fast(px, py, (col & 0xFFFF_FF00) | a);
                }
            }
        }
    }

    /// Anti-aliased SDF capsule line segment from `(x0, y0)` to `(x1, y1)` with stroke width
    /// `thickness` and optional soft halo glow `glow_rgba`.
    pub(crate) fn draw_aa_line(
        &mut self,
        x0: u32,
        y0: u32,
        x1: u32,
        y1: u32,
        thickness: u32,
        color: u32,
        glow_rgba: u32,
    ) {
        let base_a = color & 0xFF;
        let glow_a = glow_rgba & 0xFF;
        if base_a == 0 && glow_a == 0 {
            return;
        }
        let rad = (thickness.max(1) as i64) * 128;
        let pad = (thickness.max(1) as u32) + if glow_a > 0 { 6 } else { 2 };
        let min_x = x0.min(x1).saturating_sub(pad).min(self.width);
        let min_y = y0.min(y1).saturating_sub(pad).min(self.height);
        let max_x = x0.max(x1).saturating_add(pad + 1).min(self.width);
        let max_y = y0.max(y1).saturating_add(pad + 1).min(self.height);
        if min_x >= max_x || min_y >= max_y {
            return;
        }

        let ax = (x0 as i64) * 256 + 128;
        let ay = (y0 as i64) * 256 + 128;
        let bx = (x1 as i64) * 256 + 128;
        let by = (y1 as i64) * 256 + 128;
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
                        self.blend_pixel_fast(px, py, (glow_rgba & 0xFFFF_FF00) | ga);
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
                        self.blend_pixel_fast(px, py, (color & 0xFFFF_FF00) | a);
                    }
                }
            }
        }
    }

    /// Sleek, crisp macOS-proportion arrow cursor (12x18) with sharp 1px white outline, jet-black
    /// core, and soft drop shadow — refined and exact across Desktop, Tablet & Phone modes.
    pub fn draw_arrow_cursor(&mut self, x: u32, y: u32) {
        const CURSOR: [&[u8; 12]; 18] = [
            b"1...........",
            b"11..........",
            b"121.........",
            b"1221........",
            b"12221.......",
            b"122221......",
            b"1222221.....",
            b"12222221....",
            b"122222221...",
            b"1222222221..",
            b"12222222221.",
            b"122222111111",
            b"1221221.....",
            b"121.1221....",
            b"11..1221....",
            b"1....1221...",
            b".....1221...",
            b"......11....",
        ];
        // Subtle soft drop shadow (+1, +2)
        for (ry, row) in CURSOR.iter().enumerate() {
            for (rx, &c) in row.iter().enumerate() {
                if c != b'.' {
                    self.blend_pixel_fast(
                        x.saturating_add(rx as u32 + 1),
                        y.saturating_add(ry as u32 + 2),
                        0x00000048,
                    );
                }
            }
        }
        // Crisp 1px white border + jet-black core
        for (ry, row) in CURSOR.iter().enumerate() {
            for (rx, &c) in row.iter().enumerate() {
                let col = match c {
                    b'1' => 0xFFFFFFFF,
                    b'2' => 0x090D16FF,
                    _ => continue,
                };
                self.blend_pixel_fast(x.saturating_add(rx as u32), y.saturating_add(ry as u32), col);
            }
        }
    }

    /// Draws clean proportional anti-aliased text at the default `14px` body size.
    pub fn draw_text(&mut self, x: u32, y: u32, rgba: u32, text: &str) {
        font::draw_text_styled(self, x, y, rgba, 14, false, text);
    }

    /// Draws proportional anti-aliased text at an explicit `size_px` (`10..=72`) and `bold` weight.
    pub fn draw_text_styled(
        &mut self,
        x: u32,
        y: u32,
        rgba: u32,
        size_px: u32,
        bold: bool,
        text: &str,
    ) {
        font::draw_text_styled(self, x, y, rgba, size_px, bold, text);
    }

    /// Reads back a single pixel as packed `(r, g, b)` (used by tests & PNG export).
    pub fn get_rgb(&self, x: u32, y: u32) -> (u8, u8, u8) {
        if self.fb_ptr.is_null() || x >= self.width || y >= self.height {
            return (0, 0, 0);
        }
        self.unpack(self.read_px(x, y))
    }
}

#[inline(always)]
fn lerp_rgba(c0: u32, c1: u32, t: u32) -> u32 {
    let inv = 255 - t;
    let r = (((c0 >> 24) & 0xFF) * inv + ((c1 >> 24) & 0xFF) * t) / 255;
    let g = (((c0 >> 16) & 0xFF) * inv + ((c1 >> 16) & 0xFF) * t) / 255;
    let b = (((c0 >> 8) & 0xFF) * inv + ((c1 >> 8) & 0xFF) * t) / 255;
    let a = ((c0 & 0xFF) * inv + (c1 & 0xFF) * t) / 255;
    (r << 24) | (g << 16) | (b << 8) | a
}

#[inline(always)]
fn isqrt64(n: i64) -> i64 {
    if n <= 0 {
        return 0;
    }
    (n as u64).isqrt() as i64
}
