//! Thin Framebuffer & Dirty-Rect Core (`HardwareSurface`) for `runtime-loom-gfx`.

use crate::element::{DirtyRect, GfxElement};
use crate::elements::{
    Circle, Cursor, FrostedGlass, Gradient, RoundedRect, Shadow, Sprite, Stroke, Text,
    blend_rgba_pixel,
};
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
    /// When `true`, top 8 bits of every pixel store exact coverage alpha (`0..=255`).
    pub preserve_alpha: bool,
    dirty: DirtyRect,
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
        Self { fb_ptr, fb_phys, width, height, stride_pixels, is_bgr, preserve_alpha: false, dirty: DirtyRect::EMPTY }
    }

    #[inline]
    pub const fn new_alpha_layer(
        fb_ptr: *mut u32,
        width: u32,
        height: u32,
        stride_pixels: u32,
        is_bgr: bool,
    ) -> Self {
        Self { fb_ptr, fb_phys: 0, width, height, stride_pixels, is_bgr, preserve_alpha: true, dirty: DirtyRect::EMPTY }
    }

    #[inline]
    pub const fn dirty_rect(&self) -> DirtyRect { self.dirty }

    #[inline]
    pub fn mark_dirty(&mut self, rect: DirtyRect) {
        self.dirty = self.dirty.union(rect.clamp_to(self.width, self.height));
    }

    #[inline]
    pub fn clear_dirty(&mut self) { self.dirty = DirtyRect::EMPTY; }

    #[inline]
    pub fn take_dirty(&mut self) -> DirtyRect {
        let out = self.dirty;
        self.dirty = DirtyRect::EMPTY;
        out
    }

    /// Static-dispatch CRTP render helper: rasterizes `elem` and records its clamped dirty rect.
    #[inline]
    pub fn draw_element<E: GfxElement>(&mut self, elem: &E) -> DirtyRect { elem.emit(self) }

    pub fn clear_transparent(&mut self) {
        if self.fb_ptr.is_null() || self.width == 0 || self.height == 0 {
            return;
        }
        let total = (self.stride_pixels as usize).saturating_mul(self.height as usize);
        unsafe { core::ptr::write_bytes(self.fb_ptr, 0, total) };
        self.mark_dirty(DirtyRect::new(0, 0, self.width, self.height));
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
            (((px >> 16) & 0xFF) as u8, ((px >> 8) & 0xFF) as u8, (px & 0xFF) as u8)
        } else {
            ((px & 0xFF) as u8, ((px >> 8) & 0xFF) as u8, ((px >> 16) & 0xFF) as u8)
        }
    }

    #[inline(always)]
    pub(crate) fn blend_pixel_fast(&mut self, x: u32, y: u32, rgba: u32) {
        blend_rgba_pixel(self, x, y, rgba);
    }

    #[inline]
    pub fn put_pixel_blend(&mut self, x: u32, y: u32, rgba: u32) {
        blend_rgba_pixel(self, x, y, rgba);
    }

    #[inline]
    pub fn blit_to(&self, dst: &mut HardwareSurface) { Sprite::blit_surface(self, dst); }

    #[inline]
    pub fn blit_rect_to(&self, dst: &mut HardwareSurface, x: u32, y: u32, w: u32, h: u32) {
        Sprite::blit_rect(self, dst, x, y, w, h);
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn blit_alpha_clipped_ex(
        &self, dst: &mut HardwareSurface, dst_x: i32, dst_y: i32,
        clip_x: u32, clip_y: u32, clip_w: u32, clip_h: u32, frosted_glass: bool,
    ) {
        dst.draw_element(&Sprite::alpha_layer(self, dst_x, dst_y, clip_x, clip_y, clip_w, clip_h, frosted_glass));
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn blit_alpha_clipped(
        &self, dst: &mut HardwareSurface, dst_x: i32, dst_y: i32,
        clip_x: u32, clip_y: u32, clip_w: u32, clip_h: u32,
    ) {
        self.blit_alpha_clipped_ex(dst, dst_x, dst_y, clip_x, clip_y, clip_w, clip_h, false);
    }

    /// Executes a `LoomGfxCmd` directly onto this surface via CRTP `GfxElement` primitives.
    pub fn execute_cmd(&mut self, cmd: &LoomGfxCmd) {
        if self.fb_ptr.is_null() || self.width == 0 || self.height == 0 {
            return;
        }
        match cmd.op {
            GFX_OP_CLEAR_GRADIENT => { self.draw_element(&Gradient::aurora(self.width, self.height, cmd.color0, cmd.color1)); }
            GFX_OP_RECT => { self.draw_element(&Gradient::rect(cmd.x, cmd.y, cmd.w, cmd.h, cmd.color0, cmd.color1)); }
            GFX_OP_ROUNDED_RECT => { self.draw_element(&RoundedRect::gradient(cmd.x, cmd.y, cmd.w, cmd.h, cmd.radius, cmd.color0, cmd.color1)); }
            GFX_OP_GLASS_PANEL => { self.draw_element(&FrostedGlass::new(cmd.x, cmd.y, cmd.w, cmd.h, cmd.radius, cmd.color0, cmd.color1)); }
            GFX_OP_SHADOW => { self.draw_element(&Shadow::new(cmd.x, cmd.y, cmd.w, cmd.h, cmd.radius, cmd.color0, cmd.color1.clamp(4, 32))); }
            GFX_OP_CIRCLE => { self.draw_element(&Circle::new(cmd.x, cmd.y, cmd.w, cmd.radius, cmd.color0, cmd.color1)); }
            GFX_OP_LINE => { self.draw_element(&Stroke::new(cmd.x, cmd.y, cmd.w, cmd.h, cmd.radius, cmd.color0, cmd.color1)); }
            GFX_OP_ICON => { self.draw_element(&Sprite::vector_icon(cmd.radius, cmd.x, cmd.y, cmd.w, cmd.h, cmd.color0, cmd.color1)); }
            GFX_OP_CURSOR => { self.draw_element(&Cursor::new(cmd.x, cmd.y)); }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub(crate) fn draw_aa_rounded_rect(&mut self, x: u32, y: u32, w: u32, h: u32, radius: u32, c0: u32, c1: u32) {
        self.draw_element(&RoundedRect::gradient(x, y, w, h, radius, c0, c1));
    }

    #[inline]
    pub(crate) fn draw_aa_circle(&mut self, x: u32, y: u32, diameter: u32, stroke: u32, c0: u32, c1: u32) {
        self.draw_element(&Circle::new(x, y, diameter, stroke, c0, c1));
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub(crate) fn draw_aa_line(&mut self, x0: u32, y0: u32, x1: u32, y1: u32, thickness: u32, color: u32, glow: u32) {
        self.draw_element(&Stroke::new(x0, y0, x1, y1, thickness, color, glow));
    }

    #[inline]
    pub fn draw_arrow_cursor(&mut self, x: u32, y: u32) { self.draw_element(&Cursor::new(x, y)); }

    #[inline]
    pub fn draw_text(&mut self, x: u32, y: u32, rgba: u32, text: &str) {
        self.draw_element(&Text::new(x, y, rgba, text));
    }

    #[inline]
    pub fn draw_text_styled(&mut self, x: u32, y: u32, rgba: u32, size_px: u32, bold: bool, text: &str) {
        self.draw_element(&Text::styled(x, y, rgba, size_px, bold, text));
    }

    #[inline]
    pub fn get_rgb(&self, x: u32, y: u32) -> (u8, u8, u8) {
        if self.fb_ptr.is_null() || x >= self.width || y >= self.height {
            return (0, 0, 0);
        }
        self.unpack(unsafe { *self.fb_ptr.add((y as usize) * (self.stride_pixels as usize) + (x as usize)) })
    }
}
