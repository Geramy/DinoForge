//! Separable zero-heap backdrop blur passes for `FrostedGlass`.

use super::FrostedGlass;
use crate::surface::HardwareSurface;

impl FrostedGlass {
    /// Fast zero-heap separable frosted-glass backdrop blur on `dst`, strictly masked to pixels
    /// where `layer` has frosted glass coverage (`168..252`), with 125% vibrancy lift.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn blur_dst_under_glass(
        layer: &HardwareSurface,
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
        let s_stride = layer.stride_pixels as usize;
        let d_stride = dst.stride_pixels as usize;
        let mut line = [0u32; 2048];

        for py in y0..y1 {
            let sy = (py as i32 - dst_y) as usize;
            let s_row = sy * s_stride;
            let d_row = (py as usize) * d_stride;
            let (mut sr, mut sg, mut sb) = (0u32, 0u32, 0u32);
            let (fr, fg, fb) = dst.unpack(unsafe { *dst.fb_ptr.add(d_row + x0 as usize) });
            sr += (fr as u32) * (rad as u32 + 1);
            sg += (fg as u32) * (rad as u32 + 1);
            sb += (fb as u32) * (rad as u32 + 1);
            for i in 1..=rad {
                let (r, g, b) =
                    dst.unpack(unsafe { *dst.fb_ptr.add(d_row + x0 as usize + i.min(bw - 1)) });
                sr += r as u32;
                sg += g as u32;
                sb += b as u32;
            }
            for (ix, slot) in line[..bw].iter_mut().enumerate() {
                *slot = dst.pack((sr / klen) as u8, (sg / klen) as u8, (sb / klen) as u8);
                let out_idx = ix.saturating_sub(rad);
                let in_idx = (ix + rad + 1).min(bw - 1);
                let (or, og, ob) =
                    dst.unpack(unsafe { *dst.fb_ptr.add(d_row + x0 as usize + out_idx) });
                let (ir, ig, ib) =
                    dst.unpack(unsafe { *dst.fb_ptr.add(d_row + x0 as usize + in_idx) });
                sr = sr + (ir as u32) - (or as u32);
                sg = sg + (ig as u32) - (og as u32);
                sb = sb + (ib as u32) - (ob as u32);
            }
            for (ix, &px_val) in line[..bw].iter().enumerate() {
                let sx = (x0 as i32 + ix as i32 - dst_x) as usize;
                let la = unsafe { *layer.fb_ptr.add(s_row + sx) } >> 24;
                if (168..252).contains(&la) {
                    unsafe { *dst.fb_ptr.add(d_row + x0 as usize + ix) = px_val };
                }
            }
        }

        for px in x0..x1 {
            let sx = (px as i32 - dst_x) as usize;
            let col = px as usize;
            let (mut sr, mut sg, mut sb) = (0u32, 0u32, 0u32);
            let (fr, fg, fb) = dst.unpack(unsafe { *dst.fb_ptr.add((y0 as usize) * d_stride + col) });
            sr += (fr as u32) * (rad as u32 + 1);
            sg += (fg as u32) * (rad as u32 + 1);
            sb += (fb as u32) * (rad as u32 + 1);
            for i in 1..=rad {
                let (r, g, b) = dst.unpack(unsafe {
                    *dst.fb_ptr.add((y0 as usize + i.min(bh - 1)) * d_stride + col)
                });
                sr += r as u32;
                sg += g as u32;
                sb += b as u32;
            }
            for (iy, slot) in line[..bh].iter_mut().enumerate() {
                let mut r = (sr / klen) as i32;
                let mut g = (sg / klen) as i32;
                let mut b = (sb / klen) as i32;
                let luma = (r * 77 + g * 150 + b * 29) >> 8;
                r = (luma + ((r - luma) * 5) / 4).clamp(0, 255);
                g = (luma + ((g - luma) * 5) / 4).clamp(0, 255);
                b = (luma + ((b - luma) * 5) / 4).clamp(0, 255);
                *slot = dst.pack(r as u8, g as u8, b as u8);
                let out_idx = iy.saturating_sub(rad);
                let in_idx = (iy + rad + 1).min(bh - 1);
                let (or, og, ob) = dst.unpack(unsafe {
                    *dst.fb_ptr.add((y0 as usize + out_idx) * d_stride + col)
                });
                let (ir, ig, ib) = dst.unpack(unsafe {
                    *dst.fb_ptr.add((y0 as usize + in_idx) * d_stride + col)
                });
                sr = sr + (ir as u32) - (or as u32);
                sg = sg + (ig as u32) - (og as u32);
                sb = sb + (ib as u32) - (ob as u32);
            }
            for (iy, &px_val) in line[..bh].iter().enumerate() {
                let sy = (y0 as i32 + iy as i32 - dst_y) as usize;
                let la = unsafe { *layer.fb_ptr.add(sy * s_stride + sx) } >> 24;
                if (168..252).contains(&la) {
                    unsafe { *dst.fb_ptr.add((y0 as usize + iy) * d_stride + col) = px_val };
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn box_blur_rounded(
        surface: &mut HardwareSurface,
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
            qx <= 0 || qy <= 0 || qx * qx + qy * qy <= r_fp * r_fp
        };

        let mut line = [0u32; 2048];
        let stride = surface.stride_pixels as usize;
        for py in y0..y1 {
            let row = (py as usize) * stride;
            let (mut sr, mut sg, mut sb) = (0u32, 0u32, 0u32);
            let (fr, fg, fb) = surface.unpack(unsafe { *surface.fb_ptr.add(row + x0 as usize) });
            sr += (fr as u32) * (rad as u32 + 1);
            sg += (fg as u32) * (rad as u32 + 1);
            sb += (fb as u32) * (rad as u32 + 1);
            for i in 1..=rad {
                let (r, g, b) = surface
                    .unpack(unsafe { *surface.fb_ptr.add(row + x0 as usize + i.min(bw - 1)) });
                sr += r as u32;
                sg += g as u32;
                sb += b as u32;
            }
            for (ix, slot) in line[..bw].iter_mut().enumerate() {
                *slot = surface.pack((sr / klen) as u8, (sg / klen) as u8, (sb / klen) as u8);
                let out_idx = ix.saturating_sub(rad);
                let in_idx = (ix + rad + 1).min(bw - 1);
                let (or, og, ob) =
                    surface.unpack(unsafe { *surface.fb_ptr.add(row + x0 as usize + out_idx) });
                let (ir, ig, ib) =
                    surface.unpack(unsafe { *surface.fb_ptr.add(row + x0 as usize + in_idx) });
                sr = sr + (ir as u32) - (or as u32);
                sg = sg + (ig as u32) - (og as u32);
                sb = sb + (ib as u32) - (ob as u32);
            }
            for (ix, &px_val) in line[..bw].iter().enumerate() {
                if inside_rounded(x0 + ix as u32, py) {
                    unsafe { *surface.fb_ptr.add(row + x0 as usize + ix) = px_val };
                }
            }
        }

        for px in x0..x1 {
            let col = px as usize;
            let (mut sr, mut sg, mut sb) = (0u32, 0u32, 0u32);
            let (fr, fg, fb) =
                surface.unpack(unsafe { *surface.fb_ptr.add((y0 as usize) * stride + col) });
            sr += (fr as u32) * (rad as u32 + 1);
            sg += (fg as u32) * (rad as u32 + 1);
            sb += (fb as u32) * (rad as u32 + 1);
            for i in 1..=rad {
                let (r, g, b) = surface.unpack(unsafe {
                    *surface.fb_ptr.add((y0 as usize + i.min(bh - 1)) * stride + col)
                });
                sr += r as u32;
                sg += g as u32;
                sb += b as u32;
            }
            for (iy, slot) in line[..bh].iter_mut().enumerate() {
                *slot = surface.pack((sr / klen) as u8, (sg / klen) as u8, (sb / klen) as u8);
                let out_idx = iy.saturating_sub(rad);
                let in_idx = (iy + rad + 1).min(bh - 1);
                let (or, og, ob) = surface.unpack(unsafe {
                    *surface.fb_ptr.add((y0 as usize + out_idx) * stride + col)
                });
                let (ir, ig, ib) = surface.unpack(unsafe {
                    *surface.fb_ptr.add((y0 as usize + in_idx) * stride + col)
                });
                sr = sr + (ir as u32) - (or as u32);
                sg = sg + (ig as u32) - (og as u32);
                sb = sb + (ib as u32) - (ob as u32);
            }
            for (iy, &px_val) in line[..bh].iter().enumerate() {
                if inside_rounded(px, y0 + iy as u32) {
                    unsafe { *surface.fb_ptr.add((y0 as usize + iy) * stride + col) = px_val };
                }
            }
        }
    }
}
