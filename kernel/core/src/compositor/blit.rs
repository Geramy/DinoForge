use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{MAX_GFX_LAYERS, SYSCALL_STATE, union_damage, valid_user_range};
use kernel_hal::{Arch, FrameAllocator, PageTable, VirtAddr};
use runtime_abi::syscall::{Errno, GfxSurfaceBlitAbi};

/// Swaps the R and B channels of a packed 32-bit pixel (`0xAARRGGBB` <-> `0xAABBGGRR`),
/// preserving both green and alpha channels intact.
#[inline(always)]
pub const fn swizzle_rb(px: u32) -> u32 {
    (px & 0xFF00_FF00) | ((px & 0x00FF_0000) >> 16) | ((px & 0x0000_00FF) << 16)
}

/// Deterministic summary returned by [`blit_user_rect_into_layer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlitLayerResult {
    /// Total number of pixels copied after clipping to source and destination bounds.
    pub pixels_copied: usize,
    /// Clipped layer-local destination rectangle `(x, y, w, h)`.
    pub clipped_rect: (u32, u32, u32, u32),
    /// Updated screen-space dirty damage rectangle `(x0, y0, x1, y1)`.
    pub screen_damage: Option<(u32, u32, u32, u32)>,
}

/// Pure-Rust dirty-rectangle blit from a client pixel buffer into a retained compositor layer.
#[allow(clippy::too_many_arguments)]
pub fn blit_user_rect_into_layer(
    src_pixels: &[u32],
    src_stride: u32,
    src_is_bgr: bool,
    dst_pixels: &mut [u32],
    dst_width: u32,
    dst_height: u32,
    dst_is_bgr: bool,
    dst_x: u32,
    dst_y: u32,
    width: u32,
    height: u32,
    layer_screen_x: u32,
    layer_screen_y: u32,
    screen_width: u32,
    screen_height: u32,
    cur_damage: Option<(u32, u32, u32, u32)>,
) -> BlitLayerResult {
    if width == 0
        || height == 0
        || dst_width == 0
        || dst_height == 0
        || dst_x >= dst_width
        || dst_y >= dst_height
    {
        return BlitLayerResult {
            pixels_copied: 0,
            clipped_rect: (dst_x, dst_y, 0, 0),
            screen_damage: cur_damage,
        };
    }

    let stride = if src_stride == 0 { width } else { src_stride };
    let copy_w = width.min(dst_width.saturating_sub(dst_x)).min(stride);
    let copy_h = height.min(dst_height.saturating_sub(dst_y));
    if copy_w == 0 || copy_h == 0 {
        return BlitLayerResult {
            pixels_copied: 0,
            clipped_rect: (dst_x, dst_y, 0, 0),
            screen_damage: cur_damage,
        };
    }

    let need_swizzle = src_is_bgr != dst_is_bgr;
    let cw = copy_w as usize;
    let dst_stride = dst_width as usize;
    let src_stride_us = stride as usize;
    let mut rows_copied = 0u32;

    for row in 0..copy_h {
        let Some(src_start) = (row as usize).checked_mul(src_stride_us) else {
            break;
        };
        let Some(src_end) = src_start.checked_add(cw) else {
            break;
        };
        let Some(dst_start) = ((dst_y + row) as usize)
            .checked_mul(dst_stride)
            .and_then(|v| v.checked_add(dst_x as usize))
        else {
            break;
        };
        let Some(dst_end) = dst_start.checked_add(cw) else {
            break;
        };
        if src_end > src_pixels.len() || dst_end > dst_pixels.len() {
            break;
        }

        let src_row = &src_pixels[src_start..src_end];
        let dst_row = &mut dst_pixels[dst_start..dst_end];
        if !need_swizzle {
            dst_row.copy_from_slice(src_row);
        } else {
            for (d, &s) in dst_row.iter_mut().zip(src_row.iter()) {
                *d = swizzle_rb(s);
            }
        }
        rows_copied += 1;
    }

    let pixels_copied = (rows_copied as usize).saturating_mul(cw);
    let screen_damage = if pixels_copied > 0 {
        union_damage(
            cur_damage,
            layer_screen_x.saturating_add(dst_x),
            layer_screen_y.saturating_add(dst_y),
            copy_w,
            rows_copied,
            screen_width,
            screen_height,
        )
    } else {
        cur_damage
    };

    BlitLayerResult {
        pixels_copied,
        clipped_rect: (dst_x, dst_y, if rows_copied > 0 { copy_w } else { 0 }, rows_copied),
        screen_damage,
    }
}

/// Zero-copy dirty-rect client surface upload handler for `SyscallNr::GfxBlitLayer`.
pub(crate) fn handle_gfx_blit_layer<A: Arch>(a0: u64) -> isize {
    if !valid_user_range(a0, core::mem::size_of::<GfxSurfaceBlitAbi>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let req = unsafe { core::ptr::read_unaligned(a0 as *const GfxSurfaceBlitAbi) };
    let lid = req.layer_id as usize;
    if !(1..=MAX_GFX_LAYERS).contains(&lid) || req.width == 0 || req.height == 0 {
        return Errno::Inval as isize;
    }

    if req.src_pixels_va == 0 {
        let mut st = SYSCALL_STATE.lock();
        let info = st.gfx_info;
        let idx = lid - 1;
        let layer = st.gfx_layers[idx];
        if layer.buf_virt == 0 || layer.width == 0 || layer.height == 0 {
            return Errno::NoEnt as isize;
        }
        if req.dst_x >= layer.width || req.dst_y >= layer.height {
            return 0;
        }
        let copy_w = req.width.min(layer.width.saturating_sub(req.dst_x));
        let copy_h = req.height.min(layer.height.saturating_sub(req.dst_y));
        if copy_w == 0 || copy_h == 0 {
            return 0;
        }
        let screen_w = if info.width > 0 { info.width } else { 3840 };
        let screen_h = if info.height > 0 { info.height } else { 2160 };
        st.gfx_layers[idx].valid = true;
        st.gfx_damage = union_damage(
            st.gfx_damage,
            layer.screen_x.saturating_add(req.dst_x),
            layer.screen_y.saturating_add(req.dst_y),
            copy_w,
            copy_h,
            screen_w,
            screen_h,
        );
        return (copy_w as isize).saturating_mul(copy_h as isize);
    }

    let src_stride = if req.src_stride == 0 {
        req.width
    } else {
        req.src_stride
    };
    if src_stride < req.width || (req.src_pixels_va & 3) != 0 {
        return Errno::Inval as isize;
    }
    let Some(src_total_pixels) = (req.height as u64 - 1)
        .checked_mul(src_stride as u64)
        .and_then(|v| v.checked_add(req.width as u64))
    else {
        return Errno::Inval as isize;
    };
    let Some(src_bytes) = src_total_pixels.checked_mul(4) else {
        return Errno::Inval as isize;
    };
    if !valid_user_range(req.src_pixels_va, src_bytes, 64 * 1024 * 1024) {
        return Errno::Inval as isize;
    }

    let mut st = SYSCALL_STATE.lock();
    let info = st.gfx_info;
    let idx = lid - 1;
    let max_w = if info.width > 0 { info.width } else { 3840 };
    let max_h = if info.height > 0 { info.height } else { 2160 };

    let existing = st.gfx_layers[idx];
    if existing.valid
        && existing.width > 0
        && existing.height > 0
        && existing.buf_virt >= st.hhdm_offset
    {
        let layer_phys = existing.buf_virt - st.hhdm_offset;
        let pt = A::active_page_table();
        if let Some(src_phys) = pt.translate(VirtAddr::new(req.src_pixels_va))
            && src_phys.as_u64() == layer_phys
        {
            if req.dst_x >= existing.width || req.dst_y >= existing.height {
                return 0;
            }
            let copy_w = req.width.min(existing.width.saturating_sub(req.dst_x));
            let copy_h = req.height.min(existing.height.saturating_sub(req.dst_y));
            if copy_w == 0 || copy_h == 0 {
                return 0;
            }
            st.gfx_damage = union_damage(
                st.gfx_damage,
                existing.screen_x.saturating_add(req.dst_x),
                existing.screen_y.saturating_add(req.dst_y),
                copy_w,
                copy_h,
                max_w,
                max_h,
            );
            return (copy_w as isize).saturating_mul(copy_h as isize);
        }
    }

    let cur_w = st.gfx_layers[idx].width;
    let cur_h = st.gfx_layers[idx].height;
    let req_end_w = req.dst_x.saturating_add(req.width).min(max_w);
    let req_end_h = req.dst_y.saturating_add(req.height).min(max_h);
    let need_grow = cur_w == 0
        || cur_h == 0
        || (req.dst_x == 0 && req.dst_y == 0 && (req.width > cur_w || req.height > cur_h));
    let desired_w = if need_grow { req_end_w.max(cur_w) } else { cur_w };
    let desired_h = if need_grow { req_end_h.max(cur_h) } else { cur_h };
    if desired_w == 0 || desired_h == 0 {
        return Errno::Inval as isize;
    }

    let need_bytes = (desired_w as usize)
        .saturating_mul(desired_h as usize)
        .saturating_mul(4);
    if (st.gfx_layers[idx].buf_virt == 0 || st.gfx_layers[idx].buf_cap_bytes < need_bytes)
        && st.alloc_ptr != 0
    {
        let pages = need_bytes.div_ceil(A::PAGE_SIZE);
        let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
        if let Some(pa) = alloc.alloc_contiguous(pages) {
            let new_virt = st.hhdm_offset + pa.as_u64();
            let new_cap = pages * A::PAGE_SIZE;
            unsafe {
                core::ptr::write_bytes(new_virt as *mut u8, 0, need_bytes);
            }
            st.gfx_layers[idx].buf_virt = new_virt;
            st.gfx_layers[idx].buf_cap_bytes = new_cap;
        }
    }

    if st.gfx_layers[idx].buf_virt == 0 {
        return Errno::NoMem as isize;
    }
    if (st.gfx_layers[idx].buf_virt & 3) != 0 {
        return Errno::Inval as isize;
    }
    if st.gfx_layers[idx].buf_cap_bytes >= need_bytes && need_grow {
        st.gfx_layers[idx].width = desired_w;
        st.gfx_layers[idx].height = desired_h;
    }

    let layer = st.gfx_layers[idx];
    let dst_len = (layer.width as usize).saturating_mul(layer.height as usize);
    if dst_len == 0 || dst_len.saturating_mul(4) > layer.buf_cap_bytes {
        return Errno::NoMem as isize;
    }

    let src_slice = unsafe {
        core::slice::from_raw_parts(req.src_pixels_va as *const u32, src_total_pixels as usize)
    };
    let dst_slice = unsafe { core::slice::from_raw_parts_mut(layer.buf_virt as *mut u32, dst_len) };

    let res = blit_user_rect_into_layer(
        src_slice,
        src_stride,
        req.is_bgr != 0,
        dst_slice,
        layer.width,
        layer.height,
        info.is_bgr != 0,
        req.dst_x,
        req.dst_y,
        req.width,
        req.height,
        layer.screen_x,
        layer.screen_y,
        info.width,
        info.height,
        st.gfx_damage,
    );

    st.gfx_layers[idx].valid = true;
    st.gfx_damage = res.screen_damage;
    res.pixels_copied as isize
}
