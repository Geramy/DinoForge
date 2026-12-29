use super::retained::{handle_cursor_move, try_handle_retained_cmd};
use crate::state::{MAX_GFX_LAYERS, SYSCALL_STATE, valid_user_range};
use kernel_hal::Arch;
use runtime_abi::syscall::{
    Errno, GFX_OP_CLEAR_GRADIENT, GFX_OP_CURSOR, GFX_OP_CURSOR_MOVE, GFX_OP_PRESENT,
    GFX_SUBMIT_DEFER_PRESENT, LoomGfxCmd,
};
use runtime_loom_gfx::{DirectScanoutChip, HardwareSurface, LoomDesktopEngine};

/// Exposed for integration tests verifying scatter-gather vs contiguous `VmoPinDma` classification.
pub fn test_vmo_backing_linear_ok(
    backing: &crate::state::VmoBacking,
    buf_virt: u64,
    hhdm: u64,
    need_bytes: usize,
) -> bool {
    vmo_backing_linear_ok(backing, buf_virt, hhdm, need_bytes)
}

#[inline]
pub(super) fn vmo_backing_linear_ok(
    backing: &crate::state::VmoBacking,
    buf_virt: u64,
    hhdm: u64,
    need_bytes: usize,
) -> bool {
    if (backing.size_bytes as usize) < need_bytes {
        return false;
    }
    let needed_pages = need_bytes.div_ceil(backing.page_size.max(1));
    if let Some(contig_pa) = backing.contiguous_phys
        && buf_virt == hhdm.wrapping_add(contig_pa.as_u64())
        && (backing.contig_page_count >= needed_pages
            || (backing.contig_page_count == 0
                && backing.is_physically_contiguous()
                && backing.pages.len() >= needed_pages))
    {
        return true;
    }
    backing.is_physically_contiguous()
        && backing.pages.len() >= needed_pages
        && backing
            .pages
            .first()
            .copied()
            .flatten()
            .is_some_and(|p0| buf_virt == hhdm.wrapping_add(p0.as_u64()))
}

#[inline]
fn layer_is_linear_writable(
    st: &crate::state::ActiveSyscallState,
    layer: &crate::state::GfxLayerSlot,
) -> bool {
    let Some(need_bytes) = (layer.width as usize)
        .checked_mul(layer.height as usize)
        .and_then(|px| px.checked_mul(4))
    else {
        return false;
    };
    if layer.buf_virt == 0 || layer.width == 0 || layer.height == 0 || layer.buf_cap_bytes < need_bytes {
        return false;
    }
    let lookup_key = if layer.vmo_key != 0 {
        Some(layer.vmo_key)
    } else if layer.buf_virt >= st.hhdm_offset {
        Some(layer.buf_virt - st.hhdm_offset)
    } else {
        None
    };
    if let Some(key) = lookup_key
        && let Some(backing) = st.vmo_store.get(&key)
    {
        return vmo_backing_linear_ok(backing, layer.buf_virt, st.hhdm_offset, need_bytes);
    }
    true
}

pub(crate) fn handle_gfx_submit<A: Arch>(a0: u64, a1: u64, a2: u64) -> isize {
    let count = (a1 as usize).min(512);
    let flags = a2;
    let bytes = (count * core::mem::size_of::<LoomGfxCmd>()) as u64;
    if count == 0 || !valid_user_range(a0, bytes, 65536) {
        return Errno::Inval as isize;
    }
    let cmds = unsafe { core::slice::from_raw_parts(a0 as *const LoomGfxCmd, count) };
    let mut st = SYSCALL_STATE.lock();

    if count == 1
        && let Some(ret) = try_handle_retained_cmd::<A>(&mut st, &cmds[0])
    {
        return ret;
    }

    let info = st.gfx_info;
    let fb_virt = st.gfx_fb_virt;
    let back_virt = st.gfx_backbuf_virt;

    if st.gfx_active_layer >= 1 && (st.gfx_active_layer as usize) <= MAX_GFX_LAYERS {
        let idx = (st.gfx_active_layer as usize) - 1;
        let layer = st.gfx_layers[idx];
        if !layer_is_linear_writable(&st, &layer) {
            return Errno::Inval as isize;
        }
        let mut lsurf = HardwareSurface::new_alpha_layer(
            layer.buf_virt as *mut u32,
            layer.width,
            layer.height,
            layer.width,
            info.is_bgr != 0,
        );
        for c in cmds {
            if c.op != GFX_OP_CURSOR && c.op != GFX_OP_PRESENT {
                lsurf.execute_cmd(c);
            }
        }
        return count as isize;
    }

    if count == 1 && cmds[0].op == GFX_OP_CURSOR_MOVE {
        handle_cursor_move(&mut st, &cmds[0]);
        return 1;
    }

    let draw_virt = if back_virt != 0 { back_virt } else { fb_virt };
    let mut desk = LoomDesktopEngine::new(DirectScanoutChip::new(), info.width, info.height);
    let mut explicit_present = false;
    let mut cursor_cmd: Option<(u32, u32)> = None;
    let mut has_scene_cmds = false;
    for c in cmds {
        if c.op == GFX_OP_PRESENT {
            explicit_present = true;
        } else if c.op == GFX_OP_CURSOR {
            cursor_cmd = Some((
                c.x.min(info.width.saturating_sub(1)),
                c.y.min(info.height.saturating_sub(1)),
            ));
        } else if c.op != 0 {
            has_scene_cmds = true;
        }
    }
    let should_present = (flags & GFX_SUBMIT_DEFER_PRESENT) == 0 || explicit_present;

    if draw_virt != 0 && info.width > 0 && info.height > 0 {
        let mut draw_surf = HardwareSurface::new(
            draw_virt as *mut u32,
            info.fb_phys,
            info.width,
            info.height,
            info.stride_pixels,
            info.is_bgr != 0,
        );
        if has_scene_cmds {
            let mut start_idx = 0usize;
            let wp_virt = st.gfx_wallpaper_virt;
            if wp_virt != 0 && cmds[0].op == GFX_OP_CLEAR_GRADIENT {
                let key = (cmds[0].color0, cmds[0].color1, info.width, info.height);
                let mut wp_surf = HardwareSurface::new(
                    wp_virt as *mut u32,
                    info.fb_phys,
                    info.width,
                    info.height,
                    info.stride_pixels,
                    info.is_bgr != 0,
                );
                if st.gfx_wallpaper_key != key {
                    wp_surf.execute_cmd(&cmds[0]);
                    st.gfx_wallpaper_key = key;
                }
                wp_surf.blit_to(&mut draw_surf);
                start_idx = 1;
            }
            let rest = &cmds[start_idx..];
            if !rest.is_empty() {
                if cursor_cmd.is_some() && back_virt != 0 {
                    for c in rest {
                        if c.op != GFX_OP_CURSOR && c.op != GFX_OP_PRESENT {
                            draw_surf.execute_cmd(c);
                        }
                    }
                } else {
                    let _ = desk.render_frame(rest, Some(&mut draw_surf));
                }
            }
        }
        if should_present {
            if back_virt != 0 && fb_virt != 0 && back_virt != fb_virt {
                let mut front_surf = HardwareSurface::new(
                    fb_virt as *mut u32,
                    info.fb_phys,
                    info.width,
                    info.height,
                    info.stride_pixels,
                    info.is_bgr != 0,
                );
                draw_surf.blit_to(&mut front_surf);
                if let Some((cx, cy)) = cursor_cmd.or(st.gfx_cursor_pos) {
                    front_surf.draw_arrow_cursor(cx, cy);
                    st.gfx_cursor_pos = Some((cx, cy));
                }
            } else if let Some((cx, cy)) = cursor_cmd {
                draw_surf.draw_arrow_cursor(cx, cy);
                st.gfx_cursor_pos = Some((cx, cy));
            }
            if let Some((ref mut vgpu, res_id)) = st.virtio_gpu {
                let _ = vgpu.flush_2d(res_id, 0, 0, info.width, info.height);
            }
            st.gfx_frames_rendered += 1;
        }
    } else {
        let _ = desk.render_frame(cmds, None);
        if should_present {
            st.gfx_frames_rendered += 1;
        }
    }
    count as isize
}

pub(crate) fn handle_gfx_draw_text(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    if !valid_user_range(a3, a4, 256) {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a3 as *const u8, a4 as usize) };
    let Ok(text) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let size_px = (a5 & 0xFFFF) as u32;
    let bold = (a5 & (1 << 16)) != 0;
    let st = SYSCALL_STATE.lock();
    let info = st.gfx_info;
    let sz = if size_px == 0 { 14 } else { size_px };
    if st.gfx_active_layer >= 1 && (st.gfx_active_layer as usize) <= MAX_GFX_LAYERS {
        let l = st.gfx_layers[(st.gfx_active_layer as usize) - 1];
        if !layer_is_linear_writable(&st, &l) {
            return Errno::Inval as isize;
        }
        let mut surface = HardwareSurface::new_alpha_layer(
            l.buf_virt as *mut u32,
            l.width,
            l.height,
            l.width,
            info.is_bgr != 0,
        );
        surface.draw_text_styled(a0 as u32, a1 as u32, a2 as u32, sz, bold, text);
        return text.len() as isize;
    }
    let draw_virt = if st.gfx_backbuf_virt != 0 {
        st.gfx_backbuf_virt
    } else {
        st.gfx_fb_virt
    };
    if draw_virt != 0 && info.width > 0 && info.height > 0 {
        let mut surface = HardwareSurface::new(
            draw_virt as *mut u32,
            info.fb_phys,
            info.width,
            info.height,
            info.stride_pixels,
            info.is_bgr != 0,
        );
        surface.draw_text_styled(a0 as u32, a1 as u32, a2 as u32, sz, bold, text);
    }
    text.len() as isize
}
