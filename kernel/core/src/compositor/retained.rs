use super::layers::composite_scatter_gather_layer;
use super::submit::vmo_backing_linear_ok;
use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{ActiveSyscallState, MAX_GFX_LAYERS, union_damage};
use kernel_hal::{Arch, FrameAllocator, PhysAddr};
use runtime_abi::syscall::{
    GFX_OP_CLEAR_GRADIENT, GFX_OP_COMPOSITE_FLUSH, GFX_OP_LAYER_BEGIN, GFX_OP_LAYER_END,
    GFX_OP_LAYER_PLACE, LoomGfxCmd,
};
use runtime_loom_gfx::HardwareSurface;

pub(super) fn try_handle_retained_cmd<A: Arch>(
    st: &mut ActiveSyscallState,
    cmd: &LoomGfxCmd,
) -> Option<isize> {
    let info = st.gfx_info;
    let fb_virt = st.gfx_fb_virt;
    let back_virt = st.gfx_backbuf_virt;

    match cmd.op {
        GFX_OP_LAYER_BEGIN => {
            let lid = cmd.radius as usize;
            let lw = cmd.w.min(info.width.max(1));
            let lh = cmd.h.min(info.height.max(1));
            if lid >= 1 && lid <= MAX_GFX_LAYERS && lw > 0 && lh > 0 {
                let idx = lid - 1;
                let need_bytes = (lw as usize).saturating_mul(lh as usize).saturating_mul(4);
                if st.gfx_layers[idx].buf_cap_bytes < need_bytes && st.alloc_ptr != 0 {
                    let old_phys = st.gfx_layers[idx].owned_contig_phys;
                    let old_pages = st.gfx_layers[idx].owned_contig_pages;
                    let old_ps = st.gfx_layers[idx].owned_page_size.max(1) as u64;
                    let pages = (need_bytes + A::PAGE_SIZE - 1) / A::PAGE_SIZE;
                    let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
                    if let Some(pa) = alloc.alloc_contiguous(pages) {
                        if old_pages > 0 && old_phys != 0 && st.gfx_layers[idx].vmo_key == 0 {
                            for i in 0..old_pages {
                                alloc.dealloc_frame(PhysAddr::new(old_phys + (i as u64) * old_ps));
                            }
                        }
                        st.gfx_layers[idx].buf_virt = st.hhdm_offset + pa.as_u64();
                        st.gfx_layers[idx].buf_cap_bytes = pages * A::PAGE_SIZE;
                        st.gfx_layers[idx].vmo_key = 0;
                        st.gfx_layers[idx].owned_contig_phys = pa.as_u64();
                        st.gfx_layers[idx].owned_contig_pages = pages;
                        st.gfx_layers[idx].owned_page_size = A::PAGE_SIZE;
                    }
                }
                if st.gfx_layers[idx].buf_virt != 0
                    && st.gfx_layers[idx].buf_cap_bytes >= need_bytes
                {
                    st.gfx_layers[idx].width = lw;
                    st.gfx_layers[idx].height = lh;
                    st.gfx_layers[idx].valid = false;
                    let mut surf = HardwareSurface::new_alpha_layer(
                        st.gfx_layers[idx].buf_virt as *mut u32,
                        lw,
                        lh,
                        lw,
                        info.is_bgr != 0,
                    );
                    surf.clear_transparent();
                    st.gfx_active_layer = lid as u8;
                }
            }
            Some(1)
        }
        GFX_OP_LAYER_END => {
            let lid = cmd.radius as usize;
            if lid >= 1 && lid <= MAX_GFX_LAYERS {
                let idx = lid - 1;
                st.gfx_layers[idx].valid = true;
                if st.gfx_layers[idx].visible {
                    st.gfx_damage = union_damage(
                        st.gfx_damage,
                        st.gfx_layers[idx].screen_x,
                        st.gfx_layers[idx].screen_y,
                        st.gfx_layers[idx].width,
                        st.gfx_layers[idx].height,
                        info.width,
                        info.height,
                    );
                }
            }
            st.gfx_active_layer = 0;
            Some(1)
        }
        GFX_OP_LAYER_PLACE => {
            let lid = cmd.radius as usize;
            if lid >= 1 && lid <= MAX_GFX_LAYERS {
                let idx = lid - 1;
                let new_x = cmd.x;
                let new_y = cmd.y;
                let new_vis = cmd.w != 0;
                let new_z = (cmd.h & 0xFF) as u8;
                let prev = st.gfx_layers[idx];
                let changed = prev.visible != new_vis
                    || prev.screen_x != new_x
                    || prev.screen_y != new_y
                    || prev.z_order != new_z
                    || prev.width != prev.prev_w
                    || prev.height != prev.prev_h;
                if changed {
                    if prev.prev_visible {
                        st.gfx_damage = union_damage(
                            st.gfx_damage,
                            prev.prev_x,
                            prev.prev_y,
                            prev.prev_w,
                            prev.prev_h,
                            info.width,
                            info.height,
                        );
                    } else if prev.visible {
                        st.gfx_damage = union_damage(
                            st.gfx_damage,
                            prev.screen_x,
                            prev.screen_y,
                            prev.width,
                            prev.height,
                            info.width,
                            info.height,
                        );
                    }
                    st.gfx_layers[idx].screen_x = new_x;
                    st.gfx_layers[idx].screen_y = new_y;
                    st.gfx_layers[idx].visible = new_vis;
                    st.gfx_layers[idx].z_order = new_z;
                    if new_vis {
                        let lw = st.gfx_layers[idx].width;
                        let lh = st.gfx_layers[idx].height;
                        st.gfx_damage = union_damage(
                            st.gfx_damage,
                            new_x,
                            new_y,
                            lw,
                            lh,
                            info.width,
                            info.height,
                        );
                    }
                }
            }
            Some(1)
        }
        GFX_OP_COMPOSITE_FLUSH => {
            composite_flush(st, cmd, fb_virt, back_virt);
            Some(1)
        }
        _ => None,
    }
}

fn composite_flush(
    st: &mut ActiveSyscallState,
    cmd: &LoomGfxCmd,
    fb_virt: u64,
    back_virt: u64,
) {
    let info = st.gfx_info;
    let cx = cmd.x.min(info.width.saturating_sub(1));
    let cy = cmd.y.min(info.height.saturating_sub(1));
    let full = cmd.w != 0;
    if fb_virt == 0 || back_virt == 0 || info.width == 0 || info.height == 0 {
        return;
    }

    let wp_virt = st.gfx_wallpaper_virt;
    let mut dmg = if full {
        Some((0, 0, info.width, info.height))
    } else {
        st.gfx_damage
    };
    let old_cur = st.gfx_cursor_pos;
    if let Some((ox, oy)) = old_cur {
        dmg = union_damage(dmg, ox, oy, 20, 24, info.width, info.height);
    }
    dmg = union_damage(dmg, cx, cy, 20, 24, info.width, info.height);

    if let Some((dx0, dy0, dx1, dy1)) = dmg {
        let dw = dx1.saturating_sub(dx0);
        let dh = dy1.saturating_sub(dy0);
        if dw > 0 && dh > 0 {
            let mut back = HardwareSurface::new(
                back_virt as *mut u32,
                info.fb_phys,
                info.width,
                info.height,
                info.stride_pixels,
                info.is_bgr != 0,
            );
            if wp_virt != 0 {
                let key = (0x060A_16FFu32, 0x0F1C_36FFu32, info.width, info.height);
                let mut wp = HardwareSurface::new(
                    wp_virt as *mut u32,
                    info.fb_phys,
                    info.width,
                    info.height,
                    info.stride_pixels,
                    info.is_bgr != 0,
                );
                if st.gfx_wallpaper_key != key {
                    wp.execute_cmd(&LoomGfxCmd {
                        op: GFX_OP_CLEAR_GRADIENT,
                        x: 0,
                        y: 0,
                        w: info.width,
                        h: info.height,
                        radius: 0,
                        color0: key.0,
                        color1: key.1,
                    });
                    st.gfx_wallpaper_key = key;
                }
                wp.blit_rect_to(&mut back, dx0, dy0, dw, dh);
            }
            let hhdm = st.hhdm_offset;
            for z in 0..=31u8 {
                for i in 0..MAX_GFX_LAYERS {
                    let l = st.gfx_layers[i];
                    if l.visible && l.valid && l.z_order == z && l.buf_virt != 0 {
                        let need_bytes =
                            (l.width as usize).saturating_mul(l.height as usize).saturating_mul(4);
                        let sg_backing = if l.vmo_key != 0 {
                            st.vmo_store
                                .get(&l.vmo_key)
                                .filter(|b| !vmo_backing_linear_ok(b, l.buf_virt, hhdm, need_bytes))
                        } else if l.buf_virt >= hhdm {
                            let key = l.buf_virt - hhdm;
                            st.vmo_store
                                .get(&key)
                                .filter(|b| !vmo_backing_linear_ok(b, l.buf_virt, hhdm, need_bytes))
                        } else {
                            None
                        };
                        if let Some(backing) = sg_backing {
                            composite_scatter_gather_layer(
                                backing,
                                hhdm,
                                l.width,
                                l.height,
                                l.screen_x as i32,
                                l.screen_y as i32,
                                &mut back,
                                dx0,
                                dy0,
                                dw,
                                dh,
                                info.is_bgr != 0,
                            );
                        } else {
                            let ls = HardwareSurface::new_alpha_layer(
                                l.buf_virt as *mut u32,
                                l.width,
                                l.height,
                                l.width,
                                info.is_bgr != 0,
                            );
                            ls.blit_alpha_clipped_ex(
                                &mut back,
                                l.screen_x as i32,
                                l.screen_y as i32,
                                dx0,
                                dy0,
                                dw,
                                dh,
                                true,
                            );
                        }
                    }
                }
            }
            let mut front = HardwareSurface::new(
                fb_virt as *mut u32,
                info.fb_phys,
                info.width,
                info.height,
                info.stride_pixels,
                info.is_bgr != 0,
            );
            back.blit_rect_to(&mut front, dx0, dy0, dw, dh);
            front.draw_arrow_cursor(cx, cy);
            st.gfx_cursor_pos = Some((cx, cy));
            if let Some((ref mut vgpu, res_id)) = st.virtio_gpu {
                let _ = vgpu.flush_2d(res_id, dx0, dy0, dw, dh);
            }
            st.gfx_frames_rendered += 1;
        }
    }
    for i in 0..MAX_GFX_LAYERS {
        st.gfx_layers[i].prev_x = st.gfx_layers[i].screen_x;
        st.gfx_layers[i].prev_y = st.gfx_layers[i].screen_y;
        st.gfx_layers[i].prev_w = st.gfx_layers[i].width;
        st.gfx_layers[i].prev_h = st.gfx_layers[i].height;
        st.gfx_layers[i].prev_visible = st.gfx_layers[i].visible;
    }
    st.gfx_damage = None;
}

pub(super) fn handle_cursor_move(st: &mut ActiveSyscallState, cmd: &LoomGfxCmd) {
    let info = st.gfx_info;
    let fb_virt = st.gfx_fb_virt;
    let back_virt = st.gfx_backbuf_virt;
    let nx = cmd.x.min(info.width.saturating_sub(1));
    let ny = cmd.y.min(info.height.saturating_sub(1));
    if fb_virt == 0 || info.width == 0 || info.height == 0 {
        return;
    }

    let mut front = HardwareSurface::new(
        fb_virt as *mut u32,
        info.fb_phys,
        info.width,
        info.height,
        info.stride_pixels,
        info.is_bgr != 0,
    );
    let old_pos = st.gfx_cursor_pos;
    if back_virt != 0 && back_virt != fb_virt {
        let back = HardwareSurface::new(
            back_virt as *mut u32,
            info.fb_phys,
            info.width,
            info.height,
            info.stride_pixels,
            info.is_bgr != 0,
        );
        if let Some((ox, oy)) = old_pos {
            back.blit_rect_to(&mut front, ox, oy, 24, 30);
        }
    }
    front.draw_arrow_cursor(nx, ny);
    st.gfx_cursor_pos = Some((nx, ny));
    if let Some((ref mut vgpu, res_id)) = st.virtio_gpu {
        if let Some((ox, oy)) = old_pos {
            let ow = 24u32.min(info.width.saturating_sub(ox));
            let oh = 30u32.min(info.height.saturating_sub(oy));
            if ow > 0 && oh > 0 {
                let _ = vgpu.flush_2d(res_id, ox, oy, ow, oh);
            }
        }
        let nw = 24u32.min(info.width.saturating_sub(nx));
        let nh = 30u32.min(info.height.saturating_sub(ny));
        if nw > 0 && nh > 0 {
            let _ = vgpu.flush_2d(res_id, nx, ny, nw, nh);
        }
    }
}
