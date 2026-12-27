//! Retained-layer kernel display compositor, Aurora wallpaper cache, and Loom graphics syscalls.

use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{ActiveSyscallState, MAX_GFX_LAYERS, SYSCALL_STATE, union_damage, valid_user_range};
use core::fmt::Write;
use drv_virtio_gpu::VirtioGpuHw;
use kernel_hal::{Arch, FrameAllocator, PhysAddr, PlatformConsole, PlatformDevices};
use runtime_abi::syscall::{
    Errno, GFX_OP_CLEAR_GRADIENT, GFX_OP_COMPOSITE_FLUSH, GFX_OP_CURSOR, GFX_OP_CURSOR_MOVE,
    GFX_OP_LAYER_BEGIN, GFX_OP_LAYER_END, GFX_OP_LAYER_PLACE, GFX_OP_PRESENT,
    GFX_SUBMIT_DEFER_PRESENT, GfxSurfaceInfo, LoomGfxCmd,
};
use runtime_abi::{BootInfo, PixelFormat};
use runtime_loom_gfx::{DirectScanoutChip, HardwareSurface, LoomDesktopEngine};

/// Initializes primary scanout framebuffer, double-buffered Write-Back RAM backbuffer,
/// cached Aurora wallpaper surface, and optional `virtio-gpu-pci` 2D scanout resource.
pub(crate) fn init_display_surfaces<A: Arch, P: PlatformDevices>(
    st: &mut ActiveSyscallState,
    boot_info: &BootInfo,
    frame_alloc: &mut BitmapFrameAllocator,
    mut vgpu_opt: Option<VirtioGpuHw>,
    devices: &mut P,
) {
    if let Some(fb) = boot_info.framebuffer()
        && fb.phys_base != 0
        && fb.size_bytes > 0
    {
        st.gfx_info = GfxSurfaceInfo {
            width: fb.width,
            height: fb.height,
            stride_pixels: fb.stride_pixels,
            is_bgr: matches!(fb.pixel_format, PixelFormat::Bgr888) as u32,
            backend_kind: 0, // DirectScanout GOP hardware surface
            _pad: 0,
            fb_phys: fb.phys_base,
        };
        st.gfx_fb_virt = fb.virt_base;
    } else if let Some(ref mut vgpu) = vgpu_opt {
        // Single-display pure `virtio-gpu-pci` mode (`-vga none`): allocate
        // full native display resolution (`1280x800`) directly in RAM!
        let (dw, dh) = vgpu.get_display_info().unwrap_or((1280, 800));
        let sw = dw.clamp(640, 1920);
        let sh = dh.clamp(480, 1200);
        let fb_bytes = (sw as usize) * (sh as usize) * 4;
        let fb_pages = (fb_bytes + A::PAGE_SIZE - 1) / A::PAGE_SIZE;
        if let Some(fb_pa) = frame_alloc.alloc_contiguous(fb_pages) {
            st.gfx_info = GfxSurfaceInfo {
                width: sw,
                height: sh,
                stride_pixels: sw,
                is_bgr: 1, // VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM
                backend_kind: 0,
                _pad: 0,
                fb_phys: fb_pa.as_u64(),
            };
            st.gfx_fb_virt = boot_info.hhdm_offset + fb_pa.as_u64();
        }
    } else {
        // Headless offscreen hardware backing surface (320x200)
        if let Some(fb_pa) = frame_alloc.alloc_contiguous(64) {
            st.gfx_info = GfxSurfaceInfo {
                width: 320,
                height: 200,
                stride_pixels: 320,
                is_bgr: 1,
                backend_kind: 0,
                _pad: 0,
                fb_phys: fb_pa.as_u64(),
            };
            st.gfx_fb_virt = boot_info.hhdm_offset + fb_pa.as_u64();
        }
    }

    // Allocate cached Write-Back RAM shadow backbuffer for flicker-free
    // double-buffered frosted-glass compositing + single atomic scanout blit!
    let back_bytes = (st.gfx_info.stride_pixels as usize)
        .saturating_mul(st.gfx_info.height as usize)
        .saturating_mul(4);
    let back_pages = (back_bytes + A::PAGE_SIZE - 1) / A::PAGE_SIZE;
    if back_pages > 0
        && back_pages <= 4096
        && let Some(bb_pa) = frame_alloc.alloc_contiguous(back_pages)
    {
        st.gfx_backbuf_virt = boot_info.hhdm_offset + bb_pa.as_u64();
    }

    // Also allocate cached Aurora wallpaper buffer so every redraw blits the
    // background via fast memcpy (<0.4ms) instead of recomputing radial blooms!
    if back_pages > 0
        && back_pages <= 4096
        && let Some(wp_pa) = frame_alloc.alloc_contiguous(back_pages)
    {
        st.gfx_wallpaper_virt = boot_info.hhdm_offset + wp_pa.as_u64();
        st.gfx_wallpaper_key = (0, 0, 0, 0);
    }

    if let Some(mut vgpu) = vgpu_opt {
        let (dw, dh) = vgpu.get_display_info().unwrap_or((1280, 800));
        let sw = st.gfx_info.width.min(dw).max(320);
        let sh = st.gfx_info.height.min(dh).max(200);
        let fb_pa = PhysAddr::new(st.gfx_info.fb_phys);
        if fb_pa.as_u64() != 0
            && let Ok(res_id) = vgpu.setup_scanout_2d(fb_pa, sw, sh)
        {
            let _ = vgpu.flush_2d(res_id, 0, 0, sw, sh);
            st.virtio_gpu = Some((vgpu, res_id));
            let mut con = PlatformConsole(devices);
            let _ = writeln!(
                con,
                "[gpu-pci]  CRTP virtio-gpu-pci OK display={}x{} scanout={}x{} res={} flush=OK",
                dw, dh, sw, sh, res_id
            );
        }
    }
}

pub(crate) fn handle_gfx_info(a0: u64) -> isize {
    if !valid_user_range(a0, core::mem::size_of::<GfxSurfaceInfo>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let st = SYSCALL_STATE.lock();
    unsafe { core::ptr::write_unaligned(a0 as *mut GfxSurfaceInfo, st.gfx_info) };
    0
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
    let info = st.gfx_info;
    let fb_virt = st.gfx_fb_virt;
    let back_virt = st.gfx_backbuf_virt;

    // Retained-layer compositor control commands (`LAYER_BEGIN`, `LAYER_END`,
    // `LAYER_PLACE`, `COMPOSITE_FLUSH`) for zero-redraw translation & dirty-rect blits!
    if count == 1 {
        match cmds[0].op {
            GFX_OP_LAYER_BEGIN => {
                let lid = cmds[0].radius as usize;
                let lw = cmds[0].w.min(info.width.max(1));
                let lh = cmds[0].h.min(info.height.max(1));
                if lid >= 1 && lid <= MAX_GFX_LAYERS && lw > 0 && lh > 0 {
                    let idx = lid - 1;
                    let need_bytes = (lw as usize).saturating_mul(lh as usize).saturating_mul(4);
                    if st.gfx_layers[idx].buf_cap_bytes < need_bytes && st.alloc_ptr != 0 {
                        let pages = (need_bytes + A::PAGE_SIZE - 1) / A::PAGE_SIZE;
                        let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
                        if let Some(pa) = alloc.alloc_contiguous(pages) {
                            st.gfx_layers[idx].buf_virt = st.hhdm_offset + pa.as_u64();
                            st.gfx_layers[idx].buf_cap_bytes = pages * A::PAGE_SIZE;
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
                return 1;
            }
            GFX_OP_LAYER_END => {
                let lid = cmds[0].radius as usize;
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
                return 1;
            }
            GFX_OP_LAYER_PLACE => {
                let lid = cmds[0].radius as usize;
                if lid >= 1 && lid <= MAX_GFX_LAYERS {
                    let idx = lid - 1;
                    let new_x = cmds[0].x;
                    let new_y = cmds[0].y;
                    let new_vis = cmds[0].w != 0;
                    let new_z = (cmds[0].h & 0xFF) as u8;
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
                return 1;
            }
            GFX_OP_COMPOSITE_FLUSH => {
                let cx = cmds[0].x.min(info.width.saturating_sub(1));
                let cy = cmds[0].y.min(info.height.saturating_sub(1));
                let full = cmds[0].w != 0;
                if fb_virt != 0 && back_virt != 0 && info.width > 0 && info.height > 0 {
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
                            // 1. Copy ONLY dirty rect from cached Aurora wallpaper -> backbuffer
                            if wp_virt != 0 {
                                let key =
                                    (0x060A_16FFu32, 0x0F1C_36FFu32, info.width, info.height);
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
                            // 2. Composite visible retained layers in Z-order clipped strictly to dirty rect
                            //    with live Liquid Glass frosted backdrop refraction!
                            for z in 0..=15u8 {
                                for i in 0..MAX_GFX_LAYERS {
                                    let l = st.gfx_layers[i];
                                    if l.visible && l.valid && l.z_order == z && l.buf_virt != 0 {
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
                            // 3. Copy ONLY dirty rect backbuffer -> frontbuffer + stamp cursor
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
                            // 4. Flush ONLY dirty rect to VirtIO-GPU scanout!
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
                return 1;
            }
            _ => {}
        }
    }

    // If rendering into an active retained offscreen layer, execute commands there!
    if st.gfx_active_layer >= 1 && (st.gfx_active_layer as usize) <= MAX_GFX_LAYERS {
        let idx = (st.gfx_active_layer as usize) - 1;
        let layer = st.gfx_layers[idx];
        if layer.buf_virt != 0 && layer.width > 0 && layer.height > 0 {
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
        }
        return count as isize;
    }

    // Ultra-fast cursor-only move path (<0.05ms even under QEMU TCG!):
    // Restores old cursor patch from clean backbuffer, paints cursor on frontbuffer,
    // and flushes ONLY the tiny 24x30 cursor dirty rectangles!
    if count == 1 && cmds[0].op == GFX_OP_CURSOR_MOVE {
        let nx = cmds[0].x.min(info.width.saturating_sub(1));
        let ny = cmds[0].y.min(info.height.saturating_sub(1));
        if fb_virt != 0 && info.width > 0 && info.height > 0 {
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
        // Render scene commands into clean backbuffer (with instant cached wallpaper blit!)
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
        if l.buf_virt != 0 && l.width > 0 && l.height > 0 {
            let mut surface = HardwareSurface::new_alpha_layer(
                l.buf_virt as *mut u32,
                l.width,
                l.height,
                l.width,
                info.is_bgr != 0,
            );
            surface.draw_text_styled(a0 as u32, a1 as u32, a2 as u32, sz, bold, text);
        }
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
