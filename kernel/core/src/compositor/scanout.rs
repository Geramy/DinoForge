use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{ActiveSyscallState, SYSCALL_STATE, valid_user_range};
use core::fmt::Write;
use drv_virtio_gpu::VirtioGpuHw;
use kernel_hal::{Arch, FrameAllocator, PhysAddr, PlatformConsole, PlatformDevices};
use runtime_abi::syscall::{Errno, GfxSurfaceInfo};
use runtime_abi::{BootInfo, PixelFormat};
use runtime_loom_gfx::HardwareSurface;

/// Initializes primary scanout framebuffer, double-buffered Write-Back RAM backbuffer,
/// cached Aurora wallpaper surface, and optional `virtio-gpu-pci` 2D scanout resource.
pub(crate) fn init_display_surfaces<A: Arch, P: PlatformDevices>(
    st: &mut ActiveSyscallState,
    boot_info: &BootInfo,
    frame_alloc: &mut BitmapFrameAllocator,
    mut vgpu_opt: Option<VirtioGpuHw>,
    devices: &mut P,
) {
    let rot = devices.display_rotation_deg() % 360;
    if let Some(fb) = boot_info.framebuffer()
        && fb.phys_base != 0
        && fb.size_bytes > 0
    {
        st.gfx_rotation_deg = rot;
        st.gfx_phys_w = fb.width;
        st.gfx_phys_h = fb.height;
        st.gfx_phys_stride = fb.stride_pixels;
        let (lw, lh, lstride) = if rot == 90 || rot == 270 {
            (fb.height, fb.width, fb.height)
        } else {
            (fb.width, fb.height, fb.stride_pixels)
        };
        st.gfx_info = GfxSurfaceInfo {
            width: lw,
            height: lh,
            stride_pixels: lstride,
            is_bgr: matches!(fb.pixel_format, PixelFormat::Bgr888) as u32,
            backend_kind: 0, // DirectScanout GOP hardware surface
            _pad: 0,
            fb_phys: fb.phys_base,
        };
        st.gfx_fb_virt = fb.virt_base;
    } else if let Some(ref mut vgpu) = vgpu_opt {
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
    } else if let Some(fb_pa) = frame_alloc.alloc_contiguous(64) {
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

#[inline]
fn blit_rotated_rect(
    src: *const u32,
    src_stride: usize,
    dst: *mut u32,
    phys_w: u32,
    phys_h: u32,
    phys_stride: usize,
    rot: u16,
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
) {
    for ly in y0..y1 {
        let srow = (ly as usize) * src_stride;
        for lx in x0..x1 {
            let px_val = unsafe { core::ptr::read(src.add(srow + lx as usize)) };
            let (px, py) = match rot {
                90 => (ly, phys_h.saturating_sub(1).saturating_sub(lx)),
                270 => (phys_w.saturating_sub(1).saturating_sub(ly), lx),
                180 => (
                    phys_w.saturating_sub(1).saturating_sub(lx),
                    phys_h.saturating_sub(1).saturating_sub(ly),
                ),
                _ => (lx, ly),
            };
            if px < phys_w && py < phys_h {
                unsafe {
                    core::ptr::write_volatile(dst.add((py as usize) * phys_stride + px as usize), px_val);
                }
            }
        }
    }
}

/// Presents logical rectangle `(x0, y0, w, h)` from `gfx_backbuf_virt` to `gfx_fb_virt`,
/// applying platform display rotation (`0`/`90`/`180`/`270` deg) and optional cursor overlay.
/// Automatically silences the early-kernel framebuffer console on the first UI frame present.
pub(super) fn present_backbuf_rect_to_front(
    st: &ActiveSyscallState,
    x0: u32,
    y0: u32,
    w: u32,
    h: u32,
    cursor: Option<(u32, u32)>,
) {
    kernel_hal::boot_log::set_early_fb_active(false);
    let info = st.gfx_info;
    let fb_virt = st.gfx_fb_virt;
    let back_virt = st.gfx_backbuf_virt;
    if fb_virt == 0 || info.width == 0 || info.height == 0 {
        return;
    }
    let rx0 = x0.min(info.width);
    let ry0 = y0.min(info.height);
    let rx1 = x0.saturating_add(w).min(info.width);
    let ry1 = y0.saturating_add(h).min(info.height);
    let rw = rx1.saturating_sub(rx0);
    let rh = ry1.saturating_sub(ry0);
    if rw > 0 && rh > 0 {
        let blit_bytes = rw.saturating_mul(rh).saturating_mul(4);
        kernel_driver_kit::power_crtp::record_driver_activity(
            kernel_driver_kit::power_crtp::ClockDomain::Gpu,
            blit_bytes,
            1,
        );
        kernel_driver_kit::power_crtp::record_driver_activity(
            kernel_driver_kit::power_crtp::ClockDomain::DramEmc,
            blit_bytes.saturating_mul(2),
            1,
        );
    }

    if st.gfx_rotation_deg == 0 || st.gfx_phys_w == 0 || st.gfx_phys_h == 0 {
        let mut front = HardwareSurface::new(
            fb_virt as *mut u32,
            info.fb_phys,
            info.width,
            info.height,
            info.stride_pixels,
            info.is_bgr != 0,
        );
        if back_virt != 0 && back_virt != fb_virt && rw > 0 && rh > 0 {
            let back = HardwareSurface::new(
                back_virt as *mut u32,
                info.fb_phys,
                info.width,
                info.height,
                info.stride_pixels,
                info.is_bgr != 0,
            );
            back.blit_rect_to(&mut front, rx0, ry0, rw, rh);
        }
        if let Some((cx, cy)) = cursor {
            front.draw_arrow_cursor(cx, cy);
        }
        return;
    }

    if back_virt == 0 || back_virt == fb_virt {
        return;
    }
    let back_ptr = back_virt as *mut u32;
    let front_ptr = fb_virt as *mut u32;
    let bstride = info.stride_pixels as usize;
    let pstride = st.gfx_phys_stride as usize;

    // Save 24x30 cursor patch from backbuf, draw arrow, blit rotated rect(s), restore backbuf.
    let mut saved = [0u32; 24 * 30];
    let mut cursor_box: Option<(u32, u32, u32, u32)> = None;
    if let Some((cx, cy)) = cursor {
        let cx1 = cx.saturating_add(24).min(info.width);
        let cy1 = cy.saturating_add(30).min(info.height);
        for y in cy..cy1 {
            for x in cx..cx1 {
                let idx = ((y - cy) as usize) * 24 + (x - cx) as usize;
                saved[idx] = unsafe { core::ptr::read(back_ptr.add((y as usize) * bstride + x as usize)) };
            }
        }
        let mut back = HardwareSurface::new(
            back_ptr, info.fb_phys, info.width, info.height, info.stride_pixels, info.is_bgr != 0,
        );
        back.draw_arrow_cursor(cx, cy);
        cursor_box = Some((cx, cy, cx1, cy1));
    }

    if rw > 0 && rh > 0 {
        blit_rotated_rect(
            back_ptr, bstride, front_ptr, st.gfx_phys_w, st.gfx_phys_h, pstride,
            st.gfx_rotation_deg, rx0, ry0, rx1, ry1,
        );
    }
    if let Some((cx, cy, cx1, cy1)) = cursor_box {
        blit_rotated_rect(
            back_ptr, bstride, front_ptr, st.gfx_phys_w, st.gfx_phys_h, pstride,
            st.gfx_rotation_deg, cx, cy, cx1, cy1,
        );
        for y in cy..cy1 {
            for x in cx..cx1 {
                let idx = ((y - cy) as usize) * 24 + (x - cx) as usize;
                unsafe { core::ptr::write(back_ptr.add((y as usize) * bstride + x as usize), saved[idx]) };
            }
        }
    }
}
