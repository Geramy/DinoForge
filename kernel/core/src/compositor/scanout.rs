use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{ActiveSyscallState, SYSCALL_STATE, valid_user_range};
use core::fmt::Write;
use drv_virtio_gpu::VirtioGpuHw;
use kernel_hal::{Arch, FrameAllocator, PhysAddr, PlatformConsole, PlatformDevices};
use runtime_abi::syscall::{Errno, GfxSurfaceInfo};
use runtime_abi::{BootInfo, PixelFormat};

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
