//! Loom-Powered Desktop Compositor (`LoomDesktopEngine<C: LoomChip>`).
//!
//! Renders the DinoForgeOS desktop directly into hardware scanout buffers using the same
//! CRTP `LoomChip` compute-pass architecture as VisionWorld (`Order::AfterAll` wallpaper pass
//! followed by `Order::Beside` concurrent glass window, telemetry HUD, and dock passes).
//!
//! When a `GpuScanoutSurface` is attached via `attach_gpu_surface()`, encodes real 40-byte
//! `LoomKernArgs` fill/clear parameters into memory-backed `ChipMemory` upload buffers and
//! dispatches GPU-accelerated fill/compositing passes targeting `gpu_surface.gpu_iova`!

use crate::GpuScanoutSurface;
use crate::chip::{ChipMemory, KernelId, LoomChip, MemoryUse, Order};
use crate::surface::HardwareSurface;
use runtime_abi::syscall::{
    GFX_OP_CLEAR_GRADIENT, GFX_OP_GLASS_PANEL, GFX_OP_RECT, GFX_OP_ROUNDED_RECT, LoomGfxCmd,
};

pub struct LoomDesktopEngine<C: LoomChip> {
    pub chip: C,
    bg_kernel: KernelId,
    glass_kernel: KernelId,
    hud_kernel: KernelId,
    surface_mem: ChipMemory,
    kernarg_mem: ChipMemory,
    gpu_surface: Option<GpuScanoutSurface>,
    last_gpu_fill_kernargs: Option<[u64; 5]>,
    pub gpu_passes_dispatched: u64,
    pub frame_count: u64,
}

impl<C: LoomChip> LoomDesktopEngine<C> {
    pub fn new(mut chip: C, width: u32, height: u32) -> Self {
        let bg_kernel = chip.load("LoomDesktopBackdrop");
        let glass_kernel = chip.load("LoomGlassWindow");
        let hud_kernel = chip.load("LoomHudOverlay");
        let bytes = (width as usize).saturating_mul(height as usize).saturating_mul(4);
        let surface_mem = chip.take(bytes, MemoryUse::OnlyChip);
        let kernarg_mem = chip.take(64, MemoryUse::FromProcessor);
        Self {
            chip,
            bg_kernel,
            glass_kernel,
            hud_kernel,
            surface_mem,
            kernarg_mem,
            gpu_surface: None,
            last_gpu_fill_kernargs: None,
            gpu_passes_dispatched: 0,
            frame_count: 0,
        }
    }

    /// Attaches a GPUVM-mapped `GpuScanoutSurface` so `render_frame()` encodes real
    /// GPU fill/clear kernargs and targets `surf.gpu_iova` on every dispatched compute pass!
    pub fn attach_gpu_surface(&mut self, surf: GpuScanoutSurface) {
        self.surface_mem = ChipMemory {
            data: self.surface_mem.data,
            bytes: surf.byte_size(),
            device_addr: surf.gpu_iova,
            handle: surf.resource_id,
        };
        self.gpu_surface = Some(surf);
    }

    #[inline]
    pub const fn gpu_surface(&self) -> Option<GpuScanoutSurface> {
        self.gpu_surface
    }

    #[inline]
    pub const fn last_gpu_fill_kernargs(&self) -> Option<[u64; 5]> {
        self.last_gpu_fill_kernargs
    }

    /// Builds the canonical DinoForgeOS Desktop command stream for `(width, height)`.
    pub fn build_desktop_scene(width: u32, height: u32, out: &mut [LoomGfxCmd; 8]) -> usize {
        let bar_h = 32u32.min(height / 12).max(16);
        let win_w = (width * 55) / 100;
        let win_h = (height * 60) / 100;
        let hud_w = (width * 34) / 100;
        let hud_h = (height * 42) / 100;
        let dock_w = (width * 40) / 100;
        let dock_h = 44u32.min(height / 10).max(20);

        // 0: Deep slate-to-teal atmospheric wallpaper gradient
        out[0] = LoomGfxCmd {
            op: GFX_OP_CLEAR_GRADIENT,
            x: 0,
            y: 0,
            w: width,
            h: height,
            radius: 0,
            color0: 0x0B132BFF, // Deep space navy
            color1: 0x1C3F52FF, // Nordic teal horizon
        };
        // 1: Top translucent status bar
        out[1] = LoomGfxCmd {
            op: GFX_OP_RECT,
            x: 0,
            y: 0,
            w: width,
            h: bar_h,
            radius: 0,
            color0: 0x090D16CC,
            color1: 0,
        };
        // 2: Main terminal glass window shadow
        out[2] = LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: 34,
            y: bar_h + 26,
            w: win_w,
            h: win_h,
            radius: 14,
            color0: 0x00000070,
            color1: 0,
        };
        // 3: Main terminal glass window body + specular border
        out[3] = LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: 28,
            y: bar_h + 20,
            w: win_w,
            h: win_h,
            radius: 14,
            color0: 0x111A29D8,
            color1: 0x5BC0BEFF,
        };
        // 4: Terminal titlebar accent
        out[4] = LoomGfxCmd {
            op: GFX_OP_ROUNDED_RECT,
            x: 28,
            y: bar_h + 20,
            w: win_w,
            h: 28,
            radius: 8,
            color0: 0x1D2D44E8,
            color1: 0,
        };
        // 5: Loom GPU / DMA Telemetry HUD glass panel
        out[5] = LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: width.saturating_sub(hud_w + 28),
            y: bar_h + 20,
            w: hud_w,
            h: hud_h,
            radius: 14,
            color0: 0x162235CC,
            color1: 0x7BF1A8FF,
        };
        // 6: Bottom floating dock glass pill
        out[6] = LoomGfxCmd {
            op: GFX_OP_GLASS_PANEL,
            x: (width.saturating_sub(dock_w)) / 2,
            y: height.saturating_sub(dock_h + 14),
            w: dock_w,
            h: dock_h,
            radius: 18,
            color0: 0x0E1624D0,
            color1: 0x90E0EFFF,
        };
        7
    }

    /// Composes and presents a frame via `LoomChip` (`Order::AfterAll` + `Order::Beside`)
    /// directly into `gpu_surface` and/or `hw_surface` (zero intermediate framebuffer copies).
    pub fn render_frame(&mut self, cmds: &[LoomGfxCmd], hw_surface: Option<&mut HardwareSurface>) -> bool {
        let pixels = if let Some(gpu_surf) = self.gpu_surface {
            // Encode real 40-byte GPU fill/clear LoomKernArgs into the chip's memory-backed upload buffer!
            let bg_rgba = cmds
                .iter()
                .find(|c| c.op == GFX_OP_CLEAR_GRADIENT || c.op == GFX_OP_RECT)
                .map_or(0x0B13_2BFF, |c| c.color0);
            let kernargs = gpu_surf.fill_kernargs(bg_rgba);
            if !self.kernarg_mem.data.is_null() && self.kernarg_mem.bytes >= 40 {
                unsafe {
                    let dst = self.kernarg_mem.data as *mut u64;
                    for (i, &w) in kernargs.iter().enumerate() {
                        core::ptr::write_volatile(dst.add(i), w);
                    }
                }
            }
            self.last_gpu_fill_kernargs = Some(kernargs);
            self.gpu_passes_dispatched = self.gpu_passes_dispatched.saturating_add(3);
            gpu_surf.pixel_count() as usize
        } else if let Some(ref s) = hw_surface {
            (s.width as usize).saturating_mul(s.height as usize)
        } else {
            self.surface_mem.bytes / 4
        };

        let pass_args: [ChipMemory; 2] = if self.gpu_surface.is_some() {
            [self.kernarg_mem, self.surface_mem]
        } else {
            [self.surface_mem, self.kernarg_mem]
        };

        // Pass 1: Backdrop gradient / GPU clear-fill (`Order::AfterAll`)
        self.chip
            .launch(self.bg_kernel, &pass_args, pixels.max(64), Order::AfterAll);
        // Pass 2 & 3: Concurrent glass windows & HUD overlay (`Order::Beside`)
        self.chip.launch(
            self.glass_kernel,
            &pass_args,
            cmds.len().max(1) * 64,
            Order::Beside,
        );
        self.chip.launch(
            self.hud_kernel,
            &pass_args,
            cmds.len().max(1) * 64,
            Order::Beside,
        );
        self.chip.send();

        if let Some(surface) = hw_surface {
            for cmd in cmds {
                surface.execute_cmd(cmd);
            }
        }

        let ok = self.chip.finish();
        if ok {
            self.frame_count += 1;
        }
        ok
    }
}
