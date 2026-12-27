/// Loom GPU compute opcode for 32-bit RGBA surface fills (matches `LoomKernArgs::op`).
pub const LOOM_OP_FILL_RGBA: u32 = 2;

/// GPU-accelerated scanout surface descriptor bridging GPU compute IOVA (`gpu_iova`)
/// with hardware display / VirtIO-GPU scanout (`resource_id`, `fb_phys`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpuScanoutSurface {
    pub resource_id: u32,
    pub fb_phys: u64,
    pub gpu_iova: u64,
    pub width: u32,
    pub height: u32,
}

impl GpuScanoutSurface {
    #[inline]
    pub const fn new(
        resource_id: u32,
        fb_phys: u64,
        gpu_iova: u64,
        width: u32,
        height: u32,
    ) -> Self {
        Self {
            resource_id,
            fb_phys,
            gpu_iova,
            width,
            height,
        }
    }

    #[inline]
    pub const fn pixel_count(&self) -> u32 {
        self.width.saturating_mul(self.height)
    }

    #[inline]
    pub const fn byte_size(&self) -> usize {
        (self.width as usize)
            .saturating_mul(self.height as usize)
            .saturating_mul(4)
    }

    #[inline]
    pub const fn fill_kernargs(&self, rgba: u32) -> [u64; 5] {
        build_fill_kernargs(self.gpu_iova, self.pixel_count(), rgba)
    }
}

/// Packs a 40-byte `LoomKernArgs` block (`[u64; 5]`) so `loom-gfx` can dispatch
/// GPU-accelerated RGBA surface fills through `LoomRuntime`.
///
/// Little-endian word layout matching `runtime_loom_rt::LoomKernArgs`:
/// - `[0]`: `op` (`LOOM_OP_FILL_RGBA`) | (`pixels` << 32)
/// - `[1]`: `buf_a_iova` (0)
/// - `[2]`: `buf_b_iova` (0)
/// - `[3]`: `buf_out_iova` (`out_iova`)
/// - `[4]`: `scalar0` (`rgba`) | (`scalar1` = 0 << 32)
#[inline]
pub const fn build_fill_kernargs(out_iova: u64, pixels: u32, rgba: u32) -> [u64; 5] {
    [
        (LOOM_OP_FILL_RGBA as u64) | ((pixels as u64) << 32),
        0,
        0,
        out_iova,
        rgba as u64,
    ]
}
