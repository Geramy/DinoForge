//! Direct hardware scanout `LoomChip` backend targeting linear `HardwareSurface`.

use super::arena::ChipArena;
use super::{
    ChipBackend, ChipMemory, KernelId, LoomChip, MAX_CMD_QUEUE, MemoryUse, Order, Workgroups,
};
use crate::surface::HardwareSurface;
use core::sync::atomic::{Ordering, fence};
use runtime_abi::syscall::LoomGfxCmd;

/// Encoded scanout render pass descriptor recorded by `DirectScanoutChip`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanoutPassCmd {
    pub kernel_id: u32,
    pub order_flags: u32,
    pub target_iova: u64,
    pub groups: u32,
    pub lanes: u32,
    pub fence_value: u64,
}

/// Direct hardware scanout chip (encodes pass descriptors, allocates real `LoomBuf` backing slices,
/// executes queued draw commands directly into a linear hardware framebuffer on `send()`, and
/// signals completion fences).
pub struct DirectScanoutChip {
    arena: ChipArena,
    next_kernel: u32,
    pass_ring: [ScanoutPassCmd; MAX_CMD_QUEUE],
    queued_passes: u32,
    passes_executed: u32,
    submitted_fence: u64,
    completed_fence: u64,
    draw_queue: [LoomGfxCmd; 16],
    draw_len: usize,
    target_surface: Option<*mut HardwareSurface>,
}

impl Default for DirectScanoutChip {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectScanoutChip {
    pub const fn new() -> Self {
        Self {
            arena: ChipArena::new(0x0000_E000_0000),
            next_kernel: 1,
            pass_ring: [ScanoutPassCmd {
                kernel_id: 0,
                order_flags: 0,
                target_iova: 0,
                groups: 0,
                lanes: 0,
                fence_value: 0,
            }; MAX_CMD_QUEUE],
            queued_passes: 0,
            passes_executed: 0,
            submitted_fence: 0,
            completed_fence: 0,
            draw_queue: [LoomGfxCmd::empty(); 16],
            draw_len: 0,
            target_surface: None,
        }
    }

    pub fn bind_surface(&mut self, surface: &mut HardwareSurface) {
        self.target_surface = Some(surface as *mut HardwareSurface);
    }

    pub fn queue_draw_cmd(&mut self, cmd: LoomGfxCmd) {
        if self.draw_len < self.draw_queue.len() {
            self.draw_queue[self.draw_len] = cmd;
            self.draw_len += 1;
        }
    }

    pub const fn passes_executed(&self) -> u32 {
        self.passes_executed
    }

    pub const fn completed_fence(&self) -> u64 {
        self.completed_fence
    }
}

impl LoomChip for DirectScanoutChip {
    const BACKEND: ChipBackend = ChipBackend::DirectScanout;
    const PREFERRED_LANES: u32 = 64;

    fn is_ready(&self) -> bool {
        true
    }
    fn isa_name(&self) -> &'static str {
        "direct-hw-scanout"
    }
    fn take(&mut self, bytes: usize, usage: MemoryUse) -> ChipMemory {
        self.arena.alloc(bytes, 4096, usage)
    }
    fn give_back(&mut self, mem: ChipMemory) {
        self.arena.free(mem);
    }
    fn load(&mut self, _kernel_name: &str) -> KernelId {
        let id = KernelId(self.next_kernel);
        self.next_kernel += 1;
        id
    }
    fn launch_groups(
        &mut self,
        kernel: KernelId,
        args: &[ChipMemory],
        groups: Workgroups,
        order: Order,
    ) {
        let idx = self.queued_passes as usize;
        if idx >= MAX_CMD_QUEUE {
            return;
        }
        let next_fence = self.submitted_fence + (idx as u64) + 1;
        self.pass_ring[idx] = ScanoutPassCmd {
            kernel_id: kernel.0,
            order_flags: order as u32,
            target_iova: args.first().map_or(0, |m| m.device_addr),
            groups: groups.count,
            lanes: groups.lanes,
            fence_value: next_fence,
        };
        self.queued_passes += 1;
    }
    fn send(&mut self) {
        fence(Ordering::Release);
        if let Some(surf_ptr) = self.target_surface {
            let surf = unsafe { &mut *surf_ptr };
            for i in 0..self.draw_len {
                surf.execute_cmd(&self.draw_queue[i]);
            }
        }
        self.draw_len = 0;

        let count = (self.queued_passes as usize).min(MAX_CMD_QUEUE);
        for i in 0..count {
            let f = self.pass_ring[i].fence_value;
            self.submitted_fence = f;
            self.completed_fence = f;
            self.passes_executed += 1;
        }
        self.queued_passes = 0;
        fence(Ordering::Acquire);
    }
    fn finish(&mut self) -> bool {
        self.queued_passes == 0 && self.completed_fence >= self.submitted_fence
    }
    fn is_idle(&self) -> bool {
        self.queued_passes == 0
    }
}
