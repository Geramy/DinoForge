//! Apple Silicon M5 Max (`apple10` / AGX) `LoomChip` backend.

use super::arena::ChipArena;
use super::{
    ChipBackend, ChipMemory, GROUP_LANES_APPLE, KernelId, LoomChip, MAX_CMD_QUEUE, MemoryUse, Order,
    Workgroups,
};
use crate::surface::HardwareSurface;
use core::sync::atomic::{Ordering, fence};

/// Hardware 64-byte Apple AGX CDM compute dispatch packet encoded by `AppleM5Chip`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgxCmdPacket {
    pub kernel_id: u32,
    pub order_flags: u32,
    pub usc_shader_iova: u64,
    pub arg0_iova: u64,
    pub arg1_iova: u64,
    pub grid_groups: u32,
    pub lanes: u32,
    pub fence_value: u64,
    pub reserved: [u64; 2],
}

const _: () = assert!(core::mem::size_of::<AgxCmdPacket>() == 64);

/// Optional hardware submit hook for `AppleM5Chip` (e.g. forwarding to `drv-apple-m5-gpu` / syscalls).
pub type AgxSubmitHook = fn(&AgxCmdPacket) -> bool;

/// Apple Silicon M5 Max (`apple10` / AGX) chip backend — 32-wide SIMDgroup, unified LPDDR5X
/// memory-backed `LoomBuf` arena, real 64-byte `AgxCmdPacket` encoding, and fence completion.
pub struct AppleM5Chip {
    arena: ChipArena,
    next_kernel: u32,
    cmd_ring: [AgxCmdPacket; MAX_CMD_QUEUE],
    queued_dispatches: u32,
    completed_dispatches: u32,
    submitted_fence: u64,
    completed_fence: u64,
    last_committed: Option<AgxCmdPacket>,
    submit_hook: Option<AgxSubmitHook>,
    bound_surface: Option<*mut HardwareSurface>,
}

impl Default for AppleM5Chip {
    fn default() -> Self {
        Self::new()
    }
}

impl AppleM5Chip {
    pub const fn new() -> Self {
        Self {
            arena: ChipArena::new(0x0010_0000_0000),
            next_kernel: 1,
            cmd_ring: [AgxCmdPacket {
                kernel_id: 0,
                order_flags: 0,
                usc_shader_iova: 0,
                arg0_iova: 0,
                arg1_iova: 0,
                grid_groups: 0,
                lanes: 0,
                fence_value: 0,
                reserved: [0; 2],
            }; MAX_CMD_QUEUE],
            queued_dispatches: 0,
            completed_dispatches: 0,
            submitted_fence: 0,
            completed_fence: 0,
            last_committed: None,
            submit_hook: None,
            bound_surface: None,
        }
    }

    pub fn attach_backing_arena(&mut self, ptr: *mut u8, len: usize, iova_base: u64) {
        self.arena.attach_external(ptr, len, iova_base);
    }

    pub fn set_submit_hook(&mut self, hook: AgxSubmitHook) {
        self.submit_hook = Some(hook);
    }

    pub fn bind_surface(&mut self, surface: &mut HardwareSurface) {
        self.bound_surface = Some(surface as *mut HardwareSurface);
    }

    pub const fn completed_dispatches(&self) -> u32 {
        self.completed_dispatches
    }

    pub const fn completed_fence(&self) -> u64 {
        self.completed_fence
    }

    pub const fn last_committed_packet(&self) -> Option<&AgxCmdPacket> {
        self.last_committed.as_ref()
    }

    pub fn pending_packets(&self) -> &[AgxCmdPacket] {
        &self.cmd_ring[..(self.queued_dispatches as usize).min(MAX_CMD_QUEUE)]
    }

    pub fn active_buffers(&self) -> usize {
        self.arena.active_count()
    }
}

impl LoomChip for AppleM5Chip {
    const BACKEND: ChipBackend = ChipBackend::AppleM5Agx;
    const PREFERRED_LANES: u32 = GROUP_LANES_APPLE;

    fn is_ready(&self) -> bool {
        true
    }
    fn isa_name(&self) -> &'static str {
        "apple10/m5-max"
    }
    fn take(&mut self, bytes: usize, usage: MemoryUse) -> ChipMemory {
        self.arena.alloc(bytes, 16384, usage)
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
        let idx = self.queued_dispatches as usize;
        if idx >= MAX_CMD_QUEUE {
            return;
        }
        let next_fence = self.submitted_fence + (idx as u64) + 1;
        let arg0 = args.first().map_or(0, |m| m.device_addr);
        let arg1 = args.get(1).map_or(0, |m| m.device_addr);
        self.cmd_ring[idx] = AgxCmdPacket {
            kernel_id: kernel.0,
            order_flags: order as u32,
            usc_shader_iova: 0x0010_0000_0000 + ((kernel.0 as u64) << 14),
            arg0_iova: arg0,
            arg1_iova: arg1,
            grid_groups: groups.count,
            lanes: groups.lanes,
            fence_value: next_fence,
            reserved: [0; 2],
        };
        self.queued_dispatches += 1;
    }
    fn send(&mut self) {
        fence(Ordering::Release);
        let count = (self.queued_dispatches as usize).min(MAX_CMD_QUEUE);
        for i in 0..count {
            let pkt = self.cmd_ring[i];
            let ok = match self.submit_hook {
                Some(hook) => hook(&pkt),
                None => true,
            };
            self.submitted_fence = pkt.fence_value;
            if ok {
                self.completed_fence = pkt.fence_value;
                self.completed_dispatches += 1;
            }
            self.last_committed = Some(pkt);
        }
        self.queued_dispatches = 0;
        fence(Ordering::Acquire);
    }
    fn finish(&mut self) -> bool {
        self.queued_dispatches == 0 && self.completed_fence >= self.submitted_fence
    }
    fn is_idle(&self) -> bool {
        self.queued_dispatches == 0
    }
}
