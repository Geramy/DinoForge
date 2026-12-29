//! AMD RDNA 3.5 / RDNA 4 (`gfx1151`, `gfx1201`) HSA AQL `LoomChip` backend.

use super::arena::ChipArena;
use super::{
    ChipBackend, ChipMemory, GROUP_LANES_AMD, KernelId, LoomChip, MAX_CMD_QUEUE, MemoryUse, Order,
    Workgroups,
};
use core::sync::atomic::{Ordering, fence};

pub const HSA_AQL_KERNEL_DISPATCH: u16 = 2;
pub const HSA_AQL_BARRIER_BIT: u16 = 1 << 8;

/// Exact 64-byte HSA AQL dispatch packet encoded by `AmdHsaChip::launch_groups`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AmdAqlCmdPacket {
    pub header: u16,
    pub setup: u16,
    pub workgroup_size_x: u16,
    pub workgroup_size_y: u16,
    pub workgroup_size_z: u16,
    pub reserved0: u16,
    pub grid_size_x: u32,
    pub grid_size_y: u32,
    pub grid_size_z: u32,
    pub private_segment_size: u32,
    pub group_segment_size: u32,
    pub kernel_object: u64,
    pub kernarg_address: u64,
    pub target_surface_iova: u64,
    pub completion_signal: u64,
}

const _: () = assert!(core::mem::size_of::<AmdAqlCmdPacket>() == 64);

/// Optional hardware AQL submit hook for `AmdHsaChip`.
pub type AmdAqlSubmitHook = fn(&AmdAqlCmdPacket) -> bool;

/// AMD RDNA 3.5 / RDNA 4 (`gfx1151`, `gfx1201`) HSA AQL direct-to-VRAM chip backend (zero Vulkan).
pub struct AmdHsaChip {
    isa: &'static str,
    arena: ChipArena,
    next_kernel: u32,
    aql_ring: [AmdAqlCmdPacket; MAX_CMD_QUEUE],
    queued_packets: u32,
    completed_packets: u32,
    submitted_fence: u64,
    completed_fence: u64,
    last_committed: Option<AmdAqlCmdPacket>,
    submit_hook: Option<AmdAqlSubmitHook>,
}

impl AmdHsaChip {
    pub const fn new(isa: &'static str) -> Self {
        Self {
            isa,
            arena: ChipArena::new(0x0040_0000_0000),
            next_kernel: 1,
            aql_ring: [AmdAqlCmdPacket {
                header: 0,
                setup: 0,
                workgroup_size_x: 0,
                workgroup_size_y: 0,
                workgroup_size_z: 0,
                reserved0: 0,
                grid_size_x: 0,
                grid_size_y: 0,
                grid_size_z: 0,
                private_segment_size: 0,
                group_segment_size: 0,
                kernel_object: 0,
                kernarg_address: 0,
                target_surface_iova: 0,
                completion_signal: 0,
            }; MAX_CMD_QUEUE],
            queued_packets: 0,
            completed_packets: 0,
            submitted_fence: 0,
            completed_fence: 0,
            last_committed: None,
            submit_hook: None,
        }
    }

    pub fn attach_backing_arena(&mut self, ptr: *mut u8, len: usize, iova_base: u64) {
        self.arena.attach_external(ptr, len, iova_base);
    }

    pub fn set_submit_hook(&mut self, hook: AmdAqlSubmitHook) {
        self.submit_hook = Some(hook);
    }

    pub const fn completed_packets(&self) -> u32 {
        self.completed_packets
    }

    pub const fn completed_fence(&self) -> u64 {
        self.completed_fence
    }

    pub const fn last_committed_aql(&self) -> Option<&AmdAqlCmdPacket> {
        self.last_committed.as_ref()
    }

    pub fn pending_aql(&self) -> &[AmdAqlCmdPacket] {
        &self.aql_ring[..(self.queued_packets as usize).min(MAX_CMD_QUEUE)]
    }

    pub fn active_buffers(&self) -> usize {
        self.arena.active_count()
    }
}

impl LoomChip for AmdHsaChip {
    const BACKEND: ChipBackend = ChipBackend::AmdHsa;
    const PREFERRED_LANES: u32 = GROUP_LANES_AMD;

    fn is_ready(&self) -> bool {
        true
    }
    fn isa_name(&self) -> &'static str {
        self.isa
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
        let idx = self.queued_packets as usize;
        if idx >= MAX_CMD_QUEUE {
            return;
        }
        let next_fence = self.submitted_fence + (idx as u64) + 1;
        let barrier = if matches!(order, Order::AfterAll) {
            HSA_AQL_BARRIER_BIT
        } else {
            0
        };
        let kernarg_iova = args.first().map_or(0, |m| m.device_addr);
        let target_iova = args.get(1).map_or(kernarg_iova, |m| m.device_addr);
        self.aql_ring[idx] = AmdAqlCmdPacket {
            header: HSA_AQL_KERNEL_DISPATCH | barrier,
            setup: 1,
            workgroup_size_x: groups.lanes.min(u16::MAX as u32) as u16,
            workgroup_size_y: 1,
            workgroup_size_z: 1,
            reserved0: 0,
            grid_size_x: groups.count.saturating_mul(groups.lanes),
            grid_size_y: 1,
            grid_size_z: 1,
            private_segment_size: 0,
            group_segment_size: 0,
            kernel_object: kernel.0 as u64,
            kernarg_address: kernarg_iova,
            target_surface_iova: target_iova,
            completion_signal: next_fence,
        };
        self.queued_packets += 1;
    }
    fn send(&mut self) {
        fence(Ordering::Release);
        let count = (self.queued_packets as usize).min(MAX_CMD_QUEUE);
        for i in 0..count {
            let pkt = self.aql_ring[i];
            let ok = match self.submit_hook {
                Some(hook) => hook(&pkt),
                None => true,
            };
            self.submitted_fence = pkt.completion_signal;
            if ok {
                self.completed_fence = pkt.completion_signal;
                self.completed_packets += 1;
            }
            self.last_committed = Some(pkt);
        }
        self.queued_packets = 0;
        fence(Ordering::Acquire);
    }
    fn finish(&mut self) -> bool {
        self.queued_packets == 0 && self.completed_fence >= self.submitted_fence
    }
    fn is_idle(&self) -> bool {
        self.queued_packets == 0
    }
}
