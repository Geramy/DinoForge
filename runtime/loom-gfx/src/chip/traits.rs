//! Core CRTP `LoomChip` trait, `ChipMemory`, `LoomBuf`, and dispatch types.

use core::ptr;

/// Handle to a compiled Loom GPU kernel loaded onto a chip.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelId(pub u32);

impl KernelId {
    pub const NONE: Self = Self(0xFFFF_FFFF);
}

/// Memory residency intent (matches VisionWorld `MemoryUse`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryUse {
    /// CPU writes, GPU reads (upload / uniform / command stream).
    FromProcessor = 0,
    /// GPU-private VRAM or unified surface (render target / BVH / framebuffer).
    OnlyChip = 1,
    /// GPU writes, CPU reads (readback / telemetry).
    ToProcessor = 2,
}

/// Hardware-backed GPU/unified buffer handle (matches VisionWorld `ChipMemory`).
#[derive(Debug, Clone, Copy)]
pub struct ChipMemory {
    pub data: *mut u8,
    pub bytes: usize,
    pub device_addr: u64,
    pub handle: u32,
}

impl ChipMemory {
    pub const EMPTY: Self = Self {
        data: ptr::null_mut(),
        bytes: 0,
        device_addr: 0,
        handle: 0,
    };

    #[inline]
    pub const fn after(self, count: usize) -> Self {
        Self {
            data: if self.data.is_null() {
                ptr::null_mut()
            } else {
                unsafe { self.data.add(count) }
            },
            bytes: self.bytes.saturating_sub(count),
            device_addr: self.device_addr + (count as u64),
            handle: self.handle,
        }
    }

    /// Returns a host-accessible byte slice when this buffer is CPU-mapped.
    ///
    /// # Safety
    /// Caller must ensure exclusive access if mutating through other aliases.
    #[inline]
    pub unsafe fn as_slice(&self) -> Option<&[u8]> {
        if self.data.is_null() || self.bytes == 0 {
            None
        } else {
            Some(unsafe { core::slice::from_raw_parts(self.data, self.bytes) })
        }
    }

    /// Returns a mutable host-accessible byte slice when this buffer is CPU-mapped.
    ///
    /// # Safety
    /// Caller must ensure exclusive access to the backing buffer.
    #[inline]
    pub unsafe fn as_mut_slice(&mut self) -> Option<&mut [u8]> {
        if self.data.is_null() || self.bytes == 0 {
            None
        } else {
            Some(unsafe { core::slice::from_raw_parts_mut(self.data, self.bytes) })
        }
    }
}

/// Memory-backed allocation descriptor managed by a `LoomChip` arena.
#[derive(Debug, Clone, Copy)]
pub struct LoomBuf {
    pub handle: u32,
    pub offset: usize,
    pub bytes: usize,
    pub device_addr: u64,
    pub usage: MemoryUse,
    pub in_use: bool,
}

impl LoomBuf {
    pub const EMPTY: Self = Self {
        handle: 0,
        offset: 0,
        bytes: 0,
        device_addr: 0,
        usage: MemoryUse::FromProcessor,
        in_use: false,
    };
}

/// Pass synchronization order (matches VisionWorld `Order`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// Waits for all preceding GPU passes before starting.
    AfterAll = 0,
    /// Runs concurrently alongside preceding passes (Metal concurrent encoder / HSA Barrier-AND).
    Beside = 1,
}

pub const GROUP_LANES_AMD: u32 = 64;
pub const GROUP_LANES_APPLE: u32 = 32;

/// Built-in aligned scratch memory per chip for `#![no_std]` uniform/kernarg/command allocations.
pub const CHIP_SCRATCH_BYTES: usize = 2048;
/// Maximum tracked `LoomBuf` allocations per chip.
pub const MAX_CHIP_BUFFERS: usize = 16;
/// Maximum queued command packets per commit batch.
pub const MAX_CMD_QUEUE: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Workgroups {
    pub count: u32,
    pub lanes: u32,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipBackend {
    DirectScanout = 0,
    AppleM5Agx = 1,
    AmdHsa = 2,
}

/// CRTP-style zero-cost GPU chip trait (static dispatch, zero `dyn`, `no_std`).
pub trait LoomChip {
    const BACKEND: ChipBackend;
    const PREFERRED_LANES: u32;

    fn is_ready(&self) -> bool;
    fn isa_name(&self) -> &'static str;
    fn take(&mut self, bytes: usize, usage: MemoryUse) -> ChipMemory;
    fn give_back(&mut self, mem: ChipMemory);
    fn load(&mut self, kernel_name: &str) -> KernelId;
    fn launch_groups(
        &mut self,
        kernel: KernelId,
        args: &[ChipMemory],
        groups: Workgroups,
        order: Order,
    );
    fn send(&mut self);
    fn finish(&mut self) -> bool;
    fn is_idle(&self) -> bool;

    #[inline]
    fn launch(&mut self, kernel: KernelId, args: &[ChipMemory], count: usize, order: Order) {
        let lanes = Self::PREFERRED_LANES;
        let groups = ((count as u32) + lanes - 1) / lanes;
        self.launch_groups(
            kernel,
            args,
            Workgroups {
                count: groups,
                lanes,
            },
            order,
        );
    }
}
