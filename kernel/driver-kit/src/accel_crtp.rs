use crate::DriverMeta;
use crate::power_crtp::{ClockDomain, record_driver_activity};
use core::marker::PhantomData;
use kernel_hal::{DmaCoherency, HalError, PhysAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccelKind {
    Gpu,
    Npu,
    Media,
    Simulator,
}

#[derive(Debug, Clone, Copy)]
pub struct AccelInfo {
    pub vendor: &'static str,
    pub isa_name: &'static str,
    pub kind: AccelKind,
    pub vram_bytes: u64,
    pub unified_memory: bool,
    pub compute_units: u32,
    pub max_queues: u16,
    pub rebar_supported: bool,
}

/// CRTP leaf trait for minimal Ring-0 accelerators:
/// - AMD Strix Halo `gfx1151` (RDNA 3.5 unified memory)
/// - AMD RDNA 4 `gfx1201` (discrete large-ReBAR)
/// - AMD XDNA 2 NPU
/// - Apple M5 Max GPU
/// - `rocjitsu` virtual PCIe AMD GPU simulator
pub trait AccelHw: DriverMeta {
    fn hw_info(&self) -> AccelInfo;
    fn hw_map_vmo(
        &mut self,
        dev_iova: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        writable: bool,
    ) -> Result<(), HalError>;
    fn hw_submit_packet(
        &mut self,
        queue_id: u16,
        cmd_iova: u64,
        cmd_len: u32,
        signal_fence: u64,
    ) -> Result<(), HalError>;
    fn hw_poll_fence(&mut self, queue_id: u16, fence_val: u64) -> bool;
}

#[derive(Debug, Clone, Copy)]
pub struct MappedVmo {
    pub dev_iova: u64,
    pub phys_base: PhysAddr,
    pub len_bytes: usize,
    pub writable: bool,
}

/// CRTP Ring-0 Accelerator Base Engine managing VMO -> device IOVA allocation, timeline fences,
/// queue validation, and compile-time zero-cost DMA coherency across every GPU/NPU backend.
pub struct AccelEngine<H: AccelHw, D: DmaCoherency> {
    pub hw: H,
    next_iova: u64,
    next_fence: u64,
    submitted_packets: u64,
    mappings: [Option<MappedVmo>; 32],
    mapping_count: usize,
    _dma: PhantomData<D>,
}

impl<H: AccelHw, D: DmaCoherency> AccelEngine<H, D> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            next_iova: 0x0001_0000_0000, // 4 GiB GPUVM/IOVA base
            next_fence: 1,
            submitted_packets: 0,
            mappings: [None; 32],
            mapping_count: 0,
            _dma: PhantomData,
        }
    }

    pub fn info(&self) -> AccelInfo {
        self.hw.hw_info()
    }

    pub fn map_vmo(
        &mut self,
        phys_base: PhysAddr,
        len_bytes: usize,
        writable: bool,
    ) -> Result<u64, HalError> {
        if self.mapping_count >= self.mappings.len() || len_bytes == 0 {
            return Err(HalError::Exhausted);
        }
        let aligned_len = (len_bytes + 4095) & !4095;
        let iova = self.next_iova;
        self.hw.hw_map_vmo(iova, phys_base, aligned_len, writable)?;
        self.next_iova = self.next_iova.saturating_add(aligned_len as u64 + 4096);
        self.mappings[self.mapping_count] = Some(MappedVmo {
            dev_iova: iova,
            phys_base,
            len_bytes: aligned_len,
            writable,
        });
        self.mapping_count += 1;
        Ok(iova)
    }

    pub fn submit_and_wait(
        &mut self,
        queue_id: u16,
        cmd_iova: u64,
        cmd_len: u32,
    ) -> Result<u64, HalError> {
        let info = self.hw.hw_info();
        if queue_id >= info.max_queues || cmd_len == 0 {
            return Err(HalError::InvalidAlignment);
        }
        let domain = match info.kind {
            AccelKind::Npu => ClockDomain::Npu,
            _ => ClockDomain::Gpu,
        };
        record_driver_activity(domain, cmd_len, 1);
        let fence = self.next_fence;
        self.next_fence += 1;
        self.hw.hw_submit_packet(queue_id, cmd_iova, cmd_len, fence)?;
        let mut spins = 0u32;
        while !self.hw.hw_poll_fence(queue_id, fence) {
            core::hint::spin_loop();
            spins += 1;
            if spins > 10_000_000 {
                return Err(HalError::Exhausted);
            }
        }
        self.submitted_packets += 1;
        Ok(fence)
    }

    pub fn stats(&self) -> (usize, u64) {
        (self.mapping_count, self.submitted_packets)
    }
}
