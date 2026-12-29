use super::{Adreno810Device, Adreno810Hw, Adreno830Device};
use crate::gmu::{
    
    
    REG_CP_RB_WPTR, 
    
    
    
};
use crate::profiles::{ADRENO_830_DESC, Adreno8xxDescriptor};
use crate::smmu::{SMMU_PAGE_SIZE};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelInfo};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, PhysAddr};

impl DriverMeta for Adreno810Hw {
    const NAME: &'static str = "adreno-810";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AccelHw for Adreno810Hw {
    fn hw_info(&self) -> AccelInfo {
        self.info
    }

    fn hw_map_vmo(
        &mut self,
        dev_iova: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        let aligned_len = (len_bytes + (SMMU_PAGE_SIZE - 1)) & !(SMMU_PAGE_SIZE - 1);
        self.smmu
            .record_mapping(dev_iova, phys_base, aligned_len, writable, true)?;
        self.smmu.invalidate_tlb(10_000)?;
        Ok(())
    }

    fn hw_submit_packet(
        &mut self,
        queue_id: u16,
        cmd_iova: u64,
        cmd_len: u32,
        signal_fence: u64,
    ) -> Result<(), HalError> {
        if queue_id >= self.info.max_queues || cmd_len == 0 {
            return Err(HalError::InvalidAlignment);
        }
        // Sync RPTR from DMA shadow if available so ring space stays accurate.
        if self.rptr_shadow_va != 0 {
            let hw_rptr = unsafe { core::ptr::read_volatile(self.rptr_shadow_va as *const u32) };
            self.ring.set_rptr(hw_rptr);
        }
        let ib_dwords = cmd_len.div_ceil(4);
        self.ring.emit_indirect_buffer(cmd_iova, ib_dwords)?;
        self.ring.emit_wait_mem_writes()?;
        let fence_addr = if self.fence_phys != 0 {
            self.fence_gpuva
        } else {
            0x0000_8000_0000
        };
        self.ring
            .emit_event_write_cache_flush_ts(fence_addr, signal_fence)?;

        let wptr = self.ring.wptr();
        let wrote_mmio = self.kgsl_write32(REG_CP_RB_WPTR, wptr);
        fence(Ordering::Release);
        self.last_submitted_fence = signal_fence;

        // In offline mode (no live MMIO / DMA fence memory), auto-retire fence.
        if !wrote_mmio && self.fence_va == 0 {
            self.offline_completed_fence = signal_fence;
        }
        Ok(())
    }

    fn hw_poll_fence(&mut self, _queue_id: u16, fence_val: u64) -> bool {
        self.completed_fence() >= fence_val
    }
}

/// Constructs an Adreno 810 `AccelEngine` configured for SM7635 (`volcano`) unified memory.
pub const fn new_adreno_810_engine<D: DmaCoherency>(
    kgsl_mmio_va: u64,
    kgsl_mmio_size: usize,
    smmu_mmio_va: u64,
    smmu_mmio_size: usize,
    unified_ram_bytes: u64,
) -> Adreno810Device<D> {
    AccelEngine::new(Adreno810Hw::new(
        kgsl_mmio_va,
        kgsl_mmio_size,
        smmu_mmio_va,
        smmu_mmio_size,
        unified_ram_bytes,
    ))
}

/// Constructs an Adreno 830 `AccelEngine` configured for Samsung Galaxy S25 Ultra
/// (`SM-S938W` / `SM-S938B`, Snapdragon 8 Elite `SM8750-AC`) unified memory.
pub const fn new_adreno830<D: DmaCoherency>(
    kgsl_mmio_va: u64,
    kgsl_mmio_size: usize,
    smmu_mmio_va: u64,
    smmu_mmio_size: usize,
    unified_ram_bytes: u64,
) -> Adreno830Device<D> {
    AccelEngine::new(Adreno810Hw::from_descriptor(
        &ADRENO_830_DESC,
        kgsl_mmio_va,
        kgsl_mmio_size,
        smmu_mmio_va,
        smmu_mmio_size,
        unified_ram_bytes,
    ))
}

/// Constructs an Adreno 8xx `AccelEngine` from any static `Adreno8xxDescriptor`.
pub const fn new_adreno8xx_engine<D: DmaCoherency>(
    desc: &'static Adreno8xxDescriptor,
    kgsl_mmio_va: u64,
    kgsl_mmio_size: usize,
    smmu_mmio_va: u64,
    smmu_mmio_size: usize,
    unified_ram_bytes: u64,
) -> Adreno810Device<D> {
    AccelEngine::new(Adreno810Hw::from_descriptor(
        desc,
        kgsl_mmio_va,
        kgsl_mmio_size,
        smmu_mmio_va,
        smmu_mmio_size,
        unified_ram_bytes,
    ))
}
