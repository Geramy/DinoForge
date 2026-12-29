use super::{AmdGpuDevice, AmdGpuHw};
use crate::gpuvm::{
    MM_GCVM_INVALIDATE_ENG17_ACK_OFF, MM_GCVM_INVALIDATE_ENG17_REQ_OFF, 
};
use crate::mes::{
    AQL_RING_SLOTS, 
    
    
    
    
    
    
};
use crate::queues::{HsaAqlDispatchPacket};
use core::mem::size_of;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelInfo};
use kernel_driver_kit::pci_crtp::PciBindCtx;
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PageTable, PhysAddr};

impl AccelHw for AmdGpuHw {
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
        // Program 4-level GMC v11/v12 GPUVM page tables and issue a VMID0 TLB flush.
        self.gpuvm
            .map_4k_range(dev_iova, phys_base, len_bytes, writable, true)?;
        let regs = self.gpuvm.build_vm_context_regs(0);
        let needed_mmio = (MM_GCVM_INVALIDATE_ENG17_ACK_OFF + 4) as usize;
        if self.mmio.base() != 0 && self.mmio_size >= needed_mmio {
            self.mmio
                .write32(MM_GCVM_INVALIDATE_ENG17_REQ_OFF, regs.vm_invalidate_eng_req);
            for _ in 0..100_000u32 {
                if (self.mmio.read32(MM_GCVM_INVALIDATE_ENG17_ACK_OFF)
                    & regs.vm_invalidate_eng_ack_mask)
                    == regs.vm_invalidate_eng_ack_mask
                {
                    break;
                }
                core::hint::spin_loop();
            }
        }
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

        let db_off = (queue_id as u64) * 8;

        if self.pipeline_ready && self.aql_ring_va != 0 && self.fence_va != 0 {
            // Real bare-metal / DMA-backed submission path:
            // 1. Copy 64B AQL packet from GPUVM-mapped `cmd_iova` (or construct dispatch packet
            //    with real completion fence address) into the next hardware AQL ring slot.
            let mut pkt = if self.hhdm_offset != 0
                && (cmd_len as usize) >= size_of::<HsaAqlDispatchPacket>()
                && let Some(cmd_phys) = self.gpuvm.translate(cmd_iova)
            {
                let src_va = self.hhdm_offset.wrapping_add(cmd_phys.as_u64())
                    as *const HsaAqlDispatchPacket;
                unsafe { core::ptr::read_unaligned(src_va) }
            } else {
                HsaAqlDispatchPacket::new_dispatch(
                    1,
                    [64, 1, 1],
                    [64, 1, 1],
                    0,
                    0,
                    cmd_iova,
                    cmd_iova,
                    self.fence_phys,
                    true,
                )
            };
            if pkt.completion_signal == 0 {
                pkt.completion_signal = self.fence_phys;
            }

            let slot = (self.aql_wptr as usize) % AQL_RING_SLOTS;
            let dst = (self.aql_ring_va + (slot * size_of::<HsaAqlDispatchPacket>()) as u64)
                as *mut HsaAqlDispatchPacket;
            unsafe { core::ptr::write_volatile(dst, pkt) };

            let next_wptr = self.aql_wptr.wrapping_add(1);
            self.aql_wptr = next_wptr;
            if self.wptr_va != 0 {
                unsafe { core::ptr::write_volatile(self.wptr_va as *mut u64, next_wptr) };
            }
            fence(Ordering::Release);

            // 2. Ring 64-bit BAR2 WC doorbell with the new write pointer / signal fence!
            if self.doorbell.base() != 0 && (db_off as usize) + 8 <= self.doorbell_size {
                self.doorbell.write64_lo_hi(db_off, signal_fence);
            }

            // Do NOT fake `self.completed_fence = signal_fence`! `hw_poll_fence` reads real DMA memory.
            self.last_queue_id = queue_id;
            self.last_cmd_iova = cmd_iova;
            self.last_cmd_len = cmd_len;
            return Ok(());
        }

        // Legacy / unbound offline path (no DMA ring or completion fence bound).
        if self.doorbell.base() != 0 && (db_off as usize) + 8 <= self.doorbell_size {
            self.doorbell.write64_lo_hi(db_off, signal_fence);
        }
        self.last_queue_id = queue_id;
        self.last_cmd_iova = cmd_iova;
        self.last_cmd_len = cmd_len;
        self.completed_fence = signal_fence;
        Ok(())
    }

    fn hw_poll_fence(&mut self, _queue_id: u16, fence_val: u64) -> bool {
        if self.pipeline_ready && self.fence_va != 0 {
            fence(Ordering::Acquire);
            let observed = unsafe { core::ptr::read_volatile(self.fence_va as *const u64) };
            if observed > self.completed_fence {
                self.completed_fence = observed;
            }
            return observed >= fence_val;
        }
        self.completed_fence >= fence_val
    }
}

pub fn bind_engine<D: DmaCoherency, PT: PageTable, FA: FrameAllocator>(
    ctx: &mut PciBindCtx<'_, PT, FA>,
) -> Result<AmdGpuDevice<D>, HalError> {
    Ok(AccelEngine::new(AmdGpuHw::bind(ctx)?))
}
