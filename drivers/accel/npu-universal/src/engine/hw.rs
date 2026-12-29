use super::fw::*;
use super::{UniversalNpuEngine, UniversalNpuHw};
use crate::profiles::{NpuChipDescriptor, NpuTransport};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelInfo, AccelKind};
use kernel_driver_kit::rtkit_crtp::{
    
    RtkitMsg,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, PhysAddr};

impl DriverMeta for UniversalNpuHw {
    const NAME: &'static str = "npu-universal";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AccelHw for UniversalNpuHw {
    fn hw_info(&self) -> AccelInfo {
        AccelInfo {
            vendor: self.desc.vendor,
            isa_name: self.desc.isa_name,
            kind: AccelKind::Npu,
            vram_bytes: self.memory_bytes,
            unified_memory: self.desc.unified_memory,
            compute_units: self.desc.compute_units,
            max_queues: self.desc.max_queues,
            rebar_supported: false,
        }
    }

    fn hw_map_vmo(
        &mut self,
        dev_iova: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        if len_bytes == 0 || (dev_iova & 0xFFF) != 0 || (phys_base.as_u64() & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        if self.iova_count >= NPU_MAX_IOVA_MAPPINGS {
            return Err(HalError::Exhausted);
        }
        self.iova_mappings[self.iova_count] = Some(NpuIovaMapping {
            dev_iova,
            phys_base,
            len_bytes,
            writable,
        });
        self.iova_count += 1;
        Ok(())
    }

    fn hw_submit_packet(
        &mut self,
        queue_id: u16,
        cmd_iova: u64,
        cmd_len: u32,
        signal_fence: u64,
    ) -> Result<(), HalError> {
        if queue_id >= self.desc.max_queues || cmd_len == 0 || cmd_iova == 0 {
            return Err(HalError::InvalidAlignment);
        }

        let slot = self.cmd_count % NPU_CMD_RING_DEPTH;
        self.cmd_ring[slot] = NpuSubmittedPacket {
            queue_id,
            cmd_iova,
            cmd_len,
            signal_fence,
        };
        self.cmd_count = self.cmd_count.wrapping_add(1);
        self.last_submitted_fence = signal_fence;

        match self.desc.transport {
            NpuTransport::AmdXdnaErtPcie | NpuTransport::QcomFastRpcNspMmio => {
                let wrote_lo =
                    self.mmio_write32(self.desc.regs.cmd_iova_lo_offset, cmd_iova as u32);
                self.mmio_write32(
                    self.desc.regs.cmd_iova_hi_offset,
                    (cmd_iova >> 32) as u32,
                );
                self.mmio_write32(self.desc.regs.cmd_len_offset, cmd_len);
                fence(Ordering::Release);
                let doorbell_word = ((queue_id as u32) << 16) | (signal_fence as u32 & 0xFFFF);
                let wrote_db =
                    self.mmio_write32(self.desc.regs.doorbell_offset, doorbell_word);
                self.doorbell_rings = self.doorbell_rings.wrapping_add(1);
                if !(wrote_lo && wrote_db) {
                    // Detached mode: auto-retire fence cleanly.
                    self.completed_fence = signal_fence;
                }
            }
            NpuTransport::AppleRtkitMmio => {
                let cosched_bit = if self.gpu_coschedule_enabled {
                    1u64 << 48
                } else {
                    0
                };
                let payload = ((ANE_RTKIT_OP_SUBMIT as u64) << 52)
                    | cosched_bit
                    | ((queue_id as u64 & 0xF) << 44)
                    | (cmd_iova & 0x0000_0FFF_FFFF_FFFF);
                let msg = RtkitMsg::new(self.desc.regs.rtkit_app_endpoint, payload);
                self.rtkit_mailbox.send(msg, 10_000)?;
                self.doorbell_rings = self.doorbell_rings.wrapping_add(1);
                if !self.rtkit_mailbox.is_live_mmio() && self.rtkit_mailbox.auto_reply() {
                    self.completed_fence = signal_fence;
                }
            }
        }
        Ok(())
    }

    fn hw_poll_fence(&mut self, _queue_id: u16, fence_val: u64) -> bool {
        match self.desc.transport {
            NpuTransport::AmdXdnaErtPcie | NpuTransport::QcomFastRpcNspMmio => {
                if let (Some(lo), Some(hi)) = (
                    self.mmio_read32(self.desc.regs.fence_lo_offset),
                    self.mmio_read32(self.desc.regs.fence_hi_offset),
                ) {
                    fence(Ordering::Acquire);
                    let hw_fence = ((hi as u64) << 32) | (lo as u64);
                    if hw_fence > self.completed_fence {
                        self.completed_fence = hw_fence;
                    }
                }
            }
            NpuTransport::AppleRtkitMmio => {
                while let Some(msg) = self.rtkit_mailbox.try_recv() {
                    if msg.endpoint() == self.desc.regs.rtkit_app_endpoint
                        && msg.msg_type() == ANE_RTKIT_OP_COMPLETE
                    {
                        let ack_fence = msg.msg0 & 0x000F_FFFF_FFFF_FFFF;
                        if ack_fence > self.completed_fence {
                            self.completed_fence = ack_fence;
                        }
                    }
                }
            }
        }
        self.completed_fence >= fence_val
    }
}

/// Constructs a `UniversalNpuEngine` bound to a live MMIO window (`mmio_va = 0` for detached).
pub const fn new_npu_engine<D: DmaCoherency>(
    desc: &'static NpuChipDescriptor,
    mmio_va: u64,
    mmio_size: usize,
) -> UniversalNpuEngine<D> {
    AccelEngine::new(UniversalNpuHw::new(desc, mmio_va, mmio_size))
}

/// Constructs a detached `UniversalNpuEngine` for offline tests and platform bring-up.
pub const fn new_detached_npu_engine<D: DmaCoherency>(
    desc: &'static NpuChipDescriptor,
) -> UniversalNpuEngine<D> {
    AccelEngine::new(UniversalNpuHw::new_detached(desc))
}
