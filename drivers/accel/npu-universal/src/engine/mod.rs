//! Shared Universal NPU CRTP Hardware Engine (`UniversalNpuHw`, `UniversalNpuEngine<D>`).
//!
//! Unifies firmware header validation, VMO IOVA mapping, command-queue packet submission,
//! RTKit / ERT / FastRPC doorbell dispatch, and timeline fence completion polling across
//! AMD XDNA 2, Apple M5 Max ANE, and Qualcomm Hexagon v79/v73 NPUs.


mod fw;
mod hw;
pub use fw::*;
pub use hw::*;

use crate::profiles::{NpuChipDescriptor, NpuTransport};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::accel_crtp::{AccelEngine};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{
    EP_MGMT, HELLO_ACK, IOP_PWR_STATE_ACK, RTKIT_MAX_VERSION, RTKIT_MIN_VERSION,
    RTKIT_PWR_STATE_ON, RtkitMailbox, RtkitMsg,
};
use kernel_hal::{HalError, PhysAddr};

/// Shared CRTP hardware leaf for all universal NPU accelerators (`AccelKind::Npu`).
pub struct UniversalNpuHw {
    pub(super) desc: &'static NpuChipDescriptor,
    pub(super) mmio: Option<MmioRegion>,
    pub(super) mmio_size: usize,
    pub rtkit_mailbox: RtkitMailbox,
    pub(super) memory_bytes: u64,
    pub(super) firmware_loaded: bool,
    pub(super) firmware_phys: PhysAddr,
    pub(super) firmware_info: Option<NpuFirmwareInfo>,
    pub(super) rtkit_version: u16,
    pub(super) gpu_coschedule_enabled: bool,
    pub(super) iova_mappings: [Option<NpuIovaMapping>; NPU_MAX_IOVA_MAPPINGS],
    pub(super) iova_count: usize,
    pub(super) cmd_ring: [NpuSubmittedPacket; NPU_CMD_RING_DEPTH],
    pub(super) cmd_count: usize,
    pub(super) last_submitted_fence: u64,
    pub(super) completed_fence: u64,
    pub(super) doorbell_rings: u64,
}

/// Universal NPU CRTP Engine (`AccelEngine<UniversalNpuHw, D>`).
pub type UniversalNpuEngine<D> = AccelEngine<UniversalNpuHw, D>;

impl UniversalNpuHw {
    /// Creates a `UniversalNpuHw` bound to an optional mapped MMIO virtual address (`0` = detached).
    pub const fn new(desc: &'static NpuChipDescriptor, mmio_va: u64, mmio_size: usize) -> Self {
        let is_live = mmio_va != 0 && mmio_size > 0;
        let mmio = if is_live {
            Some(MmioRegion::new(mmio_va))
        } else {
            None
        };
        let rtkit_mailbox = if is_live && matches!(desc.transport, NpuTransport::AppleRtkitMmio) {
            RtkitMailbox::new_mmio(mmio_va)
        } else {
            RtkitMailbox::new_detached()
        };
        Self {
            desc,
            mmio,
            mmio_size,
            rtkit_mailbox,
            memory_bytes: desc.default_memory_bytes,
            firmware_loaded: false,
            firmware_phys: PhysAddr::new(0),
            firmware_info: None,
            rtkit_version: 0,
            gpu_coschedule_enabled: desc.gpu_coschedule_supported,
            iova_mappings: [None; NPU_MAX_IOVA_MAPPINGS],
            iova_count: 0,
            cmd_ring: [NpuSubmittedPacket::EMPTY; NPU_CMD_RING_DEPTH],
            cmd_count: 0,
            last_submitted_fence: 0,
            completed_fence: 0,
            doorbell_rings: 0,
        }
    }

    /// Creates a detached `UniversalNpuHw` with automatic mock fence completion for bring-up/tests.
    pub const fn new_detached(desc: &'static NpuChipDescriptor) -> Self {
        Self::new(desc, 0, 0)
    }

    pub const fn descriptor(&self) -> &'static NpuChipDescriptor {
        self.desc
    }

    pub const fn is_live_mmio(&self) -> bool {
        self.mmio.is_some()
    }

    pub const fn is_firmware_loaded(&self) -> bool {
        self.firmware_loaded
    }

    pub const fn firmware_phys(&self) -> PhysAddr {
        self.firmware_phys
    }

    pub const fn firmware_info(&self) -> Option<NpuFirmwareInfo> {
        self.firmware_info
    }

    pub const fn rtkit_version(&self) -> u16 {
        self.rtkit_version
    }

    pub const fn gpu_coschedule_enabled(&self) -> bool {
        self.gpu_coschedule_enabled
    }

    pub const fn doorbell_rings(&self) -> u64 {
        self.doorbell_rings
    }

    pub const fn last_submitted_fence(&self) -> u64 {
        self.last_submitted_fence
    }

    pub const fn completed_fence(&self) -> u64 {
        self.completed_fence
    }

    pub const fn iova_mapping_count(&self) -> usize {
        self.iova_count
    }

    pub const fn submitted_packet_count(&self) -> usize {
        self.cmd_count
    }

    pub fn last_packet(&self) -> Option<NpuSubmittedPacket> {
        if self.cmd_count == 0 {
            return None;
        }
        Some(self.cmd_ring[(self.cmd_count - 1) % NPU_CMD_RING_DEPTH])
    }

    pub fn set_memory_bytes(&mut self, bytes: u64) {
        self.memory_bytes = bytes;
    }

    /// Enables or disables GPU neural-accelerator co-scheduling (supported on Apple M5 Max ANE).
    pub fn set_gpu_coschedule(&mut self, enabled: bool) -> Result<(), HalError> {
        if enabled && !self.desc.gpu_coschedule_supported {
            return Err(HalError::Unsupported);
        }
        self.gpu_coschedule_enabled = enabled;
        Ok(())
    }

    /// Translates a previously mapped device IOVA back to its physical address.
    pub fn translate_iova(&self, dev_iova: u64) -> Option<PhysAddr> {
        for rec in self.iova_mappings[..self.iova_count].iter().flatten() {
            let end = rec.dev_iova.saturating_add(rec.len_bytes as u64);
            if dev_iova >= rec.dev_iova && dev_iova < end {
                let offset = dev_iova - rec.dev_iova;
                return Some(PhysAddr::new(rec.phys_base.as_u64() + offset));
            }
        }
        None
    }

    fn mmio_write32(&self, offset: u64, val: u32) -> bool {
        if let Some(m) = self.mmio
            && (offset as usize) + 4 <= self.mmio_size
        {
            m.write32(offset, val);
            return true;
        }
        false
    }

    fn mmio_read32(&self, offset: u64) -> Option<u32> {
        if let Some(m) = self.mmio
            && (offset as usize) + 4 <= self.mmio_size
        {
            return Some(m.read32(offset));
        }
        None
    }

    /// Executes the Apple Silicon RTKit v12 ANE mailbox boot handshake (`HELLO`, `EPMAP_ACK`,
    /// `STARTEP(ANE)`, `IOP_PWR_STATE(ON)`). Only valid for `NpuTransport::AppleRtkitMmio`.
    pub fn boot_rtkit_mailbox(&mut self, poll_limit: u32) -> Result<u16, HalError> {
        if self.desc.transport != NpuTransport::AppleRtkitMmio {
            return Err(HalError::Unsupported);
        }
        let limit = poll_limit.max(1);
        let auto = !self.rtkit_mailbox.is_live_mmio()
            && self.rtkit_mailbox.auto_reply()
            && self.rtkit_mailbox.rx_pending() == 0;

        self.rtkit_mailbox
            .send(RtkitMsg::hello(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION), limit)?;

        let hello_ack = if auto {
            RtkitMsg::hello_ack(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION)
        } else {
            let msg = self.rtkit_mailbox.recv_blocking(limit)?;
            if msg.endpoint() != EP_MGMT || msg.msg_type() != HELLO_ACK {
                return Err(HalError::Unsupported);
            }
            msg
        };
        let ack_min = (hello_ack.msg0 & 0xFFFF) as u16;
        let ack_max = ((hello_ack.msg0 >> 16) & 0xFFFF) as u16;
        let negotiated = ack_max.min(RTKIT_MAX_VERSION);
        if negotiated < RTKIT_MIN_VERSION || negotiated < ack_min {
            return Err(HalError::Unsupported);
        }

        self.rtkit_mailbox
            .send(RtkitMsg::epmap_ack(0, false), limit)?;
        self.rtkit_mailbox
            .send(RtkitMsg::start_ep(self.desc.regs.rtkit_app_endpoint, true), limit)?;
        self.rtkit_mailbox
            .send(RtkitMsg::iop_pwr_state(RTKIT_PWR_STATE_ON), limit)?;

        if !auto {
            let pwr_ack = self.rtkit_mailbox.recv_blocking(limit)?;
            if pwr_ack.endpoint() != EP_MGMT || pwr_ack.msg_type() != IOP_PWR_STATE_ACK {
                return Err(HalError::Unsupported);
            }
        }

        self.rtkit_version = negotiated;
        Ok(negotiated)
    }

    /// Validates firmware header integrity and stages the firmware physical base to the NPU.
    pub fn load_firmware(
        &mut self,
        fw_bytes: &[u8],
        fw_phys: PhysAddr,
    ) -> Result<NpuFirmwareInfo, HalError> {
        if fw_phys.as_u64() == 0 || (fw_phys.as_u64() & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let info = validate_firmware_header(self.desc, fw_bytes)?;
        match self.desc.transport {
            NpuTransport::AmdXdnaErtPcie | NpuTransport::QcomFastRpcNspMmio => {
                self.mmio_write32(self.desc.regs.fw_base_lo_offset, fw_phys.as_u64() as u32);
                self.mmio_write32(
                    self.desc.regs.fw_base_hi_offset,
                    (fw_phys.as_u64() >> 32) as u32,
                );
                self.mmio_write32(self.desc.regs.fw_len_offset, info.image_size_bytes);
                fence(Ordering::Release);
                self.mmio_write32(self.desc.regs.fw_ctrl_offset, 1);
            }
            NpuTransport::AppleRtkitMmio => {
                let payload = ((ANE_RTKIT_OP_FW_BOOT as u64) << 52)
                    | (fw_phys.as_u64() & 0x000F_FFFF_FFFF_FFFF);
                let msg = RtkitMsg::new(self.desc.regs.rtkit_app_endpoint, payload);
                self.rtkit_mailbox.send(msg, 10_000)?;
            }
        }
        self.firmware_loaded = true;
        self.firmware_phys = fw_phys;
        self.firmware_info = Some(info);
        Ok(info)
    }

    /// Manually advances the completed fence counter (useful for detached/scripted tests).
    pub fn signal_fence_completion(&mut self, fence_val: u64) {
        if fence_val > self.completed_fence {
            self.completed_fence = fence_val;
        }
    }
}

