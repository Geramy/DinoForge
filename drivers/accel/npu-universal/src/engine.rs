//! Shared Universal NPU CRTP Hardware Engine (`UniversalNpuHw`, `UniversalNpuEngine<D>`).
//!
//! Unifies firmware header validation, VMO IOVA mapping, command-queue packet submission,
//! RTKit / ERT / FastRPC doorbell dispatch, and timeline fence completion polling across
//! AMD XDNA 2, Apple M5 Max ANE, and Qualcomm Hexagon v79/v73 NPUs.

use crate::profiles::{NpuChipDescriptor, NpuFirmwareFormat, NpuTransport};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelInfo, AccelKind};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{
    EP_MGMT, HELLO_ACK, IOP_PWR_STATE_ACK, RTKIT_MAX_VERSION, RTKIT_MIN_VERSION,
    RTKIT_PWR_STATE_ON, RtkitMailbox, RtkitMsg,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, PhysAddr};

/// Minimum valid NPU firmware header size in bytes.
pub const NPU_FW_MIN_HEADER_BYTES: usize = 32;
/// Maximum tracked VMO -> IOVA mappings inside `UniversalNpuHw`.
pub const NPU_MAX_IOVA_MAPPINGS: usize = 32;
/// Maximum command packets recorded in the submission shadow ring.
pub const NPU_CMD_RING_DEPTH: usize = 32;

/// Recognized 4-byte firmware header magics.
pub const MAGIC_AMD_XDNA: [u8; 4] = *b"XDNA";
pub const MAGIC_AMD_XCLBIN: [u8; 4] = *b"xclb";
pub const MAGIC_ELF: [u8; 4] = *b"\x7FELF";
pub const MAGIC_APPLE_ANE5: [u8; 4] = *b"ANE5";
pub const MAGIC_APPLE_IM4P: [u8; 4] = *b"IM4P";
pub const MAGIC_MACHO_64_LE: [u8; 4] = [0xCF, 0xFA, 0xED, 0xFE];
pub const MAGIC_QCOM_MBN0: [u8; 4] = *b"MBN0";

/// RTKit ANE command opcode encoded in bits `[59:52]` of `msg0`.
pub const ANE_RTKIT_OP_SUBMIT: u8 = 0x10;
pub const ANE_RTKIT_OP_COMPLETE: u8 = 0x11;
pub const ANE_RTKIT_OP_FW_BOOT: u8 = 0x12;

/// Validated metadata extracted from an NPU firmware header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpuFirmwareInfo {
    pub format: NpuFirmwareFormat,
    pub magic: [u8; 4],
    pub version_major: u16,
    pub version_minor: u16,
    pub image_size_bytes: u32,
    pub entry_offset: u32,
}

/// Active VMO -> device IOVA mapping entry tracked by `UniversalNpuHw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpuIovaMapping {
    pub dev_iova: u64,
    pub phys_base: PhysAddr,
    pub len_bytes: usize,
    pub writable: bool,
}

/// Recorded NPU command packet submission entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpuSubmittedPacket {
    pub queue_id: u16,
    pub cmd_iova: u64,
    pub cmd_len: u32,
    pub signal_fence: u64,
}

impl NpuSubmittedPacket {
    pub const EMPTY: Self = Self {
        queue_id: 0,
        cmd_iova: 0,
        cmd_len: 0,
        signal_fence: 0,
    };
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

/// Validates an NPU firmware image header against the target chip's `NpuFirmwareFormat`.
///
/// Header layout (32 bytes minimum, little-endian):
/// - `0x00..0x04`: format magic (`XDNA`/`xclb`/`\x7FELF`, `ANE5`/`IM4P`/`\xCF\xFA\xED\xFE`, or `\x7FELF`/`MBN0`)
/// - `0x04..0x06`: `version_major`
/// - `0x06..0x08`: `version_minor`
/// - `0x08..0x0C`: `image_size_bytes` (must be `>= 32` and `<= bytes.len()`; `0` defaults to `bytes.len()`)
/// - `0x0C..0x10`: `entry_offset` (must be `< image_size_bytes`)
pub fn validate_firmware_header(
    desc: &NpuChipDescriptor,
    bytes: &[u8],
) -> Result<NpuFirmwareInfo, HalError> {
    if bytes.len() < NPU_FW_MIN_HEADER_BYTES {
        return Err(HalError::InvalidAlignment);
    }
    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let magic_ok = match desc.fw_format {
        NpuFirmwareFormat::AmdXdnaSbin => {
            magic == MAGIC_AMD_XDNA || magic == MAGIC_AMD_XCLBIN || magic == MAGIC_ELF
        }
        NpuFirmwareFormat::AppleAneMachO => {
            magic == MAGIC_APPLE_ANE5 || magic == MAGIC_APPLE_IM4P || magic == MAGIC_MACHO_64_LE
        }
        NpuFirmwareFormat::QualcommCdspMbn => magic == MAGIC_ELF || magic == MAGIC_QCOM_MBN0,
    };
    if !magic_ok {
        return Err(HalError::Unsupported);
    }

    let version_major = read_u16_le(bytes, 0x04);
    let version_minor = read_u16_le(bytes, 0x06);
    let raw_size = read_u32_le(bytes, 0x08);
    let image_size_bytes = if raw_size == 0 {
        bytes.len() as u32
    } else {
        raw_size
    };
    let entry_offset = read_u32_le(bytes, 0x0C);

    if (image_size_bytes as usize) < NPU_FW_MIN_HEADER_BYTES
        || (image_size_bytes as usize) > bytes.len()
        || entry_offset >= image_size_bytes
    {
        return Err(HalError::InvalidAlignment);
    }

    Ok(NpuFirmwareInfo {
        format: desc.fw_format,
        magic,
        version_major,
        version_minor,
        image_size_bytes,
        entry_offset,
    })
}

/// Shared CRTP hardware leaf for all universal NPU accelerators (`AccelKind::Npu`).
pub struct UniversalNpuHw {
    desc: &'static NpuChipDescriptor,
    mmio: Option<MmioRegion>,
    mmio_size: usize,
    pub rtkit_mailbox: RtkitMailbox,
    memory_bytes: u64,
    firmware_loaded: bool,
    firmware_phys: PhysAddr,
    firmware_info: Option<NpuFirmwareInfo>,
    rtkit_version: u16,
    gpu_coschedule_enabled: bool,
    iova_mappings: [Option<NpuIovaMapping>; NPU_MAX_IOVA_MAPPINGS],
    iova_count: usize,
    cmd_ring: [NpuSubmittedPacket; NPU_CMD_RING_DEPTH],
    cmd_count: usize,
    last_submitted_fence: u64,
    completed_fence: u64,
    doorbell_rings: u64,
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
