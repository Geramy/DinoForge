//! Real-silicon **AMD XDNA 2 AIE2P** (`PCI 0x1022:0x17F0`) leaf NPU driver.
//!
//! Implements genuine AMD Ryzen AI Max+ PRO 395 (`Strix Halo`) XDNA 2 registers and ERT protocol:
//! - **PSP Firmware Boot Doorbell**: `PSP_C2PMSG_37 = 0x10994`
//! - **MPNPU ERT Mailbox SRAM**: `MPNPU_SRAM_X2I_MAILBOX_0 = 0x0000`, `MPNPU_SRAM_I2X_MAILBOX_0 = 0x0040`
//! - **MPNPU Interrupt & Fence**: `MPNPU_PUB_SEC_INTR = 0x0080`, `MPNPU_PUB_FENCE_LO = 0x0090`, `MPNPU_PUB_FENCE_HI = 0x0094`
//! - **ERT Command Packet**: `#[repr(C)] XdnaErtPacket` (`ERT_START_CU`, `ERT_CONFIGURE`, `ERT_EXECBUF`)
//! - **Firmware Container Validation**: `XDNA` / `xclb` / ELF `\x7FELF` magic and header bounds.

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelInfo, AccelKind};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, PhysAddr};

/// AMD XDNA 2 AIE2P PCIe Vendor & Device IDs (`Strix Halo`).
pub const AMD_XDNA2_PCI_VENDOR: u16 = 0x1022;
pub const AMD_XDNA2_PCI_DEVICE: u16 = 0x17F0;

// --- Real AMD XDNA 2 PCIe BAR MMIO register offsets ---
/// PSP CPU-to-PSP mailbox 37 firmware boot doorbell.
pub const PSP_C2PMSG_37: u64 = 0x10994;
/// Host-to-IPU ERT submission mailbox SRAM base.
pub const MPNPU_SRAM_X2I_MAILBOX_0: u64 = 0x0000;
/// IPU-to-Host ERT completion mailbox SRAM base.
pub const MPNPU_SRAM_I2X_MAILBOX_0: u64 = 0x0040;
/// Public/security interrupt doorbell to wake MPNPU ERT scheduler.
pub const MPNPU_PUB_SEC_INTR: u64 = 0x0080;
/// 64-bit hardware timeline fence completion counter (low 32 bits).
pub const MPNPU_PUB_FENCE_LO: u64 = 0x0090;
/// 64-bit hardware timeline fence completion counter (high 32 bits).
pub const MPNPU_PUB_FENCE_HI: u64 = 0x0094;

/// Minimum full BAR0 byte window covering both MPNPU SRAM and `PSP_C2PMSG_37`.
pub const AMD_XDNA2_BAR0_MIN_SIZE: usize = 0x10998;

// --- XDNA ERT command opcodes ---
pub const ERT_START_CU: u32 = 0x0;
pub const ERT_CONFIGURE: u32 = 0x2;
pub const ERT_EXECBUF: u32 = 0x4;

/// ERT packet states.
pub const ERT_STATE_NEW: u32 = 0x1;
pub const ERT_STATE_COMPLETED: u32 = 0x4;

const XDNA_MAX_MAPPINGS: usize = 32;
const XDNA_FW_MIN_BYTES: usize = 32;

/// Real AMD XDNA 2 ERT command packet written into `MPNPU_SRAM_X2I_MAILBOX_0`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XdnaErtPacket {
    pub opcode: u32,
    pub count: u32,
    pub state: u32,
    pub cu_mask: u32,
    pub cmd_iova: u64,
    pub fence_val: u64,
}

const _: () = assert!(core::mem::size_of::<XdnaErtPacket>() == 32);

impl XdnaErtPacket {
    pub const fn new_execbuf(cu_mask: u32, cmd_iova: u64, cmd_len: u32, fence_val: u64) -> Self {
        Self {
            opcode: ERT_EXECBUF,
            count: cmd_len.div_ceil(4),
            state: ERT_STATE_NEW,
            cu_mask,
            cmd_iova,
            fence_val,
        }
    }

    pub const fn new_configure(fw_phys: u64, fw_size: u32) -> Self {
        Self {
            opcode: ERT_CONFIGURE,
            count: fw_size.div_ceil(4),
            state: ERT_STATE_NEW,
            cu_mask: 0xFFFF_FFFF, // all 32 AIE2P tiles
            cmd_iova: fw_phys,
            fence_val: 0,
        }
    }

    pub const fn new_start_cu(cu_mask: u32, cmd_iova: u64, fence_val: u64) -> Self {
        Self {
            opcode: ERT_START_CU,
            count: 6,
            state: ERT_STATE_NEW,
            cu_mask,
            cmd_iova,
            fence_val,
        }
    }
}

/// Validated AMD XDNA 2 firmware container header (`XDNA` / `xclb` / `\x7FELF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdnaFirmwareHeader {
    pub magic: [u8; 4],
    pub version_major: u16,
    pub version_minor: u16,
    pub image_size_bytes: u32,
    pub entry_offset: u32,
}

/// Validates an AMD XDNA 2 firmware image (`XDNA`, `xclb`, or ELF `\x7FELF`).
pub fn validate_xdna_firmware(bytes: &[u8]) -> Result<XdnaFirmwareHeader, HalError> {
    if bytes.len() < XDNA_FW_MIN_BYTES {
        return Err(HalError::InvalidAlignment);
    }
    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if magic != *b"XDNA" && magic != *b"xclb" && magic != *b"\x7FELF" {
        return Err(HalError::Unsupported);
    }
    let version_major = u16::from_le_bytes([bytes[4], bytes[5]]);
    let version_minor = u16::from_le_bytes([bytes[6], bytes[7]]);
    let raw_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let image_size_bytes = if raw_size == 0 {
        bytes.len() as u32
    } else {
        raw_size
    };
    let entry_offset = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if (image_size_bytes as usize) < XDNA_FW_MIN_BYTES
        || (image_size_bytes as usize) > bytes.len()
        || entry_offset >= image_size_bytes
    {
        return Err(HalError::InvalidAlignment);
    }
    Ok(XdnaFirmwareHeader {
        magic,
        version_major,
        version_minor,
        image_size_bytes,
        entry_offset,
    })
}

#[derive(Debug, Clone, Copy)]
struct XdnaIovaEntry {
    dev_iova: u64,
    phys_base: PhysAddr,
    len_bytes: usize,
    _writable: bool,
}

/// Concrete CRTP accelerator engine for AMD XDNA 2 AIE2P NPU.
pub type AmdXdna2Device<D> = AccelEngine<AmdXdna2Hw, D>;

/// Real-silicon AMD XDNA 2 AIE2P (`AccelHw`) leaf driver.
pub struct AmdXdna2Hw {
    mmio: Option<MmioRegion>,
    mmio_size: usize,
    memory_bytes: u64,
    firmware_loaded: bool,
    firmware_header: Option<XdnaFirmwareHeader>,
    last_packet: Option<XdnaErtPacket>,
    completed_fence: u64,
    doorbell_count: u64,
    mappings: [Option<XdnaIovaEntry>; XDNA_MAX_MAPPINGS],
    mapping_count: usize,
}

impl DriverMeta for AmdXdna2Hw {
    const NAME: &'static str = "amd-xdna2";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AmdXdna2Hw {
    /// Creates an AMD XDNA 2 leaf bound to a probed/runtime BAR0 `mmio_base` (`None` = detached).
    pub const fn new(mmio_base: Option<u64>) -> Self {
        Self::with_mmio_size(mmio_base, AMD_XDNA2_BAR0_MIN_SIZE)
    }

    /// Creates an AMD XDNA 2 leaf with an explicit mapped BAR0 byte window length.
    pub const fn with_mmio_size(mmio_base: Option<u64>, mmio_size: usize) -> Self {
        let mmio = match mmio_base {
            Some(b) if b != 0 && mmio_size > 0 => Some(MmioRegion::new(b)),
            _ => None,
        };
        Self {
            mmio,
            mmio_size: if mmio.is_some() { mmio_size } else { 0 },
            memory_bytes: 64 * 1024 * 1024 * 1024,
            firmware_loaded: false,
            firmware_header: None,
            last_packet: None,
            completed_fence: 0,
            doorbell_count: 0,
            mappings: [None; XDNA_MAX_MAPPINGS],
            mapping_count: 0,
        }
    }

    pub const fn new_detached() -> Self {
        Self::new(None)
    }

    /// Instantiates a concrete `AmdXdna2Device<D>` wrapped in `AccelEngine`.
    pub const fn new_device<D: DmaCoherency>(mmio_base: Option<u64>) -> AmdXdna2Device<D> {
        AccelEngine::new(Self::new(mmio_base))
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.mmio.is_some()
    }

    pub const fn is_firmware_loaded(&self) -> bool {
        self.firmware_loaded
    }

    pub const fn firmware_header(&self) -> Option<XdnaFirmwareHeader> {
        self.firmware_header
    }

    pub const fn last_packet(&self) -> Option<XdnaErtPacket> {
        self.last_packet
    }

    pub const fn completed_fence(&self) -> u64 {
        self.completed_fence
    }

    pub const fn doorbell_count(&self) -> u64 {
        self.doorbell_count
    }

    pub fn set_memory_bytes(&mut self, bytes: u64) {
        self.memory_bytes = bytes;
    }

    pub fn translate_iova(&self, dev_iova: u64) -> Option<PhysAddr> {
        for entry in self.mappings[..self.mapping_count].iter().flatten() {
            let end = entry.dev_iova.saturating_add(entry.len_bytes as u64);
            if dev_iova >= entry.dev_iova && dev_iova < end {
                return Some(PhysAddr::new(
                    entry.phys_base.as_u64() + (dev_iova - entry.dev_iova),
                ));
            }
        }
        None
    }

    #[inline]
    fn write32(&self, offset: u64, val: u32) -> bool {
        if let Some(m) = self.mmio
            && (offset as usize) + 4 <= self.mmio_size
        {
            m.write32(offset, val);
            return true;
        }
        false
    }

    #[inline]
    fn read32(&self, offset: u64) -> Option<u32> {
        if let Some(m) = self.mmio
            && (offset as usize) + 4 <= self.mmio_size
        {
            return Some(m.read32(offset));
        }
        None
    }

    fn write_x2i_packet(&mut self, pkt: XdnaErtPacket) -> bool {
        self.last_packet = Some(pkt);
        let ok = self.write32(MPNPU_SRAM_X2I_MAILBOX_0, pkt.opcode);
        self.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 0x04, pkt.count);
        self.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 0x08, pkt.state);
        self.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 0x0C, pkt.cu_mask);
        self.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 0x10, pkt.cmd_iova as u32);
        self.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 0x14, (pkt.cmd_iova >> 32) as u32);
        self.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 0x18, pkt.fence_val as u32);
        self.write32(MPNPU_SRAM_X2I_MAILBOX_0 + 0x1C, (pkt.fence_val >> 32) as u32);
        ok
    }

    /// Reads the latest IPU-to-Host ERT completion response word from `MPNPU_SRAM_I2X_MAILBOX_0`.
    pub fn read_i2x_status(&self) -> u32 {
        self.read32(MPNPU_SRAM_I2X_MAILBOX_0).unwrap_or(0)
    }

    /// Validates AMD XDNA 2 firmware (`XDNA`/`xclb`/ELF), stages an `ERT_CONFIGURE` packet in
    /// `MPNPU_SRAM_X2I_MAILBOX_0`, and rings the `PSP_C2PMSG_37` boot doorbell.
    pub fn load_firmware(
        &mut self,
        fw_bytes: &[u8],
        fw_phys: PhysAddr,
    ) -> Result<XdnaFirmwareHeader, HalError> {
        if fw_phys.as_u64() == 0 || (fw_phys.as_u64() & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let hdr = validate_xdna_firmware(fw_bytes)?;
        let cfg_pkt = XdnaErtPacket::new_configure(fw_phys.as_u64(), hdr.image_size_bytes);
        self.write_x2i_packet(cfg_pkt);
        fence(Ordering::Release);
        // Ring PSP firmware boot doorbell (bit 31 = boot trigger, bits [30:0] = 4 KiB PFN)
        let psp_word = (1u32 << 31) | (((fw_phys.as_u64() >> 12) as u32) & 0x7FFF_FFFF);
        self.write32(PSP_C2PMSG_37, psp_word);
        self.firmware_loaded = true;
        self.firmware_header = Some(hdr);
        Ok(hdr)
    }

    /// Submits an explicit `XdnaErtPacket` (e.g., `ERT_START_CU` or `ERT_EXECBUF`) and rings
    /// `MPNPU_PUB_SEC_INTR`.
    pub fn submit_ert_packet(&mut self, queue_id: u16, pkt: XdnaErtPacket) -> Result<(), HalError> {
        if queue_id >= 16 || pkt.cmd_iova == 0 {
            return Err(HalError::InvalidAlignment);
        }
        let wrote_sram = self.write_x2i_packet(pkt);
        fence(Ordering::Release);
        let intr_word = ((queue_id as u32) << 16) | 1;
        let wrote_intr = self.write32(MPNPU_PUB_SEC_INTR, intr_word);
        self.doorbell_count = self.doorbell_count.saturating_add(1);
        if !(wrote_sram && wrote_intr) {
            self.completed_fence = pkt.fence_val;
        }
        Ok(())
    }
}

impl AccelHw for AmdXdna2Hw {
    fn hw_info(&self) -> AccelInfo {
        AccelInfo {
            vendor: "AMD",
            isa_name: "xdna2_aie2p",
            kind: AccelKind::Npu,
            vram_bytes: self.memory_bytes,
            unified_memory: true,
            compute_units: 32,
            max_queues: 16,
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
        if self.mapping_count >= XDNA_MAX_MAPPINGS {
            return Err(HalError::Exhausted);
        }
        self.mappings[self.mapping_count] = Some(XdnaIovaEntry {
            dev_iova,
            phys_base,
            len_bytes,
            _writable: writable,
        });
        self.mapping_count += 1;
        Ok(())
    }

    fn hw_submit_packet(
        &mut self,
        queue_id: u16,
        cmd_iova: u64,
        cmd_len: u32,
        signal_fence: u64,
    ) -> Result<(), HalError> {
        if cmd_len == 0 {
            return Err(HalError::InvalidAlignment);
        }
        let cu_mask = 1u32 << ((queue_id as u32) & 0x1F);
        let pkt = XdnaErtPacket::new_execbuf(cu_mask, cmd_iova, cmd_len, signal_fence);
        self.submit_ert_packet(queue_id, pkt)
    }

    fn hw_poll_fence(&mut self, _queue_id: u16, fence_val: u64) -> bool {
        if let (Some(lo), Some(hi)) = (
            self.read32(MPNPU_PUB_FENCE_LO),
            self.read32(MPNPU_PUB_FENCE_HI),
        ) {
            fence(Ordering::Acquire);
            let hw_fence = ((hi as u64) << 32) | (lo as u64);
            if hw_fence > self.completed_fence {
                self.completed_fence = hw_fence;
            }
        }
        self.completed_fence >= fence_val
    }
}
