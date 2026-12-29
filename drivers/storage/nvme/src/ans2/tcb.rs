use crate::{
    NVME_NVM_READ, NVME_NVM_WRITE, NvmeCmd, 
};
use kernel_driver_kit::rtkit_crtp::{
    RtkitEndpointDesc, RtkitHw, RtkitMailbox,
    
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError, PhysAddr};

/// Apple M5 Max ANS2 NVMe MMIO aperture base address (placeholder physical mapping).
pub const ANS2_M5_MAX_MMIO_BASE: u64 = 0x0002_7BCC_0000;
/// Apple M5 Max ANS2 ASC/AKF RTKit Mailbox MMIO base address.
pub const ANS2_M5_MAX_MBOX_BASE: u64 = 0x0002_7BC0_8000;

/// Maximum concurrent hardware tags in the Apple ANS2 NVMMU TCB table.
pub const ANS2_MAX_TAGS: usize = 64;
/// Standard Apple Silicon internal NVMe native LBA block size (4 KiB).
pub const ANS2_DEFAULT_SECTOR_SIZE: u32 = 4096;

/// Apple ANS2 NVMe controller MMIO register offsets.
pub const ANS2_MOD_DEV_SUPPORT: u64 = 0x1004;
pub const ANS2_MAX_PEND_CMDS_CTRL: u64 = 0x1210;
pub const ANS2_BOOT_STATUS: u64 = 0x1300;
pub const ANS2_BOOT_STATUS_OK: u32 = 0xDE71_CE55;

/// Apple ANS2 Linear Submission Queue & Doorbell registers.
pub const ANS2_LINEAR_SQ_CTRL: u64 = 0x24908;
pub const ANS2_LINEAR_SQ_EN: u32 = 1 << 0;
pub const ANS2_LINEAR_ASQ_DB: u64 = 0x2490C;
pub const ANS2_LINEAR_IOSQ_DB: u64 = 0x24910;

/// Apple ANS2 NVMMU Tag Control Block (TCB) table registers.
pub const ANS2_NVMMU_NUM: u64 = 0x28100;
pub const ANS2_NVMMU_BASE_ASQ: u64 = 0x28108;
pub const ANS2_NVMMU_BASE_IOSQ: u64 = 0x28110;
pub const ANS2_NVMMU_TCB_INVAL: u64 = 0x28118;
pub const ANS2_NVMMU_TCB_STAT: u64 = 0x28120;

/// Apple ANS2 TCB DMA flag bits.
pub const ANS2_TCB_DMA_FROM_DEV: u8 = 1 << 6;
pub const ANS2_TCB_DMA_TO_DEV: u8 = 1 << 7;

/// Apple ANS2 RTKit application endpoint ID.
pub const ANS2_RTKIT_EP_NVME: u8 = 0x20;

/// Static RTKit v12 endpoint table for Apple Silicon ANS2 NVMe coprocessor.
pub const ANS2_RTKIT_ENDPOINTS: &[RtkitEndpointDesc] = &[RtkitEndpointDesc {
    id: ANS2_RTKIT_EP_NVME,
    name: "ans2-nvme",
    auto_start: true,
    needs_buffer: false,
}];

/// Apple ANS2 NVMMU Tag Control Block (128 bytes, one per tag `0..ANS2_MAX_TAGS`).
///
/// Mirrors the submitted `NvmeCmd` opcode, command ID, transfer length, PRP1/PRP2 addresses,
/// and inline AES-XTS IV metadata for the Apple ANS2 NVMMU DMA engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ans2Tcb {
    pub opcode: u8,
    pub dma_flags: u8,
    pub slot_id: u8,
    pub reserved0: u8,
    pub cmd_id: u32,
    pub length: u32,
    pub reserved1: u32,
    pub prp1: u64,
    pub prp2: u64,
    pub aes_iv: [u64; 2],
    pub meta_prp: u64,
    pub reserved2: [u64; 9],
}

const _: () = assert!(core::mem::size_of::<Ans2Tcb>() == 128);

impl Ans2Tcb {
    pub const fn zeroed() -> Self {
        Self {
            opcode: 0,
            dma_flags: 0,
            slot_id: 0,
            reserved0: 0,
            cmd_id: 0,
            length: 0,
            reserved1: 0,
            prp1: 0,
            prp2: 0,
            aes_iv: [0; 2],
            meta_prp: 0,
            reserved2: [0; 9],
        }
    }

    /// Populates an ANS2 NVMMU TCB directly from a standard `NvmeCmd` and transfer byte length.
    pub const fn from_nvme_cmd(tag: u8, cmd: &NvmeCmd, byte_len: u32) -> Self {
        let opcode = cmd.opcode();
        let dma_flags = match opcode {
            NVME_NVM_READ | crate::NVME_ADMIN_IDENTIFY => ANS2_TCB_DMA_FROM_DEV,
            NVME_NVM_WRITE => ANS2_TCB_DMA_TO_DEV,
            _ => 0,
        };
        let mut tcb = Self::zeroed();
        tcb.opcode = opcode;
        tcb.dma_flags = dma_flags;
        tcb.slot_id = tag;
        tcb.cmd_id = cmd.cid() as u32;
        tcb.length = byte_len;
        tcb.prp1 = cmd.prp1;
        tcb.prp2 = cmd.prp2;
        tcb.aes_iv = [cmd.cdw10 as u64 | ((cmd.cdw11 as u64) << 32), 0];
        tcb
    }
}

/// Internal RTKit leaf adapter allowing `AppleAns2Hw` to run `RtkitEngine::boot_handshake()`
/// while owning its `RtkitMailbox` directly.
pub(super) struct Ans2RtkitProxy<'a> {
    pub(super) mailbox: &'a mut RtkitMailbox,
    pub(super) next_buf_phys: &'a mut u64,
}

impl DriverMeta for Ans2RtkitProxy<'_> {
    const NAME: &'static str = "apple-ans2-rtkit";
    const KIND: DriverKind = DriverKind::Storage;
}

impl RtkitHw for Ans2RtkitProxy<'_> {
    fn hw_mailbox(&mut self) -> &mut RtkitMailbox {
        self.mailbox
    }

    fn hw_mailbox_ref(&self) -> &RtkitMailbox {
        self.mailbox
    }

    fn hw_endpoints(&self) -> &'static [RtkitEndpointDesc] {
        ANS2_RTKIT_ENDPOINTS
    }

    fn hw_alloc_buffer(&mut self, endpoint: u8, size_pages: u8) -> Result<PhysAddr, HalError> {
        let pages = (size_pages as u64).max(1);
        let base = *self.next_buf_phys;
        if base == 0 {
            // Deterministic synthetic IOVA in detached mode
            let synth = 0x1000_0000u64 + ((endpoint as u64) << 20);
            return Ok(PhysAddr::new(synth));
        }
        *self.next_buf_phys = base.saturating_add(pages * 4096);
        Ok(PhysAddr::new(base))
    }

    fn hw_poll_limit(&self) -> u32 {
        10_000
    }
}

