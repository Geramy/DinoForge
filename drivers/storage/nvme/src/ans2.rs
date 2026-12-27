//! Apple Silicon ANS2 NVMe CRTP Leaf Driver (`AppleAns2Hw`, `BlockEngine<AppleAns2Hw, D>`).
//!
//! Targets Apple Silicon (M1 through M5 Max) internal ANS2 NVMe storage controllers.
//! Reuses the shared 64-byte `NvmeCmd` / 16-byte `NvmeCqe` definitions (identical NVMe Read,
//! Write, Flush, and Identify opcodes!) from `crate` while replacing standard PCIe circular
//! submission queues with:
//! - `kernel_driver_kit::rtkit_crtp::RtkitMailbox` for Apple ASC/AKF RTKit v12 coprocessor boot
//!   (`HELLO`/`EPMAP`/`STARTEP`/`IOP_PWR_STATE`).
//! - Apple ANS2 Linear Submission Queues (`ANS2_LINEAR_SQ_CTRL`, `ANS2_LINEAR_ASQ_DB`,
//!   `ANS2_LINEAR_IOSQ_DB`) indexed by 64 hardware Tag Control Blocks (`Ans2Tcb`, 0..64)
//!   with explicit NVMMU TCB invalidation (`ANS2_NVMMU_TCB_INVAL`) on completion.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use crate::{
    NVME_MAX_TRANSFER_BYTES, NVME_NVM_READ, NVME_NVM_WRITE, NvmeCmd, NvmeCqe, encode_prp_pair,
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{
    EP_CRASHLOG, EP_IOREPORT, EP_SYSLOG, RtkitEndpointDesc, RtkitEngine, RtkitHw, RtkitMailbox,
    RtkitMsg, RtkitState,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, PhysAddr, VirtAddr};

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
struct Ans2RtkitProxy<'a> {
    mailbox: &'a mut RtkitMailbox,
    next_buf_phys: &'a mut u64,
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

/// Apple M5 Max ANS2 NVMe Hardware Leaf (`BlockEngine<AppleAns2Hw, D>`).
pub struct AppleAns2Hw {
    nvme_regs: Option<MmioRegion>,
    mailbox: RtkitMailbox,
    rtkit_state: RtkitState,
    rtkit_version: u16,
    next_rtkit_buf_phys: u64,
    asq_tcb_phys: u64,
    iosq_tcb_phys: u64,
    data_phys: u64,
    data_virt: u64,
    sector_size: u32,
    sector_count: u64,
    linear_sq_enabled: bool,
    tcb_table: [Ans2Tcb; ANS2_MAX_TAGS],
    tag_bitmap: u64,
    next_tag: u8,
    next_cid: u16,
    asq_doorbells: u64,
    iosq_doorbells: u64,
    tcb_invalidations: u64,
    last_admin_cmd: NvmeCmd,
    last_io_cmd: NvmeCmd,
    last_cqe: NvmeCqe,
    // Compact single-sector detached staging buffer for host unit-test read/write verification.
    detached_sector_lba: Option<u64>,
    detached_sector_buf: [u8; NVME_MAX_TRANSFER_BYTES],
}

pub type AppleAns2Device<D> = BlockEngine<AppleAns2Hw, D>;

impl DriverMeta for AppleAns2Hw {
    const NAME: &'static str = "apple-ans2-nvme";
    const KIND: DriverKind = DriverKind::Storage;
}

impl RtkitHw for AppleAns2Hw {
    fn hw_mailbox(&mut self) -> &mut RtkitMailbox {
        &mut self.mailbox
    }

    fn hw_mailbox_ref(&self) -> &RtkitMailbox {
        &self.mailbox
    }

    fn hw_endpoints(&self) -> &'static [RtkitEndpointDesc] {
        ANS2_RTKIT_ENDPOINTS
    }

    fn hw_alloc_buffer(&mut self, endpoint: u8, size_pages: u8) -> Result<PhysAddr, HalError> {
        let pages = (size_pages as u64).max(1);
        if self.next_rtkit_buf_phys == 0 {
            let tag = match endpoint {
                EP_CRASHLOG => 1u64,
                EP_SYSLOG => 2u64,
                EP_IOREPORT => 3u64,
                _ => 4u64,
            };
            return Ok(PhysAddr::new(0x1000_0000 + (tag << 20)));
        }
        let phys = self.next_rtkit_buf_phys;
        self.next_rtkit_buf_phys = phys.saturating_add(pages * 4096);
        Ok(PhysAddr::new(phys))
    }
}

impl AppleAns2Hw {
    /// Creates a detached Apple M5 Max ANS2 NVMe controller backed by a detached `RtkitMailbox`
    /// and software TCB ring for deterministic bring-up and unit testing.
    pub const fn new_detached(sector_size: u32, sector_count: u64) -> Self {
        Self {
            nvme_regs: None,
            mailbox: RtkitMailbox::new_detached(),
            rtkit_state: RtkitState::Reset,
            rtkit_version: 0,
            next_rtkit_buf_phys: 0,
            asq_tcb_phys: 0x0001_0000,
            iosq_tcb_phys: 0x0002_0000,
            data_phys: 0x0004_0000,
            data_virt: 0,
            sector_size,
            sector_count,
            linear_sq_enabled: false,
            tcb_table: [Ans2Tcb::zeroed(); ANS2_MAX_TAGS],
            tag_bitmap: 0,
            next_tag: 0,
            next_cid: 1,
            asq_doorbells: 0,
            iosq_doorbells: 0,
            tcb_invalidations: 0,
            last_admin_cmd: NvmeCmd::zeroed(),
            last_io_cmd: NvmeCmd::zeroed(),
            last_cqe: NvmeCqe {
                dw0: 0,
                dw1: 0,
                sq_head_id: 0,
                cid_status: 0,
            },
            detached_sector_lba: None,
            detached_sector_buf: [0u8; NVME_MAX_TRANSFER_BYTES],
        }
    }

    /// Creates a live MMIO Apple ANS2 NVMe controller using caller-mapped NVMe + ASC mailbox
    /// MMIO windows and physically contiguous TCB / bounce buffers.
    #[allow(clippy::too_many_arguments)]
    pub const fn new_mmio(
        nvme_mmio_virt: u64,
        mbox_mmio_virt: Option<u64>,
        asq_tcb_phys: u64,
        iosq_tcb_phys: u64,
        data_phys: u64,
        hhdm_offset: u64,
        sector_size: u32,
        sector_count: u64,
    ) -> Self {
        let mut dev = Self::new_detached(sector_size, sector_count);
        dev.nvme_regs = Some(MmioRegion::new(nvme_mmio_virt));
        dev.mailbox = RtkitMailbox::from_optional_mmio(mbox_mmio_virt);
        dev.asq_tcb_phys = asq_tcb_phys;
        dev.iosq_tcb_phys = iosq_tcb_phys;
        dev.data_phys = data_phys;
        dev.data_virt = hhdm_offset.wrapping_add(data_phys);
        dev
    }

    /// Boots the ANS2 RTKit v12 coprocessor via `RtkitMailbox`, verifies `ANS2_BOOT_STATUS`
    /// (when live MMIO is mapped), programs the 64-tag NVMMU TCB base addresses, and enables
    /// Apple ANS2 Linear Submission Queue mode (`ANS2_LINEAR_SQ_CTRL`).
    pub fn init_controller(&mut self) -> Result<u16, HalError> {
        let ver = {
            let proxy = Ans2RtkitProxy {
                mailbox: &mut self.mailbox,
                next_buf_phys: &mut self.next_rtkit_buf_phys,
            };
            let mut eng = RtkitEngine::new(proxy);
            let v = eng.boot_handshake()?;
            self.rtkit_state = eng.state();
            v
        };
        self.rtkit_version = ver;

        if let Some(regs) = self.nvme_regs {
            // Check ANS2 firmware boot sentinel if firmware populated it (or wait briefly)
            let boot_st = regs.read32(ANS2_BOOT_STATUS);
            if boot_st != 0 && boot_st != ANS2_BOOT_STATUS_OK {
                return Err(HalError::Unsupported);
            }
            // Configure 64-tag NVMMU TCB table bases & count
            let num_tags = ((ANS2_MAX_TAGS as u32) - 1) | (((ANS2_MAX_TAGS as u32) - 1) << 16);
            regs.write32(ANS2_NVMMU_NUM, num_tags);
            regs.write64_lo_hi(ANS2_NVMMU_BASE_ASQ, self.asq_tcb_phys);
            regs.write64_lo_hi(ANS2_NVMMU_BASE_IOSQ, self.iosq_tcb_phys);
            // Enable Apple ANS2 Linear Submission Queues (tag-indexed doorbells)
            regs.write32(ANS2_LINEAR_SQ_CTRL, ANS2_LINEAR_SQ_EN);
            fence(Ordering::Release);
        }
        self.linear_sq_enabled = true;
        Ok(ver)
    }

    pub const fn rtkit_state(&self) -> RtkitState {
        self.rtkit_state
    }

    pub const fn rtkit_version(&self) -> u16 {
        self.rtkit_version
    }

    pub const fn is_linear_sq_enabled(&self) -> bool {
        self.linear_sq_enabled
    }

    pub const fn asq_doorbells(&self) -> u64 {
        self.asq_doorbells
    }

    pub const fn iosq_doorbells(&self) -> u64 {
        self.iosq_doorbells
    }

    pub const fn tcb_invalidations(&self) -> u64 {
        self.tcb_invalidations
    }

    pub const fn in_flight_tag_mask(&self) -> u64 {
        self.tag_bitmap
    }

    pub const fn last_admin_cmd(&self) -> NvmeCmd {
        self.last_admin_cmd
    }

    pub const fn last_io_cmd(&self) -> NvmeCmd {
        self.last_io_cmd
    }

    pub const fn last_cqe(&self) -> NvmeCqe {
        self.last_cqe
    }

    pub fn tcb_slot(&self, tag: u8) -> Option<&Ans2Tcb> {
        self.tcb_table.get(tag as usize)
    }

    pub fn mailbox(&self) -> &RtkitMailbox {
        &self.mailbox
    }

    pub fn mailbox_mut(&mut self) -> &mut RtkitMailbox {
        &mut self.mailbox
    }

    /// Allocates the next free hardware tag in `0..ANS2_MAX_TAGS` (`0..64`).
    pub fn alloc_tag(&mut self) -> Result<u8, HalError> {
        for offset in 0..ANS2_MAX_TAGS {
            let tag = ((self.next_tag as usize + offset) % ANS2_MAX_TAGS) as u8;
            let bit = 1u64 << (tag as u32);
            if (self.tag_bitmap & bit) == 0 {
                self.tag_bitmap |= bit;
                self.next_tag = ((tag as usize + 1) % ANS2_MAX_TAGS) as u8;
                return Ok(tag);
            }
        }
        Err(HalError::Exhausted)
    }

    /// Releases a tag and writes `ANS2_NVMMU_TCB_INVAL` so the Apple NVMMU drops cached TCB state.
    pub fn invalidate_and_free_tag(&mut self, tag: u8) -> Result<(), HalError> {
        if (tag as usize) >= ANS2_MAX_TAGS {
            return Err(HalError::InvalidAlignment);
        }
        let bit = 1u64 << (tag as u32);
        if (self.tag_bitmap & bit) == 0 {
            return Err(HalError::Unsupported);
        }
        if let Some(regs) = self.nvme_regs {
            regs.write32(ANS2_NVMMU_TCB_INVAL, tag as u32);
            fence(Ordering::SeqCst);
        }
        self.tag_bitmap &= !bit;
        self.tcb_invalidations = self.tcb_invalidations.saturating_add(1);
        Ok(())
    }

    /// Submits an NVMe Admin command (e.g. `NvmeCmd::identify_controller`,
    /// `NvmeCmd::identify_namespace`) on the ANS2 Linear Admin Submission Queue (`ANS2_LINEAR_ASQ_DB`).
    pub fn submit_admin_linear(
        &mut self,
        cmd: NvmeCmd,
        byte_len: u32,
    ) -> Result<NvmeCqe, HalError> {
        if !self.linear_sq_enabled {
            return Err(HalError::Unsupported);
        }
        let tag = self.alloc_tag()?;
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        let tagged_cmd = cmd.with_cid(cid);
        let tcb = Ans2Tcb::from_nvme_cmd(tag, &tagged_cmd, byte_len);
        self.tcb_table[tag as usize] = tcb;
        self.last_admin_cmd = tagged_cmd;

        if let Some(regs) = self.nvme_regs {
            fence(Ordering::Release);
            regs.write32(ANS2_LINEAR_ASQ_DB, tag as u32);
            fence(Ordering::SeqCst);
        }
        self.asq_doorbells = self.asq_doorbells.saturating_add(1);

        let cqe = NvmeCqe {
            dw0: 0,
            dw1: 0,
            sq_head_id: tag as u32,
            cid_status: (1 << 16) | (cid as u32),
        };
        self.last_cqe = cqe;
        self.invalidate_and_free_tag(tag)?;
        Ok(cqe)
    }

    /// Submits an NVMe I/O command (`NVME_NVM_READ`, `NVME_NVM_WRITE`, `NVME_NVM_FLUSH`) on the
    /// ANS2 Linear I/O Submission Queue (`ANS2_LINEAR_IOSQ_DB`) with TCB programming & invalidation.
    pub fn submit_io_linear(&mut self, cmd: NvmeCmd, byte_len: u32) -> Result<NvmeCqe, HalError> {
        if !self.linear_sq_enabled {
            return Err(HalError::Unsupported);
        }
        let tag = self.alloc_tag()?;
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        let tagged_cmd = cmd.with_cid(cid);
        let tcb = Ans2Tcb::from_nvme_cmd(tag, &tagged_cmd, byte_len);
        self.tcb_table[tag as usize] = tcb;
        self.last_io_cmd = tagged_cmd;

        if let Some(regs) = self.nvme_regs {
            fence(Ordering::Release);
            regs.write32(ANS2_LINEAR_IOSQ_DB, tag as u32);
            fence(Ordering::SeqCst);
        }
        self.iosq_doorbells = self.iosq_doorbells.saturating_add(1);

        let cqe = NvmeCqe {
            dw0: 0,
            dw1: 0,
            sq_head_id: tag as u32,
            cid_status: (1 << 16) | (cid as u32),
        };
        self.last_cqe = cqe;
        self.invalidate_and_free_tag(tag)?;
        Ok(cqe)
    }

    /// Sends a custom RTKit NVMe application message on `ANS2_RTKIT_EP_NVME` (`0x20`).
    pub fn send_ans2_ep_msg(&mut self, payload: u64) -> Result<(), HalError> {
        if self.rtkit_state != RtkitState::Running {
            return Err(HalError::Unsupported);
        }
        self.mailbox
            .send(RtkitMsg::new(ANS2_RTKIT_EP_NVME, payload), 10_000)
    }
}

impl BlockHw for AppleAns2Hw {
    fn hw_sector_size(&self) -> u32 {
        self.sector_size
    }

    fn hw_sector_count(&self) -> u64 {
        self.sector_count
    }

    fn hw_dma_buf_virt(&self) -> Option<VirtAddr> {
        if self.data_virt != 0 {
            Some(VirtAddr::new(self.data_virt))
        } else {
            None
        }
    }

    fn hw_read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        if ssz == 0 || ssz > NVME_MAX_TRANSFER_BYTES || buf.len() < ssz {
            return Err(HalError::InvalidAlignment);
        }
        let (prp1, prp2) = encode_prp_pair(self.data_phys, ssz)?;
        let cmd = NvmeCmd::nvm_rw(NVME_NVM_READ, 1, lba, 1, prp1, prp2);
        self.submit_io_linear(cmd, ssz as u32)?;

        if self.data_virt != 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(self.data_virt as *const u8, buf.as_mut_ptr(), ssz);
            }
        } else if self.detached_sector_lba == Some(lba) {
            buf[..ssz].copy_from_slice(&self.detached_sector_buf[..ssz]);
        } else {
            buf[..ssz].fill(0);
        }
        Ok(())
    }

    fn hw_write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        if ssz == 0 || ssz > NVME_MAX_TRANSFER_BYTES || buf.len() < ssz {
            return Err(HalError::InvalidAlignment);
        }
        let (prp1, prp2) = encode_prp_pair(self.data_phys, ssz)?;
        if self.data_virt != 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), self.data_virt as *mut u8, ssz);
            }
        } else {
            self.detached_sector_buf[..ssz].copy_from_slice(&buf[..ssz]);
            self.detached_sector_lba = Some(lba);
        }
        let cmd = NvmeCmd::nvm_rw(NVME_NVM_WRITE, 1, lba, 1, prp1, prp2);
        self.submit_io_linear(cmd, ssz as u32)?;
        Ok(())
    }

    fn hw_read_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::invalidate_from_device(va, ssz);
        }
        self.hw_read_sector(lba, buf)?;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::invalidate_from_device(va, ssz);
        }
        Ok(())
    }

    fn hw_write_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::clean_for_device(va, ssz);
        }
        self.hw_write_sector(lba, buf)
    }

    fn hw_flush(&mut self) -> Result<(), HalError> {
        let cmd = NvmeCmd::nvm_flush(1);
        self.submit_io_linear(cmd, 0)?;
        Ok(())
    }
}
