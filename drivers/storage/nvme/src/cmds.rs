//! NVMe 1.4/2.0 register offsets, command opcodes, SQE/CQE descriptors, and PRP math.

use kernel_hal::HalError;

pub const QUEUE_DEPTH: usize = 16;
pub const NVME_PAGE_SIZE: usize = 4096;
pub const NVME_MAX_TRANSFER_BYTES: usize = 4096;

// NVMe Controller Register offsets
pub const NVME_REG_CAP: u64 = 0x00;
pub const NVME_REG_VS: u64 = 0x08;
pub const NVME_REG_INTMS: u64 = 0x0C;
pub const NVME_REG_INTMC: u64 = 0x10;
pub const NVME_REG_CC: u64 = 0x14;
pub const NVME_REG_CSTS: u64 = 0x1C;
pub const NVME_REG_AQA: u64 = 0x24;
pub const NVME_REG_ASQ: u64 = 0x28;
pub const NVME_REG_ACQ: u64 = 0x30;

// NVMe CDW0 PSDT (PRP or SGL for Data Transfer) bits [15:14]
pub const NVME_PSDT_PRP: u32 = 0 << 14;
pub const NVME_PSDT_SGL_CONTIG: u32 = 1 << 14;

/// NVMe 1.4/2.0 Scatter Gather List (SGL) 16-byte descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSglDesc {
    pub addr: u64,
    pub length: u32,
    pub rsvd: [u8; 3],
    pub sgl_id: u8,
}

const _: () = assert!(core::mem::size_of::<NvmeSglDesc>() == 16);

impl NvmeSglDesc {
    /// SGL Data Block Descriptor (`type = 0x0`, `subtype = 0x0`).
    pub const fn data_block(addr: u64, length: u32) -> Self {
        Self {
            addr,
            length,
            rsvd: [0; 3],
            sgl_id: 0x00,
        }
    }

    #[inline]
    pub const fn descriptor_type(&self) -> u8 {
        self.sgl_id >> 4
    }
}

// CSTS register bits
pub const NVME_CSTS_RDY: u32 = 1 << 0;
pub const NVME_CSTS_CFS: u32 = 1 << 1;

// Admin Command opcodes
pub const NVME_ADMIN_CREATE_IOSQ: u8 = 0x01;
pub const NVME_ADMIN_CREATE_IOCQ: u8 = 0x05;
pub const NVME_ADMIN_IDENTIFY: u8 = 0x06;
pub const NVME_ADMIN_SET_FEATURES: u8 = 0x09;

// Admin Feature Identifiers
pub const NVME_FEAT_NUMBER_OF_QUEUES: u8 = 0x07;

// NVM Command Set opcodes
pub const NVME_NVM_FLUSH: u8 = 0x00;
pub const NVME_NVM_WRITE: u8 = 0x01;
pub const NVME_NVM_READ: u8 = 0x02;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCmd {
    pub cdw0: u32,
    pub nsid: u32,
    pub rsvd2: u64,
    pub mptr: u64,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

const _: () = assert!(core::mem::size_of::<NvmeCmd>() == 64);

impl NvmeCmd {
    pub const fn zeroed() -> Self {
        Self {
            cdw0: 0,
            nsid: 0,
            rsvd2: 0,
            mptr: 0,
            prp1: 0,
            prp2: 0,
            cdw10: 0,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        }
    }

    pub const fn with_opcode(opcode: u8) -> Self {
        let mut cmd = Self::zeroed();
        cmd.cdw0 = opcode as u32;
        cmd
    }

    pub const fn with_cid(mut self, cid: u16) -> Self {
        self.cdw0 = (self.cdw0 & 0xFFFF) | ((cid as u32) << 16);
        self
    }

    pub const fn opcode(&self) -> u8 {
        (self.cdw0 & 0xFF) as u8
    }

    pub const fn cid(&self) -> u16 {
        ((self.cdw0 >> 16) & 0xFFFF) as u16
    }

    pub const fn identify_controller(prp1: u64) -> Self {
        let mut cmd = Self::with_opcode(NVME_ADMIN_IDENTIFY);
        cmd.nsid = 0;
        cmd.prp1 = prp1;
        cmd.cdw10 = 1; // CNS = 1 (Identify Controller)
        cmd
    }

    pub const fn identify_namespace(nsid: u32, prp1: u64) -> Self {
        let mut cmd = Self::with_opcode(NVME_ADMIN_IDENTIFY);
        cmd.nsid = nsid;
        cmd.prp1 = prp1;
        cmd.cdw10 = 0; // CNS = 0 (Identify Namespace)
        cmd
    }

    /// Admin `Set Features` (`opcode 0x09`) for `FID = 0x07` (Number of Queues).
    /// `num_sq` and `num_cq` are 1-based queue counts (encoded 0-based in CDW11).
    pub const fn set_features_num_queues(num_sq: u16, num_cq: u16) -> Self {
        let mut cmd = Self::with_opcode(NVME_ADMIN_SET_FEATURES);
        let nsqr = num_sq.saturating_sub(1) as u32;
        let ncqr = num_cq.saturating_sub(1) as u32;
        cmd.cdw10 = NVME_FEAT_NUMBER_OF_QUEUES as u32;
        cmd.cdw11 = (ncqr << 16) | nsqr;
        cmd
    }

    pub const fn create_iocq(qid: u16, depth: u16, phys: u64) -> Self {
        let mut cmd = Self::with_opcode(NVME_ADMIN_CREATE_IOCQ);
        cmd.prp1 = phys;
        cmd.cdw10 = ((depth.saturating_sub(1) as u32) << 16) | (qid as u32);
        cmd.cdw11 = 1; // PC = 1 (physically contiguous)
        cmd
    }

    pub const fn create_iosq(qid: u16, cqid: u16, depth: u16, phys: u64) -> Self {
        let mut cmd = Self::with_opcode(NVME_ADMIN_CREATE_IOSQ);
        cmd.prp1 = phys;
        cmd.cdw10 = ((depth.saturating_sub(1) as u32) << 16) | (qid as u32);
        cmd.cdw11 = ((cqid as u32) << 16) | 1; // CQID, PC = 1
        cmd
    }

    pub const fn nvm_flush(nsid: u32) -> Self {
        let mut cmd = Self::with_opcode(NVME_NVM_FLUSH);
        cmd.nsid = nsid;
        cmd
    }

    pub const fn nvm_rw(
        opcode: u8,
        nsid: u32,
        lba: u64,
        sector_count: u16,
        prp1: u64,
        prp2: u64,
    ) -> Self {
        let mut cmd = Self::with_opcode(opcode);
        cmd.nsid = nsid;
        cmd.prp1 = prp1;
        cmd.prp2 = prp2;
        cmd.cdw10 = lba as u32;
        cmd.cdw11 = (lba >> 32) as u32;
        cmd.cdw12 = sector_count.saturating_sub(1) as u32; // 0-based NLB
        cmd
    }

    /// Encodes an NVM Read/Write command using a 16-byte SGL1 descriptor (`PSDT = 01b`).
    pub const fn nvm_rw_sgl(
        opcode: u8,
        nsid: u32,
        lba: u64,
        sector_count: u16,
        sgl: NvmeSglDesc,
    ) -> Self {
        let mut cmd = Self::with_opcode(opcode);
        cmd.cdw0 |= NVME_PSDT_SGL_CONTIG;
        cmd.nsid = nsid;
        cmd.prp1 = sgl.addr;
        cmd.prp2 = (sgl.length as u64) | ((sgl.sgl_id as u64) << 56);
        cmd.cdw10 = lba as u32;
        cmd.cdw11 = (lba >> 32) as u32;
        cmd.cdw12 = sector_count.saturating_sub(1) as u32;
        cmd
    }

    #[inline]
    pub const fn psdt(&self) -> u8 {
        ((self.cdw0 >> 14) & 0x3) as u8
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCqe {
    pub dw0: u32,
    pub dw1: u32,
    pub sq_head_id: u32,
    pub cid_status: u32,
}

const _: () = assert!(core::mem::size_of::<NvmeCqe>() == 16);

impl NvmeCqe {
    #[inline]
    pub const fn cid(&self) -> u16 {
        (self.cid_status & 0xFFFF) as u16
    }

    #[inline]
    pub const fn phase(&self) -> u16 {
        ((self.cid_status >> 16) & 1) as u16
    }

    #[inline]
    pub const fn status(&self) -> u16 {
        ((self.cid_status >> 17) & 0x7FFF) as u16
    }

    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.status() == 0
    }
}

/// Computes NVMe `(PRP1, PRP2)` for a physically contiguous DMA buffer of `byte_len` bytes
/// spanning at most two 4 KiB pages (supporting multi-sector transfers up to 4 KiB even across
/// a page boundary, or up to 8 KiB when 4 KiB-aligned).
pub const fn encode_prp_pair(buf_phys: u64, byte_len: usize) -> Result<(u64, u64), HalError> {
    if byte_len == 0 || (buf_phys & 0x3) != 0 {
        return Err(HalError::InvalidAlignment);
    }
    let page_mask = (NVME_PAGE_SIZE as u64) - 1;
    let offset_in_page = (buf_phys & page_mask) as usize;
    let first_page_avail = NVME_PAGE_SIZE - offset_in_page;
    if byte_len <= first_page_avail {
        Ok((buf_phys, 0))
    } else if byte_len <= first_page_avail + NVME_PAGE_SIZE {
        let next_page = (buf_phys & !page_mask) + (NVME_PAGE_SIZE as u64);
        Ok((buf_phys, next_page))
    } else {
        Err(HalError::InvalidAlignment)
    }
}

/// Page-aligned 4 KiB NVMe Physical Region Page (PRP) list storing up to 512 64-bit page addresses.
#[repr(C, align(4096))]
#[derive(Clone, Copy, Debug)]
pub struct NvmePrpList {
    pub entries: [u64; 512],
}

const _: () = assert!(core::mem::size_of::<NvmePrpList>() == NVME_PAGE_SIZE);

impl NvmePrpList {
    pub const fn zeroed() -> Self {
        Self { entries: [0; 512] }
    }
}

/// Encodes `(PRP1, PRP2)` for a 64 KiB (`16 × 4 KiB`) page-aligned NVMe DMA transfer using a
/// 4 KiB-aligned [`NvmePrpList`] at physical address `prp_list_phys`.
pub fn encode_prp_64k(
    page_pas: &[u64; 16],
    prp_list_phys: u64,
    prp_list: &mut NvmePrpList,
) -> Result<(u64, u64), HalError> {
    let page_mask = (NVME_PAGE_SIZE as u64) - 1;
    if prp_list_phys == 0 || (prp_list_phys & page_mask) != 0 {
        return Err(HalError::InvalidAlignment);
    }
    for &pa in page_pas {
        if pa == 0 || (pa & page_mask) != 0 {
            return Err(HalError::InvalidAlignment);
        }
    }
    for (dst, &pa) in prp_list.entries[..15].iter_mut().zip(page_pas[1..].iter()) {
        unsafe { core::ptr::write_volatile(dst, pa) };
    }
    unsafe { core::ptr::write_volatile(&mut prp_list.entries[15], 0) };
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    Ok((page_pas[0], prp_list_phys))
}
