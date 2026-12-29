use crate::cmds::{
    NVME_CSTS_CFS, 
    NVME_PAGE_SIZE, 
    NVME_REG_CSTS, NvmeCmd, NvmeCqe, QUEUE_DEPTH, 
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{HalError};

pub struct NvmeQueue {
    pub(super) sq_phys: u64,
    pub(super) cq_phys: u64,
    pub(super) sq_virt: u64,
    pub(super) cq_virt: u64,
    pub(super) sq_tail: u16,
    pub(super) cq_head: u16,
    pub(super) cq_phase: u16,
    pub(super) next_cid: u16,
    pub(super) qid: u16,
}

impl NvmeQueue {
    pub(super) fn new(sq_phys: u64, cq_phys: u64, hhdm_offset: u64, qid: u16, initial_cid: u16) -> Self {
        Self {
            sq_phys,
            cq_phys,
            sq_virt: hhdm_offset + sq_phys,
            cq_virt: hhdm_offset + cq_phys,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: 1,
            next_cid: initial_cid,
            qid,
        }
    }

    /// Constructs a queue directly backed by caller-mapped SQ/CQ virtual buffers.
    pub const fn from_virt(sq_virt: u64, cq_virt: u64, qid: u16, initial_cid: u16) -> Self {
        Self {
            sq_phys: 0,
            cq_phys: 0,
            sq_virt,
            cq_virt,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: 1,
            next_cid: initial_cid,
            qid,
        }
    }

    #[inline]
    pub const fn sq_phys(&self) -> u64 {
        self.sq_phys
    }

    #[inline]
    pub const fn cq_phys(&self) -> u64 {
        self.cq_phys
    }

    #[inline]
    pub const fn sq_virt(&self) -> u64 {
        self.sq_virt
    }

    #[inline]
    pub const fn cq_virt(&self) -> u64 {
        self.cq_virt
    }

    #[inline]
    pub const fn qid(&self) -> u16 {
        self.qid
    }

    pub(super) fn reset_rings(&mut self) {
        unsafe {
            core::ptr::write_bytes(self.sq_virt as *mut u8, 0, NVME_PAGE_SIZE);
            core::ptr::write_bytes(self.cq_virt as *mut u8, 0, NVME_PAGE_SIZE);
        }
        self.sq_tail = 0;
        self.cq_head = 0;
        self.cq_phase = 1;
    }

    pub fn submit_and_wait(
        &mut self,
        regs: &MmioRegion,
        stride: u64,
        cmd: NvmeCmd,
    ) -> Result<NvmeCqe, HalError> {
        if (regs.read32(NVME_REG_CSTS) & NVME_CSTS_CFS) != 0 {
            return Err(HalError::Unsupported);
        }

        let expected_cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1);
        if self.next_cid == 0 {
            self.next_cid = 1;
        }
        let cmd = cmd.with_cid(expected_cid);

        let sq =
            unsafe { core::slice::from_raw_parts_mut(self.sq_virt as *mut NvmeCmd, QUEUE_DEPTH) };
        unsafe { core::ptr::write_volatile(&mut sq[self.sq_tail as usize], cmd) };
        fence(Ordering::SeqCst);

        self.sq_tail = (self.sq_tail + 1) % (QUEUE_DEPTH as u16);
        let sq_db = 0x1000 + (2 * self.qid as u64) * stride;
        regs.write32(sq_db, self.sq_tail as u32);

        let cq = unsafe { core::slice::from_raw_parts(self.cq_virt as *const NvmeCqe, QUEUE_DEPTH) };
        let mut spins = 0u32;
        let cqe = loop {
            let entry = unsafe { core::ptr::read_volatile(&cq[self.cq_head as usize]) };
            if entry.phase() == self.cq_phase {
                break entry;
            }
            if (spins & 0xFFF) == 0 && (regs.read32(NVME_REG_CSTS) & NVME_CSTS_CFS) != 0 {
                return Err(HalError::Unsupported);
            }
            core::hint::spin_loop();
            spins += 1;
            if spins > 50_000_000 {
                return Err(HalError::Exhausted);
            }
        };
        fence(Ordering::Acquire);

        self.cq_head += 1;
        if self.cq_head >= QUEUE_DEPTH as u16 {
            self.cq_head = 0;
            self.cq_phase ^= 1;
        }
        let cq_db = 0x1000 + (2 * self.qid as u64 + 1) * stride;
        regs.write32(cq_db, self.cq_head as u32);

        if cqe.cid() != expected_cid {
            return Err(HalError::Unsupported);
        }
        if !cqe.is_ok() {
            return Err(HalError::Unsupported);
        }
        Ok(cqe)
    }
}

