use core::sync::atomic::{Ordering, fence};

use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{DmaCoherency, HalError, VirtAddr};

use super::{NvmeHw, NvmeQueue};
use crate::cmds::{
    NVME_NVM_READ, NVME_NVM_WRITE, NVME_PAGE_SIZE, NvmeCmd, NvmePrpList, encode_prp_64k,
};

const NVME_SLAB_64K_BYTES: usize = 16 * NVME_PAGE_SIZE;

impl NvmeHw {
    /// Constructs an [`NvmeHw`] backed by caller-owned virtual/mock buffers for detached tests.
    pub fn with_detached_io(
        regs: MmioRegion,
        stride: u64,
        admin_q: NvmeQueue,
        io_q: NvmeQueue,
        data_virt: u64,
        data_phys: u64,
        sector_size: u32,
        sector_count: u64,
    ) -> Self {
        Self {
            regs,
            stride,
            version: 0x0001_0400,
            ctrl_vid: 0,
            admin_q,
            io_q,
            data_phys,
            data_virt,
            sector_size,
            sector_count,
        }
    }

    /// Reads 64 KiB (`16 × 4 KiB` pages) directly into `page_pas` in **1 NVMe command** using
    /// `PRP1 = page_pas[0]` and `PRP2 = data_phys` (4 KiB-aligned [`NvmePrpList`]).
    pub fn read_64k_prp<D: DmaCoherency>(
        &mut self,
        lba: u64,
        page_pas: &[u64; 16],
        buf_virt: u64,
    ) -> Result<(), HalError> {
        self.transfer_64k_prp::<D>(NVME_NVM_READ, lba, page_pas, buf_virt)
    }

    /// Writes 64 KiB (`16 × 4 KiB` pages) directly from `page_pas` in **1 NVMe command** using
    /// `PRP1 = page_pas[0]` and `PRP2 = data_phys` (4 KiB-aligned [`NvmePrpList`]).
    pub fn write_64k_prp<D: DmaCoherency>(
        &mut self,
        lba: u64,
        page_pas: &[u64; 16],
        buf_virt: u64,
    ) -> Result<(), HalError> {
        self.transfer_64k_prp::<D>(NVME_NVM_WRITE, lba, page_pas, buf_virt)
    }

    fn transfer_64k_prp<D: DmaCoherency>(
        &mut self,
        opcode: u8,
        lba: u64,
        page_pas: &[u64; 16],
        buf_virt: u64,
    ) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        let page_mask = (NVME_PAGE_SIZE as u64) - 1;
        if ssz < 512
            || (NVME_SLAB_64K_BYTES % ssz) != 0
            || (buf_virt & page_mask) != 0
            || self.data_virt == 0
            || self.data_phys == 0
        {
            return Err(HalError::InvalidAlignment);
        }
        let sector_count = (NVME_SLAB_64K_BYTES / ssz) as u16;
        if lba.saturating_add(sector_count as u64) > self.sector_count {
            return Err(HalError::InvalidAlignment);
        }

        let prp_list = unsafe { &mut *(self.data_virt as *mut NvmePrpList) };
        let (prp1, prp2) = encode_prp_64k(page_pas, self.data_phys, prp_list)?;
        D::clean_for_device(VirtAddr::new(self.data_virt), NVME_PAGE_SIZE);
        if opcode == NVME_NVM_WRITE {
            D::clean_for_device(VirtAddr::new(buf_virt), NVME_SLAB_64K_BYTES);
        }
        fence(Ordering::SeqCst);

        let cmd = NvmeCmd::nvm_rw(opcode, 1, lba, sector_count, prp1, prp2);
        self.io_q.submit_and_wait(&self.regs, self.stride, cmd)?;

        if opcode == NVME_NVM_READ {
            D::invalidate_from_device(VirtAddr::new(buf_virt), NVME_SLAB_64K_BYTES);
            fence(Ordering::Acquire);
        }
        Ok(())
    }
}
