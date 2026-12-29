use super::AppleAns2Hw;
use crate::{
    NVME_MAX_TRANSFER_BYTES, NVME_NVM_READ, NVME_NVM_WRITE, NvmeCmd, encode_prp_pair,
};
use kernel_driver_kit::block_crtp::{BlockHw};
use kernel_hal::{DmaCoherency, HalError, VirtAddr};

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
