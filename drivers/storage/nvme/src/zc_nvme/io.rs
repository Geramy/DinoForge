use super::hw::*;
use super::channel::*;
use crate::cmds::{
    NVME_NVM_WRITE, 
    NvmeCmd, NvmeSglDesc, encode_prp_pair,
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, 
    ZcCowFaultResolution, ZcDmaError, ZcIrqStatus, ZcIrqWakeSink,
    ZcTxCompleteSummary, ZcTxFlags, 
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, Iommu, PageFlags, PageTable, PhysAddr, VirtAddr,
    
};

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> NvmeZeroCopyChannel<D, I, RING_CAP> {
    /// Zero-copy NVMe write (`write`/`pwrite`): COW-pins the user VMO page read-only in both
    /// user PTEs and IOMMU (`0` bounce copies), computes inline CRC32C on the pinned immutable
    /// page, encodes the NVMe Write SQE (PRP or SGL), and rings the per-SQ submission doorbell.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_write_vmo_cow_pin<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        lba: u64,
        user_va: VirtAddr,
        offset: usize,
        len: usize,
        hhdm_offset: u64,
        crc_fn: fn(&[u8]) -> u32,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<NvmeZcWriteSubmission, NvmeZcError> {
        let cfg = self.inner.hw.config();
        let ssz = cfg.sector_size.max(512) as usize;
        if len == 0 || offset.saturating_add(len) > ZC_PAGE_SIZE {
            return Err(NvmeZcError::Dma(ZcDmaError::InvalidAlignment));
        }
        let sector_count = len.div_ceil(ssz) as u16;
        if lba.saturating_add(sector_count as u64) > cfg.sector_count {
            return Err(NvmeZcError::LbaOutOfBounds);
        }

        let dma = self.inner.submit_tx_cow_pin(
            caller_pid,
            user_va,
            offset,
            len,
            ZcTxFlags {
                end_of_packet: true,
                report_status: true,
                ..ZcTxFlags::default()
            },
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )?;

        // Page is now COW-pinned read-only in both user PTEs and IOMMU: safe to checksum in place!
        let pinned_ptr = hhdm_offset
            .wrapping_add(dma.pinned_pa.as_u64())
            .wrapping_add(offset as u64) as *const u8;
        let pinned_slice = unsafe { core::slice::from_raw_parts(pinned_ptr, len) };
        let crc32c = crc_fn(pinned_slice);
        self.crc_checks = self.crc_checks.saturating_add(1);

        let cid = self.inner.hw.alloc_cid();
        let data_iova = dma.slot_iova + offset as u64;
        let cmd = match cfg.transfer_mode {
            NvmeTransferMode::Prp => {
                let (prp1, prp2) = encode_prp_pair(data_iova, len)?;
                NvmeCmd::nvm_rw(NVME_NVM_WRITE, cfg.nsid, lba, sector_count, prp1, prp2)
            }
            NvmeTransferMode::Sgl => NvmeCmd::nvm_rw_sgl(
                NVME_NVM_WRITE,
                cfg.nsid,
                lba,
                sector_count,
                NvmeSglDesc::data_block(data_iova, len as u32),
            ),
        }
        .with_cid(cid);

        let (tx_ring_virt, _) = self.inner.ring_virts();
        unsafe {
            let ring = core::slice::from_raw_parts_mut(
                tx_ring_virt as *mut NvmeZcTxDesc,
                self.inner.ring_len(),
            );
            ring[dma.slot_idx].cmd = cmd;
        }
        fence(Ordering::SeqCst);
        self.inner
            .hw
            .submit_sq_doorbell_live(((dma.slot_idx + 1) % self.inner.ring_len()) as u16);

        Ok(NvmeZcWriteSubmission {
            dma,
            lba,
            sector_count,
            crc32c,
            transfer_mode: cfg.transfer_mode,
        })
    }

    pub fn handle_write_cow_fault<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        fault_va: VirtAddr,
        user_rw_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
    ) -> Result<ZcCowFaultResolution, NvmeZcError> {
        Ok(self.inner.handle_tx_cow_write_fault(
            caller_pid,
            fault_va,
            user_rw_flags,
            hhdm_offset,
            pt,
            alloc,
        )?)
    }

    pub fn reclaim_write_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxCompleteSummary, NvmeZcError> {
        let summary = self
            .inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)?;
        if summary.completed_count > 0 {
            let cq_head =
                (self.inner.hw.cq_head + summary.completed_count as u16) % (self.inner.ring_len() as u16);
            self.inner.hw.cq_head = cq_head;
            self.inner.hw.ring_cq_doorbell_live(cq_head);
        }
        Ok(summary)
    }

    /// Standard `IrqWakeSink` completion wakeup (zero busy-spin).
    pub fn on_msix_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

    /// Soonest-release core-targeted MSI-X completion wakeup (zero busy-spin).
    pub fn on_msix_irq_targeted<W: ZcIrqWakeSink>(
        &mut self,
        wake: &W,
        channel_id: usize,
    ) -> (ZcIrqStatus, Option<u32>) {
        self.inner.on_irq_targeted(wake, channel_id)
    }

    pub fn authorize_dma_access(
        &mut self,
        caller_pid: u32,
        domain_id: u32,
        iova: u64,
        len: usize,
        write: bool,
    ) -> Result<PhysAddr, NvmeZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}

