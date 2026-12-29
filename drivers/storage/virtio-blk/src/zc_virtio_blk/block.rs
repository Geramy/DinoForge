use super::channel::VirtioBlkZeroCopyChannel;
use super::types::*;
use kernel_driver_kit::zc_dma_crtp::{
    ZcBlockReadCompletion, ZcBlockWriteSubmission,
    ZcIrqStatus, ZcIrqWakeSink,
    ZcTxCompleteSummary, 
    ZeroCopyBlockChannel, 
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, Iommu, PageFlags, PageTable, VirtAddr,
    
};

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> ZeroCopyBlockChannel
    for VirtioBlkZeroCopyChannel<D, I, RING_CAP>
{
    type IommuDev = I;
    type Error = VirtioBlkZcError;

    #[inline]
    fn ring_capacity(&self) -> usize {
        self.inner.ring_len()
    }

    #[inline]
    fn sector_size_bytes(&self) -> u32 {
        512
    }

    #[inline]
    fn capacity_sectors(&self) -> u64 {
        self.inner.hw.config().capacity_sectors
    }

    #[inline]
    fn stage_read_lba(
        &mut self,
        slot_idx: usize,
        lba: u64,
        sector_count: u16,
    ) -> Result<(), Self::Error> {
        VirtioBlkZeroCopyChannel::stage_read_lba(self, slot_idx, lba, sector_count)
    }

    #[inline]
    fn complete_read_to_vmo_page<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        expected_crc32c: Option<u32>,
        crc_fn: fn(&[u8]) -> u32,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut Self::IommuDev,
    ) -> Result<Option<ZcBlockReadCompletion>, Self::Error> {
        Ok(VirtioBlkZeroCopyChannel::complete_read_to_vmo_page(
            self,
            caller_pid,
            user_va,
            user_flags,
            hhdm_offset,
            expected_crc32c,
            crc_fn,
            pt,
            alloc,
            iommu,
        )?
        .map(|comp| ZcBlockReadCompletion {
            dma: comp.dma,
            lba: comp.lba,
            sector_count: comp.sector_count,
            crc32c: comp.crc32c,
            hw_crc_used: comp.hw_crc_used,
        }))
    }

    #[inline]
    fn submit_write_vmo_cow_pin<PT: PageTable, FA: FrameAllocator>(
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
        iommu: &mut Self::IommuDev,
    ) -> Result<ZcBlockWriteSubmission, Self::Error> {
        let sub = VirtioBlkZeroCopyChannel::submit_write_vmo_cow_pin(
            self,
            caller_pid,
            lba,
            user_va,
            offset,
            len,
            hhdm_offset,
            crc_fn,
            pt,
            alloc,
            iommu,
        )?;
        Ok(ZcBlockWriteSubmission {
            dma: sub.dma,
            lba: sub.lba,
            sector_count: sub.sector_count,
            crc32c: sub.crc32c,
        })
    }

    #[inline]
    fn reclaim_write_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut Self::IommuDev,
    ) -> Result<ZcTxCompleteSummary, Self::Error> {
        VirtioBlkZeroCopyChannel::reclaim_write_completions(self, user_rw_flags, pt, alloc, iommu)
    }

    #[inline]
    fn on_irq_targeted<W: ZcIrqWakeSink>(
        &mut self,
        wake: &W,
        channel_id: usize,
    ) -> (ZcIrqStatus, Option<u32>) {
        VirtioBlkZeroCopyChannel::on_virtio_irq_targeted(self, wake, channel_id)
    }
}
