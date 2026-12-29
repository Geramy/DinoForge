use super::channel::VirtioBlkZeroCopyChannel;
use super::types::*;
use crate::regs::{
    VIRTIO_BLK_T_OUT, 
    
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

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> VirtioBlkZeroCopyChannel<D, I, RING_CAP> {
    /// Zero-copy VirtIO-blk write (`write`/`pwrite`): COW-pins the user VMO page read-only in
    /// both user PTEs and IOMMU (`0` bounce copies), computes inline CRC32C on the pinned page,
    /// and posts a 3-descriptor `VIRTIO_BLK_T_OUT` chain targeting `slot_iova + offset` directly.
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
    ) -> Result<VirtioBlkZcWriteSubmission, VirtioBlkZcError> {
        let cfg = self.inner.hw.config();
        if cfg.read_only {
            return Err(VirtioBlkZcError::ReadOnlyDevice);
        }
        if len == 0 || offset.saturating_add(len) > ZC_PAGE_SIZE {
            return Err(VirtioBlkZcError::Dma(ZcDmaError::InvalidAlignment));
        }
        let sector_count = len.div_ceil(512) as u16;
        if lba.saturating_add(sector_count as u64) > cfg.capacity_sectors {
            return Err(VirtioBlkZcError::LbaOutOfBounds);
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

        let pinned_ptr = hhdm_offset
            .wrapping_add(dma.pinned_pa.as_u64())
            .wrapping_add(offset as u64) as *const u8;
        let pinned_slice = unsafe { core::slice::from_raw_parts(pinned_ptr, len) };
        let crc32c = crc_fn(pinned_slice);
        self.crc_checks = self.crc_checks.saturating_add(1);

        let data_iova = dma.slot_iova + offset as u64;
        let (tx_ring_virt, _) = self.inner.ring_virts();
        unsafe {
            let ring = core::slice::from_raw_parts_mut(
                tx_ring_virt as *mut VirtioBlkZcTxDesc,
                self.inner.ring_len(),
            );
            ring[dma.slot_idx].lba = lba;
            ring[dma.slot_idx].buf_iova = data_iova;
            ring[dma.slot_idx].len = len as u16;
            ring[dma.slot_idx].status = 0xFF;
            ring[dma.slot_idx].done = false;
        }
        fence(Ordering::Release);

        self.inner.hw.post_vq_chain(
            dma.slot_idx,
            VIRTIO_BLK_T_OUT,
            lba,
            data_iova,
            len as u32,
            false,
        );

        Ok(VirtioBlkZcWriteSubmission {
            dma,
            lba,
            sector_count,
            crc32c,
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
    ) -> Result<ZcCowFaultResolution, VirtioBlkZcError> {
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
    ) -> Result<ZcTxCompleteSummary, VirtioBlkZcError> {
        Ok(self
            .inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)?)
    }

    pub fn on_virtio_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

    pub fn on_virtio_irq_targeted<W: ZcIrqWakeSink>(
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
    ) -> Result<PhysAddr, VirtioBlkZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}

