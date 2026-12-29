use super::hw::*;
use super::types::*;
use crate::regs::{
    VIRTIO_BLK_T_IN, 
    
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::pci_crtp::VirtQueueMem;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZC_PAGE_SIZE, 
    ZcChannelState, ZcDmaStats, 
    ZcTransportMode, 
    ZeroCopyDmaChannel, ZeroCopyDmaHw,
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageTable, VirtAddr,
    crc32c_sw,
};

/// Zero-copy VirtIO-blk storage channel backed by `ZeroCopyDmaChannel<VirtioBlkZeroCopyHw, D, I, RING_CAP>`.
pub struct VirtioBlkZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = VIRTIO_BLK_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<VirtioBlkZeroCopyHw, D, I, RING_CAP>,
    pub(super) rx_head_idx: usize,
    pub(super) rx_lbas: [u64; RING_CAP],
    pub(super) rx_sector_counts: [u16; RING_CAP],
    pub(super) crc_checks: u64,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> VirtioBlkZeroCopyChannel<D, I, RING_CAP> {
    /// Initializes an IOMMU-isolated zero-copy VirtIO-blk channel.
    pub fn init<FA: FrameAllocator>(
        cfg: VirtioBlkZcConfig,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, VirtioBlkZcError> {
        let meta_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let meta_virt = hhdm_offset.wrapping_add(meta_phys.as_u64());
        unsafe {
            core::ptr::write_bytes(meta_virt as *mut u8, 0, ZC_PAGE_SIZE);
        }

        let mut hw = VirtioBlkZeroCopyHw::new(cfg);
        hw.meta_phys = meta_phys;
        hw.meta_virt = meta_virt;
        hw.meta_iova = meta_phys.as_u64();

        let inner = match ZeroCopyDmaChannel::init(
            hw,
            domain,
            hhdm_offset,
            alloc,
            iommu,
            initial_pool_pages,
        ) {
            Ok(ch) => ch,
            Err(e) => {
                alloc.dealloc_frame(meta_phys);
                return Err(VirtioBlkZcError::from(e));
            }
        };

        let mut ch = Self {
            inner,
            rx_head_idx: 0,
            rx_lbas: [0; RING_CAP],
            rx_sector_counts: [0; RING_CAP],
            crc_checks: 0,
        };

        // If the IOMMU domain window includes space for the metadata page, map it in IOMMU.
        let ring_len = ch.inner.ring_len();
        if domain.iova_window_bytes >= virtio_zc_required_iova_bytes(ring_len) {
            let meta_iova =
                domain.iova_base + ((ring_len * 2 + 2) as u64) * (ZC_PAGE_SIZE as u64);
            iommu.map_dma(domain.domain_id, meta_iova, meta_phys, ZC_PAGE_SIZE, true)?;
            iommu.flush_iotlb(domain.domain_id);
            ch.inner.hw.meta_iova = meta_iova;
        }

        Ok(ch)
    }

    #[inline]
    pub const fn crc_checks(&self) -> u64 {
        self.crc_checks
    }

    #[inline]
    pub const fn state(&self) -> ZcChannelState {
        self.inner.state()
    }

    #[inline]
    pub const fn transport_mode(&self) -> ZcTransportMode {
        self.inner.transport_mode()
    }

    #[inline]
    pub const fn stats(&self) -> ZcDmaStats {
        self.inner.stats()
    }

    pub fn attach_virtqueue(&mut self, vq: VirtQueueMem, isr_mmio_base: Option<u64>) {
        self.inner.hw.attach_virtqueue(vq, isr_mmio_base);
    }

    pub fn enable_interrupts(&mut self) {
        self.inner.enable_interrupts();
    }

    pub fn disable_interrupts(&mut self) {
        self.inner.disable_interrupts();
    }

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), VirtioBlkZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), VirtioBlkZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), VirtioBlkZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Stages a zero-copy `VIRTIO_BLK_T_IN` read targeting RX slot `slot_idx` (`buf_iova`
    /// directly in the VirtIO data descriptor, zero kernel bounce copies).
    pub fn stage_read_lba(
        &mut self,
        slot_idx: usize,
        lba: u64,
        sector_count: u16,
    ) -> Result<(), VirtioBlkZcError> {
        let cfg = self.inner.hw.config();
        let byte_len = 512usize
            .checked_mul(sector_count as usize)
            .ok_or(VirtioBlkZcError::LbaOutOfBounds)?;
        if slot_idx >= self.inner.ring_len()
            || sector_count == 0
            || byte_len > ZC_PAGE_SIZE
            || lba.saturating_add(sector_count as u64) > cfg.capacity_sectors
        {
            return Err(VirtioBlkZcError::LbaOutOfBounds);
        }

        let buf_iova = self.inner.rx_slot_iova(slot_idx);
        let (_, rx_ring_virt) = self.inner.ring_virts();
        unsafe {
            let ring = core::slice::from_raw_parts_mut(
                rx_ring_virt as *mut VirtioBlkZcRxDesc,
                self.inner.ring_len(),
            );
            let mut desc = core::ptr::read_volatile(&ring[slot_idx]);
            desc.buf_iova = buf_iova;
            desc.lba = lba;
            desc.len = byte_len as u16;
            desc.offset = 0;
            desc.status = 0xFF;
            desc.done = false;
            core::ptr::write_volatile(&mut ring[slot_idx], desc);
        }
        fence(Ordering::Release);
        self.rx_lbas[slot_idx] = lba;
        self.rx_sector_counts[slot_idx] = sector_count;
        self.inner.hw.post_vq_chain(
            slot_idx,
            VIRTIO_BLK_T_IN,
            lba,
            buf_iova,
            byte_len as u32,
            true,
        );
        Ok(())
    }

    /// Completes a zero-copy VirtIO-blk read via RX page-flip PTE swap straight into `user_va`
    /// (`0` byte copies) and verifies inline CRC32C directly on the flipped physical page.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_read_to_vmo_page<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        expected_crc32c: Option<u32>,
        crc_fn: fn(&[u8]) -> u32,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<VirtioBlkZcReadCompletion>, VirtioBlkZcError> {
        let (_, rx_ring_virt) = self.inner.ring_virts();
        let ring_len = self.inner.ring_len();
        let head_idx = self.rx_head_idx;
        let head_desc = unsafe {
            let ring =
                core::slice::from_raw_parts(rx_ring_virt as *const VirtioBlkZcRxDesc, ring_len);
            core::ptr::read_volatile(&ring[head_idx])
        };
        let hw_crc =
            if VirtioBlkZeroCopyHw::decode_rx_desc(&head_desc).is_some() && head_desc.has_hw_crc {
                Some(head_desc.hw_crc32c)
            } else {
                None
            };

        let Some(dma) = self.inner.poll_rx_page_flip(
            caller_pid,
            user_va,
            user_flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )? else {
            return Ok(None);
        };
        self.rx_head_idx = (head_idx + 1) % ring_len;

        let page_ptr = hhdm_offset
            .wrapping_add(dma.phys_addr.as_u64())
            .wrapping_add(dma.offset as u64) as *const u8;
        let slice = unsafe { core::slice::from_raw_parts(page_ptr, dma.len as usize) };
        let (actual_crc, hw_crc_used) = if let Some(hw_val) = hw_crc {
            (hw_val, true)
        } else {
            (crc_fn(slice), false)
        };
        self.crc_checks = self.crc_checks.saturating_add(1);

        if let Some(expected) = expected_crc32c
            && actual_crc != expected
        {
            return Err(VirtioBlkZcError::CrcMismatch {
                expected,
                actual: actual_crc,
            });
        }

        Ok(Some(VirtioBlkZcReadCompletion {
            dma,
            lba: self.rx_lbas[head_idx],
            sector_count: self.rx_sector_counts[head_idx],
            crc32c: actual_crc,
            hw_crc_used,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_read_to_vmo_page_sw_crc<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        expected_crc32c: Option<u32>,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<VirtioBlkZcReadCompletion>, VirtioBlkZcError> {
        self.complete_read_to_vmo_page(
            caller_pid,
            user_va,
            user_flags,
            hhdm_offset,
            expected_crc32c,
            crc32c_sw,
            pt,
            alloc,
            iommu,
        )
    }

}
