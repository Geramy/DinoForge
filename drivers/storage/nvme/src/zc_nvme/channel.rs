use super::hw::*;
use crate::cmds::{
    NVME_NVM_READ, 
    NvmeCmd, NvmeSglDesc, encode_prp_pair,
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZC_PAGE_SIZE, 
    ZcChannelState, ZcDmaError, ZcDmaStats, 
    ZcRxCompletion, ZcTransportMode, ZcTxSubmission,
    ZeroCopyDmaChannel, ZeroCopyDmaHw,
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageTable, VirtAddr,
    crc32c_sw,
};

/// Errors returned by zero-copy NVMe storage operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvmeZcError {
    Dma(ZcDmaError),
    LbaOutOfBounds,
    CrcMismatch { expected: u32, actual: u32 },
}

impl From<ZcDmaError> for NvmeZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for NvmeZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// Completion result for a zero-copy NVMe read / `pread` / `VmoMapFile` demand page-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeZcReadCompletion {
    pub dma: ZcRxCompletion,
    pub lba: u64,
    pub sector_count: u16,
    pub crc32c: u32,
    pub hw_crc_used: bool,
}

/// Submission result for a zero-copy NVMe write / `pwrite` TX COW-pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeZcWriteSubmission {
    pub dma: ZcTxSubmission,
    pub lba: u64,
    pub sector_count: u16,
    pub crc32c: u32,
    pub transfer_mode: NvmeTransferMode,
}

/// Zero-copy NVMe storage channel backed by `ZeroCopyDmaChannel<NvmeZeroCopyHw, D, I, RING_CAP>`.
pub struct NvmeZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = NVME_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<NvmeZeroCopyHw, D, I, RING_CAP>,
    pub(super) rx_head_idx: usize,
    pub(super) rx_lbas: [u64; RING_CAP],
    pub(super) rx_sector_counts: [u16; RING_CAP],
    pub(super) crc_checks: u64,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> NvmeZeroCopyChannel<D, I, RING_CAP> {
    /// Initializes an IOMMU-isolated zero-copy NVMe queue channel.
    pub fn init<FA: FrameAllocator>(
        cfg: NvmeZcQueueConfig,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, NvmeZcError> {
        let hw = NvmeZeroCopyHw::new(cfg);
        let inner = ZeroCopyDmaChannel::init(
            hw,
            domain,
            hhdm_offset,
            alloc,
            iommu,
            initial_pool_pages,
        )?;
        Ok(Self {
            inner,
            rx_head_idx: 0,
            rx_lbas: [0; RING_CAP],
            rx_sector_counts: [0; RING_CAP],
            crc_checks: 0,
        })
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

    pub fn enable_interrupts(&mut self) {
        self.inner.enable_interrupts();
    }

    pub fn disable_interrupts(&mut self) {
        self.inner.disable_interrupts();
    }

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), NvmeZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), NvmeZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), NvmeZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Programs the real NVMe Read SQE (PRP1/PRP2 or SGL1) for RX ring slot `slot_idx` and
    /// rings the per-SQ submission doorbell.
    pub fn stage_read_lba(
        &mut self,
        slot_idx: usize,
        lba: u64,
        sector_count: u16,
    ) -> Result<(), NvmeZcError> {
        let cfg = self.inner.hw.config();
        let byte_len = (cfg.sector_size as usize)
            .checked_mul(sector_count as usize)
            .ok_or(NvmeZcError::LbaOutOfBounds)?;
        if slot_idx >= self.inner.ring_len()
            || sector_count == 0
            || byte_len > ZC_PAGE_SIZE
            || lba.saturating_add(sector_count as u64) > cfg.sector_count
        {
            return Err(NvmeZcError::LbaOutOfBounds);
        }

        let buf_iova = self.inner.rx_slot_iova(slot_idx);
        let cid = self.inner.hw.alloc_cid();
        let cmd = match cfg.transfer_mode {
            NvmeTransferMode::Prp => {
                let (prp1, prp2) = encode_prp_pair(buf_iova, byte_len)?;
                NvmeCmd::nvm_rw(NVME_NVM_READ, cfg.nsid, lba, sector_count, prp1, prp2)
            }
            NvmeTransferMode::Sgl => NvmeCmd::nvm_rw_sgl(
                NVME_NVM_READ,
                cfg.nsid,
                lba,
                sector_count,
                NvmeSglDesc::data_block(buf_iova, byte_len as u32),
            ),
        }
        .with_cid(cid);

        let (_, rx_ring_virt) = self.inner.ring_virts();
        unsafe {
            let ring = core::slice::from_raw_parts_mut(
                rx_ring_virt as *mut NvmeZcRxDesc,
                self.inner.ring_len(),
            );
            let mut desc = core::ptr::read_volatile(&ring[slot_idx]);
            desc.cmd = cmd;
            desc.len = byte_len as u16;
            desc.offset = 0;
            desc.done = false;
            core::ptr::write_volatile(&mut ring[slot_idx], desc);
        }
        fence(Ordering::SeqCst);
        self.rx_lbas[slot_idx] = lba;
        self.rx_sector_counts[slot_idx] = sector_count;
        self.inner
            .hw
            .submit_sq_doorbell_live(((slot_idx + 1) % self.inner.ring_len()) as u16);
        Ok(())
    }

    /// Completes a zero-copy NVMe read via RX page-flip PTE swap straight into `user_va`
    /// (`0` byte copies) and verifies inline CRC32C using `crc_fn` (or hardware-reported CRC32C)
    /// directly on the flipped physical page with zero extra copy.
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
    ) -> Result<Option<NvmeZcReadCompletion>, NvmeZcError> {
        let (_, rx_ring_virt) = self.inner.ring_virts();
        let ring_len = self.inner.ring_len();
        let head_idx = self.rx_head_idx;
        let head_desc = unsafe {
            let ring = core::slice::from_raw_parts(rx_ring_virt as *const NvmeZcRxDesc, ring_len);
            core::ptr::read_volatile(&ring[head_idx])
        };
        let hw_crc = if NvmeZeroCopyHw::decode_rx_desc(&head_desc).is_some() && head_desc.has_hw_crc
        {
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
            return Err(NvmeZcError::CrcMismatch {
                expected,
                actual: actual_crc,
            });
        }

        Ok(Some(NvmeZcReadCompletion {
            dma,
            lba: self.rx_lbas[head_idx],
            sector_count: self.rx_sector_counts[head_idx],
            crc32c: actual_crc,
            hw_crc_used,
        }))
    }

    /// Convenience wrapper using `kernel_hal::crc32c_sw` for inline zero-copy read verification.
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
    ) -> Result<Option<NvmeZcReadCompletion>, NvmeZcError> {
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
