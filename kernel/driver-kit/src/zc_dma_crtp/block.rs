//! Zero-copy block-device / extent-map adapter for storage drivers & DinoFS.

use super::types::{ZC_PAGE_SIZE, ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcTxCompleteSummary, ZcTxSubmission};
use kernel_hal::{FrameAllocator, Iommu, PageFlags, PageTable, VirtAddr};

/// Unified completion metadata returned by `ZeroCopyBlockChannel::complete_read_to_vmo_page`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZcBlockReadCompletion {
    pub dma: ZcRxCompletion,
    pub lba: u64,
    pub sector_count: u16,
    pub crc32c: u32,
    pub hw_crc_used: bool,
}

/// Unified submission metadata returned by `ZeroCopyBlockChannel::submit_write_vmo_cow_pin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZcBlockWriteSubmission {
    pub dma: ZcTxSubmission,
    pub lba: u64,
    pub sector_count: u16,
    pub crc32c: u32,
}

/// Static CRTP block-channel trait bridging storage DMA drivers (`NvmeZeroCopyChannel`,
/// `VirtioBlkZeroCopyChannel`) to `DinoFs` extent plans and `VmoMapFile` pages with zero `dyn`
/// dispatch and zero kernel bounce copies.
pub trait ZeroCopyBlockChannel {
    type IommuDev: Iommu;
    type Error;

    fn ring_capacity(&self) -> usize;
    fn sector_size_bytes(&self) -> u32;
    fn capacity_sectors(&self) -> u64;

    /// Stages a DMA read for `sector_count` sectors starting at `lba` directly into RX ring
    /// `slot_idx`'s IOMMU-mapped buffer and rings the hardware submission doorbell.
    fn stage_read_lba(
        &mut self,
        slot_idx: usize,
        lba: u64,
        sector_count: u16,
    ) -> Result<(), Self::Error>;

    /// Completes the next RX descriptor via RX page-flip straight into `user_va` (`0` kernel
    /// bounce copies) and verifies/computes inline CRC32C directly on the flipped physical page.
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<Option<ZcBlockReadCompletion>, Self::Error>;

    /// COW-pins `user_va` read-only in both user PTEs and IOMMU (`0` kernel bounce copies) and
    /// submits a DMA write targeting `lba`.
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<ZcBlockWriteSubmission, Self::Error>;

    /// Reclaims completed TX descriptors, unmaps IOMMU entries, and restores/frees COW pages.
    fn reclaim_write_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut Self::IommuDev,
    ) -> Result<ZcTxCompleteSummary, Self::Error>;

    /// Acknowledges completion IRQ and dispatches soonest-release core-targeted wakeups
    /// without busy-spin polling.
    fn on_irq_targeted<W: ZcIrqWakeSink>(
        &mut self,
        wake: &W,
        channel_id: usize,
    ) -> (ZcIrqStatus, Option<u32>);
}

/// Pure `#![no_std]` static helper that stages a contiguous multi-block (`4 KiB` per block)
/// LBA run onto any `ZeroCopyBlockChannel` without intermediate bounce buffers.
pub fn stage_block_extent_run<B: ZeroCopyBlockChannel>(
    channel: &mut B,
    first_slot_idx: usize,
    start_lba: u64,
    block_count: u32,
) -> Result<usize, B::Error> {
    let sectors_per_block = (ZC_PAGE_SIZE / (channel.sector_size_bytes().max(512) as usize)) as u16;
    let ring_cap = channel.ring_capacity();
    let mut staged = 0usize;
    for blk in 0..(block_count as usize) {
        let slot_idx = (first_slot_idx + blk) % ring_cap;
        let lba = start_lba + (blk as u64) * (sectors_per_block as u64);
        channel.stage_read_lba(slot_idx, lba, sectors_per_block)?;
        staged += 1;
    }
    Ok(staged)
}
