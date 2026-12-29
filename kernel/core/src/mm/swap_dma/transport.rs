use kernel_driver_kit::zc_dma_crtp::{ZcIrqWakeSink, ZeroCopyBlockChannel};
use kernel_hal::{FrameAllocator, PageTable};

use super::key::SwapDmaError;
use super::slab::{SwapEntryKind, SwapSlabBuffer};
use super::zc_ops::{zc_read_slab_64k, zc_write_slab_64k};
use crate::mm::zram::{ZRAM_PAGE_SIZE, ZramSimdBackend, decompress_page};

/// Static, zero-`dyn` transport contract for submitting 64 KiB batch swap slab DMA I/O.
pub trait SwapBlockTransport<PT: PageTable, FA: FrameAllocator> {
    fn sector_size_bytes(&self) -> u32;
    fn capacity_sectors(&self) -> u64;

    /// DMA-writes a 64 KiB [`SwapSlabBuffer`] to `lba_start`, returning the number of block
    /// commands issued (e.g. `1` for a single 64 KiB SGL/PRP batch command).
    #[allow(clippy::too_many_arguments)]
    fn write_slab_64k(
        &mut self,
        caller_pid: u32,
        lba_start: u64,
        slab: &SwapSlabBuffer,
        pt: &mut PT,
        alloc: &mut FA,
        hhdm_offset: u64,
        slab_va: u64,
    ) -> Result<usize, SwapDmaError>;

    /// DMA-reads a 64 KiB swap slab starting at `lba_start` into `slab`, returning the number
    /// of block commands issued.
    #[allow(clippy::too_many_arguments)]
    fn read_slab_64k(
        &mut self,
        caller_pid: u32,
        lba_start: u64,
        slab: &mut SwapSlabBuffer,
        pt: &mut PT,
        alloc: &mut FA,
        hhdm_offset: u64,
        slab_va: u64,
    ) -> Result<usize, SwapDmaError>;
}

/// Static adapter bridging any [`ZeroCopyBlockChannel`] + [`ZcIrqWakeSink`] directly to
/// [`SwapBlockTransport`] with zero `dyn` dispatch.
pub struct ZcChannelSwapTransport<
    C: ZeroCopyBlockChannel,
    W: ZcIrqWakeSink,
    H: FnMut(&mut C, usize),
> {
    pub channel: C,
    pub iommu: C::IommuDev,
    pub wake_sink: W,
    pub channel_id: usize,
    pub on_submit_hw_complete: H,
    rx_stage_cursor: usize,
}

impl<C: ZeroCopyBlockChannel, W: ZcIrqWakeSink, H: FnMut(&mut C, usize)>
    ZcChannelSwapTransport<C, W, H>
{
    pub const fn new(
        channel: C,
        iommu: C::IommuDev,
        wake_sink: W,
        channel_id: usize,
        on_submit_hw_complete: H,
    ) -> Self {
        Self {
            channel,
            iommu,
            wake_sink,
            channel_id,
            on_submit_hw_complete,
            rx_stage_cursor: 0,
        }
    }
}

impl<C, W, H, PT, FA> SwapBlockTransport<PT, FA> for ZcChannelSwapTransport<C, W, H>
where
    C: ZeroCopyBlockChannel,
    W: ZcIrqWakeSink,
    H: FnMut(&mut C, usize),
    PT: PageTable,
    FA: FrameAllocator,
{
    fn sector_size_bytes(&self) -> u32 {
        self.channel.sector_size_bytes()
    }

    fn capacity_sectors(&self) -> u64 {
        self.channel.capacity_sectors()
    }

    fn write_slab_64k(
        &mut self,
        caller_pid: u32,
        lba_start: u64,
        slab: &SwapSlabBuffer,
        pt: &mut PT,
        alloc: &mut FA,
        hhdm_offset: u64,
        slab_va: u64,
    ) -> Result<usize, SwapDmaError> {
        zc_write_slab_64k(
            &mut self.channel,
            &mut self.iommu,
            &self.wake_sink,
            self.channel_id,
            caller_pid,
            hhdm_offset,
            lba_start,
            slab,
            pt,
            alloc,
            slab_va,
            &mut self.on_submit_hw_complete,
        )
    }

    fn read_slab_64k(
        &mut self,
        caller_pid: u32,
        lba_start: u64,
        slab: &mut SwapSlabBuffer,
        pt: &mut PT,
        alloc: &mut FA,
        hhdm_offset: u64,
        slab_va: u64,
    ) -> Result<usize, SwapDmaError> {
        zc_read_slab_64k(
            &mut self.channel,
            &mut self.iommu,
            &self.wake_sink,
            self.channel_id,
            &mut self.rx_stage_cursor,
            caller_pid,
            hhdm_offset,
            lba_start,
            slab,
            pt,
            alloc,
            slab_va,
            &mut self.on_submit_hw_complete,
        )
    }
}

pub(super) fn decode_entry_payload<S: ZramSimdBackend>(
    kind: SwapEntryKind,
    payload: &[u8],
    out_page: &mut [u8; ZRAM_PAGE_SIZE],
) -> Result<(), SwapDmaError> {
    match kind {
        SwapEntryKind::CompressedLz4 => {
            decompress_page::<S>(payload, out_page).map_err(|_| SwapDmaError::DecompressFailed)
        }
        SwapEntryKind::RawUncompressed4K => {
            if payload.len() != ZRAM_PAGE_SIZE {
                return Err(SwapDmaError::CorruptSlabHeader);
            }
            out_page.copy_from_slice(payload);
            Ok(())
        }
        SwapEntryKind::Empty => Err(SwapDmaError::CorruptSlabHeader),
    }
}
