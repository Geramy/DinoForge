//! Zero-Copy USB 3.x / USB4 xHCI URB/TRB CRTP DMA Engine (`XhciZeroCopyHw`, `XhciZeroCopyChannel`).
//!
//! Wires xHCI bulk/isochronous URB/TRB DMA (`XhciTrb`, `TRB_NORMAL`, `TRB_TRANSFER_EVENT`,
//! `INTR0_IMAN`) directly onto `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel`:
//! - **Direct URB IN (`poll_urb_in_to_vmo_page`)**: swaps completed 4 KiB USB IN TRB DMA pages
//!   straight into IOMMU-isolated user VMO PTEs (`0` bounce copies!).
//! - **Direct URB OUT (`submit_urb_out_cow_pin`)**: pins user VMO pages read-only (COW) in both
//!   user PTEs and IOMMU (`0` bounce copies), encodes `TRB_NORMAL` targeting `slot_iova + offset`,
//!   handles concurrent user writes safely via COW split, and unpins on Transfer Event IRQ.
//! - **Event Ring IRQ Wakeups**: acknowledges `INTR0_IMAN` and dispatches via `ZcIrqWakeSink` /
//!   Soonest-Release Core Targeting without busy-spin polling.


mod hw;
pub use hw::*;

use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZcChannelState, ZcCowFaultResolution, ZcDmaError,
    ZcDmaStats, ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcTxCompleteSummary,
    ZcTxFlags, ZcTransportMode, ZcTxSubmission, ZeroCopyDmaChannel,
};
use kernel_hal::{PageFlags, DmaCoherency, FrameAllocator, Iommu, PageTable, PhysAddr, VirtAddr};

/// Zero-copy xHCI URB/TRB DMA channel backed by `ZeroCopyDmaChannel<XhciZeroCopyHw, D, I>`.
pub struct XhciZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = XHCI_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<XhciZeroCopyHw, D, I, RING_CAP>,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> XhciZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        slot_id: u8,
        endpoint_id: u8,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, ZcDmaError> {
        let inner = ZeroCopyDmaChannel::init(
            XhciZeroCopyHw::new_detached(slot_id, endpoint_id),
            domain,
            hhdm_offset,
            alloc,
            iommu,
            initial_pool_pages,
        )?;
        Ok(Self { inner })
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

    pub fn bind_live_mmio(&mut self, runtime_mmio_base: u64) -> Result<(), ZcDmaError> {
        self.inner.bind_live_mmio(runtime_mmio_base)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), ZcDmaError> {
        self.inner.detach_to_mock()
    }

    pub fn quiesce(&mut self) -> Result<(), ZcDmaError> {
        self.inner.quiesce()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn poll_urb_in_to_vmo_page<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_vmo_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<ZcRxCompletion>, ZcDmaError> {
        self.inner.poll_rx_page_flip(
            caller_pid,
            user_vmo_va,
            user_flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_urb_out_cow_pin<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_vmo_va: VirtAddr,
        offset: usize,
        len: usize,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxSubmission, ZcDmaError> {
        self.inner.submit_tx_cow_pin(
            caller_pid,
            user_vmo_va,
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
        )
    }

    pub fn handle_urb_cow_fault<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        fault_va: VirtAddr,
        user_rw_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
    ) -> Result<ZcCowFaultResolution, ZcDmaError> {
        self.inner.handle_tx_cow_write_fault(
            caller_pid,
            fault_va,
            user_rw_flags,
            hhdm_offset,
            pt,
            alloc,
        )
    }

    pub fn reclaim_urb_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxCompleteSummary, ZcDmaError> {
        self.inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)
    }

    pub fn on_xhci_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

    pub fn on_xhci_irq_targeted<W: ZcIrqWakeSink>(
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
    ) -> Result<PhysAddr, ZcDmaError> {
        self.inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)
    }
}
