//! Zero-Copy USB4 / Thunderbolt 5 NHI CRTP DMA Engine (`Usb4ZeroCopyHw`, `Usb4ZeroCopyChannel`).
//!
//! Wires USB4 / TB5 Native Host Interface (NHI) TX/RX rings (`NhiRingDesc`, `NHI_REG_TX_RING_BASE`,
//! `NHI_REG_RX_RING_BASE`, Apple DART / AMD-Vi IOMMU) directly onto
//! `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel`:
//! - **RX Tunnel/Config Page-Flip**: swaps completed 4 KiB NHI RX pages straight into IOMMU-isolated
//!   user VMO PTEs (`0` bounce copies!).
//! - **TX COW-Pin**: pins user VMO pages read-only (`0` bounce copies) with `NhiRingDesc` encoding,
//!   concurrent user-write COW split safety, and completion IRQ unpinning.
//! - **Completion IRQ Wakeups**: dispatches via `ZcIrqWakeSink` / Soonest-Release Core Targeting
//!   without busy-spin polling.

use crate::regs::{
    NHI_REG_RX_OPTIONS_BASE, NHI_REG_RX_RING_BASE, NHI_REG_TX_OPTIONS_BASE, NHI_REG_TX_RING_BASE,
    NHI_RING_OPT_RAW, NHI_RING_OPT_VALID, NHI_RING_SIZE, NhiRingDesc, USB4_PDF_WRITE_REQ,
    Usb4LaneMode,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZC_PAGE_SIZE, ZcChannelState, ZcCowFaultResolution, ZcDmaError, ZcDmaStats,
    ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcRxMeta, ZcTransportMode, ZcTxCompleteSummary,
    ZcTxFlags, ZcTxSubmission, ZeroCopyDmaChannel, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageTable, PhysAddr, VirtAddr};

/// Zero-copy USB4 NHI descriptor ring depth (matches `NHI_RING_SIZE = 16`).
pub const USB4_ZC_RING_LEN: usize = NHI_RING_SIZE;

/// Zero-copy USB4 NHI RX descriptor wrapping 16-byte `NhiRingDesc`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Usb4ZcRxDesc {
    pub raw: NhiRingDesc,
    pub len: u16,
    pub pdf: u8,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<Usb4ZcRxDesc>() * USB4_ZC_RING_LEN <= 4096);

/// Zero-copy USB4 NHI TX descriptor wrapping 16-byte `NhiRingDesc`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Usb4ZcTxDesc {
    pub raw: NhiRingDesc,
    pub len: u16,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<Usb4ZcTxDesc>() * USB4_ZC_RING_LEN <= 4096);

/// USB4 / TB5 NHI hardware leaf implementing `ZeroCopyDmaHw`.
pub struct Usb4ZeroCopyHw {
    ring_idx: u8,
    lane_mode: Usb4LaneMode,
    mode: ZcTransportMode,
    regs: Option<MmioRegion>,
    irq_enabled: bool,
    pending_irq: ZcIrqStatus,
    bind_count: usize,
    detach_count: usize,
}

impl DriverMeta for Usb4ZeroCopyHw {
    const NAME: &'static str = "usb4-nhi-zc";
    const KIND: DriverKind = DriverKind::Tunnel;
}

impl Usb4ZeroCopyHw {
    pub const fn new_detached(ring_idx: u8, lane_mode: Usb4LaneMode) -> Self {
        Self {
            ring_idx,
            lane_mode,
            mode: ZcTransportMode::DetachedMock,
            regs: None,
            irq_enabled: false,
            pending_irq: ZcIrqStatus {
                rx_ready: false,
                tx_done: false,
                iommu_fault: false,
                raw_cause: 0,
            },
            bind_count: 0,
            detach_count: 0,
        }
    }

    #[inline]
    pub const fn lane_mode(&self) -> Usb4LaneMode {
        self.lane_mode
    }

    #[inline]
    pub const fn ring_idx(&self) -> u8 {
        self.ring_idx
    }

    #[inline]
    pub const fn bind_count(&self) -> usize {
        self.bind_count
    }

    #[inline]
    pub const fn detach_count(&self) -> usize {
        self.detach_count
    }

    pub fn set_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }
}

impl ZeroCopyDmaHw for Usb4ZeroCopyHw {
    type RxDesc = Usb4ZcRxDesc;
    type TxDesc = Usb4ZcTxDesc;
    const RING_LEN: usize = USB4_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        ring_len: u16,
    ) -> Result<(), HalError> {
        let Some(regs) = self.regs else {
            return Ok(());
        };
        let r_off = (self.ring_idx as u64) * 16;
        let opt_off = (self.ring_idx as u64) * 4;
        regs.write64_lo_hi(NHI_REG_TX_RING_BASE + r_off, tx_ring_iova);
        regs.write32(NHI_REG_TX_RING_BASE + r_off + 8, (ring_len as u32) << 16);
        regs.write32(
            NHI_REG_TX_OPTIONS_BASE + opt_off,
            NHI_RING_OPT_VALID | NHI_RING_OPT_RAW,
        );

        regs.write64_lo_hi(NHI_REG_RX_RING_BASE + r_off, rx_ring_iova);
        regs.write32(NHI_REG_RX_RING_BASE + r_off + 8, (ring_len as u32) << 16);
        regs.write32(
            NHI_REG_RX_OPTIONS_BASE + opt_off,
            NHI_RING_OPT_VALID | NHI_RING_OPT_RAW,
        );
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        Usb4ZcRxDesc {
            raw: NhiRingDesc::new(buf_iova, ZC_PAGE_SIZE as u16, USB4_PDF_WRITE_REQ),
            len: ZC_PAGE_SIZE as u16,
            pdf: USB4_PDF_WRITE_REQ,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.len,
            offset: 0,
            csum_good: true,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        Usb4ZcTxDesc {
            raw: NhiRingDesc::new(buf_iova, len, USB4_PDF_WRITE_REQ),
            len,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        if let Some(regs) = self.regs {
            let r_off = (self.ring_idx as u64) * 16;
            regs.write32(NHI_REG_RX_RING_BASE + r_off + 12, tail as u32);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        if let Some(regs) = self.regs {
            let r_off = (self.ring_idx as u64) * 16;
            regs.write32(NHI_REG_TX_RING_BASE + r_off + 12, tail as u32);
        }
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.regs = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.regs = None;
        self.detach_count += 1;
    }
}

/// Zero-copy USB4/TB5 NHI DMA channel backed by `ZeroCopyDmaChannel<Usb4ZeroCopyHw, D, I>`.
pub struct Usb4ZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = USB4_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<Usb4ZeroCopyHw, D, I, RING_CAP>,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> Usb4ZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        ring_idx: u8,
        lane_mode: Usb4LaneMode,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, ZcDmaError> {
        let inner = ZeroCopyDmaChannel::init(
            Usb4ZeroCopyHw::new_detached(ring_idx, lane_mode),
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

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), ZcDmaError> {
        self.inner.bind_live_mmio(mmio_base)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), ZcDmaError> {
        self.inner.detach_to_mock()
    }

    pub fn quiesce(&mut self) -> Result<(), ZcDmaError> {
        self.inner.quiesce()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn poll_rx_to_vmo_page<PT: PageTable, FA: FrameAllocator>(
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
    pub fn submit_tx_vmo_cow_pin<PT: PageTable, FA: FrameAllocator>(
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

    pub fn handle_tx_cow_fault<PT: PageTable, FA: FrameAllocator>(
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

    pub fn reclaim_tx_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxCompleteSummary, ZcDmaError> {
        self.inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)
    }

    pub fn on_nhi_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

    pub fn on_nhi_irq_targeted<W: ZcIrqWakeSink>(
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
