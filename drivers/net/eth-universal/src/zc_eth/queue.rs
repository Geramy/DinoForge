use super::hds::*;
use super::hw::EthUniversalZcHw;
use crate::profiles::{EthChipDescriptor};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZC_PAGE_SIZE, ZcChannelState, ZcCowFaultResolution, ZcDmaError, ZcDmaStats,
    ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcTransportMode, ZcTxCompleteSummary,
    ZcTxFlags, ZcTxSubmission, ZeroCopyDmaChannel, 
};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageTable, VirtAddr};

/// Errors returned by `EthUniversalZcQueue` / `EthUniversalMultiQueue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EthUniversalZcError {
    Dma(ZcDmaError),
    ConsentRequired,
    ConsentDenied,
    UnsupportedHwFlow,
    InvalidQueue,
    InvalidHeader,
}

impl From<ZcDmaError> for EthUniversalZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for EthUniversalZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// Result of a zero-copy Header-Data Split RX packet flip into a socket VMO page.
#[derive(Debug, Clone, Copy)]
pub struct EthHdsRxCompletion {
    pub dma: ZcRxCompletion,
    pub header_meta: HdsHeaderMeta,
    pub routed_queue_id: u16,
    pub used_vpp_fallback: bool,
}

/// Per-queue zero-copy Ethernet DMA channel with Header-Data Split & TX COW-pinning.
pub struct EthUniversalZcQueue<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = ETH_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<EthUniversalZcHw, D, I, RING_CAP>,
    hds_ring: [HdsHeaderMeta; RING_CAP],
    rx_head_shadow: usize,
    hds_splits: u64,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> EthUniversalZcQueue<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        desc: &'static EthChipDescriptor,
        queue_id: u16,
        msix_vector: u32,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, EthUniversalZcError> {
        let hw = EthUniversalZcHw::new_detached(desc, queue_id, msix_vector);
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
            hds_ring: [HdsHeaderMeta::EMPTY; RING_CAP],
            rx_head_shadow: 0,
            hds_splits: 0,
        })
    }

    #[inline]
    pub const fn hds_splits(&self) -> u64 {
        self.hds_splits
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

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), EthUniversalZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), EthUniversalZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), EthUniversalZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Receives one completed RX packet with Header-Data Split:
    /// - Validates and copies ONLY L2/L3/L4 headers into the kernel-verified `hds_ring`.
    /// - Swaps the 4 KiB payload page directly into `socket_vmo_va` via `poll_rx_page_flip`
    ///   (`0` payload bytes copied!).
    #[allow(clippy::too_many_arguments)]
    pub fn poll_rx_hds_page_flip<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        socket_vmo_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<EthHdsRxCompletion>, EthUniversalZcError> {
        let (_, rx_ring_virt) = self.inner.ring_virts();
        let ring_len = self.inner.ring_len();
        let head_idx = self.rx_head_shadow;
        let rx_desc = unsafe {
            let ring = core::slice::from_raw_parts(rx_ring_virt as *const EthZcRxDesc, ring_len);
            core::ptr::read_volatile(&ring[head_idx])
        };
        if !rx_desc.done {
            return Ok(None);
        }

        let rx_pa = self
            .inner
            .rx_slot_phys(head_idx)
            .ok_or(EthUniversalZcError::InvalidQueue)?;
        let rx_ptr = hhdm_offset.wrapping_add(rx_pa.as_u64()) as *const u8;

        let mut meta = HdsHeaderMeta::EMPTY;
        meta.valid = true;
        meta.queue_id = self.inner.hw.queue_id();
        meta.csum_good = rx_desc.csum_good;

        if rx_desc.hds_hardware_split && rx_desc.hds_hdr_iova != 0 {
            // Hardware HDS: headers were already split by NIC into `hds_hdr_iova`,
            // while the 4 KiB RX page holds pure L4 payload starting at offset 0!
            meta.split_mode = HdsSplitMode::HardwareSplit;
            let hdr_copy_len = (rx_desc.hdr_len as usize).min(ETH_HDS_MAX_HDR_BYTES);
            let hdr_src = hhdm_offset.wrapping_add(rx_desc.hds_hdr_iova) as *const u8;
            let hdr_slice = unsafe { core::slice::from_raw_parts(hdr_src, hdr_copy_len) };
            meta.header_bytes[..hdr_copy_len].copy_from_slice(hdr_slice);
            meta.hdr_len = hdr_copy_len as u16;
            meta.payload_offset = 0;
            meta.payload_len = rx_desc.total_len;
            if let Some(parsed) = parse_l2_l3_l4_header(hdr_slice) {
                meta.src_ip = parsed.src_ip;
                meta.dst_ip = parsed.dst_ip;
                meta.src_port = parsed.src_port;
                meta.dst_port = parsed.dst_port;
                meta.proto = parsed.proto;
            }
        } else {
            // Single-buffer RX: parse L2/L3/L4 headers into kernel metadata ring and flip page
            // straight to socket VMO with `payload_offset = parsed.hdr_len` (0 payload bytes copied).
            meta.split_mode = HdsSplitMode::HeaderCopyPayloadFlip;
            let frame_len = (rx_desc.total_len as usize).min(ZC_PAGE_SIZE);
            let frame_slice = unsafe { core::slice::from_raw_parts(rx_ptr, frame_len) };
            if let Some(parsed) = parse_l2_l3_l4_header(frame_slice) {
                let hlen = (parsed.hdr_len as usize).min(ETH_HDS_MAX_HDR_BYTES);
                meta.header_bytes[..hlen].copy_from_slice(&frame_slice[..hlen]);
                meta.hdr_len = parsed.hdr_len;
                meta.payload_offset = parsed.hdr_len;
                meta.payload_len = parsed.payload_len;
                meta.src_ip = parsed.src_ip;
                meta.dst_ip = parsed.dst_ip;
                meta.src_port = parsed.src_port;
                meta.dst_port = parsed.dst_port;
                meta.proto = parsed.proto;
            } else {
                meta.payload_offset = rx_desc.payload_offset;
                meta.payload_len = rx_desc.total_len.saturating_sub(rx_desc.payload_offset);
            }
        }

        let Some(mut dma) = self.inner.poll_rx_page_flip(
            caller_pid,
            socket_vmo_va,
            user_flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )? else {
            return Ok(None);
        };
        dma.offset = meta.payload_offset;
        dma.len = meta.payload_len;

        self.hds_ring[head_idx] = meta;
        self.rx_head_shadow = (head_idx + 1) % ring_len;
        self.hds_splits = self.hds_splits.saturating_add(1);

        Ok(Some(EthHdsRxCompletion {
            dma,
            header_meta: meta,
            routed_queue_id: meta.queue_id,
            used_vpp_fallback: false,
        }))
    }

    /// Zero-copy TX COW-pin: pins `socket_vmo_va` read-only (COW) in both user PTEs and IOMMU
    /// (`0` payload bytes copied) and writes the silicon TX descriptor (`Mlx5Wqe64B`,
    /// `IntelIceTxDesc16B`, `BnxtBd16B`, etc.).
    #[allow(clippy::too_many_arguments)]
    pub fn submit_tx_cow_pin<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        socket_vmo_va: VirtAddr,
        offset: usize,
        len: usize,
        flags: ZcTxFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxSubmission, EthUniversalZcError> {
        let sub = self.inner.submit_tx_cow_pin(
            caller_pid,
            socket_vmo_va,
            offset,
            len,
            flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )?;
        let silicon_desc = self
            .inner
            .hw
            .encode_silicon_tx(sub.slot_iova + offset as u64, len as u16, flags);
        let (tx_ring_virt, _) = self.inner.ring_virts();
        unsafe {
            let ring = core::slice::from_raw_parts_mut(
                tx_ring_virt as *mut EthZcTxDesc,
                self.inner.ring_len(),
            );
            core::ptr::write_volatile(&mut ring[sub.slot_idx], silicon_desc);
        }
        fence(Ordering::Release);
        Ok(sub)
    }

    pub fn handle_tx_cow_fault<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        fault_va: VirtAddr,
        user_rw_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
    ) -> Result<ZcCowFaultResolution, EthUniversalZcError> {
        Ok(self.inner.handle_tx_cow_write_fault(
            caller_pid,
            fault_va,
            user_rw_flags,
            hhdm_offset,
            pt,
            alloc,
        )?)
    }

    pub fn reclaim_tx_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxCompleteSummary, EthUniversalZcError> {
        Ok(self
            .inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)?)
    }

    pub fn on_msix_irq<W: IrqWakeSink>(&mut self, wake: &W) -> ZcIrqStatus {
        let qid = self.inner.hw.queue_id() as usize;
        self.inner.on_irq(wake, qid)
    }

    pub fn on_msix_irq_targeted<W: ZcIrqWakeSink>(
        &mut self,
        wake: &W,
    ) -> (ZcIrqStatus, Option<u32>) {
        let qid = self.inner.hw.queue_id() as usize;
        self.inner.on_irq_targeted(wake, qid)
    }
}

