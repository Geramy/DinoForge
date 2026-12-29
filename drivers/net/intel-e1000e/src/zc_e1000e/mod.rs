//! Zero-Copy Intel 82574L / e1000e CRTP DMA Engine (`E1000eZeroCopyHw`, `E1000eZeroCopyChannel`).
//!
//! Wires `intel-e1000e` onto `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel`:
//! - **Header-Data Split (Inline Metadata-Split)**: parses and verifies L2/L3/L4 headers into a
//!   kernel metadata ring while swapping the 4 KiB DMA page straight into the socket VMO at
//!   `payload_offset` (`0` payload bytes copied!).
//! - **TX COW-Pin**: pins socket VMO pages read-only (COW) in both user PTEs and IOMMU (`0`
//!   payload bytes copied), programs `E1000TxDesc` checksum offload (`css`/`cso`), and handles
//!   concurrent user writes safely via COW split.
//! - **Software VPP 5-Tuple Fallback**: steers parsed `(dst_ip, dst_port, proto)` flows to
//!   logical socket queues after explicit `E1000eFlowConsent::Approved` (never auto-approved!).
//! - **Interrupt Wakeups**: acknowledges `REG_ICR` / unmasks `REG_IMS` and dispatches via
//!   `ZcIrqWakeSink` / Soonest-Release Core Targeting (zero busy-spin).


mod hds;
mod hw;
pub use hds::*;
pub use hw::*;

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZC_PAGE_SIZE, ZcChannelState, ZcCowFaultResolution, ZcDmaError, ZcDmaStats,
    ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcTransportMode, ZcTxCompleteSummary,
    ZcTxFlags, ZcTxSubmission, ZeroCopyDmaChannel, 
};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageTable, VirtAddr};
use kernel_net::vpp::{PacketSlot, Verdict};

/// Errors returned by `E1000eZeroCopyChannel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E1000eZcError {
    Dma(ZcDmaError),
    ConsentRequired,
    ConsentDenied,
}

impl From<ZcDmaError> for E1000eZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for E1000eZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// Completion result from `E1000eZeroCopyChannel::poll_rx_hds_page_flip`.
#[derive(Debug, Clone, Copy)]
pub struct E1000eHdsRxCompletion {
    pub dma: ZcRxCompletion,
    pub header_meta: E1000eHdsMeta,
    pub routed_queue_id: u16,
    pub used_vpp_fallback: bool,
}

/// Zero-copy Intel e1000e channel with Header-Data Split, TX COW-pinning, and software VPP fallback.
pub struct E1000eZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = E1000E_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<E1000eZeroCopyHw, D, I, RING_CAP>,
    hds_ring: [E1000eHdsMeta; RING_CAP],
    vpp_rules: [Option<E1000eVppFlowRule>; E1000E_MAX_VPP_RULES],
    rx_head_shadow: usize,
    vpp_steered_packets: u64,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> E1000eZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        mac: [u8; 6],
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, E1000eZcError> {
        let hw = E1000eZeroCopyHw::new_detached(mac);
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
            hds_ring: [E1000eHdsMeta::EMPTY; RING_CAP],
            vpp_rules: [None; E1000E_MAX_VPP_RULES],
            rx_head_shadow: 0,
            vpp_steered_packets: 0,
        })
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

    #[inline]
    pub const fn vpp_steered_packets(&self) -> u64 {
        self.vpp_steered_packets
    }

    pub fn enable_interrupts(&mut self) {
        self.inner.enable_interrupts();
    }

    pub fn disable_interrupts(&mut self) {
        self.inner.disable_interrupts();
    }

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), E1000eZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), E1000eZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), E1000eZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Registers a software VPP 5-tuple steering rule for single-queue e1000e after explicit
    /// `E1000eFlowConsent::Approved` (never auto-approved).
    pub fn register_vpp_flow_with_consent(
        &mut self,
        rule: E1000eVppFlowRule,
        consent: E1000eFlowConsent,
    ) -> Result<(), E1000eZcError> {
        match consent {
            E1000eFlowConsent::Pending => return Err(E1000eZcError::ConsentRequired),
            E1000eFlowConsent::Denied => return Err(E1000eZcError::ConsentDenied),
            E1000eFlowConsent::Approved { .. } => {}
        }
        if rule.owner_pid != self.inner.domain().owner_pid {
            return Err(E1000eZcError::Dma(ZcDmaError::CrossProcessAccessDenied));
        }
        let Some(slot) = self.vpp_rules.iter_mut().find(|s| s.is_none()) else {
            return Err(E1000eZcError::Dma(ZcDmaError::RingFull));
        };
        *slot = Some(rule);
        Ok(())
    }

    /// Polls one completed RX packet with Header-Data Split + zero-copy page-flip + software VPP
    /// 5-tuple routing fallback (`0` payload bytes copied!).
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
    ) -> Result<Option<E1000eHdsRxCompletion>, E1000eZcError> {
        let (_, rx_ring_virt) = self.inner.ring_virts();
        let ring_len = self.inner.ring_len();
        let head_idx = self.rx_head_shadow;
        let desc = unsafe {
            let ring =
                core::slice::from_raw_parts(rx_ring_virt as *const E1000eZcRxDesc, ring_len);
            core::ptr::read_volatile(&ring[head_idx])
        };
        if (desc.raw.status & 1) == 0 {
            return Ok(None);
        }

        let rx_pa = self
            .inner
            .rx_slot_phys(head_idx)
            .ok_or(E1000eZcError::Dma(ZcDmaError::InvalidConfig))?;
        let frame_len = (desc.raw.length as usize).min(ZC_PAGE_SIZE);
        let frame_ptr = hhdm_offset.wrapping_add(rx_pa.as_u64()) as *const u8;
        let frame_slice = unsafe { core::slice::from_raw_parts(frame_ptr, frame_len) };

        let mut meta = E1000eHdsMeta::EMPTY;
        if let Some((mut parsed_meta, hdr_len)) = parse_e1000e_hds_header(frame_slice) {
            parsed_meta.csum_good = desc.raw.errors == 0;
            meta = parsed_meta;
            unsafe {
                let ring_mut = core::slice::from_raw_parts_mut(
                    rx_ring_virt as *mut E1000eZcRxDesc,
                    ring_len,
                );
                ring_mut[head_idx].payload_offset = hdr_len as u16;
            }
            fence(Ordering::Release);
        }

        let Some(dma) = self.inner.poll_rx_page_flip(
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

        // Software VPP fallback 5-tuple routing (`PacketSlot` classification).
        let mut pkt = PacketSlot::empty();
        let hcopy = (meta.hdr_len as usize).min(E1000E_HDS_MAX_HDR).min(pkt.data.len());
        pkt.data[..hcopy].copy_from_slice(&meta.header_bytes[..hcopy]);
        pkt.len = hcopy as u16;
        pkt.dst_ip = u32::from_be_bytes(meta.dst_ip);
        pkt.dst_port = meta.dst_port;
        pkt.proto = meta.proto;

        let mut routed_queue_id = 0u16;
        for r in self.vpp_rules.iter().flatten() {
            if r.dst_ip == meta.dst_ip && r.dst_port == meta.dst_port && r.proto == meta.proto {
                pkt.verdict = Verdict::RoutePool(r.target_queue);
                if let Verdict::RoutePool(q) = pkt.verdict {
                    routed_queue_id = q;
                }
                break;
            }
        }

        self.hds_ring[head_idx] = meta;
        self.rx_head_shadow = (head_idx + 1) % ring_len;
        self.vpp_steered_packets = self.vpp_steered_packets.saturating_add(1);

        Ok(Some(E1000eHdsRxCompletion {
            dma,
            header_meta: meta,
            routed_queue_id,
            used_vpp_fallback: true,
        }))
    }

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
    ) -> Result<ZcTxSubmission, E1000eZcError> {
        Ok(self.inner.submit_tx_cow_pin(
            caller_pid,
            socket_vmo_va,
            offset,
            len,
            flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )?)
    }

    pub fn handle_tx_cow_fault<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        fault_va: VirtAddr,
        user_rw_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
    ) -> Result<ZcCowFaultResolution, E1000eZcError> {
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
    ) -> Result<ZcTxCompleteSummary, E1000eZcError> {
        Ok(self
            .inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)?)
    }

    pub fn on_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

    pub fn on_irq_targeted<W: ZcIrqWakeSink>(
        &mut self,
        wake: &W,
        channel_id: usize,
    ) -> (ZcIrqStatus, Option<u32>) {
        self.inner.on_irq_targeted(wake, channel_id)
    }
}
