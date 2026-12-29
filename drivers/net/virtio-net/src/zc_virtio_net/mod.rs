//! Zero-Copy VirtIO 1.0+ PCI MMIO NIC CRTP DMA Engine (`VirtioNetZeroCopyHw`,
//! `VirtioNetZeroCopyChannel`).
//!
//! Wires `virtio-net` onto `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel`:
//! - **2-Descriptor Zero-Copy TX Chain**: `VirtioNetHdrV1` in an IOMMU-mapped metadata page
//!   chained directly to the TX COW-pinned user socket VMO IOVA (`0` payload bytes copied!).
//! - **Header-Data Split RX Page-Flip**: strips/validates `VirtioNetHdrV1` + L2/L3/L4 headers
//!   into the kernel metadata ring while swapping the 4 KiB RX DMA page straight into the socket
//!   VMO (`0` payload bytes copied!).
//! - **Clean Software VPP Fallback**: since standard single-queue `virtio-net` has no hardware
//!   flow queues, 5-tuple `(dst_ip, dst_port, proto)` steering rules (gated by explicit
//!   `VirtioNetFlowConsent::Approved`) route flipped socket pages in software via `PacketSlot`.
//! - **Per-Queue IRQ Wakeups**: VirtIO ISR + `VIRTQ_AVAIL_F_NO_INTERRUPT` masking and
//!   `ZcIrqWakeSink` / Soonest-Release Core Targeting (zero busy-spin).


mod hds;
mod hw;
pub use hds::*;
pub use hw::*;

use crate::header::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VirtioNetHdrV1};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::pci_crtp::VirtQueueMem;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZC_PAGE_SIZE, ZcChannelState, ZcCowFaultResolution, ZcDmaError, ZcDmaStats,
    ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcTransportMode, ZcTxCompleteSummary,
    ZcTxFlags, ZcTxSubmission, ZeroCopyDmaChannel, 
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageTable, VirtAddr,
};
use kernel_net::nic::NicOffloads;
use kernel_net::vpp::{PacketSlot, Verdict};

/// Errors returned by `VirtioNetZeroCopyChannel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioNetZcError {
    Dma(ZcDmaError),
    ConsentRequired,
    ConsentDenied,
}

impl From<ZcDmaError> for VirtioNetZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for VirtioNetZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// Completion result from `VirtioNetZeroCopyChannel::poll_rx_hds_page_flip`.
#[derive(Debug, Clone, Copy)]
pub struct VirtioNetHdsRxCompletion {
    pub dma: ZcRxCompletion,
    pub header_meta: VirtioNetHdsMeta,
    pub routed_queue_id: u16,
    pub used_vpp_fallback: bool,
}

/// Zero-copy `virtio-net` channel with 2-desc TX COW-pinning, Header-Data Split RX page-flip,
/// and software VPP 5-tuple fallback steering.
pub struct VirtioNetZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = VIRTIO_NET_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<VirtioNetZeroCopyHw, D, I, RING_CAP>,
    hds_ring: [VirtioNetHdsMeta; RING_CAP],
    vpp_rules: [Option<VirtioNetVppFlowRule>; VIRTIO_NET_MAX_VPP_RULES],
    rx_head_shadow: usize,
    vpp_steered_packets: u64,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> VirtioNetZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        mac: [u8; 6],
        offloads: NicOffloads,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, VirtioNetZcError> {
        let meta_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let meta_virt = hhdm_offset.wrapping_add(meta_phys.as_u64());
        unsafe {
            core::ptr::write_bytes(meta_virt as *mut u8, 0, ZC_PAGE_SIZE);
        }

        let mut hw = VirtioNetZeroCopyHw::new_detached(mac, offloads);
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
                return Err(VirtioNetZcError::from(e));
            }
        };

        let mut ch = Self {
            inner,
            hds_ring: [VirtioNetHdsMeta::EMPTY; RING_CAP],
            vpp_rules: [None; VIRTIO_NET_MAX_VPP_RULES],
            rx_head_shadow: 0,
            vpp_steered_packets: 0,
        };

        let ring_len = ch.inner.ring_len();
        if domain.iova_window_bytes >= virtio_net_zc_required_iova_bytes(ring_len) {
            let meta_iova =
                domain.iova_base + ((ring_len * 2 + 2) as u64) * (ZC_PAGE_SIZE as u64);
            iommu.map_dma(domain.domain_id, meta_iova, meta_phys, ZC_PAGE_SIZE, true)?;
            iommu.flush_iotlb(domain.domain_id);
            ch.inner.hw.meta_iova = meta_iova;
        }

        Ok(ch)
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

    pub fn attach_virtqueues(
        &mut self,
        rx_q: VirtQueueMem,
        tx_q: VirtQueueMem,
        isr_mmio_base: Option<u64>,
    ) {
        self.inner.hw.attach_virtqueues(rx_q, tx_q, isr_mmio_base);
    }

    #[inline]
    pub const fn has_live_virtqueues(&self) -> bool {
        self.inner.hw.has_live_virtqueues()
    }

    pub fn enable_interrupts(&mut self) {
        self.inner.enable_interrupts();
    }

    pub fn disable_interrupts(&mut self) {
        self.inner.disable_interrupts();
    }

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), VirtioNetZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), VirtioNetZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), VirtioNetZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Registers a software VPP 5-tuple steering rule for single-queue `virtio-net` ONLY after
    /// explicit `VirtioNetFlowConsent::Approved` (never auto-approved).
    pub fn register_vpp_flow_with_consent(
        &mut self,
        rule: VirtioNetVppFlowRule,
        consent: VirtioNetFlowConsent,
    ) -> Result<(), VirtioNetZcError> {
        match consent {
            VirtioNetFlowConsent::Pending => return Err(VirtioNetZcError::ConsentRequired),
            VirtioNetFlowConsent::Denied => return Err(VirtioNetZcError::ConsentDenied),
            VirtioNetFlowConsent::Approved { .. } => {}
        }
        if rule.owner_pid != self.inner.domain().owner_pid {
            return Err(VirtioNetZcError::Dma(ZcDmaError::CrossProcessAccessDenied));
        }
        let Some(slot) = self.vpp_rules.iter_mut().find(|s| s.is_none()) else {
            return Err(VirtioNetZcError::Dma(ZcDmaError::RingFull));
        };
        *slot = Some(rule);
        Ok(())
    }

    /// Polls one completed RX packet with Header-Data Split + zero-copy page-flip + software VPP
    /// 5-tuple fallback routing (`0` payload bytes copied!).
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
    ) -> Result<Option<VirtioNetHdsRxCompletion>, VirtioNetZcError> {
        let (_, rx_ring_virt) = self.inner.ring_virts();
        let ring_len = self.inner.ring_len();
        let head_idx = self.rx_head_shadow;
        let desc = unsafe {
            let ring =
                core::slice::from_raw_parts(rx_ring_virt as *const VirtioNetZcRxDesc, ring_len);
            core::ptr::read_volatile(&ring[head_idx])
        };
        if !desc.done {
            return Ok(None);
        }

        let rx_pa = self
            .inner
            .rx_slot_phys(head_idx)
            .ok_or(VirtioNetZcError::Dma(ZcDmaError::InvalidConfig))?;
        let raw_len = (desc.total_len as usize).min(ZC_PAGE_SIZE);
        let raw_ptr = hhdm_offset.wrapping_add(rx_pa.as_u64()) as *const u8;
        let raw_slice = unsafe { core::slice::from_raw_parts(raw_ptr, raw_len) };

        let mut meta = VirtioNetHdsMeta::EMPTY;
        if let Some((parsed_meta, payload_off)) =
            parse_virtio_hds_frame(raw_slice, desc.has_virtio_hdr)
        {
            meta = parsed_meta;
            unsafe {
                let ring_mut = core::slice::from_raw_parts_mut(
                    rx_ring_virt as *mut VirtioNetZcRxDesc,
                    ring_len,
                );
                ring_mut[head_idx].payload_offset = payload_off as u16;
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

        // Software VPP fallback classification (`PacketSlot` + 5-tuple rule lookup).
        let mut pkt = PacketSlot::empty();
        let hcopy = (meta.hdr_len as usize)
            .min(VIRTIO_NET_HDS_MAX_HDR)
            .min(pkt.data.len());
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

        Ok(Some(VirtioNetHdsRxCompletion {
            dma,
            header_meta: meta,
            routed_queue_id,
            used_vpp_fallback: true,
        }))
    }

    /// Zero-copy TX COW-pin: pins `socket_vmo_va` read-only (`0` payload bytes copied),
    /// populates `VirtioNetHdrV1` in the IOMMU-mapped metadata page, and posts a 2-descriptor
    /// VirtIO chain pointing directly at `sub.slot_iova + offset`.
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
    ) -> Result<ZcTxSubmission, VirtioNetZcError> {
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

        let frame_ptr = hhdm_offset
            .wrapping_add(sub.pinned_pa.as_u64())
            .wrapping_add(offset as u64) as *const u8;
        let frame_slice = unsafe { core::slice::from_raw_parts(frame_ptr, len) };
        let mut net_hdr = VirtioNetHdrV1::for_tx_frame(frame_slice, self.inner.hw.offloads());
        if (flags.csum_ip || flags.csum_l4) && net_hdr.flags == 0 {
            net_hdr.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            net_hdr.csum_start = 34;
            net_hdr.csum_offset = if flags.csum_l4 { 16 } else { 10 };
        }

        let data_iova = sub.slot_iova + offset as u64;
        self.inner
            .hw
            .post_tx_vq_chain(sub.slot_idx, data_iova, len as u32, net_hdr);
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
    ) -> Result<ZcCowFaultResolution, VirtioNetZcError> {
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
    ) -> Result<ZcTxCompleteSummary, VirtioNetZcError> {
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
