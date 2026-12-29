//! Zero-Copy Universal PCIe Ethernet CRTP Engine (`EthUniversalZcHw`, `EthUniversalZcQueue`,
//! `EthUniversalMultiQueue`).
//!
//! Wires `eth-universal` silicon families (NVIDIA ConnectX-6/7/BlueField-3 `mlx5`, Intel E810
//! ADQ `ice`, Broadcom NetXtreme-E/Thor2 `bnxt`, etc.) onto
//! `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel`:
//! - **5-Tuple Hardware Flow Steering** (`(dst_ip, dst_port, proto) -> RX Queue #k`) + per-queue
//!   IOMMU domain isolation, gated behind explicit `FlowConsentStatus::Approved`
//!   (`PendingConsentQueue` approval; never auto-approved!).
//! - **Header-Data Split (HDS)**: L2/L3/L4 headers are validated into a kernel metadata ring
//!   while payload pages are flipped directly into socket VMOs (`0` payload bytes copied), and
//!   TX buffers are COW-pinned read-only (`0` payload bytes copied) with concurrent mutation safety.
//! - **Per-Queue MSI-X Interrupt Wakeups** via `ZcIrqWakeSink` / Soonest-Release Core Targeting
//!   (zero busy-spin).
//! - **Software VPP Fallback** for NICs without hardware multi-queue flow steering (e.g. 1G
//!   single-queue NICs).


mod hds;
mod hw;
mod hw_dma;
mod queue;
pub use hds::*;
pub use hw::*;
pub use queue::*;

use crate::profiles::{EthChipDescriptor};
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZcDmaError, 
    
    
};
use kernel_hal::{DmaCoherency, FrameAllocator, Iommu, PageFlags, PageTable, VirtAddr};
use kernel_net::vpp::{PacketSlot, Verdict};

/// Multi-queue zero-copy Ethernet manager providing:
/// - Per-queue IOMMU-isolated `EthUniversalZcQueue` slots
/// - 5-tuple HW flow steering (`ConnectX-6/7/BF3`, `E810 ADQ`, `Broadcom`) gated by explicit
///   `FlowConsentStatus::Approved`
/// - Clean software VPP fallback (`PacketSlot` classification) when hardware flow queues are absent.
pub struct EthUniversalMultiQueue<
    D: DmaCoherency,
    I: Iommu,
    const MAX_QUEUES: usize = 4,
    const RING_CAP: usize = ETH_ZC_RING_LEN,
> {
    pub desc: &'static EthChipDescriptor,
    queues: [Option<EthUniversalZcQueue<D, I, RING_CAP>>; MAX_QUEUES],
    flow_rules: [Option<FiveTupleFlowRule>; ETH_MAX_ZC_FLOW_RULES],
    hw_steered_count: u64,
    vpp_fallback_count: u64,
}

impl<D: DmaCoherency, I: Iommu, const MAX_QUEUES: usize, const RING_CAP: usize>
    EthUniversalMultiQueue<D, I, MAX_QUEUES, RING_CAP>
{
    pub const fn new(desc: &'static EthChipDescriptor) -> Self {
        Self {
            desc,
            queues: [const { None }; MAX_QUEUES],
            flow_rules: [None; ETH_MAX_ZC_FLOW_RULES],
            hw_steered_count: 0,
            vpp_fallback_count: 0,
        }
    }

    #[inline]
    pub const fn supports_hw_flow_queues(&self) -> bool {
        self.desc.offloads.supports_hw_routing()
            && self.desc.max_flow_rules > 0
            && self.desc.max_queues > 1
    }

    #[inline]
    pub const fn hw_steered_count(&self) -> u64 {
        self.hw_steered_count
    }

    #[inline]
    pub const fn vpp_fallback_count(&self) -> u64 {
        self.vpp_fallback_count
    }

    /// Initializes queue `queue_id` with its own isolated per-queue IOMMU domain AFTER explicit
    /// `FlowConsentStatus::Approved` verification (never auto-approves!).
    #[allow(clippy::too_many_arguments)]
    pub fn init_queue_with_consent<FA: FrameAllocator>(
        &mut self,
        queue_id: usize,
        msix_vector: u32,
        domain: IovaDomainConfig,
        consent: FlowConsentStatus,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<(), EthUniversalZcError> {
        match consent {
            FlowConsentStatus::Pending => return Err(EthUniversalZcError::ConsentRequired),
            FlowConsentStatus::Denied => return Err(EthUniversalZcError::ConsentDenied),
            FlowConsentStatus::Approved { .. } => {}
        }
        if queue_id >= MAX_QUEUES {
            return Err(EthUniversalZcError::InvalidQueue);
        }
        let q = EthUniversalZcQueue::init(
            self.desc,
            queue_id as u16,
            msix_vector,
            domain,
            hhdm_offset,
            alloc,
            iommu,
            initial_pool_pages,
        )?;
        self.queues[queue_id] = Some(q);
        Ok(())
    }

    pub fn queue(&self, queue_id: usize) -> Option<&EthUniversalZcQueue<D, I, RING_CAP>> {
        self.queues.get(queue_id).and_then(|q| q.as_ref())
    }

    pub fn queue_mut(
        &mut self,
        queue_id: usize,
    ) -> Option<&mut EthUniversalZcQueue<D, I, RING_CAP>> {
        self.queues.get_mut(queue_id).and_then(|q| q.as_mut())
    }

    /// Installs a 5-tuple flow steering rule (`(dst_ip, dst_port, proto) -> RX Queue #k`)
    /// ONLY when `consent` is `FlowConsentStatus::Approved`. Uses silicon AdminQ/CMDQ/HWRM
    /// programming on multi-queue SmartNICs, or registers a software VPP steering rule on
    /// single-queue NICs.
    pub fn install_flow_rule_with_consent(
        &mut self,
        rule: FiveTupleFlowRule,
        consent: FlowConsentStatus,
    ) -> Result<bool, EthUniversalZcError> {
        match consent {
            FlowConsentStatus::Pending => return Err(EthUniversalZcError::ConsentRequired),
            FlowConsentStatus::Denied => return Err(EthUniversalZcError::ConsentDenied),
            FlowConsentStatus::Approved { .. } => {}
        }
        let qid = rule.target_queue as usize;
        if qid >= MAX_QUEUES {
            return Err(EthUniversalZcError::InvalidQueue);
        }
        let hw_flow = self.supports_hw_flow_queues();
        let queue = self.queues[qid]
            .as_mut()
            .ok_or(EthUniversalZcError::InvalidQueue)?;
        let dom = queue.inner.domain();
        if rule.owner_pid != dom.owner_pid {
            return Err(EthUniversalZcError::Dma(ZcDmaError::CrossProcessAccessDenied));
        }
        if rule.domain_id != dom.domain_id {
            return Err(EthUniversalZcError::Dma(ZcDmaError::DomainMismatch));
        }

        let used_hw = if hw_flow {
            queue.inner.hw.program_silicon_flow_rule(&rule)?;
            true
        } else {
            false
        };

        let Some(slot) = self.flow_rules.iter_mut().find(|s| s.is_none()) else {
            return Err(EthUniversalZcError::Dma(ZcDmaError::RingFull));
        };
        *slot = Some(rule);
        Ok(used_hw)
    }

    /// Resolves the target RX queue `#k` for an incoming 5-tuple header.
    pub fn lookup_flow_queue(&self, dst_ip: [u8; 4], dst_port: u16, proto: u8) -> Option<u16> {
        for r in self.flow_rules.iter().flatten() {
            if r.dst_ip == dst_ip && r.dst_port == dst_port && r.proto == proto {
                return Some(r.target_queue);
            }
        }
        None
    }

    /// Polls RX queue `source_queue_id` using Header-Data Split + zero-copy page-flip, and on
    /// NICs without hardware flow queues falls back to software VPP 5-tuple routing to determine
    /// `routed_queue_id` (`Verdict` classification via `PacketSlot`).
    #[allow(clippy::too_many_arguments)]
    pub fn poll_rx_steered_or_vpp_fallback<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        source_queue_id: usize,
        caller_pid: u32,
        socket_vmo_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<EthHdsRxCompletion>, EthUniversalZcError> {
        let hw_steered = self.supports_hw_flow_queues();
        let mut comp = {
            let queue = self
                .queues
                .get_mut(source_queue_id)
                .and_then(|q| q.as_mut())
                .ok_or(EthUniversalZcError::InvalidQueue)?;
            let Some(c) = queue.poll_rx_hds_page_flip(
                caller_pid,
                socket_vmo_va,
                user_flags,
                hhdm_offset,
                pt,
                alloc,
                iommu,
            )?
            else {
                return Ok(None);
            };
            c
        };

        if hw_steered {
            self.hw_steered_count = self.hw_steered_count.saturating_add(1);
            return Ok(Some(comp));
        }

        // Software VPP fallback classification for NICs without hardware flow queues:
        let mut pkt = PacketSlot::empty();
        let hslice = comp.header_meta.header_slice();
        let copy_n = hslice.len().min(pkt.data.len());
        pkt.data[..copy_n].copy_from_slice(&hslice[..copy_n]);
        pkt.len = copy_n as u16;
        pkt.dst_ip = u32::from_be_bytes(comp.header_meta.dst_ip);
        pkt.dst_port = comp.header_meta.dst_port;
        pkt.proto = comp.header_meta.proto;

        if let Some(target_q) = self.lookup_flow_queue(
            comp.header_meta.dst_ip,
            comp.header_meta.dst_port,
            comp.header_meta.proto,
        ) {
            pkt.verdict = Verdict::RoutePool(target_q);
            if let Verdict::RoutePool(q) = pkt.verdict {
                comp.routed_queue_id = q;
            }
        }
        comp.used_vpp_fallback = true;
        self.vpp_fallback_count = self.vpp_fallback_count.saturating_add(1);
        Ok(Some(comp))
    }
}
