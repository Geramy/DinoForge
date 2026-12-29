//! Zero-Copy PCIe P2P RDMA & Unified-Memory GPU DMA Channel for AMD RDNA / CDNA (`amdgpu`).
//!
//! Wires `ZeroCopyDmaChannel<AmdGpuZeroCopyHw, D, I, RING_CAP>` onto real AMD hardware queues:
//! - **PCIe Peer-to-Peer RDMA (`NIC <-> GPU VRAM` & `NVMe <-> Loom shader/tensor`)** on discrete
//!   RDNA/CDNA GPUs (`unified_memory == false`): BAR P2P scatter-gather descriptor ring encoding
//!   real SDMA v6/v7 `COPY_LINEAR` + `FENCE` packets and 64B `HsaAqlDispatchPacket` dispatches,
//!   bound against real `SDMA_QUEUE0_*` and `IH_*` MMIO offsets.
//! - **Unified Memory Zero-Copy** on Strix Halo / APUs (`unified_memory == true`): direct
//!   NIC/NVMe VMO page pinning -> 4-level `GpuVmSpace` mapping with zero host CPU copies.
//! - **Hardware Fence IRQ Task Wakeups**: `IH_RB_WPTR_REL` / `IH_RB_RPTR_REL` /
//!   `IH_DOORBELL_RPTR_REL` acknowledgement dispatching wakeups via `IrqWakeSink` / `ZcIrqWakeSink`
//!   without busy-spin polling.


mod hw;
mod types;
pub use hw::*;
pub use types::*;

use crate::gpuvm::GpuVmSpace;
use crate::mes::{
    AmdGpuFamily, 
    
    
    
};
use crate::queues::{HsaAqlDispatchPacket, encode_sdma_copy_linear, encode_sdma_fence};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZC_PAGE_SIZE, ZcChannelState, ZcCowFaultResolution, ZcDmaStats,
    ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcTransportMode, ZcTxCompleteSummary,
    ZcTxFlags, ZeroCopyDmaChannel, ZeroCopyDmaHw,
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, Iommu, PageFlags, PageTable, PhysAddr, VirtAddr,
};

/// Zero-copy PCIe P2P RDMA & unified-memory AMD GPU channel.
pub struct AmdGpuZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = AMDGPU_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<AmdGpuZeroCopyHw, D, I, RING_CAP>,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> AmdGpuZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        family: AmdGpuFamily,
        vram_bar_phys: u64,
        vram_bar_size: u64,
        unified_memory: bool,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, AmdGpuZcError> {
        let hw = AmdGpuZeroCopyHw::new_detached(family, vram_bar_phys, vram_bar_size, unified_memory);
        let inner = ZeroCopyDmaChannel::init(
            hw,
            domain,
            hhdm_offset,
            alloc,
            iommu,
            initial_pool_pages,
        )?;
        Ok(Self { inner })
    }

    pub fn state(&self) -> ZcChannelState {
        self.inner.state()
    }

    pub fn transport_mode(&self) -> ZcTransportMode {
        self.inner.transport_mode()
    }

    pub fn stats(&self) -> ZcDmaStats {
        self.inner.stats()
    }

    pub fn enable_interrupts(&mut self) {
        self.inner.enable_interrupts();
    }

    pub fn disable_interrupts(&mut self) {
        self.inner.disable_interrupts();
    }

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), AmdGpuZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), AmdGpuZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), AmdGpuZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Maps an IOMMU/VMO-pinned physical page directly into 4-level `GpuVmSpace` (`0` CPU copies).
    pub fn map_pinned_vmo_to_gpuvm<FA: FrameAllocator>(
        &self,
        gpuvm: &mut GpuVmSpace,
        gpu_va: u64,
        pinned_pa: PhysAddr,
        len_bytes: usize,
        writable: bool,
        alloc: &mut FA,
    ) -> Result<u64, AmdGpuZcError> {
        gpuvm
            .map_4k_range_phys(gpu_va, pinned_pa, len_bytes, writable, false, alloc)
            .map_err(|_| AmdGpuZcError::GpuVmMapFailed)
    }

    fn resolve_vram_bar_addr(&self, vram_offset: u64, len: usize) -> Result<u64, AmdGpuZcError> {
        let end = vram_offset
            .checked_add(len as u64)
            .ok_or(AmdGpuZcError::VramBarOutOfRange)?;
        if end > self.inner.hw.vram_bar_size() {
            return Err(AmdGpuZcError::VramBarOutOfRange);
        }
        Ok(self.inner.hw.vram_bar_phys().wrapping_add(vram_offset))
    }

    /// Stages a PCIe P2P BAR RDMA read (`GPU VRAM -> IOMMU RX slot`, e.g. VRAM -> NIC/NVMe/host)
    /// encoding real SDMA `COPY_LINEAR` + `FENCE` descriptors and ringing the SDMA doorbell.
    pub fn stage_p2p_bar_rdma_read(
        &mut self,
        slot_idx: usize,
        peer: AmdGpuP2pPeerKind,
        vram_offset: u64,
        len: u32,
        fence_va: u64,
    ) -> Result<u64, AmdGpuZcError> {
        if slot_idx >= self.inner.ring_len() || len == 0 || (len as usize) > ZC_PAGE_SIZE {
            return Err(AmdGpuZcError::UnalignedTransfer);
        }
        let p2p_bar_addr = self.resolve_vram_bar_addr(vram_offset, len as usize)?;
        let dst_iova = self.inner.rx_slot_iova(slot_idx);
        let fence_seq = self.inner.hw.next_fence();
        let sdma_copy = encode_sdma_copy_linear(p2p_bar_addr, dst_iova, len)?;
        let sdma_fence = encode_sdma_fence(fence_va, fence_seq as u32, true);

        let (_, rx_ring_virt) = self.inner.ring_virts();
        unsafe {
            let rx_ring = core::slice::from_raw_parts_mut(
                rx_ring_virt as *mut AmdGpuZcRxDesc,
                self.inner.ring_len(),
            );
            core::ptr::write_volatile(
                &mut rx_ring[slot_idx],
                AmdGpuZcRxDesc {
                    sdma_copy,
                    sdma_fence,
                    p2p_bar_addr,
                    dst_iova,
                    len: len as u16,
                    offset: 0,
                    peer,
                    done: false,
                },
            );
        }
        fence(Ordering::Release);
        self.inner
            .hw
            .hw_ring_rx_doorbell(((slot_idx + 1) % self.inner.ring_len()) as u16);
        Ok(fence_seq)
    }

    /// Completes a P2P / SDMA read via RX page-flip straight into `user_va` (`0` host CPU copies).
    #[allow(clippy::too_many_arguments)]
    pub fn poll_p2p_rdma_to_vmo<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<ZcRxCompletion>, AmdGpuZcError> {
        Ok(self.inner.poll_rx_page_flip(
            caller_pid,
            user_va,
            user_flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )?)
    }

    /// Submits a zero-copy PCIe P2P BAR RDMA write (`NIC <-> GPU VRAM` or
    /// `NVMe <-> Loom shader/tensor`): COW-pins the user/peer VMO page (`0` CPU copies!), encodes
    /// SDMA `COPY_LINEAR` + `FENCE` + 64B `HsaAqlDispatchPacket`, and rings the SDMA/AQL doorbell.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_p2p_bar_rdma_write<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        peer: AmdGpuP2pPeerKind,
        user_va: VirtAddr,
        offset: usize,
        len: usize,
        vram_offset: u64,
        kernel_object: u64,
        fence_va: u64,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<AmdGpuP2pTxSubmission, AmdGpuZcError> {
        let vram_bar_addr = self.resolve_vram_bar_addr(vram_offset, len)?;
        let dma = self.inner.submit_tx_cow_pin(
            caller_pid,
            user_va,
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
        )?;
        let src_iova = dma.slot_iova + offset as u64;
        let fence_seq = self.inner.hw.next_fence();
        let sdma_copy = encode_sdma_copy_linear(src_iova, vram_bar_addr, len as u32)?;
        let sdma_fence = encode_sdma_fence(fence_va, fence_seq as u32, true);
        let aql = HsaAqlDispatchPacket::new_dispatch(
            1,
            [64, 1, 1],
            [64, 1, 1],
            0,
            0,
            kernel_object,
            src_iova,
            fence_va,
            true,
        );

        let (tx_ring_virt, _) = self.inner.ring_virts();
        unsafe {
            let tx_ring = core::slice::from_raw_parts_mut(
                tx_ring_virt as *mut AmdGpuZcTxDesc,
                self.inner.ring_len(),
            );
            core::ptr::write_volatile(
                &mut tx_ring[dma.slot_idx],
                AmdGpuZcTxDesc {
                    sdma_copy,
                    sdma_fence,
                    aql,
                    src_iova,
                    vram_bar_addr,
                    len: len as u16,
                    peer,
                    done: false,
                },
            );
        }
        fence(Ordering::Release);
        self.inner
            .hw
            .hw_ring_tx_doorbell(((dma.slot_idx + 1) % self.inner.ring_len()) as u16);

        Ok(AmdGpuP2pTxSubmission {
            dma,
            peer,
            vram_bar_addr,
            fence_seq,
            host_cpu_bytes_copied: 0,
        })
    }

    pub fn handle_tx_cow_fault<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        fault_va: VirtAddr,
        user_rw_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
    ) -> Result<ZcCowFaultResolution, AmdGpuZcError> {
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
    ) -> Result<ZcTxCompleteSummary, AmdGpuZcError> {
        Ok(self
            .inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)?)
    }

    /// Standard `IrqWakeSink` GPU fence IRQ wakeup (zero busy-spin).
    pub fn on_fence_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

    /// Soonest-release core-targeted GPU fence IRQ wakeup (zero busy-spin).
    pub fn on_fence_irq_targeted<W: ZcIrqWakeSink>(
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
    ) -> Result<PhysAddr, AmdGpuZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}
