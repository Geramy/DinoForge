//! Zero-Copy PCIe BAR P2P RDMA & Unified-Memory Tensor DMA Channel (`drv-npu-universal`).
//!
//! Wires `ZeroCopyDmaChannel<NpuZeroCopyHw, D, I, RING_CAP>` across all three NPU silicon families:
//! - **Discrete/PCIe AMD XDNA 2 AIE2P (`AmdXdnaErtPcie`)**: BAR P2P scatter-gather tensor/Loom
//!   RDMA (`NIC <-> NPU` & `NVMe <-> NPU tensor`) using real `XdnaErtPacket`, `MPNPU_PUB_SEC_INTR`,
//!   and `MPNPU_PUB_FENCE_LO`/`HI`.
//! - **Unified Apple M5 Max ANE (`AppleRtkitMmio`)**: direct NIC/NVMe/app VMO COW-pin -> ANE
//!   Task Descriptor (`ANE_TD_BASE_LO`/`HI`, `ANE_TQ_ENQUEUE`, `ANE_IRQ_STAT`) with zero host copy.
//! - **Unified Qualcomm Hexagon v79/v73 (`QcomFastRpcNspMmio`)**: direct VMO COW-pin -> Hexagon
//!   FastRPC (`FastRpcInvokeHdr`, `IPCC_SEND_CDSP`, `QDSP6SS_BOOT_STATUS`) with zero host copy.
//! - **Fence Hardware IRQ Task Wakeups**: dispatches completion wakeups through `IrqWakeSink` /
//!   `ZcIrqWakeSink` without busy-spin polling.


mod hw;
pub use hw::*;

use crate::devices::amd_xdna2::{
    
    XdnaErtPacket,
};
use crate::devices::qcom_hexagon::{FastRpcInvokeHdr, fastrpc_scalars};
use crate::profiles::{NpuChipDescriptor};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZC_PAGE_SIZE, ZcChannelState, ZcCowFaultResolution, ZcDmaError, ZcDmaStats,
    ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcTransportMode, ZcTxCompleteSummary,
    ZcTxFlags, ZeroCopyDmaChannel, ZeroCopyDmaHw,
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, Iommu, PageFlags, PageTable, PhysAddr, VirtAddr,
};

/// Zero-copy universal NPU tensor & Loom channel (`ZeroCopyDmaChannel<NpuZeroCopyHw, D, I>`).
pub struct NpuZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = NPU_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<NpuZeroCopyHw, D, I, RING_CAP>,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> NpuZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        desc: &'static NpuChipDescriptor,
        peer_mode: NpuPeerMode,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, NpuZcError> {
        let hw = NpuZeroCopyHw::new_detached(desc, peer_mode);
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

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), NpuZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), NpuZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), NpuZcError> {
        Ok(self.inner.quiesce()?)
    }

    fn resolve_peer_bar(&self, bar_offset: u64, len: usize) -> Result<u64, NpuZcError> {
        match self.inner.hw.peer_mode() {
            NpuPeerMode::UnifiedMemorySmmuDart => Ok(0),
            NpuPeerMode::PcieBarP2pRdma { bar_phys, bar_size } => {
                let end = bar_offset
                    .checked_add(len as u64)
                    .ok_or(NpuZcError::BarApertureOutOfRange)?;
                if end > bar_size {
                    return Err(NpuZcError::BarApertureOutOfRange);
                }
                Ok(bar_phys.wrapping_add(bar_offset))
            }
        }
    }

    /// Stages a zero-copy NPU tensor read (either unified memory output or PCIe BAR P2P tensor
    /// read) targeting RX ring slot `slot_idx`.
    pub fn stage_tensor_read(
        &mut self,
        slot_idx: usize,
        bar_offset: u64,
        len: u16,
    ) -> Result<u64, NpuZcError> {
        if slot_idx >= self.inner.ring_len() || len == 0 || (len as usize) > ZC_PAGE_SIZE {
            return Err(NpuZcError::Dma(ZcDmaError::InvalidAlignment));
        }
        let peer_bar_addr = self.resolve_peer_bar(bar_offset, len as usize)?;
        let buf_iova = self.inner.rx_slot_iova(slot_idx);
        let fence_val = self.inner.hw.alloc_fence();
        let (_, rx_ring_virt) = self.inner.ring_virts();
        unsafe {
            let rx_ring = core::slice::from_raw_parts_mut(
                rx_ring_virt as *mut NpuZcRxDesc,
                self.inner.ring_len(),
            );
            core::ptr::write_volatile(
                &mut rx_ring[slot_idx],
                NpuZcRxDesc {
                    buf_iova,
                    peer_bar_addr,
                    len,
                    fence_val,
                    done: false,
                },
            );
        }
        fence(Ordering::Release);
        self.inner
            .hw
            .hw_ring_rx_doorbell(((slot_idx + 1) % self.inner.ring_len()) as u16);
        Ok(fence_val)
    }

    /// Submits a zero-copy tensor transfer from a COW-pinned NIC/NVMe/app VMO page (`0` host CPU
    /// copies!) onto the NPU ERT / ANE / FastRPC command ring.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_tensor_cow_pin<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        peer: NpuPeerSource,
        user_va: VirtAddr,
        offset: usize,
        len: usize,
        bar_offset: u64,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<NpuTensorTxSubmission, NpuZcError> {
        let peer_bar_addr = self.resolve_peer_bar(bar_offset, len)?;
        let dma = self.inner.submit_tx_cow_pin(
            caller_pid,
            user_va,
            offset,
            len,
            ZcTxFlags::default(),
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )?;
        let buf_iova = dma.slot_iova + offset as u64;
        let fence_val = self.inner.hw.alloc_fence();
        let ert = XdnaErtPacket::new_execbuf(0xFFFF_FFFF, buf_iova, len as u32, fence_val);
        let fastrpc = FastRpcInvokeHdr {
            handle: 1,
            sc: fastrpc_scalars(0x01, 1, 1),
            cmd_iova: buf_iova,
            cmd_len: len as u32,
            fence: fence_val,
        };

        let (tx_ring_virt, _) = self.inner.ring_virts();
        unsafe {
            let tx_ring = core::slice::from_raw_parts_mut(
                tx_ring_virt as *mut NpuZcTxDesc,
                self.inner.ring_len(),
            );
            core::ptr::write_volatile(
                &mut tx_ring[dma.slot_idx],
                NpuZcTxDesc {
                    ert,
                    fastrpc,
                    buf_iova,
                    peer_bar_addr,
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

        Ok(NpuTensorTxSubmission {
            dma,
            peer,
            peer_bar_addr,
            fence_val,
            host_cpu_bytes_copied: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn poll_tensor_to_vmo<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<ZcRxCompletion>, NpuZcError> {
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

    pub fn handle_tx_cow_fault<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        fault_va: VirtAddr,
        user_rw_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
    ) -> Result<ZcCowFaultResolution, NpuZcError> {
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
    ) -> Result<ZcTxCompleteSummary, NpuZcError> {
        Ok(self
            .inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)?)
    }

    pub fn on_fence_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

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
    ) -> Result<PhysAddr, NpuZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}
