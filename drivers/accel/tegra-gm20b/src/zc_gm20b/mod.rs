//! Zero-Copy Unified-Memory GPU DMA & GPFIFO Channel for NVIDIA Tegra X1 Maxwell GM20B (`tegra-gm20b`).
//!
//! Wires `ZeroCopyDmaChannel<TegraGm20bZeroCopyHw, D, I, RING_CAP>` onto GM20B unified memory:
//! - **Unified Memory Zero-Copy**: COW-pins NIC/NVMe/app 4 KiB VMO pages (`0` host CPU copies),
//!   records 40-bit GMMU mappings (`NV_GMMU_INST_BLOCK` when full aperture is mapped), and encodes
//!   real 8-byte Maxwell `GpFifoEntry` push buffers ringing `NV_USERMODE_DOORBELL`.
//! - **Fence Hardware IRQ Task Wakeups**: acknowledges completion interrupts and wakes waiting CPU
//!   tasks via `IrqWakeSink` / `ZcIrqWakeSink` without busy-spin polling.


mod hw;
pub use hw::*;

use crate::regs::{
    GpFifoEntry, 
    
    
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZcChannelState, ZcCowFaultResolution, ZcDmaStats,
    ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcTransportMode, ZcTxCompleteSummary,
    ZcTxFlags, ZeroCopyDmaChannel, ZeroCopyDmaHw,
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, Iommu, PageFlags, PageTable, PhysAddr, VirtAddr,
};

/// Zero-copy NVIDIA Tegra X1 GM20B GPU channel (`ZeroCopyDmaChannel<TegraGm20bZeroCopyHw, D, I>`).
pub struct TegraGm20bZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = GM20B_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<TegraGm20bZeroCopyHw, D, I, RING_CAP>,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> TegraGm20bZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, Gm20bZcError> {
        let hw = TegraGm20bZeroCopyHw::new_detached();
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

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), Gm20bZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), Gm20bZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), Gm20bZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Unified-memory zero-copy path: COW-pins the NIC/NVMe/app 4 KiB VMO page (`0` CPU copies),
    /// records a 40-bit GMMU mapping, encodes an 8-byte Maxwell `GpFifoEntry`, and rings
    /// `NV_USERMODE_DOORBELL`.
    #[allow(clippy::too_many_arguments)]
    pub fn pin_vmo_to_gmmu_and_submit_gpfifo<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        peer: Gm20bPeerSource,
        gpuva: u64,
        user_va: VirtAddr,
        offset: usize,
        len: usize,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Gm20bUnifiedSubmission, Gm20bZcError> {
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
        self.inner.hw.record_gmmu_mapping(gpuva, dma.pinned_pa)?;
        let effective_gpuva = gpuva.wrapping_add(offset as u64);
        let gpfifo = GpFifoEntry::new(effective_gpuva, (len as u32).div_ceil(4), true);
        let fence_seq = self.inner.hw.alloc_fence();

        let (tx_ring_virt, _) = self.inner.ring_virts();
        unsafe {
            let tx_ring = core::slice::from_raw_parts_mut(
                tx_ring_virt as *mut Gm20bZcTxDesc,
                self.inner.ring_len(),
            );
            core::ptr::write_volatile(
                &mut tx_ring[dma.slot_idx],
                Gm20bZcTxDesc {
                    gpfifo,
                    buf_iova: dma.slot_iova + offset as u64,
                    gpuva: effective_gpuva,
                    len: len as u16,
                    fence_seq,
                    peer,
                    done: false,
                },
            );
        }
        fence(Ordering::Release);
        self.inner
            .hw
            .hw_ring_tx_doorbell(((dma.slot_idx + 1) % self.inner.ring_len()) as u16);

        Ok(Gm20bUnifiedSubmission {
            dma,
            gpfifo,
            gpuva: effective_gpuva,
            fence_seq,
            peer,
            host_cpu_bytes_copied: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn poll_ce_output_to_vmo<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<ZcRxCompletion>, Gm20bZcError> {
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
    ) -> Result<ZcCowFaultResolution, Gm20bZcError> {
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
    ) -> Result<ZcTxCompleteSummary, Gm20bZcError> {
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
    ) -> Result<PhysAddr, Gm20bZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}
