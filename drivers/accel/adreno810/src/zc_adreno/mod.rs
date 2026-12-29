//! Zero-Copy Unified-Memory GPU DMA & PM4 Channel for Qualcomm Adreno 810 / 830 (`adreno810`).
//!
//! Wires `ZeroCopyDmaChannel<AdrenoZeroCopyHw, D, I, RING_CAP>` onto `kgsl-3d0` & `kgsl-smmu`:
//! - **Unified Memory Zero-Copy**: COW-pins NIC/NVMe/app 4 KiB VMO pages (`0` host CPU copies),
//!   maps them directly into `AdrenoSmmu`, and emits real Type-7 `CP_EXEC_CS` + `CP_EVENT_WRITE`
//!   PM4 descriptors targeting `REG_CP_RB_WPTR`.
//! - **Hardware Fence IRQ Task Wakeups**: reads/clears `REG_RBBM_INT_0_STATUS` via
//!   `REG_RBBM_INT_CLEAR_CMD` and wakes CPU tasks via `IrqWakeSink` / `ZcIrqWakeSink` without
//!   busy-spin polling.


mod hw;
pub use hw::*;

use crate::pm4::{CP_EVENT_WRITE, CP_EXEC_CS, EVENT_CACHE_FLUSH_TS, pm4_type7_header};
use crate::profiles::Adreno8xxDescriptor;
use crate::smmu::AdrenoSmmu;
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

/// Zero-copy Qualcomm Adreno 810 / 830 GPU channel (`ZeroCopyDmaChannel<AdrenoZeroCopyHw, D, I>`).
pub struct AdrenoZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = ADRENO_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<AdrenoZeroCopyHw, D, I, RING_CAP>,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> AdrenoZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        desc: &'static Adreno8xxDescriptor,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, AdrenoZcError> {
        let hw = AdrenoZeroCopyHw::new_detached(desc);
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

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), AdrenoZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), AdrenoZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), AdrenoZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Unified-memory zero-copy path: COW-pins the NIC/NVMe/app 4 KiB VMO page (`0` CPU copies),
    /// maps it directly into `smmu` (`AdrenoSmmu`) when physical-backed, writes PM4 Type-7
    /// `CP_EXEC_CS` + `CP_EVENT_WRITE`, and advances `REG_CP_RB_WPTR`.
    #[allow(clippy::too_many_arguments)]
    pub fn pin_vmo_to_smmu_and_submit_pm4<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        peer: AdrenoPeerSource,
        smmu: &mut AdrenoSmmu,
        gpuva: u64,
        user_va: VirtAddr,
        offset: usize,
        len: usize,
        grid_x: u32,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<AdrenoUnifiedSubmission, AdrenoZcError> {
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
        if smmu.is_physical_backed() {
            smmu.map_range_phys(
                gpuva,
                dma.pinned_pa,
                ZC_PAGE_SIZE,
                false,
                false,
                true,
                alloc,
            )
            .map_err(|_| AdrenoZcError::SmmuMapFailed)?;
        } else {
            smmu.record_mapping(gpuva, dma.pinned_pa, ZC_PAGE_SIZE, false, false)
                .map_err(|_| AdrenoZcError::SmmuMapFailed)?;
        }
        let fence_ts = self.inner.hw.alloc_fence_ts();
        let (tx_ring_virt, _) = self.inner.ring_virts();
        unsafe {
            let tx_ring = core::slice::from_raw_parts_mut(
                tx_ring_virt as *mut AdrenoZcTxDesc,
                self.inner.ring_len(),
            );
            core::ptr::write_volatile(
                &mut tx_ring[dma.slot_idx],
                AdrenoZcTxDesc {
                    pm4_words: [
                        pm4_type7_header(CP_EXEC_CS, 4),
                        0,
                        grid_x,
                        1,
                        1,
                        pm4_type7_header(CP_EVENT_WRITE, 1),
                        EVENT_CACHE_FLUSH_TS,
                        fence_ts,
                    ],
                    buf_iova: dma.slot_iova + offset as u64,
                    gpuva: gpuva.wrapping_add(offset as u64),
                    len: len as u16,
                    fence_ts,
                    peer,
                    done: false,
                },
            );
        }
        fence(Ordering::Release);
        self.inner
            .hw
            .hw_ring_tx_doorbell(((dma.slot_idx + 1) % self.inner.ring_len()) as u16);

        Ok(AdrenoUnifiedSubmission {
            dma,
            gpuva: gpuva.wrapping_add(offset as u64),
            fence_ts,
            peer,
            host_cpu_bytes_copied: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn poll_gpu_output_to_vmo<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<ZcRxCompletion>, AdrenoZcError> {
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
    ) -> Result<ZcCowFaultResolution, AdrenoZcError> {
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
    ) -> Result<ZcTxCompleteSummary, AdrenoZcError> {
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
    ) -> Result<PhysAddr, AdrenoZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}
