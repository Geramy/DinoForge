//! Zero-Copy Unified-Memory GPU DMA & CDM Channel for Apple M5 Max (`apple-m5-gpu`).
//!
//! Wires `ZeroCopyDmaChannel<AppleGpuZeroCopyHw, D, I, RING_CAP>` onto Apple AGX unified memory:
//! - **Unified Memory Zero-Copy**: pins NIC/NVMe/app VMO pages directly in IOMMU (`AppleDart`)
//!   and maps them into 16 KiB `AgxUatContext` GPUVM (`TTB0`) with sub-page offset preservation
//!   and zero host CPU copies.
//! - **ASC RTKit Doorbell & Stamp IRQ Wakeup**: rings `AGX_MSG_DOORBELL` on `RTKIT_EP_AGX_WORK`
//!   (`0x20`) and wakes CPU tasks via `IrqWakeSink` / `ZcIrqWakeSink` on stamp completion IRQs
//!   without busy-spin polling.


mod hw;
pub use hw::*;

use crate::sku::AppleGpuSkuDescriptor;
use crate::uat::{AgxUatContext, UAT_PAGE_SIZE};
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

/// Zero-copy Apple M5 Max GPU channel using unified memory (`AgxUatContext` + `ZeroCopyDmaChannel`).
pub struct AppleGpuZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = APPLE_GPU_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<AppleGpuZeroCopyHw, D, I, RING_CAP>,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> AppleGpuZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        sku: AppleGpuSkuDescriptor,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, AppleGpuZcError> {
        let hw = AppleGpuZeroCopyHw::new_detached(sku);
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

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), AppleGpuZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), AppleGpuZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), AppleGpuZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Unified-memory zero-copy path: COW-pins the NIC/NVMe/app VMO page (`0` CPU copies),
    /// maps the enclosing 16 KiB UAT granule directly into `uat` (`AgxUatContext`), submits the
    /// CDM command descriptor, and rings the RTKit AGX work doorbell (`0x20`).
    #[allow(clippy::too_many_arguments)]
    pub fn pin_vmo_to_uat_and_submit_cdm<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        peer: AppleGpuPeerSource,
        uat: &mut AgxUatContext,
        gpuva_16k_base: u64,
        user_va: VirtAddr,
        offset: usize,
        len: usize,
        cmd_iova: u64,
        workgroup_x: u16,
        grid_x: u32,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<AppleGpuUnifiedSubmission, AppleGpuZcError> {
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
        // Map the enclosing 16 KiB physical granule directly into UAT and preserve 4 KiB sub-offset.
        let granule_mask = (UAT_PAGE_SIZE as u64) - 1;
        let pa_16k = PhysAddr::new(dma.pinned_pa.as_u64() & !granule_mask);
        let sub_off = (dma.pinned_pa.as_u64() & granule_mask) + offset as u64;
        if uat.is_physical_backed() {
            uat.map_range_phys(
                gpuva_16k_base,
                pa_16k,
                UAT_PAGE_SIZE,
                false,
                false,
                false,
                alloc,
            )
            .map_err(|_| AppleGpuZcError::UatMapFailed)?;
        } else {
            uat.map_range(gpuva_16k_base, pa_16k, UAT_PAGE_SIZE, false, false)
                .map_err(|_| AppleGpuZcError::UatMapFailed)?;
        }
        let uat_gpuva = gpuva_16k_base.wrapping_add(sub_off);
        let stamp_val = self.inner.hw.alloc_stamp();

        let (tx_ring_virt, _) = self.inner.ring_virts();
        unsafe {
            let tx_ring = core::slice::from_raw_parts_mut(
                tx_ring_virt as *mut AppleGpuZcTxDesc,
                self.inner.ring_len(),
            );
            core::ptr::write_volatile(
                &mut tx_ring[dma.slot_idx],
                AppleGpuZcTxDesc {
                    buf_iova: dma.slot_iova + offset as u64,
                    uat_gpuva,
                    cmd_iova,
                    workgroup_x,
                    grid_x,
                    len: len as u16,
                    stamp_val,
                    peer,
                    done: false,
                },
            );
        }
        fence(Ordering::Release);
        self.inner
            .hw
            .hw_ring_tx_doorbell(((dma.slot_idx + 1) % self.inner.ring_len()) as u16);

        Ok(AppleGpuUnifiedSubmission {
            dma,
            uat_gpuva,
            stamp_val,
            peer,
            host_cpu_bytes_copied: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn poll_compute_output_to_vmo<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<ZcRxCompletion>, AppleGpuZcError> {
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
    ) -> Result<ZcCowFaultResolution, AppleGpuZcError> {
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
    ) -> Result<ZcTxCompleteSummary, AppleGpuZcError> {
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
    ) -> Result<PhysAddr, AppleGpuZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}
