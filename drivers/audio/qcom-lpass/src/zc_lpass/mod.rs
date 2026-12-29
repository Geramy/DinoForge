//! Zero-Copy Qualcomm LPASS LPAIF CRTP DMA Engine (`LpassZeroCopyHw`, `LpassZeroCopyChannel`).
//!
//! Wires Qualcomm SM7635/SM8750 LPASS LPAIF RDMA (playback) & WRDMA (DMIC capture) directly onto
//! `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel` (zero `PcmDmaRing` bounce copies!):
//! - **Playback (TX COW-Pin)**: pins user PCM VMO pages read-only (`0` bounce copies) and arms
//!   `LPAIF_RDMA_BASE0` / `LPAIF_RDMA_CTL0`.
//! - **DMIC Capture (RX Page-Flip)**: swaps captured 4 KiB PCM DMA pages straight into user VMO
//!   PTEs (`0` bounce copies), **strictly gated behind explicit `LpassConsentStatus::Approved`**
//!   (`PendingConsentQueue` authorization; never silently auto-approved!).
//! - **Period-IRQ Wakeups**: reads/clears `LPAIF_IRQ_STAT0` / `LPAIF_IRQ_CLEAR0` and dispatches
//!   via `ZcIrqWakeSink` / Soonest-Release Core Targeting without busy-spin.


mod hw;
pub use hw::*;

use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZcChannelState, ZcCowFaultResolution, ZcDmaError, ZcDmaStats,
    ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcTransportMode, ZcTxCompleteSummary,
    ZcTxFlags, ZcTxSubmission, ZeroCopyDmaChannel, 
};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageTable, PhysAddr, VirtAddr};

/// Zero-copy LPAIF descriptor ring depth.
pub const LPASS_ZC_RING_LEN: usize = 16;

/// Errors returned by `LpassZeroCopyChannel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LpassZcError {
    Dma(ZcDmaError),
    MicConsentRequired,
    MicConsentDenied,
    MicNotArmed,
}

impl From<ZcDmaError> for LpassZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for LpassZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// Zero-copy Qualcomm LPASS audio channel backed by `ZeroCopyDmaChannel<LpassZeroCopyHw, D, I>`.
pub struct LpassZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = LPASS_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<LpassZeroCopyHw, D, I, RING_CAP>,
    mic_consent_epoch: Option<u64>,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> LpassZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, LpassZcError> {
        let inner = ZeroCopyDmaChannel::init(
            LpassZeroCopyHw::new_detached(),
            domain,
            hhdm_offset,
            alloc,
            iommu,
            initial_pool_pages,
        )?;
        Ok(Self {
            inner,
            mic_consent_epoch: None,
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
    pub const fn is_mic_capture_authorized(&self) -> bool {
        self.mic_consent_epoch.is_some()
    }

    pub fn enable_interrupts(&mut self) {
        self.inner.enable_interrupts();
    }

    pub fn disable_interrupts(&mut self) {
        self.inner.disable_interrupts();
    }

    pub fn bind_live_mmio(&mut self, lpaif_mmio_base: u64) -> Result<(), LpassZcError> {
        Ok(self.inner.bind_live_mmio(lpaif_mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), LpassZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), LpassZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Authorizes DMIC WRDMA capture ONLY on explicit `LpassConsentStatus::Approved`.
    pub fn bind_capture_with_consent(
        &mut self,
        consent: LpassConsentStatus,
    ) -> Result<(), LpassZcError> {
        match consent {
            LpassConsentStatus::Pending => {
                self.mic_consent_epoch = None;
                Err(LpassZcError::MicConsentRequired)
            }
            LpassConsentStatus::Denied => {
                self.mic_consent_epoch = None;
                Err(LpassZcError::MicConsentDenied)
            }
            LpassConsentStatus::Approved { consent_epoch } => {
                self.mic_consent_epoch = Some(consent_epoch);
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn poll_capture_to_vmo_page<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_vmo_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<ZcRxCompletion>, LpassZcError> {
        if self.mic_consent_epoch.is_none() {
            return Err(LpassZcError::MicNotArmed);
        }
        Ok(self.inner.poll_rx_page_flip(
            caller_pid,
            user_vmo_va,
            user_flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_playback_vmo_cow_pin<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_vmo_va: VirtAddr,
        offset: usize,
        len: usize,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxSubmission, LpassZcError> {
        Ok(self.inner.submit_tx_cow_pin(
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
        )?)
    }

    pub fn handle_playback_cow_fault<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        fault_va: VirtAddr,
        user_rw_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
    ) -> Result<ZcCowFaultResolution, LpassZcError> {
        Ok(self.inner.handle_tx_cow_write_fault(
            caller_pid,
            fault_va,
            user_rw_flags,
            hhdm_offset,
            pt,
            alloc,
        )?)
    }

    pub fn reclaim_playback_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<ZcTxCompleteSummary, LpassZcError> {
        Ok(self
            .inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)?)
    }

    pub fn on_period_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

    pub fn on_period_irq_targeted<W: ZcIrqWakeSink>(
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
    ) -> Result<PhysAddr, LpassZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}
