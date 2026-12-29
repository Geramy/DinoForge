//! Zero-Copy Universal Audio CRTP DMA Engine (`AudioZeroCopyHw`, `AudioZeroCopyChannel`).
//!
//! Wires Intel HDA, AMD ACP v6.3, Apple MCA, Qualcomm LPASS, and Tegra ALC5639 PCM DMA rings
//! directly onto `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel`:
//! - **Playback (TX COW-Pin)**: pins user PCM VMO pages read-only in both user PTEs and IOMMU
//!   (`0` bounce copies) with concurrent user-write COW split safety.
//! - **Capture (RX Page-Flip)**: swaps captured 4 KiB PCM DMA pages straight into user VMO PTEs
//!   (`0` bounce copies), **strictly gated behind explicit `AudioConsentStatus::Approved`**
//!   (`PendingConsentQueue` authorization; never silently auto-approved!).
//! - **Period-IRQ Wakeups**: dispatches completion wakeups via `ZcIrqWakeSink` / Soonest-Release
//!   Core Targeting without busy-spin polling.


mod hw;
pub use hw::*;

use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZcChannelState, ZcCowFaultResolution, ZcDmaError, ZcDmaStats,
    ZcIrqStatus, ZcIrqWakeSink, ZcRxCompletion, ZcTransportMode, ZcTxCompleteSummary,
    ZcTxFlags, ZcTxSubmission, ZeroCopyDmaChannel, 
};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageTable, PhysAddr, VirtAddr};

/// Default zero-copy audio BDL/period ring depth.
pub const AUDIO_ZC_RING_LEN: usize = 16;

/// Errors returned by `AudioZeroCopyChannel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioZcError {
    Dma(ZcDmaError),
    MicConsentRequired,
    MicConsentDenied,
    MicNotArmed,
}

impl From<ZcDmaError> for AudioZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for AudioZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// Zero-copy audio PCM channel backed by `ZeroCopyDmaChannel<AudioZeroCopyHw, D, I, RING_CAP>`.
pub struct AudioZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = AUDIO_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<AudioZeroCopyHw, D, I, RING_CAP>,
    mic_consent_epoch: Option<u64>,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> AudioZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        transport: AudioZcTransport,
        sample_rate_hz: u32,
        channels: u8,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, AudioZcError> {
        let hw = AudioZeroCopyHw::new_detached(transport, sample_rate_hz, channels);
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

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), AudioZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), AudioZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), AudioZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Authorizes microphone capture DMA ONLY on explicit `AudioConsentStatus::Approved`.
    /// `Pending` and `Denied` are strictly rejected and clear any prior authorization.
    pub fn bind_capture_with_consent(
        &mut self,
        consent: AudioConsentStatus,
    ) -> Result<(), AudioZcError> {
        match consent {
            AudioConsentStatus::Pending => {
                self.mic_consent_epoch = None;
                Err(AudioZcError::MicConsentRequired)
            }
            AudioConsentStatus::Denied => {
                self.mic_consent_epoch = None;
                Err(AudioZcError::MicConsentDenied)
            }
            AudioConsentStatus::Approved { consent_epoch } => {
                self.mic_consent_epoch = Some(consent_epoch);
                Ok(())
            }
        }
    }

    pub fn revoke_capture_consent(&mut self) {
        self.mic_consent_epoch = None;
    }

    /// Zero-copy microphone capture (`poll_rx_page_flip`, `0` bounce copies) strictly requiring
    /// active `AudioConsentStatus::Approved` authorization.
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
    ) -> Result<Option<ZcRxCompletion>, AudioZcError> {
        if self.mic_consent_epoch.is_none() {
            return Err(AudioZcError::MicNotArmed);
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

    /// Zero-copy playback (`submit_tx_cow_pin`, `0` bounce copies): pins user PCM VMO page
    /// read-only (COW) in both user PTEs and IOMMU.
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
    ) -> Result<ZcTxSubmission, AudioZcError> {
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
    ) -> Result<ZcCowFaultResolution, AudioZcError> {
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
    ) -> Result<ZcTxCompleteSummary, AudioZcError> {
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
    ) -> Result<PhysAddr, AudioZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}
