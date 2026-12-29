//! Zero-Copy Qualcomm Spectra CamSS CRTP DMA Engine (`CamssZeroCopyHw`, `CamssZeroCopyChannel`).
//!
//! Wires Qualcomm SM7635 / SM8750 TFE CSID / Bus Write Master (`TFE_BUS_WR_WM0`) onto
//! `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel`:
//! - **Zero-Copy NV12/RAW10/BGRA Frame Page-Flip**: swaps completed TFE CSID DMA pages
//!   directly into app or compositor `DfWindowHandle` frame VMO PTEs (`0` bounce copies!).
//! - **Explicit Consent Gate (`PendingConsentQueue`)**: strictly gated behind
//!   `CamssConsentStatus::Approved` (never silently auto-approved!).
//! - **TFE EOF IRQ Wakeups**: acknowledges `CSID_RDI0_IRQ_STATUS` / `TFE_BUS_WR_IRQ_STATUS` and
//!   dispatches via `ZcIrqWakeSink` / Soonest-Release Core Targeting without busy-spin.


mod hw;
pub use hw::*;

use crate::csiphy::{
    
    
    
    TfeCsidIndex,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZcChannelState, ZcDmaError, ZcDmaStats, ZcIrqStatus,
    ZcIrqWakeSink, ZcRxCompletion, ZcTransportMode, ZeroCopyDmaChannel,
    
};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageTable, PhysAddr, VirtAddr};

/// Errors returned by `CamssZeroCopyChannel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CamssZcError {
    Dma(ZcDmaError),
    CameraConsentRequired,
    CameraConsentDenied,
    StreamNotAuthorized,
}

impl From<ZcDmaError> for CamssZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for CamssZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// Completed zero-copy Spectra CamSS frame flipped into an app/compositor VMO page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CamssFrameCompletion {
    pub dma: ZcRxCompletion,
    pub format: CamssFrameFormat,
    pub width: u16,
    pub height: u16,
    pub frame_seq: u32,
}

/// Zero-copy Qualcomm Spectra CamSS channel backed by `ZeroCopyDmaChannel<CamssZeroCopyHw, D, I>`.
pub struct CamssZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = CAMSS_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<CamssZeroCopyHw, D, I, RING_CAP>,
    consent_epoch: Option<u64>,
    rx_head_shadow: usize,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> CamssZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        csid: TfeCsidIndex,
        format: CamssFrameFormat,
        width: u16,
        height: u16,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, CamssZcError> {
        let hw = CamssZeroCopyHw::new_detached(csid, format, width, height);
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
            consent_epoch: None,
            rx_head_shadow: 0,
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
    pub const fn is_camera_authorized(&self) -> bool {
        self.consent_epoch.is_some()
    }

    pub fn enable_interrupts(&mut self) {
        self.inner.enable_interrupts();
    }

    pub fn disable_interrupts(&mut self) {
        self.inner.disable_interrupts();
    }

    pub fn bind_live_mmio(&mut self, csid_mmio_base: u64) -> Result<(), CamssZcError> {
        Ok(self.inner.bind_live_mmio(csid_mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), CamssZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), CamssZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Authorizes Spectra CamSS frame DMA ONLY on explicit `CamssConsentStatus::Approved`.
    pub fn open_capture_with_consent(
        &mut self,
        consent: CamssConsentStatus,
    ) -> Result<(), CamssZcError> {
        match consent {
            CamssConsentStatus::Pending => {
                self.consent_epoch = None;
                Err(CamssZcError::CameraConsentRequired)
            }
            CamssConsentStatus::Denied => {
                self.consent_epoch = None;
                Err(CamssZcError::CameraConsentDenied)
            }
            CamssConsentStatus::Approved { consent_epoch } => {
                self.consent_epoch = Some(consent_epoch);
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn poll_frame_to_vmo<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        window_vmo_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut I,
    ) -> Result<Option<CamssFrameCompletion>, CamssZcError> {
        if self.consent_epoch.is_none() {
            return Err(CamssZcError::StreamNotAuthorized);
        }
        let (_, rx_ring_virt) = self.inner.ring_virts();
        let ring_len = self.inner.ring_len();
        let head_idx = self.rx_head_shadow;
        let desc = unsafe {
            let ring =
                core::slice::from_raw_parts(rx_ring_virt as *const CamssZcRxDesc, ring_len);
            core::ptr::read_volatile(&ring[head_idx])
        };
        if !desc.done {
            return Ok(None);
        }

        let Some(dma) = self.inner.poll_rx_page_flip(
            caller_pid,
            window_vmo_va,
            user_flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )? else {
            return Ok(None);
        };
        self.rx_head_shadow = (head_idx + 1) % ring_len;

        let width = if desc.width != 0 {
            desc.width
        } else {
            self.inner.hw.width
        };
        let height = if desc.height != 0 {
            desc.height
        } else {
            self.inner.hw.height
        };
        Ok(Some(CamssFrameCompletion {
            dma,
            format: desc.format,
            width,
            height,
            frame_seq: desc.frame_seq,
        }))
    }

    pub fn on_eof_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

    pub fn on_eof_irq_targeted<W: ZcIrqWakeSink>(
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
    ) -> Result<PhysAddr, CamssZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}
