//! Zero-Copy Camera ISP CRTP DMA Engine (`CameraZeroCopyHw`, `CameraZeroCopyChannel`).
//!
//! Wires Apple Silicon ISP (RTKit + DART), Qualcomm Spectra CamSS (`CSID_RDI0`), and USB UVC 1.5
//! onto `kernel_driver_kit::zc_dma_crtp::ZeroCopyDmaChannel`:
//! - **Zero-Copy NV12 / BGRA Frame VMO Page-Flip**: swaps ISP-completed 4 KiB DMA frame pages
//!   directly into app or compositor `DfWindowHandle` frame VMO PTEs (`0` bounce copies!).
//! - **Explicit Consent Gate (`PendingConsentQueue`)**: camera stream open & frame DMA capture
//!   are strictly gated behind `CameraConsentStatus::Approved` (`Pending`/`Denied` rejected;
//!   NEVER silently auto-approved!).
//! - **Frame-Ready IRQ Wakeups**: dispatches completion wakeups via `ZcIrqWakeSink` / Soonest-
//!   Release Core Targeting without busy-spin polling.


mod hw;
pub use hw::*;

use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, ZcChannelState, ZcDmaError, ZcDmaStats, ZcIrqStatus,
    ZcIrqWakeSink, ZcRxCompletion, ZcTransportMode, ZeroCopyDmaChannel,
    
};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageTable, PhysAddr, VirtAddr};

/// Errors returned by `CameraZeroCopyChannel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraZcError {
    Dma(ZcDmaError),
    CameraConsentRequired,
    CameraConsentDenied,
    StreamNotAuthorized,
}

impl From<ZcDmaError> for CameraZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for CameraZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// Completed zero-copy camera frame flipped directly into an app or compositor `DfWindowHandle`
/// VMO page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraFrameCompletion {
    pub dma: ZcRxCompletion,
    pub pixel_format: CameraPixelFormat,
    pub width: u16,
    pub height: u16,
    pub frame_seq: u32,
}

/// Zero-copy Camera ISP channel backed by `ZeroCopyDmaChannel<CameraZeroCopyHw, D, I, RING_CAP>`.
pub struct CameraZeroCopyChannel<
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = CAMERA_ZC_RING_LEN,
> {
    pub inner: ZeroCopyDmaChannel<CameraZeroCopyHw, D, I, RING_CAP>,
    consent_epoch: Option<u64>,
    rx_head_shadow: usize,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> CameraZeroCopyChannel<D, I, RING_CAP> {
    pub fn init<FA: FrameAllocator>(
        transport: CameraZcTransport,
        pixel_format: CameraPixelFormat,
        width: u16,
        height: u16,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, CameraZcError> {
        let hw = CameraZeroCopyHw::new_detached(transport, pixel_format, width, height);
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

    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), CameraZcError> {
        Ok(self.inner.bind_live_mmio(mmio_base)?)
    }

    pub fn detach_to_mock(&mut self) -> Result<(), CameraZcError> {
        Ok(self.inner.detach_to_mock()?)
    }

    pub fn quiesce(&mut self) -> Result<(), CameraZcError> {
        Ok(self.inner.quiesce()?)
    }

    /// Authorizes camera ISP DMA streaming ONLY on explicit `CameraConsentStatus::Approved`.
    /// `Pending` and `Denied` are strictly rejected and clear any prior authorization.
    pub fn open_stream_with_consent(
        &mut self,
        consent: CameraConsentStatus,
    ) -> Result<(), CameraZcError> {
        match consent {
            CameraConsentStatus::Pending => {
                self.consent_epoch = None;
                Err(CameraZcError::CameraConsentRequired)
            }
            CameraConsentStatus::Denied => {
                self.consent_epoch = None;
                Err(CameraZcError::CameraConsentDenied)
            }
            CameraConsentStatus::Approved { consent_epoch } => {
                self.consent_epoch = Some(consent_epoch);
                Ok(())
            }
        }
    }

    pub fn revoke_camera_consent(&mut self) {
        self.consent_epoch = None;
    }

    /// Zero-copy NV12/BGRA frame page-flip straight into an app or compositor `DfWindowHandle`
    /// frame VMO PTE (`0` bounce copies), strictly requiring `CameraConsentStatus::Approved`.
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
    ) -> Result<Option<CameraFrameCompletion>, CameraZcError> {
        if self.consent_epoch.is_none() {
            return Err(CameraZcError::StreamNotAuthorized);
        }
        let (_, rx_ring_virt) = self.inner.ring_virts();
        let ring_len = self.inner.ring_len();
        let head_idx = self.rx_head_shadow;
        let desc = unsafe {
            let ring =
                core::slice::from_raw_parts(rx_ring_virt as *const CameraZcRxDesc, ring_len);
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
        Ok(Some(CameraFrameCompletion {
            dma,
            pixel_format: desc.pixel_format,
            width,
            height,
            frame_seq: desc.frame_seq,
        }))
    }

    pub fn on_frame_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        self.inner.on_irq(wake, channel_id)
    }

    pub fn on_frame_irq_targeted<W: ZcIrqWakeSink>(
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
    ) -> Result<PhysAddr, CameraZcError> {
        Ok(self
            .inner
            .authorize_dma_access(caller_pid, domain_id, iova, len, write)?)
    }
}
