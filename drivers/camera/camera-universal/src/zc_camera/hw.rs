use crate::devices::apple_isp::{CISP_CMD_ENQUEUE_SURFACE, ISP_RTKIT_EP};
use crate::devices::qcom_spectra::{CSID_RDI0_BASE_ADDR, CSID_RDI0_CTRL, CSID_RDI0_ENABLE};
use crate::devices::usb_uvc::UvcProbeCommit;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{RtkitMailbox, RtkitMsg};
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, ZcIrqStatus,
    ZcRxMeta, ZcTransportMode, ZcTxFlags, 
    ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError};

/// Zero-copy camera ISP surface ring depth.
pub const CAMERA_ZC_RING_LEN: usize = 16;

/// Explicit camera privacy/consent state mirroring `PendingConsentQueue`.
///
/// Per `AGENTS.md` Rule 5, camera DMA access NEVER silently auto-approves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraConsentStatus {
    Pending,
    Approved { consent_epoch: u64 },
    Denied,
}

/// Zero-copy frame pixel format emitted into app/compositor `DfWindowHandle` VMOs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraPixelFormat {
    Nv12,
    Bgra8888,
    Raw10,
}

/// Camera ISP backend transport bound to `CameraZeroCopyHw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraZcTransport {
    AppleIspRtkit { sensor_idx: u8 },
    QcomSpectra { sensor_idx: u8 },
    UsbUvc { endpoint: u16 },
}

/// ISP frame RX descriptor tracking a 4 KiB NV12/BGRA surface page.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CameraZcRxDesc {
    pub surface_iova: u64,
    pub bytes_used: u16,
    pub width: u16,
    pub height: u16,
    pub frame_seq: u32,
    pub pixel_format: CameraPixelFormat,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<CameraZcRxDesc>() * CAMERA_ZC_RING_LEN <= 4096);

/// Optional TX metadata/control descriptor for ISP frame sync.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CameraZcTxDesc {
    pub buf_iova: u64,
    pub len: u16,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<CameraZcTxDesc>() * CAMERA_ZC_RING_LEN <= 4096);

/// Camera ISP hardware leaf implementing `ZeroCopyDmaHw`.
pub struct CameraZeroCopyHw {
    pub(super) transport: CameraZcTransport,
    pub(super) mode: ZcTransportMode,
    pub(super) mmio: Option<MmioRegion>,
    pub(super) rtkit: Option<RtkitMailbox>,
    pub(super) uvc_commit: UvcProbeCommit,
    pub(super) pixel_format: CameraPixelFormat,
    pub(super) width: u16,
    pub(super) height: u16,
    pub(super) irq_enabled: bool,
    pub(super) pending_irq: ZcIrqStatus,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for CameraZeroCopyHw {
    const NAME: &'static str = "camera-universal-zc";
    const KIND: DriverKind = DriverKind::Camera;
}

impl CameraZeroCopyHw {
    pub const fn new_detached(
        transport: CameraZcTransport,
        pixel_format: CameraPixelFormat,
        width: u16,
        height: u16,
    ) -> Self {
        Self {
            transport,
            mode: ZcTransportMode::DetachedMock,
            mmio: None,
            rtkit: None,
            uvc_commit: UvcProbeCommit::for_stream(width as u32, height as u32, 60),
            pixel_format,
            width,
            height,
            irq_enabled: false,
            pending_irq: ZcIrqStatus {
                rx_ready: false,
                tx_done: false,
                iommu_fault: false,
                raw_cause: 0,
            },
            bind_count: 0,
            detach_count: 0,
        }
    }

    #[inline]
    pub const fn transport(&self) -> CameraZcTransport {
        self.transport
    }

    #[inline]
    pub const fn pixel_format(&self) -> CameraPixelFormat {
        self.pixel_format
    }

    #[inline]
    pub const fn uvc_commit(&self) -> UvcProbeCommit {
        self.uvc_commit
    }

    #[inline]
    pub const fn bind_count(&self) -> usize {
        self.bind_count
    }

    #[inline]
    pub const fn detach_count(&self) -> usize {
        self.detach_count
    }

    pub fn set_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }
}

impl ZeroCopyDmaHw for CameraZeroCopyHw {
    type RxDesc = CameraZcRxDesc;
    type TxDesc = CameraZcTxDesc;
    const RING_LEN: usize = CAMERA_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        _tx_ring_iova: u64,
        rx_ring_iova: u64,
        _ring_len: u16,
    ) -> Result<(), HalError> {
        match self.transport {
            CameraZcTransport::QcomSpectra { .. } => {
                if let Some(mmio) = self.mmio {
                    mmio.write32(CSID_RDI0_BASE_ADDR, rx_ring_iova as u32);
                    mmio.write32(CSID_RDI0_CTRL, CSID_RDI0_ENABLE);
                }
            }
            CameraZcTransport::AppleIspRtkit { sensor_idx } => {
                if let Some(ref mut rtkit) = self.rtkit {
                    let msg = RtkitMsg::new(
                        ISP_RTKIT_EP,
                        ((CISP_CMD_ENQUEUE_SURFACE as u64) << 52)
                            | ((sensor_idx as u64) << 44)
                            | (rx_ring_iova & 0x0000_0FFF_FFFF_FFFF),
                    );
                    let _ = rtkit.send(msg, 128);
                }
            }
            CameraZcTransport::UsbUvc { .. } => {}
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        CameraZcRxDesc {
            surface_iova: buf_iova,
            bytes_used: ZC_PAGE_SIZE as u16,
            width: 0,
            height: 0,
            frame_seq: 0,
            pixel_format: CameraPixelFormat::Nv12,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.bytes_used,
            offset: 0,
            csum_good: true,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        CameraZcTxDesc {
            buf_iova,
            len,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        if let CameraZcTransport::QcomSpectra { .. } = self.transport
            && let Some(mmio) = self.mmio
        {
            mmio.write32(CSID_RDI0_CTRL, CSID_RDI0_ENABLE | ((tail as u32) << 8));
        }
    }

    fn hw_ring_tx_doorbell(&mut self, _tail: u16) {}

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.mmio = Some(mmio);
        if matches!(self.transport, CameraZcTransport::AppleIspRtkit { .. }) {
            self.rtkit = Some(RtkitMailbox::new_mmio(mmio.base()));
        }
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.mmio = None;
        self.rtkit = None;
        self.detach_count += 1;
    }
}

