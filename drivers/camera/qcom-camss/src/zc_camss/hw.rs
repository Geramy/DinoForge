use crate::csiphy::{
    CSID_RDI_CTRL_HALT_IMMEDIATE, CSID_RDI_CTRL_RESUME_FRAME_BOUNDARY, CSID_RDI_IRQ_EOF,
    CSID_RDI0_CTRL, CSID_RDI0_IRQ_CLEAR, CSID_RDI0_IRQ_MASK, CSID_RDI0_IRQ_STATUS,
    TFE_BUS_WR_IRQ_WM0_EOF, TFE_BUS_WR_WM0_CFG, TFE_BUS_WR_WM0_IMAGE_ADDR, TFE_WM0_CFG_ENABLE_PING_PONG,
    TfeCsidIndex,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, ZcIrqStatus,
    ZcRxMeta, ZcTransportMode, ZcTxFlags, 
    ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError};

/// Zero-copy Spectra CamSS ring depth.
pub const CAMSS_ZC_RING_LEN: usize = 16;

/// Explicit camera consent gate mirroring `PendingConsentQueue` (never auto-approved).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CamssConsentStatus {
    Pending,
    Approved { consent_epoch: u64 },
    Denied,
}

/// Zero-copy frame format output by Spectra CamSS TFE/IFE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CamssFrameFormat {
    Nv12,
    Bgra8888,
    Raw10,
}

/// Spectra CamSS RX frame descriptor.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CamssZcRxDesc {
    pub frame_iova: u64,
    pub bytes_used: u16,
    pub width: u16,
    pub height: u16,
    pub frame_seq: u32,
    pub format: CamssFrameFormat,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<CamssZcRxDesc>() * CAMSS_ZC_RING_LEN <= 4096);

/// Spectra CamSS optional TX descriptor.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CamssZcTxDesc {
    pub buf_iova: u64,
    pub len: u16,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<CamssZcTxDesc>() * CAMSS_ZC_RING_LEN <= 4096);

/// Qualcomm Spectra CamSS hardware leaf implementing `ZeroCopyDmaHw`.
pub struct CamssZeroCopyHw {
    pub(super) csid: TfeCsidIndex,
    pub(super) mode: ZcTransportMode,
    pub(super) csid_mmio: Option<MmioRegion>,
    pub(super) format: CamssFrameFormat,
    pub(super) width: u16,
    pub(super) height: u16,
    pub(super) irq_enabled: bool,
    pub(super) detached_eof_pending: bool,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for CamssZeroCopyHw {
    const NAME: &'static str = "qcom-camss-zc";
    const KIND: DriverKind = DriverKind::Camera;
}

impl CamssZeroCopyHw {
    pub const fn new_detached(
        csid: TfeCsidIndex,
        format: CamssFrameFormat,
        width: u16,
        height: u16,
    ) -> Self {
        Self {
            csid,
            mode: ZcTransportMode::DetachedMock,
            csid_mmio: None,
            format,
            width,
            height,
            irq_enabled: false,
            detached_eof_pending: false,
            bind_count: 0,
            detach_count: 0,
        }
    }

    pub fn inject_detached_eof(&mut self) {
        self.detached_eof_pending = true;
    }

    #[inline]
    pub const fn csid(&self) -> TfeCsidIndex {
        self.csid
    }

    #[inline]
    pub const fn format(&self) -> CamssFrameFormat {
        self.format
    }

    #[inline]
    pub const fn bind_count(&self) -> usize {
        self.bind_count
    }

    #[inline]
    pub const fn detach_count(&self) -> usize {
        self.detach_count
    }
}

impl ZeroCopyDmaHw for CamssZeroCopyHw {
    type RxDesc = CamssZcRxDesc;
    type TxDesc = CamssZcTxDesc;
    const RING_LEN: usize = CAMSS_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        _tx_ring_iova: u64,
        rx_ring_iova: u64,
        _ring_len: u16,
    ) -> Result<(), HalError> {
        if let Some(mmio) = self.csid_mmio {
            mmio.write32(TFE_BUS_WR_WM0_IMAGE_ADDR, rx_ring_iova as u32);
            mmio.write32(TFE_BUS_WR_WM0_CFG, TFE_WM0_CFG_ENABLE_PING_PONG);
            mmio.write32(CSID_RDI0_CTRL, CSID_RDI_CTRL_RESUME_FRAME_BOUNDARY);
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        CamssZcRxDesc {
            frame_iova: buf_iova,
            bytes_used: ZC_PAGE_SIZE as u16,
            width: 0,
            height: 0,
            frame_seq: 0,
            format: CamssFrameFormat::Nv12,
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
        CamssZcTxDesc {
            buf_iova,
            len,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        if let Some(mmio) = self.csid_mmio {
            mmio.write32(TFE_BUS_WR_WM0_CFG, TFE_WM0_CFG_ENABLE_PING_PONG | ((tail as u32) << 8));
        }
    }

    fn hw_ring_tx_doorbell(&mut self, _tail: u16) {}

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(mmio) = self.csid_mmio {
            mmio.write32(CSID_RDI0_IRQ_MASK, CSID_RDI_IRQ_EOF);
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(mmio) = self.csid_mmio {
            mmio.write32(CSID_RDI0_IRQ_MASK, 0);
            mmio.write32(CSID_RDI0_CTRL, CSID_RDI_CTRL_HALT_IMMEDIATE);
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let mut rx_ready = false;
        let mut raw_cause = 0u32;
        if let Some(mmio) = self.csid_mmio {
            let st = mmio.read32(CSID_RDI0_IRQ_STATUS);
            if st != 0 {
                mmio.write32(CSID_RDI0_IRQ_CLEAR, st);
                raw_cause = st;
                rx_ready = (st & (CSID_RDI_IRQ_EOF | TFE_BUS_WR_IRQ_WM0_EOF)) != 0;
            }
        } else if self.detached_eof_pending {
            self.detached_eof_pending = false;
            rx_ready = true;
            raw_cause = CSID_RDI_IRQ_EOF;
        }
        ZcIrqStatus {
            rx_ready,
            tx_done: false,
            iommu_fault: false,
            raw_cause,
        }
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.csid_mmio = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.csid_mmio = None;
        self.detach_count += 1;
    }
}

