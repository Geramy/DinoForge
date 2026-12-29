//! xHCI ZeroCopyDmaHw descriptor rings and MMIO doorbell leaf.

use crate::regs::{CC_SUCCESS, INTR0_ERDP, INTR0_IMAN, TRB_NORMAL};
use crate::rings::XhciTrb;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{ZC_PAGE_SIZE, ZcIrqStatus, ZcRxMeta, ZcTransportMode, ZcTxFlags, ZeroCopyDmaHw};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

pub const XHCI_ZC_RING_LEN: usize = 32;

/// Zero-copy xHCI IN URB/TRB slot wrapping real 16-byte `XhciTrb`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct XhciZcRxDesc {
    pub trb: XhciTrb,
    pub completion_code: u8,
    pub transferred_len: u16,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<XhciZcRxDesc>() * XHCI_ZC_RING_LEN <= 4096);

/// Zero-copy xHCI OUT URB/TRB slot wrapping real 16-byte `XhciTrb`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct XhciZcTxDesc {
    pub trb: XhciTrb,
    pub completion_code: u8,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<XhciZcTxDesc>() * XHCI_ZC_RING_LEN <= 4096);

/// xHCI endpoint hardware leaf implementing `ZeroCopyDmaHw`.
pub struct XhciZeroCopyHw {
    slot_id: u8,
    endpoint_id: u8,
    mode: ZcTransportMode,
    runtime_mmio: Option<MmioRegion>,
    doorbell_mmio: Option<MmioRegion>,
    irq_enabled: bool,
    pending_irq: ZcIrqStatus,
    bind_count: usize,
    detach_count: usize,
}

impl DriverMeta for XhciZeroCopyHw {
    const NAME: &'static str = "usb-xhci-zc";
    const KIND: DriverKind = DriverKind::Bus;
}

impl XhciZeroCopyHw {
    pub const fn new_detached(slot_id: u8, endpoint_id: u8) -> Self {
        Self {
            slot_id,
            endpoint_id,
            mode: ZcTransportMode::DetachedMock,
            runtime_mmio: None,
            doorbell_mmio: None,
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

    pub fn attach_doorbell(&mut self, doorbell_mmio_base: u64) {
        self.doorbell_mmio = Some(MmioRegion::new(doorbell_mmio_base));
    }

    pub fn set_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }

    #[inline]
    pub const fn slot_id(&self) -> u8 {
        self.slot_id
    }

    #[inline]
    pub const fn endpoint_id(&self) -> u8 {
        self.endpoint_id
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

impl ZeroCopyDmaHw for XhciZeroCopyHw {
    type RxDesc = XhciZcRxDesc;
    type TxDesc = XhciZcTxDesc;
    const RING_LEN: usize = XHCI_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        _tx_ring_iova: u64,
        rx_ring_iova: u64,
        _ring_len: u16,
    ) -> Result<(), HalError> {
        if let Some(rt) = self.runtime_mmio {
            rt.write64_lo_hi(INTR0_ERDP, rx_ring_iova);
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        // TRB_NORMAL with IOC (bit 5) | Cycle (bit 0).
        let flags = (1u32 << 5) | 1;
        XhciZcRxDesc {
            trb: XhciTrb::new(buf_iova, ZC_PAGE_SIZE as u32, TRB_NORMAL, flags),
            completion_code: 0,
            transferred_len: ZC_PAGE_SIZE as u16,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done || desc.completion_code != CC_SUCCESS {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.transferred_len,
            offset: 0,
            csum_good: true,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        let flags = (1u32 << 5) | 1; // IOC | Cycle
        XhciZcTxDesc {
            trb: XhciTrb::new(buf_iova, len as u32, TRB_NORMAL, flags),
            completion_code: 0,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done && desc.completion_code == CC_SUCCESS
    }

    fn hw_ring_rx_doorbell(&mut self, _tail: u16) {
        if let Some(db) = self.doorbell_mmio {
            db.write32((self.slot_id as u64) * 4, self.endpoint_id as u32);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, _tail: u16) {
        if let Some(db) = self.doorbell_mmio {
            db.write32((self.slot_id as u64) * 4, self.endpoint_id as u32);
        }
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(rt) = self.runtime_mmio {
            rt.write32(INTR0_IMAN, 1 << 1); // IE = 1
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(rt) = self.runtime_mmio {
            rt.write32(INTR0_IMAN, 0);
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let mut st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        if let Some(rt) = self.runtime_mmio {
            let iman = rt.read32(INTR0_IMAN);
            if (iman & 1) != 0 {
                rt.write32(INTR0_IMAN, iman); // W1C IP bit 0
                st.rx_ready = true;
                st.tx_done = true;
                st.raw_cause |= iman;
            }
        }
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.runtime_mmio = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.runtime_mmio = None;
        self.detach_count += 1;
    }
}

