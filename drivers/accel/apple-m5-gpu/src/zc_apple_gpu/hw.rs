use crate::rtkit::{AGX_MSG_DOORBELL, MBOX_I2A_CONTROL, MBOX_I2A_EMPTY, RTKIT_EP_AGX_WORK};
use crate::sku::AppleGpuSkuDescriptor;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{RtkitMailbox, RtkitMsg};
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, ZcDmaError, 
    ZcIrqStatus, ZcRxMeta, ZcTransportMode, 
    ZcTxFlags, ZcTxSubmission, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{
    HalError, 
};

/// Default Apple AGX zero-copy work ring depth.
pub const APPLE_GPU_ZC_RING_LEN: usize = 16;

/// Unified-memory peer source pinned directly into Apple AGX UAT GPUVM.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleGpuPeerSource {
    NicRxVmo = 1,
    NvmeTensorVmo = 2,
    UnifiedAppVmo = 3,
}

/// Errors returned by zero-copy Apple AGX GPU operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleGpuZcError {
    Dma(ZcDmaError),
    UatMapFailed,
}

impl From<ZcDmaError> for AppleGpuZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for AppleGpuZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// RX completion slot for AGX compute shader output page-flipped straight into user VMO (`0` copy).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AppleGpuZcRxDesc {
    pub buf_iova: u64,
    pub uat_gpuva: u64,
    pub bytes_used: u16,
    pub stamp_val: u32,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<AppleGpuZcRxDesc>() * APPLE_GPU_ZC_RING_LEN <= 4096);

/// TX submission slot for unified-memory COW-pinned VMO -> AGX CDM compute dispatch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AppleGpuZcTxDesc {
    pub buf_iova: u64,
    pub uat_gpuva: u64,
    pub cmd_iova: u64,
    pub workgroup_x: u16,
    pub grid_x: u32,
    pub len: u16,
    pub stamp_val: u32,
    pub peer: AppleGpuPeerSource,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<AppleGpuZcTxDesc>() * APPLE_GPU_ZC_RING_LEN <= 4096);

/// Submission summary for unified-memory Apple AGX GPU zero-copy work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleGpuUnifiedSubmission {
    pub dma: ZcTxSubmission,
    pub uat_gpuva: u64,
    pub stamp_val: u32,
    pub peer: AppleGpuPeerSource,
    pub host_cpu_bytes_copied: u64,
}

/// Silicon leaf implementing `ZeroCopyDmaHw` for Apple M5 Max AGX GPUs.
pub struct AppleGpuZeroCopyHw {
    pub(super) sku: AppleGpuSkuDescriptor,
    pub(super) mode: ZcTransportMode,
    pub(super) mailbox: RtkitMailbox,
    pub(super) asc_mmio: Option<MmioRegion>,
    pub(super) tx_ring_iova: u64,
    pub(super) rx_ring_iova: u64,
    pub(super) next_stamp: u32,
    pub(super) irq_enabled: bool,
    pub(super) pending_irq: ZcIrqStatus,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for AppleGpuZeroCopyHw {
    const NAME: &'static str = "apple-m5-gpu-zc";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AppleGpuZeroCopyHw {
    pub const fn new_detached(sku: AppleGpuSkuDescriptor) -> Self {
        Self {
            sku,
            mode: ZcTransportMode::DetachedMock,
            mailbox: RtkitMailbox::new_detached(),
            asc_mmio: None,
            tx_ring_iova: 0,
            rx_ring_iova: 0,
            next_stamp: 1,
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
    pub const fn sku(&self) -> AppleGpuSkuDescriptor {
        self.sku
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

    pub(super) fn alloc_stamp(&mut self) -> u32 {
        let s = self.next_stamp;
        self.next_stamp = self.next_stamp.saturating_add(1);
        s
    }

    fn ring_agx_doorbell(&mut self, queue_id: u32, tail: u16) {
        if self.asc_mmio.is_some() {
            let msg = RtkitMsg {
                msg0: (AGX_MSG_DOORBELL << 56) | ((queue_id as u64) << 16) | (tail as u64),
                msg1: RTKIT_EP_AGX_WORK as u32,
            };
            let _ = self.mailbox.send(msg, 64);
        }
    }
}

impl ZeroCopyDmaHw for AppleGpuZeroCopyHw {
    type RxDesc = AppleGpuZcRxDesc;
    type TxDesc = AppleGpuZcTxDesc;

    const RING_LEN: usize = APPLE_GPU_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        _ring_len: u16,
    ) -> Result<(), HalError> {
        self.tx_ring_iova = tx_ring_iova;
        self.rx_ring_iova = rx_ring_iova;
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        AppleGpuZcRxDesc {
            buf_iova,
            uat_gpuva: buf_iova,
            bytes_used: ZC_PAGE_SIZE as u16,
            stamp_val: 0,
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
        AppleGpuZcTxDesc {
            buf_iova,
            uat_gpuva: buf_iova,
            cmd_iova: 0,
            workgroup_x: 64,
            grid_x: 64,
            len,
            stamp_val: 0,
            peer: AppleGpuPeerSource::UnifiedAppVmo,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        self.ring_agx_doorbell(0, tail);
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        self.ring_agx_doorbell(1, tail);
    }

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
        let mut st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        if let Some(mmio) = self.asc_mmio {
            let ctrl = mmio.read32(MBOX_I2A_CONTROL);
            if (ctrl & MBOX_I2A_EMPTY) == 0
                && let Some(msg) = self.mailbox.try_recv()
            {
                st.rx_ready = true;
                st.tx_done = true;
                st.raw_cause |= (msg.msg0 & 0xFFFF_FFFF) as u32 | 1;
            }
        }
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.mailbox = RtkitMailbox::new_mmio(mmio.base());
        self.asc_mmio = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.mailbox = RtkitMailbox::new_detached();
        self.asc_mmio = None;
        self.detach_count += 1;
    }
}

