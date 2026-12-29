use crate::gmu::{
    RBBM_INT_0_MASK_DEFAULT, REG_CP_RB_BASE, REG_CP_RB_BASE_HI, REG_CP_RB_WPTR,
    REG_RBBM_INT_0_MASK, REG_RBBM_INT_0_STATUS, REG_RBBM_INT_CLEAR_CMD,
};
use crate::pm4::{CP_EVENT_WRITE, CP_EXEC_CS, EVENT_CACHE_FLUSH_TS, pm4_type7_header};
use crate::profiles::Adreno8xxDescriptor;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, ZcDmaError, 
    ZcIrqStatus, ZcRxMeta, ZcTransportMode, 
    ZcTxFlags, ZcTxSubmission, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{
    HalError, 
};

/// Default Adreno 8xx zero-copy command/completion ring depth.
pub const ADRENO_ZC_RING_LEN: usize = 16;

/// Unified-memory peer source pinned directly into `kgsl-smmu`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdrenoPeerSource {
    NicRxVmo = 1,
    NvmeTensorVmo = 2,
    UnifiedAppVmo = 3,
}

/// Errors returned by zero-copy Adreno 8xx operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdrenoZcError {
    Dma(ZcDmaError),
    SmmuMapFailed,
}

impl From<ZcDmaError> for AdrenoZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for AdrenoZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// RX descriptor slot for GPU compute output page-flipped straight into user VMO (`0` CPU copies).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AdrenoZcRxDesc {
    pub buf_iova: u64,
    pub gpuva: u64,
    pub len: u16,
    pub fence_ts: u32,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<AdrenoZcRxDesc>() * ADRENO_ZC_RING_LEN <= 4096);

/// TX descriptor slot encoding Type-7 PM4 `CP_EXEC_CS` + `CP_EVENT_WRITE` over COW-pinned VMO.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AdrenoZcTxDesc {
    pub pm4_words: [u32; 8],
    pub buf_iova: u64,
    pub gpuva: u64,
    pub len: u16,
    pub fence_ts: u32,
    pub peer: AdrenoPeerSource,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<AdrenoZcTxDesc>() * ADRENO_ZC_RING_LEN <= 4096);

/// Submission summary for unified-memory Adreno 8xx GPU zero-copy dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdrenoUnifiedSubmission {
    pub dma: ZcTxSubmission,
    pub gpuva: u64,
    pub fence_ts: u32,
    pub peer: AdrenoPeerSource,
    pub host_cpu_bytes_copied: u64,
}

/// Silicon leaf implementing `ZeroCopyDmaHw` for Qualcomm Adreno 810 / 830.
pub struct AdrenoZeroCopyHw {
    pub(super) desc: &'static Adreno8xxDescriptor,
    pub(super) mode: ZcTransportMode,
    pub(super) kgsl_mmio: Option<MmioRegion>,
    pub(super) tx_ring_iova: u64,
    pub(super) rx_ring_iova: u64,
    pub(super) next_fence_ts: u32,
    pub(super) irq_enabled: bool,
    pub(super) pending_irq: ZcIrqStatus,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for AdrenoZeroCopyHw {
    const NAME: &'static str = "adreno8xx-zc";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AdrenoZeroCopyHw {
    pub const fn new_detached(desc: &'static Adreno8xxDescriptor) -> Self {
        Self {
            desc,
            mode: ZcTransportMode::DetachedMock,
            kgsl_mmio: None,
            tx_ring_iova: 0,
            rx_ring_iova: 0,
            next_fence_ts: 1,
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
    pub const fn descriptor(&self) -> &'static Adreno8xxDescriptor {
        self.desc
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

    pub(super) fn alloc_fence_ts(&mut self) -> u32 {
        let ts = self.next_fence_ts;
        self.next_fence_ts = self.next_fence_ts.saturating_add(1);
        ts
    }
}

impl ZeroCopyDmaHw for AdrenoZeroCopyHw {
    type RxDesc = AdrenoZcRxDesc;
    type TxDesc = AdrenoZcTxDesc;

    const RING_LEN: usize = ADRENO_ZC_RING_LEN;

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
        if let Some(mmio) = self.kgsl_mmio {
            mmio.write32(REG_CP_RB_BASE, tx_ring_iova as u32);
            mmio.write32(REG_CP_RB_BASE_HI, (tx_ring_iova >> 32) as u32);
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        AdrenoZcRxDesc {
            buf_iova,
            gpuva: buf_iova,
            len: ZC_PAGE_SIZE as u16,
            fence_ts: 0,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.len,
            offset: 0,
            csum_good: true,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        AdrenoZcTxDesc {
            pm4_words: [
                pm4_type7_header(CP_EXEC_CS, 4),
                0,
                64,
                1,
                1,
                pm4_type7_header(CP_EVENT_WRITE, 1),
                EVENT_CACHE_FLUSH_TS,
                0,
            ],
            buf_iova,
            gpuva: buf_iova,
            len,
            fence_ts: 0,
            peer: AdrenoPeerSource::UnifiedAppVmo,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        if let Some(mmio) = self.kgsl_mmio {
            mmio.write32(REG_CP_RB_WPTR, tail as u32);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        if let Some(mmio) = self.kgsl_mmio {
            mmio.write32(REG_CP_RB_WPTR, tail as u32);
        }
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(mmio) = self.kgsl_mmio {
            mmio.write32(REG_RBBM_INT_0_MASK, RBBM_INT_0_MASK_DEFAULT);
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(mmio) = self.kgsl_mmio {
            mmio.write32(REG_RBBM_INT_0_MASK, 0);
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let mut st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        if let Some(mmio) = self.kgsl_mmio {
            let status = mmio.read32(REG_RBBM_INT_0_STATUS);
            if status != 0 {
                mmio.write32(REG_RBBM_INT_CLEAR_CMD, status);
                st.rx_ready = true;
                st.tx_done = true;
                st.raw_cause |= status;
            }
        }
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.kgsl_mmio = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.kgsl_mmio = None;
        self.detach_count += 1;
    }
}

