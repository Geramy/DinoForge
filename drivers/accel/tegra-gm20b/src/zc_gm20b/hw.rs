use crate::device::{GM20B_MAX_GMMU_MAPPINGS, GmmuMapping};
use crate::regs::{
    GpFifoEntry, NV_GMMU_INST_BLOCK, NV_GMMU_INST_BLOCK_TARGET_SYS_COH, NV_GMMU_INST_BLOCK_VALID,
    NV_PFIFO_RUNLIST, NV_PFIFO_RUNLIST_BASE, NV_PFIFO_RUNLIST_SUBMIT, NV_PMC_ENABLE,
    NV_PMC_ENABLE_ALL, NV_USERMODE_DOORBELL,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, ZcDmaError, 
    ZcIrqStatus, ZcRxMeta, ZcTransportMode, 
    ZcTxFlags, ZcTxSubmission, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{
    HalError, PhysAddr, 
};

/// Default Tegra GM20B zero-copy GPFIFO/CE ring depth.
pub const GM20B_ZC_RING_LEN: usize = 16;

/// Unified-memory peer source pinned into GM20B 40-bit GMMU.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gm20bPeerSource {
    NicRxVmo = 1,
    NvmeTensorVmo = 2,
    UnifiedAppVmo = 3,
}

/// Errors returned by zero-copy Tegra GM20B operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gm20bZcError {
    Dma(ZcDmaError),
    GmmuTableFull,
}

impl From<ZcDmaError> for Gm20bZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for Gm20bZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// RX completion slot for Maxwell Copy Engine output page-flipped straight into user VMO.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Gm20bZcRxDesc {
    pub gpfifo: GpFifoEntry,
    pub buf_iova: u64,
    pub len: u16,
    pub fence_seq: u32,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<Gm20bZcRxDesc>() * GM20B_ZC_RING_LEN <= 4096);

/// TX submission slot encoding 8-byte Maxwell `GpFifoEntry` over a COW-pinned unified VMO page.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Gm20bZcTxDesc {
    pub gpfifo: GpFifoEntry,
    pub buf_iova: u64,
    pub gpuva: u64,
    pub len: u16,
    pub fence_seq: u32,
    pub peer: Gm20bPeerSource,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<Gm20bZcTxDesc>() * GM20B_ZC_RING_LEN <= 4096);

/// Submission summary for unified-memory Tegra GM20B zero-copy work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gm20bUnifiedSubmission {
    pub dma: ZcTxSubmission,
    pub gpfifo: GpFifoEntry,
    pub gpuva: u64,
    pub fence_seq: u32,
    pub peer: Gm20bPeerSource,
    pub host_cpu_bytes_copied: u64,
}

/// Silicon leaf implementing `ZeroCopyDmaHw` for NVIDIA Tegra X1 GM20B.
pub struct TegraGm20bZeroCopyHw {
    pub(super) mode: ZcTransportMode,
    pub(super) mmio: Option<MmioRegion>,
    pub(super) mmio_size: usize,
    pub(super) tx_ring_iova: u64,
    pub(super) rx_ring_iova: u64,
    pub(super) next_fence: u32,
    pub(super) irq_enabled: bool,
    pub(super) pending_irq: ZcIrqStatus,
    pub(super) gmmu_mappings: [Option<GmmuMapping>; GM20B_MAX_GMMU_MAPPINGS],
    pub(super) gmmu_count: usize,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for TegraGm20bZeroCopyHw {
    const NAME: &'static str = "tegra-gm20b-zc";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl TegraGm20bZeroCopyHw {
    pub const fn new_detached() -> Self {
        Self {
            mode: ZcTransportMode::DetachedMock,
            mmio: None,
            mmio_size: 0x4000,
            tx_ring_iova: 0,
            rx_ring_iova: 0,
            next_fence: 1,
            irq_enabled: false,
            pending_irq: ZcIrqStatus {
                rx_ready: false,
                tx_done: false,
                iommu_fault: false,
                raw_cause: 0,
            },
            gmmu_mappings: [None; GM20B_MAX_GMMU_MAPPINGS],
            gmmu_count: 0,
            bind_count: 0,
            detach_count: 0,
        }
    }

    #[inline]
    pub const fn gmmu_mapping_count(&self) -> usize {
        self.gmmu_count
    }

    #[inline]
    pub fn gmmu_mapping(&self, idx: usize) -> Option<GmmuMapping> {
        self.gmmu_mappings.get(idx).copied().flatten()
    }

    #[inline]
    pub const fn bind_count(&self) -> usize {
        self.bind_count
    }

    #[inline]
    pub const fn detach_count(&self) -> usize {
        self.detach_count
    }

    pub fn set_mmio_window_size(&mut self, mmio_size: usize) {
        self.mmio_size = mmio_size;
    }

    pub fn set_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }

    pub(super) fn alloc_fence(&mut self) -> u32 {
        let f = self.next_fence;
        self.next_fence = self.next_fence.saturating_add(1);
        f
    }

    pub(super) fn record_gmmu_mapping(&mut self, gpu_va: u64, phys_base: PhysAddr) -> Result<(), Gm20bZcError> {
        if self.gmmu_count >= GM20B_MAX_GMMU_MAPPINGS {
            return Err(Gm20bZcError::GmmuTableFull);
        }
        self.gmmu_mappings[self.gmmu_count] = Some(GmmuMapping {
            gpu_va,
            phys_base,
            len_bytes: ZC_PAGE_SIZE,
            writable: false,
        });
        self.gmmu_count += 1;
        if let Some(mmio) = self.mmio
            && self.mmio_size >= (NV_GMMU_INST_BLOCK as usize + 4)
        {
            let inst_word = (((phys_base.as_u64() >> 12) as u32) & 0x0FFF_FFFF)
                | NV_GMMU_INST_BLOCK_TARGET_SYS_COH
                | NV_GMMU_INST_BLOCK_VALID;
            mmio.write32(NV_GMMU_INST_BLOCK, inst_word);
        }
        Ok(())
    }
}

impl ZeroCopyDmaHw for TegraGm20bZeroCopyHw {
    type RxDesc = Gm20bZcRxDesc;
    type TxDesc = Gm20bZcTxDesc;

    const RING_LEN: usize = GM20B_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        ring_len: u16,
    ) -> Result<(), HalError> {
        self.tx_ring_iova = tx_ring_iova;
        self.rx_ring_iova = rx_ring_iova;
        if let Some(mmio) = self.mmio {
            mmio.write32(NV_PMC_ENABLE, NV_PMC_ENABLE_ALL);
            if self.mmio_size >= (NV_PFIFO_RUNLIST as usize + 4) {
                mmio.write32(NV_PFIFO_RUNLIST_BASE, (tx_ring_iova >> 12) as u32);
                mmio.write32(
                    NV_PFIFO_RUNLIST,
                    (ring_len as u32) | NV_PFIFO_RUNLIST_SUBMIT,
                );
            }
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        Gm20bZcRxDesc {
            gpfifo: GpFifoEntry::new(buf_iova, (ZC_PAGE_SIZE / 4) as u32, true),
            buf_iova,
            len: ZC_PAGE_SIZE as u16,
            fence_seq: 0,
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
        Gm20bZcTxDesc {
            gpfifo: GpFifoEntry::new(buf_iova, (len.max(4) as u32).div_ceil(4), true),
            buf_iova,
            gpuva: buf_iova,
            len,
            fence_seq: 0,
            peer: Gm20bPeerSource::UnifiedAppVmo,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        if let Some(mmio) = self.mmio {
            mmio.write32(NV_USERMODE_DOORBELL, tail as u32);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        if let Some(mmio) = self.mmio {
            mmio.write32(NV_USERMODE_DOORBELL, tail as u32);
        }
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
        let st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.mmio = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.mmio = None;
        self.detach_count += 1;
    }
}

