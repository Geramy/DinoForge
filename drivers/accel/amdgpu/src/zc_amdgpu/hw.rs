use super::types::*;
use crate::mes::{
    AmdGpuFamily, DEFAULT_IH_MMIO_BASE, DEFAULT_SDMA0_MMIO_BASE, IH_DOORBELL_RPTR_REL,
    IH_RB_BASE_HI_REL, IH_RB_BASE_REL, IH_RB_CNTL_REL, IH_RB_RPTR_REL, IH_RB_WPTR_REL,
    MES_DOORBELL_SLOT, SDMA_QUEUE0_DOORBELL_REL, SDMA_QUEUE0_RB_BASE_HI_REL,
    SDMA_QUEUE0_RB_BASE_REL, SDMA_QUEUE0_RB_CNTL_REL,
};
use crate::queues::{HsaAqlDispatchPacket, encode_sdma_copy_linear, encode_sdma_fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, 
    ZcIrqStatus, ZcRxMeta, ZcTransportMode, 
    ZcTxFlags, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{
    HalError, 
};

/// Silicon leaf implementing `ZeroCopyDmaHw` for AMD RDNA / CDNA GPUs.
pub struct AmdGpuZeroCopyHw {
    pub(super) family: AmdGpuFamily,
    pub(super) mode: ZcTransportMode,
    pub(super) mmio: Option<MmioRegion>,
    pub(super) mmio_size: usize,
    pub(super) doorbell: Option<MmioRegion>,
    pub(super) vram_bar_phys: u64,
    pub(super) vram_bar_size: u64,
    pub(super) unified_memory: bool,
    pub(super) tx_ring_iova: u64,
    pub(super) rx_ring_iova: u64,
    pub(super) ih_rptr: u32,
    pub(super) next_fence_seq: u64,
    pub(super) irq_enabled: bool,
    pub(super) pending_irq: ZcIrqStatus,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for AmdGpuZeroCopyHw {
    const NAME: &'static str = "amdgpu-zc-p2p";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AmdGpuZeroCopyHw {
    pub const fn new_detached(
        family: AmdGpuFamily,
        vram_bar_phys: u64,
        vram_bar_size: u64,
        unified_memory: bool,
    ) -> Self {
        Self {
            family,
            mode: ZcTransportMode::DetachedMock,
            mmio: None,
            mmio_size: 0x2_0000,
            doorbell: None,
            vram_bar_phys,
            vram_bar_size,
            unified_memory,
            tx_ring_iova: 0,
            rx_ring_iova: 0,
            ih_rptr: 0,
            next_fence_seq: 1,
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
    pub const fn family(&self) -> AmdGpuFamily {
        self.family
    }

    #[inline]
    pub const fn unified_memory(&self) -> bool {
        self.unified_memory
    }

    #[inline]
    pub const fn vram_bar_phys(&self) -> u64 {
        self.vram_bar_phys
    }

    #[inline]
    pub const fn vram_bar_size(&self) -> u64 {
        self.vram_bar_size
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

    pub fn attach_doorbell(&mut self, doorbell_base: u64) {
        self.doorbell = if doorbell_base != 0 {
            Some(MmioRegion::new(doorbell_base))
        } else {
            None
        };
    }

    pub fn set_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }

    pub(super) fn next_fence(&mut self) -> u64 {
        let f = self.next_fence_seq;
        self.next_fence_seq = self.next_fence_seq.saturating_add(1);
        f
    }

    #[inline]
    fn has_sdma_ih_aperture(&self) -> bool {
        self.mmio_size >= (DEFAULT_SDMA0_MMIO_BASE + 0x20) as usize
    }
}

impl ZeroCopyDmaHw for AmdGpuZeroCopyHw {
    type RxDesc = AmdGpuZcRxDesc;
    type TxDesc = AmdGpuZcTxDesc;

    const RING_LEN: usize = AMDGPU_ZC_RING_LEN;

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
        if let Some(mmio) = self.mmio
            && self.has_sdma_ih_aperture()
        {
            mmio.write32(
                DEFAULT_SDMA0_MMIO_BASE + SDMA_QUEUE0_RB_BASE_REL,
                (tx_ring_iova >> 8) as u32,
            );
            mmio.write32(
                DEFAULT_SDMA0_MMIO_BASE + SDMA_QUEUE0_RB_BASE_HI_REL,
                (tx_ring_iova >> 40) as u32,
            );
            mmio.write32(DEFAULT_SDMA0_MMIO_BASE + SDMA_QUEUE0_RB_CNTL_REL, 1 << 0);
            mmio.write32(
                DEFAULT_IH_MMIO_BASE + IH_RB_BASE_REL,
                (rx_ring_iova >> 8) as u32,
            );
            mmio.write32(
                DEFAULT_IH_MMIO_BASE + IH_RB_BASE_HI_REL,
                (rx_ring_iova >> 40) as u32,
            );
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        let sdma_copy = encode_sdma_copy_linear(0, buf_iova, ZC_PAGE_SIZE as u32).unwrap_or([0; 7]);
        AmdGpuZcRxDesc {
            sdma_copy,
            sdma_fence: encode_sdma_fence(0, 0, true),
            p2p_bar_addr: 0,
            dst_iova: buf_iova,
            len: ZC_PAGE_SIZE as u16,
            offset: 0,
            peer: AmdGpuP2pPeerKind::HostUnifiedVmo,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.len,
            offset: desc.offset,
            csum_good: true,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        let sdma_copy = encode_sdma_copy_linear(buf_iova, 0, len.max(4) as u32).unwrap_or([0; 7]);
        AmdGpuZcTxDesc {
            sdma_copy,
            sdma_fence: encode_sdma_fence(0, 0, true),
            aql: HsaAqlDispatchPacket::new_dispatch(
                1,
                [64, 1, 1],
                [64, 1, 1],
                0,
                0,
                0,
                buf_iova,
                0,
                true,
            ),
            src_iova: buf_iova,
            vram_bar_addr: 0,
            len,
            peer: AmdGpuP2pPeerKind::HostUnifiedVmo,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        if let Some(mmio) = self.mmio
            && self.has_sdma_ih_aperture()
        {
            mmio.write32(
                DEFAULT_SDMA0_MMIO_BASE + SDMA_QUEUE0_DOORBELL_REL,
                tail as u32,
            );
        }
        if let Some(db) = self.doorbell {
            db.write32((MES_DOORBELL_SLOT as u64) * 8, tail as u32);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        if let Some(mmio) = self.mmio
            && self.has_sdma_ih_aperture()
        {
            mmio.write32(
                DEFAULT_SDMA0_MMIO_BASE + SDMA_QUEUE0_DOORBELL_REL,
                tail as u32,
            );
        }
        if let Some(db) = self.doorbell {
            db.write32((MES_DOORBELL_SLOT as u64) * 8, tail as u32);
        }
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(mmio) = self.mmio
            && self.has_sdma_ih_aperture()
        {
            mmio.write32(DEFAULT_IH_MMIO_BASE + IH_RB_CNTL_REL, 1 << 0);
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(mmio) = self.mmio
            && self.has_sdma_ih_aperture()
        {
            mmio.write32(DEFAULT_IH_MMIO_BASE + IH_RB_CNTL_REL, 0);
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let mut st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        if let Some(mmio) = self.mmio
            && self.has_sdma_ih_aperture()
        {
            let wptr = mmio.read32(DEFAULT_IH_MMIO_BASE + IH_RB_WPTR_REL);
            if wptr != self.ih_rptr {
                self.ih_rptr = wptr;
                mmio.write32(DEFAULT_IH_MMIO_BASE + IH_RB_RPTR_REL, wptr);
                mmio.write32(DEFAULT_IH_MMIO_BASE + IH_DOORBELL_RPTR_REL, wptr);
                st.rx_ready = true;
                st.tx_done = true;
                st.raw_cause |= wptr;
            }
        }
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

