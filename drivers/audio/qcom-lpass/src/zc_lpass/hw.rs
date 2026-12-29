use crate::gpr::{
    LPAIF_DMA_ENABLE, LPAIF_DMA_WPSCNT_STEREO, LPAIF_IRQ_CLEAR0, LPAIF_IRQ_EN0,
    LPAIF_IRQ_RDMA_PER_DONE, LPAIF_IRQ_STAT0, LPAIF_IRQ_WRDMA_PER_DONE, LPAIF_RDMA_BASE0,
    LPAIF_RDMA_BUFF_LEN0, LPAIF_RDMA_CTL0, LPAIF_RDMA_PER_LEN0, LPAIF_WRDMA_BASE0,
    LPAIF_WRDMA_BUFF_LEN0, LPAIF_WRDMA_CTL0, LPAIF_WRDMA_PER_LEN0,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, 
    ZcIrqStatus, ZcRxMeta, ZcTransportMode, 
    ZcTxFlags, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError};

/// Zero-copy LPAIF descriptor ring depth.
pub const LPASS_ZC_RING_LEN: usize = 16;

/// Explicit microphone capture consent state mirroring `PendingConsentQueue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LpassConsentStatus {
    Pending,
    Approved { consent_epoch: u64 },
    Denied,
}

/// LPAIF WRDMA (capture) period descriptor.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LpassZcRxDesc {
    pub buf_iova: u64,
    pub bytes: u16,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<LpassZcRxDesc>() * LPASS_ZC_RING_LEN <= 4096);

/// LPAIF RDMA (playback) period descriptor.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LpassZcTxDesc {
    pub buf_iova: u64,
    pub bytes: u16,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<LpassZcTxDesc>() * LPASS_ZC_RING_LEN <= 4096);

/// Qualcomm LPASS LPAIF hardware leaf implementing `ZeroCopyDmaHw`.
pub struct LpassZeroCopyHw {
    mode: ZcTransportMode,
    lpaif: Option<MmioRegion>,
    irq_enabled: bool,
    detached_irq_stat: u32,
    bind_count: usize,
    detach_count: usize,
}

impl DriverMeta for LpassZeroCopyHw {
    const NAME: &'static str = "qcom-lpass-zc";
    const KIND: DriverKind = DriverKind::Audio;
}

impl LpassZeroCopyHw {
    pub const fn new_detached() -> Self {
        Self {
            mode: ZcTransportMode::DetachedMock,
            lpaif: None,
            irq_enabled: false,
            detached_irq_stat: 0,
            bind_count: 0,
            detach_count: 0,
        }
    }

    pub fn inject_detached_irq(&mut self, stat_bits: u32) {
        self.detached_irq_stat |= stat_bits;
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

impl ZeroCopyDmaHw for LpassZeroCopyHw {
    type RxDesc = LpassZcRxDesc;
    type TxDesc = LpassZcTxDesc;
    const RING_LEN: usize = LPASS_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        _ring_len: u16,
    ) -> Result<(), HalError> {
        let Some(lpaif) = self.lpaif else {
            return Ok(());
        };
        lpaif.write32(LPAIF_RDMA_BASE0, tx_ring_iova as u32);
        lpaif.write32(LPAIF_RDMA_BUFF_LEN0, (ZC_PAGE_SIZE / 4) as u32);
        lpaif.write32(LPAIF_RDMA_PER_LEN0, 240);
        lpaif.write32(LPAIF_WRDMA_BASE0, rx_ring_iova as u32);
        lpaif.write32(LPAIF_WRDMA_BUFF_LEN0, (ZC_PAGE_SIZE / 4) as u32);
        lpaif.write32(LPAIF_WRDMA_PER_LEN0, 240);
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        LpassZcRxDesc {
            buf_iova,
            bytes: ZC_PAGE_SIZE as u16,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.bytes,
            offset: 0,
            csum_good: true,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        LpassZcTxDesc {
            buf_iova,
            bytes: len,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, _tail: u16) {
        if let Some(lpaif) = self.lpaif {
            lpaif.write32(LPAIF_WRDMA_CTL0, LPAIF_DMA_ENABLE | LPAIF_DMA_WPSCNT_STEREO);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, _tail: u16) {
        if let Some(lpaif) = self.lpaif {
            lpaif.write32(LPAIF_RDMA_CTL0, LPAIF_DMA_ENABLE | LPAIF_DMA_WPSCNT_STEREO);
        }
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(lpaif) = self.lpaif {
            lpaif.write32(
                LPAIF_IRQ_EN0,
                LPAIF_IRQ_RDMA_PER_DONE | LPAIF_IRQ_WRDMA_PER_DONE,
            );
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(lpaif) = self.lpaif {
            lpaif.write32(LPAIF_IRQ_EN0, 0);
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let stat = match self.lpaif {
            Some(lpaif) => {
                let s = lpaif.read32(LPAIF_IRQ_STAT0);
                if s != 0 {
                    lpaif.write32(LPAIF_IRQ_CLEAR0, s);
                }
                s
            }
            None => {
                let s = self.detached_irq_stat;
                self.detached_irq_stat = 0;
                s
            }
        };
        ZcIrqStatus {
            rx_ready: (stat & LPAIF_IRQ_WRDMA_PER_DONE) != 0,
            tx_done: (stat & LPAIF_IRQ_RDMA_PER_DONE) != 0,
            iommu_fault: false,
            raw_cause: stat,
        }
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.lpaif = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.lpaif = None;
        self.detach_count += 1;
    }
}

