use crate::cmds::{
    NVME_CSTS_CFS, NVME_NVM_READ, NVME_NVM_WRITE, NVME_PAGE_SIZE, NVME_REG_CSTS, NVME_REG_INTMC,
    NVME_REG_INTMS, NvmeCmd, NvmeCqe, encode_prp_pair,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    
    ZcIrqStatus, 
    ZcRxMeta, ZcTransportMode, ZcTxFlags, 
    ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{
    HalError, 
    
};

/// Default zero-copy NVMe submission/completion queue depth.
pub const NVME_ZC_RING_LEN: usize = 16;

/// NVMe data transfer descriptor encoding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvmeTransferMode {
    /// Physical Region Page (`PRP1`/`PRP2`, `PSDT = 00b`).
    Prp,
    /// Scatter Gather List (`SGL1` Data Block Descriptor, `PSDT = 01b`).
    Sgl,
}

/// Hardware RX descriptor slot combining the 64-byte NVMe Read SQE and 16-byte CQE.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvmeZcRxDesc {
    pub cmd: NvmeCmd,
    pub cqe: NvmeCqe,
    pub len: u16,
    pub offset: u16,
    pub hw_crc32c: u32,
    pub has_hw_crc: bool,
    pub csum_good: bool,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<NvmeZcRxDesc>() * NVME_ZC_RING_LEN <= 4096);

/// Hardware TX descriptor slot combining the 64-byte NVMe Write SQE and 16-byte CQE.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvmeZcTxDesc {
    pub cmd: NvmeCmd,
    pub cqe: NvmeCqe,
    pub len: u16,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<NvmeZcTxDesc>() * NVME_ZC_RING_LEN <= 4096);

/// Configuration for an NVMe submission/completion queue pair bound to `ZeroCopyDmaChannel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeZcQueueConfig {
    pub mode: ZcTransportMode,
    pub stride: u64,
    pub nsid: u32,
    pub sq_id: u16,
    pub cq_id: u16,
    pub msix_vector: u32,
    pub sector_size: u32,
    pub sector_count: u64,
    pub transfer_mode: NvmeTransferMode,
}

impl NvmeZcQueueConfig {
    pub const fn detached(sq_id: u16, msix_vector: u32, sector_count: u64) -> Self {
        Self {
            mode: ZcTransportMode::DetachedMock,
            stride: 4,
            nsid: 1,
            sq_id,
            cq_id: sq_id,
            msix_vector,
            sector_size: 512,
            sector_count,
            transfer_mode: NvmeTransferMode::Prp,
        }
    }
}

/// Silicon leaf implementing `ZeroCopyDmaHw` for PCIe NVMe 1.4/2.0 controllers.
pub struct NvmeZeroCopyHw {
    pub(super) cfg: NvmeZcQueueConfig,
    pub(super) regs: Option<MmioRegion>,
    pub(super) rx_ring_iova: u64,
    pub(super) tx_ring_iova: u64,
    pub(super) ring_len: u16,
    pub(super) sq_tail: u16,
    pub(super) cq_head: u16,
    pub(super) next_cid: u16,
    pub(super) irq_enabled: bool,
    pub(super) pending_irq: ZcIrqStatus,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for NvmeZeroCopyHw {
    const NAME: &'static str = "nvme-zc";
    const KIND: DriverKind = DriverKind::Storage;
}

impl NvmeZeroCopyHw {
    pub const fn new(cfg: NvmeZcQueueConfig) -> Self {
        let regs = match cfg.mode {
            ZcTransportMode::LiveMmio { mmio_base } => Some(MmioRegion::new(mmio_base)),
            ZcTransportMode::DetachedMock => None,
        };
        Self {
            cfg,
            regs,
            rx_ring_iova: 0,
            tx_ring_iova: 0,
            ring_len: 0,
            sq_tail: 0,
            cq_head: 0,
            next_cid: 1,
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
    pub const fn config(&self) -> NvmeZcQueueConfig {
        self.cfg
    }

    #[inline]
    pub const fn sq_doorbell_offset(&self) -> u64 {
        0x1000 + (2 * self.cfg.sq_id as u64) * self.cfg.stride
    }

    #[inline]
    pub const fn cq_doorbell_offset(&self) -> u64 {
        0x1000 + (2 * self.cfg.cq_id as u64 + 1) * self.cfg.stride
    }

    #[inline]
    pub const fn is_irq_enabled(&self) -> bool {
        self.irq_enabled
    }

    #[inline]
    pub const fn bind_count(&self) -> usize {
        self.bind_count
    }

    #[inline]
    pub const fn detach_count(&self) -> usize {
        self.detach_count
    }

    /// Injects pending MSI-X / queue completion status (for host detached/mock tests).
    pub fn set_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }

    pub fn set_transfer_mode(&mut self, mode: NvmeTransferMode) {
        self.cfg.transfer_mode = mode;
    }

    pub(super) fn alloc_cid(&mut self) -> u16 {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1);
        if self.next_cid == 0 {
            self.next_cid = 1;
        }
        cid
    }

    pub(super) fn ring_sq_doorbell_live(&self, tail: u16) {
        if let Some(regs) = self.regs {
            regs.write32(self.sq_doorbell_offset(), tail as u32);
        }
    }

    pub(super) fn submit_sq_doorbell_live(&mut self, tail: u16) {
        self.sq_tail = tail;
        self.ring_sq_doorbell_live(tail);
    }

    pub(super) fn ring_cq_doorbell_live(&self, head: u16) {
        if let Some(regs) = self.regs {
            regs.write32(self.cq_doorbell_offset(), head as u32);
        }
    }
}

impl ZeroCopyDmaHw for NvmeZeroCopyHw {
    type RxDesc = NvmeZcRxDesc;
    type TxDesc = NvmeZcTxDesc;

    const RING_LEN: usize = NVME_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.cfg.mode
    }

    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        ring_len: u16,
    ) -> Result<(), HalError> {
        self.tx_ring_iova = tx_ring_iova;
        self.rx_ring_iova = rx_ring_iova;
        self.ring_len = ring_len;
        if let Some(regs) = self.regs
            && (regs.read32(NVME_REG_CSTS) & NVME_CSTS_CFS) != 0
        {
            return Err(HalError::Unsupported);
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        NvmeZcRxDesc {
            cmd: NvmeCmd::nvm_rw(NVME_NVM_READ, 1, 0, 8, buf_iova, 0),
            cqe: NvmeCqe {
                dw0: 0,
                dw1: 0,
                sq_head_id: 0,
                cid_status: 0,
            },
            len: NVME_PAGE_SIZE as u16,
            offset: 0,
            hw_crc32c: 0,
            has_hw_crc: false,
            csum_good: false,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done || !desc.cqe.is_ok() {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.len,
            offset: desc.offset,
            csum_good: desc.csum_good,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        let (prp1, prp2) = encode_prp_pair(buf_iova, len as usize).unwrap_or((buf_iova, 0));
        NvmeZcTxDesc {
            cmd: NvmeCmd::nvm_rw(NVME_NVM_WRITE, 1, 0, ((len as usize).div_ceil(512)) as u16, prp1, prp2),
            cqe: NvmeCqe {
                dw0: 0,
                dw1: 0,
                sq_head_id: 0,
                cid_status: 0,
            },
            len,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done && desc.cqe.is_ok()
    }

    fn hw_ring_rx_doorbell(&mut self, _tail: u16) {
        // ZeroCopyDmaChannel::init / bind_live_mmio / poll_rx_page_flip invoke this hook
        // for buffer-pool replenishment before any NVMe Read SQE is written. Never ring the
        // live NVMe SQ doorbell here, or the controller executes zeroed SQEs (SC=0x0B) and
        // desynchronizes CQ phase/head when sharing a queue with `NvmeHw`.
    }

    fn hw_ring_tx_doorbell(&mut self, _tail: u16) {
        // ZeroCopyDmaChannel::submit_tx_cow_pin invokes this hook before `NvmeZeroCopyChannel`
        // encodes `NvmeCmd` into the slot; `submit_write_vmo_cow_pin` rings `SQ_TDBL`
        // explicitly after writing the SQE and issuing `fence(Ordering::SeqCst)`.
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(regs) = self.regs {
            regs.write32(NVME_REG_INTMC, 1u32 << (self.cfg.msix_vector & 31));
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(regs) = self.regs {
            regs.write32(NVME_REG_INTMS, 1u32 << (self.cfg.msix_vector & 31));
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        if let Some(regs) = self.regs
            && (regs.read32(NVME_REG_CSTS) & NVME_CSTS_CFS) != 0
        {
            return ZcIrqStatus {
                iommu_fault: true,
                ..ZcIrqStatus::default()
            };
        }
        let st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        if (mmio.read32(NVME_REG_CSTS) & NVME_CSTS_CFS) != 0 {
            return Err(HalError::Unsupported);
        }
        self.cfg.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.regs = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.cfg.mode = ZcTransportMode::DetachedMock;
        self.regs = None;
        self.detach_count += 1;
    }
}

