use super::types::*;
use crate::regs::{
    QUEUE_SIZE, VIRTIO_BLK_S_OK, VIRTQ_AVAIL_F_NO_INTERRUPT,
    VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE, VirtioBlkReqHeader, VirtqAvail, VirtqDesc, VirtqUsed,
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::VirtQueueMem;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, 
    ZcIrqStatus, 
    ZcRxMeta, ZcTransportMode, ZcTxFlags, 
    ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{
    HalError, PhysAddr, 
    
};

/// Silicon leaf implementing `ZeroCopyDmaHw` for VirtIO 1.0+ PCI MMIO block devices.
pub struct VirtioBlkZeroCopyHw {
    pub(super) cfg: VirtioBlkZcConfig,
    pub(super) notify_mmio: Option<MmioRegion>,
    pub(super) isr_mmio: Option<MmioRegion>,
    pub(super) vq: Option<VirtQueueMem>,
    pub(super) meta_phys: PhysAddr,
    pub(super) meta_virt: u64,
    pub(super) meta_iova: u64,
    pub(super) rx_ring_iova: u64,
    pub(super) tx_ring_iova: u64,
    pub(super) ring_len: u16,
    pub(super) next_vq_desc: u16,
    pub(super) avail_idx: u16,
    pub(super) last_used_idx: u16,
    pub(super) last_rx_tail: u16,
    pub(super) last_tx_tail: u16,
    pub(super) irq_enabled: bool,
    pub(super) pending_irq: ZcIrqStatus,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for VirtioBlkZeroCopyHw {
    const NAME: &'static str = "virtio-blk-zc";
    const KIND: DriverKind = DriverKind::Storage;
}

impl VirtioBlkZeroCopyHw {
    pub const fn new(cfg: VirtioBlkZcConfig) -> Self {
        let notify_mmio = match cfg.mode {
            ZcTransportMode::LiveMmio { mmio_base } => Some(MmioRegion::new(mmio_base)),
            ZcTransportMode::DetachedMock => None,
        };
        let isr_mmio = match cfg.isr_mmio_base {
            Some(base) => Some(MmioRegion::new(base)),
            None => None,
        };
        Self {
            cfg,
            notify_mmio,
            isr_mmio,
            vq: None,
            meta_phys: PhysAddr(0),
            meta_virt: 0,
            meta_iova: 0,
            rx_ring_iova: 0,
            tx_ring_iova: 0,
            ring_len: 0,
            next_vq_desc: 0,
            avail_idx: 0,
            last_used_idx: 0,
            last_rx_tail: 0,
            last_tx_tail: 0,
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
    pub const fn config(&self) -> VirtioBlkZcConfig {
        self.cfg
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

    #[inline]
    pub const fn avail_idx(&self) -> u16 {
        self.avail_idx
    }

    #[inline]
    pub const fn meta_iova(&self) -> u64 {
        self.meta_iova
    }

    pub fn set_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }

    pub fn attach_virtqueue(&mut self, vq: VirtQueueMem, isr_mmio_base: Option<u64>) {
        self.notify_mmio = (vq.notify_virt != 0).then(|| MmioRegion::new(vq.notify_virt));
        self.last_used_idx = if vq.used_virt != 0 {
            unsafe { core::ptr::read_volatile(&(*(vq.used_virt as *const VirtqUsed)).idx) }
        } else {
            0
        };
        self.avail_idx = if vq.avail_virt != 0 {
            unsafe { core::ptr::read_volatile(&(*(vq.avail_virt as *const VirtqAvail)).idx) }
        } else {
            0
        };
        self.vq = Some(vq);
        if let Some(isr) = isr_mmio_base {
            self.isr_mmio = Some(MmioRegion::new(isr));
        }
    }

    pub(super) fn alloc_vq_desc(&mut self) -> u16 {
        let idx = self.next_vq_desc;
        self.next_vq_desc = (self.next_vq_desc + 1) % QUEUE_SIZE;
        idx
    }

    /// Posts a zero-copy 3-descriptor VirtIO-blk chain whose data descriptor directly references
    /// `data_iova` (with zero kernel bounce copies).
    pub(super) fn post_vq_chain(
        &mut self,
        meta_slot: usize,
        req_type: u32,
        lba: u64,
        data_iova: u64,
        data_len: u32,
        device_writes_data: bool,
    ) {
        let (desc_virt, avail_virt, notify_virt) = {
            let Some(ref vq) = self.vq else {
                return;
            };
            (vq.desc_virt, vq.avail_virt, vq.notify_virt)
        };
        if self.meta_virt == 0 {
            return;
        }
        let slot_off = (meta_slot % VIRTIO_BLK_ZC_RING_LEN) * 64;
        let hdr_virt = self.meta_virt + slot_off as u64;
        let status_virt = hdr_virt + 16;
        let hdr_iova = self.meta_iova + slot_off as u64;
        let status_iova = hdr_iova + 16;

        let d_hdr = self.alloc_vq_desc();
        let d_data = self.alloc_vq_desc();
        let d_status = self.alloc_vq_desc();

        let data_flags = if device_writes_data {
            VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE
        } else {
            VIRTQ_DESC_F_NEXT
        };

        unsafe {
            (hdr_virt as *mut VirtioBlkReqHeader).write_volatile(VirtioBlkReqHeader {
                req_type,
                reserved: 0,
                sector: lba,
            });
            (status_virt as *mut u8).write_volatile(0xFF);

            let descs =
                core::slice::from_raw_parts_mut(desc_virt as *mut VirtqDesc, QUEUE_SIZE as usize);
            descs[d_hdr as usize] = VirtqDesc {
                addr: hdr_iova,
                len: core::mem::size_of::<VirtioBlkReqHeader>() as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: d_data,
            };
            descs[d_data as usize] = VirtqDesc {
                addr: data_iova,
                len: data_len,
                flags: data_flags,
                next: d_status,
            };
            descs[d_status as usize] = VirtqDesc {
                addr: status_iova,
                len: 1,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            };

            let avail = &mut *(avail_virt as *mut VirtqAvail);
            let ring_slot = (self.avail_idx % QUEUE_SIZE) as usize;
            core::ptr::write_volatile(&mut avail.ring[ring_slot], d_hdr);
            fence(Ordering::Release);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&mut avail.idx, self.avail_idx);
            fence(Ordering::SeqCst);
        }

        if let Some(notify) = self.notify_mmio {
            notify.write16(0, self.cfg.queue_index);
        } else if notify_virt != 0 {
            MmioRegion::new(notify_virt).write16(0, self.cfg.queue_index);
        }
    }
}

impl ZeroCopyDmaHw for VirtioBlkZeroCopyHw {
    type RxDesc = VirtioBlkZcRxDesc;
    type TxDesc = VirtioBlkZcTxDesc;

    const RING_LEN: usize = VIRTIO_BLK_ZC_RING_LEN;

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
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        VirtioBlkZcRxDesc {
            buf_iova,
            lba: 0,
            len: ZC_PAGE_SIZE as u16,
            offset: 0,
            hw_crc32c: 0,
            has_hw_crc: false,
            status: 0xFF,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done || desc.status != VIRTIO_BLK_S_OK {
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
        VirtioBlkZcTxDesc {
            buf_iova,
            lba: 0,
            len,
            status: 0xFF,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done && desc.status == VIRTIO_BLK_S_OK
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        // `ZeroCopyDmaChannel::init` / `bind_live_mmio` / `poll_rx_page_flip` call this hook
        // for software RX slot replenishment without a `VirtioBlkReqHeader` descriptor chain.
        // `stage_read_lba` notifies VirtIO `notify_mmio` once inside `post_vq_chain` after
        // writing the 3-descriptor chain and `avail.idx`.
        self.last_rx_tail = tail;
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        // `ZeroCopyDmaChannel::submit_tx_cow_pin` calls this hook before `VirtioBlkZeroCopyChannel`
        // posts the 3-descriptor `VIRTIO_BLK_T_OUT` chain and updates `avail.idx`;
        // `post_vq_chain` rings `notify_mmio` strictly after publishing descriptors.
        self.last_tx_tail = tail;
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(ref vq) = self.vq {
            unsafe {
                let avail = &mut *(vq.avail_virt as *mut VirtqAvail);
                let flags = core::ptr::read_volatile(&avail.flags);
                core::ptr::write_volatile(&mut avail.flags, flags & !VIRTQ_AVAIL_F_NO_INTERRUPT);
            }
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(ref vq) = self.vq {
            unsafe {
                let avail = &mut *(vq.avail_virt as *mut VirtqAvail);
                let flags = core::ptr::read_volatile(&avail.flags);
                core::ptr::write_volatile(&mut avail.flags, flags | VIRTQ_AVAIL_F_NO_INTERRUPT);
            }
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let mut isr_cause = 0u32;
        if let Some(isr) = self.isr_mmio {
            isr_cause = isr.read8(0) as u32;
        }
        let mut st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        if let Some(ref vq) = self.vq
            && vq.used_virt != 0
        {
            let used_idx = unsafe {
                let used = &*(vq.used_virt as *const VirtqUsed);
                core::ptr::read_volatile(&used.idx)
            };
            if used_idx != self.last_used_idx {
                self.last_used_idx = used_idx;
                st.rx_ready = true;
                st.tx_done = true;
            }
        }
        if isr_cause != 0 {
            st.raw_cause |= isr_cause;
        }
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.cfg.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.notify_mmio = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.cfg.mode = ZcTransportMode::DetachedMock;
        self.notify_mmio = None;
        self.detach_count += 1;
    }
}

