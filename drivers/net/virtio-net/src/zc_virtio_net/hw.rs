use super::hds::*;
use crate::device::{QUEUE_SIZE, VIRTQ_AVAIL_F_NO_INTERRUPT, VirtqAvail, VirtqDesc, VirtqUsed};
use crate::header::{VirtioNetHdrV1};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::VirtQueueMem;
use kernel_driver_kit::zc_dma_crtp::{
    
    ZcIrqStatus, ZcRxMeta, ZcTransportMode, 
    ZcTxFlags, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{
    HalError, PhysAddr, 
};
use kernel_net::nic::NicOffloads;

/// VirtIO-net hardware leaf implementing `ZeroCopyDmaHw`.
pub struct VirtioNetZeroCopyHw {
    pub(super) mode: ZcTransportMode,
    pub(super) mac: [u8; 6],
    pub(super) offloads: NicOffloads,
    pub(super) notify_mmio: Option<MmioRegion>,
    pub(super) isr_mmio: Option<MmioRegion>,
    pub(super) rx_q: Option<VirtQueueMem>,
    pub(super) tx_q: Option<VirtQueueMem>,
    pub(super) meta_phys: PhysAddr,
    pub(super) meta_virt: u64,
    pub(super) meta_iova: u64,
    pub(super) tx_vq_desc: u16,
    pub(super) tx_avail_idx: u16,
    pub(super) tx_last_used_idx: u16,
    pub(super) rx_last_used_idx: u16,
    pub(super) irq_enabled: bool,
    pub(super) pending_irq: ZcIrqStatus,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for VirtioNetZeroCopyHw {
    const NAME: &'static str = "virtio-net-zc";
    const KIND: DriverKind = DriverKind::Network;
}

impl VirtioNetZeroCopyHw {
    pub const fn new_detached(mac: [u8; 6], offloads: NicOffloads) -> Self {
        Self {
            mode: ZcTransportMode::DetachedMock,
            mac,
            offloads,
            notify_mmio: None,
            isr_mmio: None,
            rx_q: None,
            tx_q: None,
            meta_phys: PhysAddr(0),
            meta_virt: 0,
            meta_iova: 0,
            tx_vq_desc: 0,
            tx_avail_idx: 0,
            tx_last_used_idx: 0,
            rx_last_used_idx: 0,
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
    pub const fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    #[inline]
    pub const fn offloads(&self) -> NicOffloads {
        self.offloads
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

    pub fn attach_virtqueues(
        &mut self,
        rx_q: VirtQueueMem,
        tx_q: VirtQueueMem,
        isr_mmio_base: Option<u64>,
    ) {
        self.notify_mmio = (tx_q.notify_virt != 0).then(|| MmioRegion::new(tx_q.notify_virt));
        self.rx_last_used_idx = if rx_q.used_virt != 0 {
            unsafe { core::ptr::read_volatile(&(*(rx_q.used_virt as *const VirtqUsed)).idx) }
        } else {
            0
        };
        self.tx_last_used_idx = if tx_q.used_virt != 0 {
            unsafe { core::ptr::read_volatile(&(*(tx_q.used_virt as *const VirtqUsed)).idx) }
        } else {
            0
        };
        self.tx_avail_idx = if tx_q.avail_virt != 0 {
            unsafe { core::ptr::read_volatile(&(*(tx_q.avail_virt as *const VirtqAvail)).idx) }
        } else {
            0
        };
        self.rx_q = Some(rx_q);
        self.tx_q = Some(tx_q);
        if let Some(isr) = isr_mmio_base {
            self.isr_mmio = Some(MmioRegion::new(isr));
        }
    }

    #[inline]
    pub const fn has_live_virtqueues(&self) -> bool {
        self.rx_q.is_some() || self.tx_q.is_some()
    }

    pub(super) fn post_tx_vq_chain(&mut self, meta_slot: usize, data_iova: u64, data_len: u32, hdr: VirtioNetHdrV1) {
        let (desc_virt, avail_virt, notify_virt) = {
            let Some(ref tx_q) = self.tx_q else {
                return;
            };
            (tx_q.desc_virt, tx_q.avail_virt, tx_q.notify_virt)
        };
        if self.meta_virt == 0 {
            return;
        }
        let slot_off = (meta_slot % VIRTIO_NET_ZC_RING_LEN) * 64;
        let hdr_virt = self.meta_virt + slot_off as u64;
        let hdr_iova = self.meta_iova + slot_off as u64;
        let hdr_size = core::mem::size_of::<VirtioNetHdrV1>() as u32;

        let d_hdr = self.tx_vq_desc;
        self.tx_vq_desc = (self.tx_vq_desc + 1) % QUEUE_SIZE;
        let d_data = self.tx_vq_desc;
        self.tx_vq_desc = (self.tx_vq_desc + 1) % QUEUE_SIZE;

        unsafe {
            (hdr_virt as *mut VirtioNetHdrV1).write_volatile(hdr);
            let descs =
                core::slice::from_raw_parts_mut(desc_virt as *mut VirtqDesc, QUEUE_SIZE as usize);
            descs[d_hdr as usize] = VirtqDesc {
                addr: hdr_iova,
                len: hdr_size,
                flags: VIRTQ_DESC_F_NEXT,
                next: d_data,
            };
            descs[d_data as usize] = VirtqDesc {
                addr: data_iova,
                len: data_len,
                flags: 0,
                next: 0,
            };
            let avail = &mut *(avail_virt as *mut VirtqAvail);
            let ring_slot = (self.tx_avail_idx % QUEUE_SIZE) as usize;
            core::ptr::write_volatile(&mut avail.ring[ring_slot], d_hdr);
            fence(Ordering::Release);
            self.tx_avail_idx = self.tx_avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&mut avail.idx, self.tx_avail_idx);
            fence(Ordering::SeqCst);
        }
        if let Some(notify) = self.notify_mmio {
            notify.write16(0, 1);
        } else if notify_virt != 0 {
            MmioRegion::new(notify_virt).write16(0, 1);
        }
    }
}

impl ZeroCopyDmaHw for VirtioNetZeroCopyHw {
    type RxDesc = VirtioNetZcRxDesc;
    type TxDesc = VirtioNetZcTxDesc;

    const RING_LEN: usize = VIRTIO_NET_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        _tx_ring_iova: u64,
        _rx_ring_iova: u64,
        _ring_len: u16,
    ) -> Result<(), HalError> {
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        VirtioNetZcRxDesc {
            buf_iova,
            total_len: 0,
            payload_offset: 0,
            has_virtio_hdr: true,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done {
            return None;
        }
        Some(ZcRxMeta {
            len: desc.total_len.saturating_sub(desc.payload_offset),
            offset: desc.payload_offset,
            csum_good: true,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, flags: ZcTxFlags) -> Self::TxDesc {
        VirtioNetZcTxDesc {
            buf_iova,
            len,
            csum_ip: flags.csum_ip,
            csum_l4: flags.csum_l4,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, _tail: u16) {
        if let Some(ref rx_q) = self.rx_q
            && rx_q.notify_virt != 0
        {
            MmioRegion::new(rx_q.notify_virt).write16(0, 0);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, _tail: u16) {
        // `ZeroCopyDmaChannel::submit_tx_cow_pin` calls this hook before `VirtioNetZeroCopyChannel`
        // encodes `VirtioNetHdrV1`, writes the 2-descriptor VirtIO TX chain, and advances
        // `avail.idx`; `post_tx_vq_chain` rings TX notify (`queue 1`) strictly after publishing.
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(ref rx_q) = self.rx_q {
            unsafe {
                let avail = &mut *(rx_q.avail_virt as *mut VirtqAvail);
                let flags = core::ptr::read_volatile(&avail.flags);
                core::ptr::write_volatile(&mut avail.flags, flags & !VIRTQ_AVAIL_F_NO_INTERRUPT);
            }
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(ref rx_q) = self.rx_q {
            unsafe {
                let avail = &mut *(rx_q.avail_virt as *mut VirtqAvail);
                let flags = core::ptr::read_volatile(&avail.flags);
                core::ptr::write_volatile(&mut avail.flags, flags | VIRTQ_AVAIL_F_NO_INTERRUPT);
            }
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let isr_val = self.isr_mmio.map(|r| r.read8(0)).unwrap_or(0);
        let mut st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        if let Some(ref rx_q) = self.rx_q
            && rx_q.used_virt != 0
        {
            let used = unsafe { &*(rx_q.used_virt as *const VirtqUsed) };
            let uidx = unsafe { core::ptr::read_volatile(&used.idx) };
            if uidx != self.rx_last_used_idx {
                st.rx_ready = true;
                self.rx_last_used_idx = uidx;
            }
        }
        if let Some(ref tx_q) = self.tx_q
            && tx_q.used_virt != 0
        {
            let used = unsafe { &*(tx_q.used_virt as *const VirtqUsed) };
            let uidx = unsafe { core::ptr::read_volatile(&used.idx) };
            if uidx != self.tx_last_used_idx {
                st.tx_done = true;
                self.tx_last_used_idx = uidx;
            }
        }
        if (isr_val & VIRTIO_ISR_QUEUE) != 0 {
            st.raw_cause |= isr_val as u32;
        }
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.notify_mmio = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.notify_mmio = None;
        self.detach_count += 1;
    }
}

