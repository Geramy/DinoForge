use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::net_crtp::{IrqStatus, IrqWakeSink, NetEngine, NetHw};
use kernel_driver_kit::pci_crtp::{VirtQueueMem};
use kernel_net::nic::NicOffloads;
use kernel_net::vpp::{PacketSlot, Verdict};
use crate::header::{VirtioNetHdrV1};

pub(super) const VRING_DESC_F_WRITE: u16 = 2;
pub const VIRTQ_AVAIL_F_NO_INTERRUPT: u16 = 1;
pub(super) const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub(super) const VIRTIO_ISR_QUEUE: u8 = 1 << 0;
pub(super) const VIRTIO_ISR_CFG_CHANGE: u8 = 1 << 1;

pub const QUEUE_SIZE: u16 = 16;
pub const RX_BUF_SIZE: usize = 2048;
pub const TX_BUF_SIZE: usize = 2048;

#[repr(C)]
pub struct VirtqDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

#[repr(C)]
pub struct VirtqAvail {
    pub flags: u16,
    pub idx: u16,
    pub ring: [u16; QUEUE_SIZE as usize],
}

#[repr(C)]
pub struct VirtqUsedElem {
    pub id: u32,
    pub len: u32,
}

#[repr(C)]
pub struct VirtqUsed {
    pub flags: u16,
    pub idx: u16,
    pub ring: [VirtqUsedElem; QUEUE_SIZE as usize],
}

/// Modern VirtIO 1.0+ PCI MMIO NIC leaf implementing CRTP `PciDriverHw` + `NetHw` with full
/// rotating 16-entry TX & RX rings and direct VPP `rx_burst` integration.
pub struct VirtioNetHw {
    pub(super) mac: [u8; 6],
    pub(super) offloads: NicOffloads,
    pub(super) rx_q: VirtQueueMem,
    pub(super) rx_bufs_virt: [u64; QUEUE_SIZE as usize],
    pub(super) rx_avail_idx: u16,
    pub(super) rx_last_used_idx: u16,
    pub(super) tx_q: VirtQueueMem,
    pub(super) tx_bufs_phys: [u64; QUEUE_SIZE as usize],
    pub(super) tx_bufs_virt: [u64; QUEUE_SIZE as usize],
    pub(super) tx_next_desc: u16,
    pub(super) tx_avail_idx: u16,
    pub(super) tx_last_used_idx: u16,
    pub(super) isr_cfg: Option<MmioRegion>,
    pub(super) detached_irq_enabled: bool,
    pub(super) detached_rx_pending: bool,
    pub(super) detached_tx_pending: bool,
}

pub type VirtioNetDevice<D> = NetEngine<VirtioNetHw, D>;

impl VirtioNetHw {
    /// Constructs a detached (`None` MMIO) VirtIO-Net hardware leaf for deterministic host testing.
    pub const fn new_detached(mac: [u8; 6]) -> Self {
        let empty_q = VirtQueueMem {
            desc_virt: 0,
            avail_virt: 0,
            used_virt: 0,
            notify_virt: 0,
        };
        let empty_q_tx = VirtQueueMem {
            desc_virt: 0,
            avail_virt: 0,
            used_virt: 0,
            notify_virt: 0,
        };
        Self {
            mac,
            offloads: NicOffloads::NONE,
            rx_q: empty_q,
            rx_bufs_virt: [0; QUEUE_SIZE as usize],
            rx_avail_idx: 0,
            rx_last_used_idx: 0,
            tx_q: empty_q_tx,
            tx_bufs_phys: [0; QUEUE_SIZE as usize],
            tx_bufs_virt: [0; QUEUE_SIZE as usize],
            tx_next_desc: 0,
            tx_avail_idx: 0,
            tx_last_used_idx: 0,
            isr_cfg: None,
            detached_irq_enabled: false,
            detached_rx_pending: false,
            detached_tx_pending: false,
        }
    }

    /// Constructs a `VirtioNetHw` from pre-allocated virtqueue rings and DMA buffer arrays.
    #[allow(clippy::too_many_arguments)]
    pub const fn from_raw_rings(
        mac: [u8; 6],
        offloads: NicOffloads,
        rx_q: VirtQueueMem,
        rx_bufs_virt: [u64; QUEUE_SIZE as usize],
        tx_q: VirtQueueMem,
        tx_bufs_phys: [u64; QUEUE_SIZE as usize],
        tx_bufs_virt: [u64; QUEUE_SIZE as usize],
    ) -> Self {
        Self {
            mac,
            offloads,
            rx_q,
            rx_bufs_virt,
            rx_avail_idx: QUEUE_SIZE,
            rx_last_used_idx: 0,
            tx_q,
            tx_bufs_phys,
            tx_bufs_virt,
            tx_next_desc: 0,
            tx_avail_idx: 0,
            tx_last_used_idx: 0,
            isr_cfg: None,
            detached_irq_enabled: false,
            detached_rx_pending: false,
            detached_tx_pending: false,
        }
    }

    /// Attaches a VirtIO ISR status MMIO region (`VIRTIO_PCI_CAP_ISR_CFG`).
    pub const fn with_isr_region(mut self, isr_cfg: MmioRegion) -> Self {
        self.isr_cfg = Some(isr_cfg);
        self
    }

    /// Sets or clears the VirtIO ISR status MMIO region.
    pub fn set_isr_region(&mut self, isr_cfg: Option<MmioRegion>) {
        self.isr_cfg = isr_cfg;
    }

    /// Returns `true` when no live VirtQueue rings are bound.
    pub const fn is_detached(&self) -> bool {
        self.rx_q.avail_virt == 0 || self.rx_q.used_virt == 0
    }

    /// Returns the raw RX available ring flags (`None` in detached mode).
    pub fn rx_avail_flags(&self) -> Option<u16> {
        if self.rx_q.avail_virt == 0 {
            None
        } else {
            let avail = unsafe { &*(self.rx_q.avail_virt as *const VirtqAvail) };
            Some(unsafe { core::ptr::read_volatile(&avail.flags) })
        }
    }

    /// Returns `true` when RX interrupts are unmasked (`VIRTQ_AVAIL_F_NO_INTERRUPT == 0`).
    pub fn rx_interrupts_enabled(&self) -> bool {
        match self.rx_avail_flags() {
            Some(flags) => (flags & VIRTQ_AVAIL_F_NO_INTERRUPT) == 0,
            None => self.detached_irq_enabled,
        }
    }

    /// Injects a synthetic RX notification for detached (`None`) mode testing.
    pub fn inject_detached_rx(&mut self) {
        self.detached_rx_pending = true;
    }

    /// Enables RX queue interrupts (`VIRTQ_AVAIL_F_NO_INTERRUPT == 0`).
    pub fn enable_interrupts(&mut self) {
        self.hw_enable_interrupts();
    }

    /// Acknowledges VirtIO ISR status + checks used RX/TX descriptors, waking waiters via `wake`.
    pub fn on_irq<W: IrqWakeSink>(&mut self, wake: &W, iface_idx: usize) -> IrqStatus {
        let status = self.hw_ack_irq();
        if status.rx_ready {
            wake.wake_rx_waiters(iface_idx);
        }
        if status.tx_done {
            wake.wake_tx_waiters(iface_idx);
        }
        status
    }

    /// Polls a batch of completed RX frames directly into VPP `PacketSlot`s, re-posting all
    /// consumed descriptors with a single release fence and single RX queue doorbell kick.
    pub fn rx_burst(&mut self, slots: &mut [PacketSlot]) -> usize {
        let mut count = 0usize;
        let hdr_size = core::mem::size_of::<VirtioNetHdrV1>();

        unsafe {
            let used = &*(self.rx_q.used_virt as *const VirtqUsed);
            let avail = &mut *(self.rx_q.avail_virt as *mut VirtqAvail);

            while count < slots.len() {
                if core::ptr::read_volatile(&used.idx) == self.rx_last_used_idx {
                    break;
                }
                fence(Ordering::Acquire);
                let used_slot = (self.rx_last_used_idx % QUEUE_SIZE) as usize;
                let elem = core::ptr::read_volatile(&used.ring[used_slot]);
                self.rx_last_used_idx = self.rx_last_used_idx.wrapping_add(1);

                let desc_id = (elem.id as usize) % (QUEUE_SIZE as usize);
                let total_len = (elem.len as usize).min(RX_BUF_SIZE);
                let pkt = &mut slots[count];
                let frame_len = total_len.saturating_sub(hdr_size).min(pkt.data.len());
                if frame_len > 0 {
                    core::ptr::copy_nonoverlapping(
                        (self.rx_bufs_virt[desc_id] as *const u8).add(hdr_size),
                        pkt.data.as_mut_ptr(),
                        frame_len,
                    );
                }
                pkt.len = frame_len as u16;
                pkt.l3_off = 0;
                pkt.l4_off = 0;
                pkt.payload_off = 0;
                pkt.dst_ip = 0;
                pkt.dst_port = 0;
                pkt.proto = 0;
                pkt.next_hop_if = 0;
                pkt.route_key = 0;
                pkt.verdict = Verdict::Pending;
                count += 1;

                // Re-post descriptor to RX available ring (doorbell deferred to end of burst)
                let avail_slot = (self.rx_avail_idx % QUEUE_SIZE) as usize;
                core::ptr::write_volatile(&mut avail.ring[avail_slot], desc_id as u16);
                self.rx_avail_idx = self.rx_avail_idx.wrapping_add(1);
            }

            if count > 0 {
                fence(Ordering::Release);
                core::ptr::write_volatile(&mut avail.idx, self.rx_avail_idx);
                fence(Ordering::SeqCst);
                MmioRegion::new(self.rx_q.notify_virt).write16(0, 0);
            }
        }
        count
    }

    /// Returns the next TX descriptor index that will be used on `hw_tx_frame`.
    pub fn tx_next_desc(&self) -> u16 {
        self.tx_next_desc
    }

    /// Returns copies of the bound `(rx_q, tx_q)` VirtQueue MMIO/ring handles and optional
    /// ISR MMIO base so `VirtioNetZeroCopyChannel` can share live hardware queues.
    pub fn virtqueue_handles(&self) -> (VirtQueueMem, VirtQueueMem, Option<u64>) {
        (
            VirtQueueMem {
                desc_virt: self.rx_q.desc_virt,
                avail_virt: self.rx_q.avail_virt,
                used_virt: self.rx_q.used_virt,
                notify_virt: self.rx_q.notify_virt,
            },
            VirtQueueMem {
                desc_virt: self.tx_q.desc_virt,
                avail_virt: self.tx_q.avail_virt,
                used_virt: self.tx_q.used_virt,
                notify_virt: self.tx_q.notify_virt,
            },
            self.isr_cfg.map(|r| r.base()),
        )
    }
}

