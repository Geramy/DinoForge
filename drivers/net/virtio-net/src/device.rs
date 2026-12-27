//! Modern VirtIO 1.0+ PCI MMIO NIC hardware leaf with rotating 16-entry TX/RX rings
//! and direct VPP `rx_burst` integration.

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::net_crtp::{NetEngine, NetHw};
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw, VirtQueueMem, VirtioPciTransport};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, PageTable};
use kernel_net::nic::NicOffloads;
use kernel_net::vpp::{PacketSlot, Verdict};

use crate::header::{VIRTIO_NET_F_CSUM, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_MAC, VirtioNetHdrV1};

const VRING_DESC_F_WRITE: u16 = 2;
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
    mac: [u8; 6],
    offloads: NicOffloads,
    rx_q: VirtQueueMem,
    rx_bufs_virt: [u64; QUEUE_SIZE as usize],
    rx_avail_idx: u16,
    rx_last_used_idx: u16,
    tx_q: VirtQueueMem,
    tx_bufs_phys: [u64; QUEUE_SIZE as usize],
    tx_bufs_virt: [u64; QUEUE_SIZE as usize],
    tx_next_desc: u16,
    tx_avail_idx: u16,
    tx_last_used_idx: u16,
}

pub type VirtioNetDevice<D> = NetEngine<VirtioNetHw, D>;

impl VirtioNetHw {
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
        }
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
}

impl DriverMeta for VirtioNetHw {
    const NAME: &'static str = "virtio-net";
    const KIND: DriverKind = DriverKind::Network;
}

impl PciDriverHw for VirtioNetHw {
    const VENDOR_ID: u16 = 0x1AF4;
    const DEVICE_IDS: &'static [u16] = &[0x1041, 0x1000];

    fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let transport = VirtioPciTransport::probe(ctx)?;
        let desired = VIRTIO_NET_F_MAC | VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4;
        let neg = transport.reset_and_negotiate(desired)?;

        let mut offloads = NicOffloads::NONE;
        if (neg & VIRTIO_NET_F_CSUM) != 0 {
            offloads = offloads.union(NicOffloads::CSUM_TX);
        }
        if (neg & VIRTIO_NET_F_HOST_TSO4) != 0 {
            offloads = offloads.union(NicOffloads::TSO_V4);
        }

        let mut mac = [0u8; 6];
        for (i, slot) in mac.iter_mut().enumerate() {
            *slot = transport.device_cfg.read8(i as u64);
        }

        let rx_q = transport.setup_queue(0, QUEUE_SIZE, ctx.hhdm_offset, ctx.alloc)?;
        let tx_q = transport.setup_queue(1, QUEUE_SIZE, ctx.hhdm_offset, ctx.alloc)?;

        // Allocate 16 x 2048B RX DMA buffers (2 per 4 KiB frame) and populate RX descriptor ring
        let mut rx_bufs_phys = [0u64; QUEUE_SIZE as usize];
        let mut rx_bufs_virt = [0u64; QUEUE_SIZE as usize];
        for pair in 0..(QUEUE_SIZE as usize / 2) {
            let phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let virt = ctx.hhdm_offset.wrapping_add(phys);
            unsafe { core::ptr::write_bytes(virt as *mut u8, 0, 4096) };
            rx_bufs_phys[pair * 2] = phys;
            rx_bufs_virt[pair * 2] = virt;
            rx_bufs_phys[pair * 2 + 1] = phys + RX_BUF_SIZE as u64;
            rx_bufs_virt[pair * 2 + 1] = virt + RX_BUF_SIZE as u64;
        }

        unsafe {
            let rx_descs = core::slice::from_raw_parts_mut(
                rx_q.desc_virt as *mut VirtqDesc,
                QUEUE_SIZE as usize,
            );
            let rx_avail = &mut *(rx_q.avail_virt as *mut VirtqAvail);
            for i in 0..(QUEUE_SIZE as usize) {
                rx_descs[i] = VirtqDesc {
                    addr: rx_bufs_phys[i],
                    len: RX_BUF_SIZE as u32,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                };
                core::ptr::write_volatile(&mut rx_avail.ring[i], i as u16);
            }
            fence(Ordering::Release);
            core::ptr::write_volatile(&mut rx_avail.idx, QUEUE_SIZE);
        }

        // Allocate 16 x 2048B TX DMA buffers (8 pages) for rotating 16-entry TX ring
        let mut tx_bufs_phys = [0u64; QUEUE_SIZE as usize];
        let mut tx_bufs_virt = [0u64; QUEUE_SIZE as usize];
        for pair in 0..(QUEUE_SIZE as usize / 2) {
            let phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let virt = ctx.hhdm_offset.wrapping_add(phys);
            unsafe { core::ptr::write_bytes(virt as *mut u8, 0, 4096) };
            tx_bufs_phys[pair * 2] = phys;
            tx_bufs_virt[pair * 2] = virt;
            tx_bufs_phys[pair * 2 + 1] = phys + TX_BUF_SIZE as u64;
            tx_bufs_virt[pair * 2 + 1] = virt + TX_BUF_SIZE as u64;
        }

        transport.set_driver_ok();

        // Notify device that all 16 RX buffers are ready
        fence(Ordering::SeqCst);
        MmioRegion::new(rx_q.notify_virt).write16(0, 0);

        Ok(Self::from_raw_rings(
            mac,
            offloads,
            rx_q,
            rx_bufs_virt,
            tx_q,
            tx_bufs_phys,
            tx_bufs_virt,
        ))
    }
}

impl NetHw for VirtioNetHw {
    fn hw_mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn hw_offloads(&self) -> NicOffloads {
        self.offloads
    }

    fn hw_tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        let hdr_size = core::mem::size_of::<VirtioNetHdrV1>();
        if frame.len() + hdr_size > TX_BUF_SIZE {
            return Err(HalError::InvalidAlignment);
        }
        let desc_id = self.tx_next_desc as usize;
        self.tx_next_desc = (self.tx_next_desc + 1) % QUEUE_SIZE;

        let tx_hdr = VirtioNetHdrV1::for_tx_frame(frame, self.offloads);
        let buf_virt = self.tx_bufs_virt[desc_id];
        let buf_phys = self.tx_bufs_phys[desc_id];

        unsafe {
            (buf_virt as *mut VirtioNetHdrV1).write_volatile(tx_hdr);
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                (buf_virt as *mut u8).add(hdr_size),
                frame.len(),
            );

            let descs = core::slice::from_raw_parts_mut(
                self.tx_q.desc_virt as *mut VirtqDesc,
                QUEUE_SIZE as usize,
            );
            core::ptr::write_volatile(
                &mut descs[desc_id],
                VirtqDesc {
                    addr: buf_phys,
                    len: (hdr_size + frame.len()) as u32,
                    flags: 0,
                    next: 0,
                },
            );

            let avail = &mut *(self.tx_q.avail_virt as *mut VirtqAvail);
            let slot = (self.tx_avail_idx % QUEUE_SIZE) as usize;
            core::ptr::write_volatile(&mut avail.ring[slot], desc_id as u16);
            fence(Ordering::Release);
            self.tx_avail_idx = self.tx_avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&mut avail.idx, self.tx_avail_idx);
            fence(Ordering::SeqCst);

            MmioRegion::new(self.tx_q.notify_virt).write16(0, 1);

            let used = &*(self.tx_q.used_virt as *const VirtqUsed);
            let mut spins = 0u32;
            while core::ptr::read_volatile(&used.idx) == self.tx_last_used_idx {
                core::hint::spin_loop();
                spins += 1;
                if spins > 50_000_000 {
                    return Err(HalError::Exhausted);
                }
            }
            fence(Ordering::Acquire);
            self.tx_last_used_idx = self.tx_last_used_idx.wrapping_add(1);
        }
        Ok(())
    }

    fn hw_rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        unsafe {
            let used = &*(self.rx_q.used_virt as *const VirtqUsed);
            if core::ptr::read_volatile(&used.idx) == self.rx_last_used_idx {
                return Ok(None);
            }
            fence(Ordering::Acquire);
            let slot = (self.rx_last_used_idx % QUEUE_SIZE) as usize;
            let elem = core::ptr::read_volatile(&used.ring[slot]);
            self.rx_last_used_idx = self.rx_last_used_idx.wrapping_add(1);

            let desc_id = (elem.id as usize) % (QUEUE_SIZE as usize);
            let hdr_size = core::mem::size_of::<VirtioNetHdrV1>();
            let total_len = (elem.len as usize).min(RX_BUF_SIZE);
            let frame_len = total_len.saturating_sub(hdr_size).min(out.len());
            if frame_len > 0 {
                core::ptr::copy_nonoverlapping(
                    (self.rx_bufs_virt[desc_id] as *const u8).add(hdr_size),
                    out.as_mut_ptr(),
                    frame_len,
                );
            }

            // Re-post descriptor to RX available ring and notify device
            let avail = &mut *(self.rx_q.avail_virt as *mut VirtqAvail);
            let avail_slot = (self.rx_avail_idx % QUEUE_SIZE) as usize;
            core::ptr::write_volatile(&mut avail.ring[avail_slot], desc_id as u16);
            fence(Ordering::Release);
            self.rx_avail_idx = self.rx_avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&mut avail.idx, self.rx_avail_idx);
            fence(Ordering::SeqCst);
            MmioRegion::new(self.rx_q.notify_virt).write16(0, 0);

            Ok(Some(frame_len))
        }
    }
}
