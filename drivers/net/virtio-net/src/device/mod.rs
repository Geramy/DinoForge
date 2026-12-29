//! Modern VirtIO 1.0+ PCI MMIO NIC hardware leaf with rotating 16-entry TX/RX rings
//! and direct VPP `rx_burst` integration.


mod virtq;
pub use virtq::*;

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::net_crtp::{IrqStatus, NetHw};
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw, VirtioPciTransport};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, PageTable};
use kernel_net::nic::NicOffloads;
use crate::header::{VIRTIO_NET_F_CSUM, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_MAC, VirtioNetHdrV1};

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
            // Mask RX interrupts during initial setup until `enable_interrupts()` unmasks them.
            core::ptr::write_volatile(&mut rx_avail.flags, VIRTQ_AVAIL_F_NO_INTERRUPT);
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

        // Probe optional VirtIO PCI ISR status capability (`VIRTIO_PCI_CAP_ISR_CFG = 3`).
        let isr_cfg = probe_virtio_isr_cfg(ctx);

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

        let mut hw = Self::from_raw_rings(
            mac,
            offloads,
            rx_q,
            rx_bufs_virt,
            tx_q,
            tx_bufs_phys,
            tx_bufs_virt,
        );
        hw.isr_cfg = isr_cfg;
        Ok(hw)
    }
}

fn probe_virtio_isr_cfg<PT: PageTable, FA: FrameAllocator>(
    ctx: &mut PciBindCtx<'_, PT, FA>,
) -> Option<MmioRegion> {
    let status = ctx.ecam.read16(ctx.dev.bdf, 0x06);
    if (status & (1 << 4)) == 0 {
        return None;
    }
    let mut ptr = ctx.ecam.read8(ctx.dev.bdf, 0x34) & !0x3;
    let mut hops = 0usize;
    while ptr != 0 && hops < 48 {
        let cap_id = ctx.ecam.read8(ctx.dev.bdf, ptr as u16);
        if cap_id == 0x09 {
            let cfg_type = ctx.ecam.read8(ctx.dev.bdf, (ptr as u16) + 3);
            if cfg_type == VIRTIO_PCI_CAP_ISR_CFG {
                let bar_idx = ctx.ecam.read8(ctx.dev.bdf, (ptr as u16) + 4) as usize;
                let offset = ctx.ecam.read32(ctx.dev.bdf, (ptr as u16) + 8) as u64;
                let length = ctx.ecam.read32(ctx.dev.bdf, (ptr as u16) + 12) as usize;
                if let Some(Some(bar)) = ctx.dev.bars.get(bar_idx)
                    && bar.is_mmio
                    && bar.base != 0
                {
                    let va = ctx
                        .mmio_bridge
                        .map_aperture(bar.base + offset, length.max(4), false, ctx.pt, ctx.alloc)
                        .ok()?;
                    return Some(MmioRegion::new(va.as_u64()));
                }
            }
        }
        ptr = ctx.ecam.read8(ctx.dev.bdf, (ptr as u16) + 1) & !0x3;
        hops += 1;
    }
    None
}

impl NetHw for VirtioNetHw {
    fn hw_mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn hw_offloads(&self) -> NicOffloads {
        self.offloads
    }

    fn hw_tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        if self.is_detached() || self.tx_q.avail_virt == 0 || self.tx_q.used_virt == 0 {
            return Err(HalError::Unsupported);
        }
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
        if self.is_detached() {
            return Ok(None);
        }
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

    fn hw_enable_interrupts(&mut self) {
        if self.rx_q.avail_virt != 0 {
            unsafe {
                let avail = &mut *(self.rx_q.avail_virt as *mut VirtqAvail);
                let flags = core::ptr::read_volatile(&avail.flags);
                core::ptr::write_volatile(&mut avail.flags, flags & !VIRTQ_AVAIL_F_NO_INTERRUPT);
                fence(Ordering::Release);
            }
        }
        self.detached_irq_enabled = true;
    }

    fn hw_disable_interrupts(&mut self) {
        if self.rx_q.avail_virt != 0 {
            unsafe {
                let avail = &mut *(self.rx_q.avail_virt as *mut VirtqAvail);
                let flags = core::ptr::read_volatile(&avail.flags);
                core::ptr::write_volatile(&mut avail.flags, flags | VIRTQ_AVAIL_F_NO_INTERRUPT);
                fence(Ordering::Release);
            }
        }
        self.detached_irq_enabled = false;
    }

    fn hw_ack_irq(&mut self) -> IrqStatus {
        let isr_val = self.isr_cfg.map(|r| r.read8(0)).unwrap_or(0);
        let mut rx_ready = false;
        let mut tx_done = false;

        if self.rx_q.used_virt != 0 {
            let used = unsafe { &*(self.rx_q.used_virt as *const VirtqUsed) };
            let used_idx = unsafe { core::ptr::read_volatile(&used.idx) };
            if used_idx != self.rx_last_used_idx {
                rx_ready = true;
            }
        } else if self.detached_rx_pending && self.detached_irq_enabled {
            rx_ready = true;
            self.detached_rx_pending = false;
        } else if (isr_val & VIRTIO_ISR_QUEUE) != 0 {
            rx_ready = true;
        }

        if self.tx_q.used_virt != 0 {
            let used = unsafe { &*(self.tx_q.used_virt as *const VirtqUsed) };
            let used_idx = unsafe { core::ptr::read_volatile(&used.idx) };
            if used_idx != self.tx_last_used_idx {
                tx_done = true;
            }
        } else if self.detached_tx_pending {
            tx_done = true;
            self.detached_tx_pending = false;
        }

        IrqStatus {
            rx_ready,
            tx_done,
            link_change: (isr_val & VIRTIO_ISR_CFG_CHANGE) != 0,
            rx_overrun: false,
            raw_cause: isr_val as u32,
        }
    }
}
