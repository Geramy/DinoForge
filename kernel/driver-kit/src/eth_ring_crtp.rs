//! Generic CRTP Ethernet Descriptor-Ring Engine (`EthernetRingEngine<H, D>`).
//!
//! Almost every modern PCIe Ethernet NIC (Intel `e1000e`/`igc`/`ice`, Realtek `r8125`, Mellanox
//! `mlx5`, Aquantia `aqc113`) repeats the exact same TX/RX ring buffer, DMA pool, VPP burst, and
//! link-management logic. Here that entire state machine is written ONCE and monomorphized per NIC.
//! A new NIC leaf driver only describes its descriptor struct + doorbell register writes (~80 LOC).

use crate::DriverMeta;
pub use crate::net_crtp::{IrqStatus, IrqWakeSink};
use core::marker::PhantomData;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, VirtAddr};
use kernel_net::nic::{NetDevice, NicOffloads};

/// Maximum descriptor slots supported by `EthernetRingEngine`.
pub const MAX_RING_SLOTS: usize = 64;
/// Dedicated DMA buffer size per TX/RX descriptor slot (2 KiB, 2 slots per 4 KiB page).
pub const DMA_SLOT_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkState {
    pub up: bool,
    pub speed_mbps: u32,
    pub full_duplex: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxOffloadReq {
    pub csum_ip: bool,
    pub csum_l4: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxMeta {
    pub len: u16,
    pub csum_good: bool,
}

/// Minimal silicon leaf trait for any descriptor-ring Ethernet NIC.
pub trait EthernetRingHw: DriverMeta {
    type TxDesc: Copy;
    type RxDesc: Copy;

    const RING_LEN: usize = 32;

    fn hw_mac_addr(&self) -> [u8; 6];
    fn hw_offloads(&self) -> NicOffloads;
    fn hw_link_state(&self) -> LinkState;

    fn encode_tx_desc(buf_phys: u64, len: u16, offloads: TxOffloadReq) -> Self::TxDesc;
    fn tx_desc_done(desc: &Self::TxDesc) -> bool;

    fn encode_rx_desc(buf_phys: u64) -> Self::RxDesc;
    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<RxMeta>;

    fn hw_program_rings(&mut self, tx_ring_phys: u64, rx_ring_phys: u64, ring_len: u16);
    fn hw_ring_tx_doorbell(&mut self, tail: u16);
    fn hw_ring_rx_doorbell(&mut self, tail: u16);

    /// Enables RX/TX/link interrupts on the underlying NIC hardware.
    fn hw_enable_interrupts(&mut self) {}
    /// Masks/disables interrupts on the underlying NIC hardware.
    fn hw_disable_interrupts(&mut self) {}
    /// Acknowledges the hardware interrupt status and reports pending RX/TX/link events.
    fn hw_ack_irq(&mut self) -> IrqStatus {
        IrqStatus::default()
    }
}

/// Inspects an Ethernet II (or 802.1Q VLAN) frame to determine applicable TX checksum offloads
/// when the underlying NIC advertises `NicOffloads::CSUM_TX`.
pub fn detect_tx_offload(frame: &[u8], nic_offloads: NicOffloads) -> TxOffloadReq {
    if !nic_offloads.contains(NicOffloads::CSUM_TX) || frame.len() < 34 {
        return TxOffloadReq {
            csum_ip: false,
            csum_l4: false,
        };
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut l3_off = 14usize;
    if ethertype == 0x8100 && frame.len() >= 38 {
        ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        l3_off = 18;
    }
    if ethertype != 0x0800 || frame.len() < l3_off + 20 {
        return TxOffloadReq {
            csum_ip: false,
            csum_l4: false,
        };
    }
    if (frame[l3_off] >> 4) != 4 {
        return TxOffloadReq {
            csum_ip: false,
            csum_l4: false,
        };
    }
    let ihl = ((frame[l3_off] & 0x0F) as usize) * 4;
    if ihl < 20 || frame.len() < l3_off + ihl {
        return TxOffloadReq {
            csum_ip: false,
            csum_l4: false,
        };
    }
    let proto = frame[l3_off + 9];
    let l4_len = frame.len().saturating_sub(l3_off + ihl);
    let csum_l4 = (proto == 6 && l4_len >= 20) || (proto == 17 && l4_len >= 8);
    TxOffloadReq {
        csum_ip: true,
        csum_l4,
    }
}

/// Shared CRTP Ethernet engine implementing dedicated per-descriptor DMA ring allocation,
/// lockless head/tail wrap-around, VPP burst RX/TX, zero-cost DMA coherency, and `NetDevice`
/// for EVERY ring-based Ethernet NIC.
pub struct EthernetRingEngine<H: EthernetRingHw, D: DmaCoherency> {
    pub hw: H,
    tx_ring_virt: u64,
    rx_ring_virt: u64,
    tx_buf_phys: [u64; MAX_RING_SLOTS],
    tx_buf_virt: [u64; MAX_RING_SLOTS],
    rx_buf_phys: [u64; MAX_RING_SLOTS],
    rx_buf_virt: [u64; MAX_RING_SLOTS],
    tx_tail: usize,
    rx_head: usize,
    tx_packets: u64,
    rx_packets: u64,
    _dma: PhantomData<D>,
}

impl<H: EthernetRingHw, D: DmaCoherency> EthernetRingEngine<H, D> {
    pub fn init<FA: FrameAllocator>(
        mut hw: H,
        hhdm_offset: u64,
        alloc: &mut FA,
    ) -> Result<Self, HalError> {
        let ring_len = H::RING_LEN;
        if ring_len == 0
            || ring_len > MAX_RING_SLOTS
            || ring_len * core::mem::size_of::<H::TxDesc>() > 4096
            || ring_len * core::mem::size_of::<H::RxDesc>() > 4096
        {
            return Err(HalError::InvalidAlignment);
        }

        let tx_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let rx_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let tx_ring_virt = hhdm_offset.wrapping_add(tx_ring_phys);
        let rx_ring_virt = hhdm_offset.wrapping_add(rx_ring_phys);

        unsafe {
            core::ptr::write_bytes(tx_ring_virt as *mut u8, 0, 4096);
            core::ptr::write_bytes(rx_ring_virt as *mut u8, 0, 4096);
        }

        // Allocate dedicated 2048B DMA buffers for EVERY TX and RX descriptor slot
        // (2 slots per 4 KiB page => 16 pages for 32 RX slots + 16 pages for 32 TX slots).
        // This guarantees hardware RX bursts NEVER overwrite unread RX packets!
        let mut tx_buf_phys = [0u64; MAX_RING_SLOTS];
        let mut tx_buf_virt = [0u64; MAX_RING_SLOTS];
        let mut rx_buf_phys = [0u64; MAX_RING_SLOTS];
        let mut rx_buf_virt = [0u64; MAX_RING_SLOTS];

        let pages_needed = ring_len.div_ceil(2);
        for page_idx in 0..pages_needed {
            let tx_page_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let tx_page_virt = hhdm_offset.wrapping_add(tx_page_phys);
            unsafe {
                core::ptr::write_bytes(tx_page_virt as *mut u8, 0, 4096);
            }
            let slot0 = page_idx * 2;
            tx_buf_phys[slot0] = tx_page_phys;
            tx_buf_virt[slot0] = tx_page_virt;
            if slot0 + 1 < ring_len {
                tx_buf_phys[slot0 + 1] = tx_page_phys + DMA_SLOT_BYTES as u64;
                tx_buf_virt[slot0 + 1] = tx_page_virt + DMA_SLOT_BYTES as u64;
            }
        }

        for page_idx in 0..pages_needed {
            let rx_page_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let rx_page_virt = hhdm_offset.wrapping_add(rx_page_phys);
            unsafe {
                core::ptr::write_bytes(rx_page_virt as *mut u8, 0, 4096);
            }
            let slot0 = page_idx * 2;
            rx_buf_phys[slot0] = rx_page_phys;
            rx_buf_virt[slot0] = rx_page_virt;
            if slot0 + 1 < ring_len {
                rx_buf_phys[slot0 + 1] = rx_page_phys + DMA_SLOT_BYTES as u64;
                rx_buf_virt[slot0 + 1] = rx_page_virt + DMA_SLOT_BYTES as u64;
            }
        }

        unsafe {
            // Populate EVERY RX descriptor with its own dedicated 2048B physical buffer address
            let rx_ring =
                core::slice::from_raw_parts_mut(rx_ring_virt as *mut H::RxDesc, ring_len);
            for (i, slot) in rx_ring.iter_mut().enumerate() {
                core::ptr::write_volatile(slot, H::encode_rx_desc(rx_buf_phys[i]));
            }
        }
        fence(Ordering::Release);

        hw.hw_program_rings(tx_ring_phys, rx_ring_phys, ring_len as u16);
        hw.hw_ring_rx_doorbell((ring_len - 1) as u16);

        Ok(Self {
            hw,
            tx_ring_virt,
            rx_ring_virt,
            tx_buf_phys,
            tx_buf_virt,
            rx_buf_phys,
            rx_buf_virt,
            tx_tail: 0,
            rx_head: 0,
            tx_packets: 0,
            rx_packets: 0,
            _dma: PhantomData,
        })
    }

    pub fn link_state(&self) -> LinkState {
        self.hw.hw_link_state()
    }

    pub fn stats(&self) -> (u64, u64) {
        (self.tx_packets, self.rx_packets)
    }

    /// Unmasks hardware RX/TX/link interrupts on the NIC leaf.
    pub fn enable_interrupts(&mut self) {
        self.hw.hw_enable_interrupts();
    }

    /// Masks hardware interrupts on the NIC leaf.
    pub fn disable_interrupts(&mut self) {
        self.hw.hw_disable_interrupts();
    }

    /// Acknowledges a NIC hardware interrupt and wakes RX/TX waiters through `wake` (zero `dyn`).
    pub fn on_irq<W: IrqWakeSink>(&mut self, wake: &W, iface_idx: usize) -> IrqStatus {
        let status = self.hw.hw_ack_irq();
        if status.rx_ready {
            wake.wake_rx_waiters(iface_idx);
        }
        if status.tx_done {
            wake.wake_tx_waiters(iface_idx);
        }
        status
    }

    /// Returns the dedicated physical DMA buffer addresses for all active RX ring descriptors.
    pub fn rx_buf_phys_addrs(&self) -> &[u64] {
        &self.rx_buf_phys[..H::RING_LEN]
    }

    /// Returns the dedicated physical DMA buffer addresses for all active TX ring descriptors.
    pub fn tx_buf_phys_addrs(&self) -> &[u64] {
        &self.tx_buf_phys[..H::RING_LEN]
    }

    /// Returns `(tx_ring_virt, rx_ring_virt)` virtual addresses for diagnostics and testing.
    pub fn ring_virts(&self) -> (u64, u64) {
        (self.tx_ring_virt, self.rx_ring_virt)
    }

    /// Returns the virtual address of RX DMA buffer slot `idx`.
    pub fn rx_buf_virt(&self, idx: usize) -> Option<u64> {
        if idx < H::RING_LEN {
            Some(self.rx_buf_virt[idx])
        } else {
            None
        }
    }

    /// Returns the virtual address of TX DMA buffer slot `idx`.
    pub fn tx_buf_virt(&self, idx: usize) -> Option<u64> {
        if idx < H::RING_LEN {
            Some(self.tx_buf_virt[idx])
        } else {
            None
        }
    }
}

impl<H: EthernetRingHw, D: DmaCoherency> NetDevice for EthernetRingEngine<H, D> {
    fn mac_addr(&self) -> [u8; 6] {
        self.hw.hw_mac_addr()
    }

    fn offloads(&self) -> NicOffloads {
        self.hw.hw_offloads()
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        if frame.is_empty() || frame.len() > DMA_SLOT_BYTES {
            return Err(HalError::InvalidAlignment);
        }
        let idx = self.tx_tail;
        let dst_virt = self.tx_buf_virt[idx];
        let dst_phys = self.tx_buf_phys[idx];

        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst_virt as *mut u8, frame.len());
        }
        D::clean_for_device(VirtAddr::new(dst_virt), frame.len());

        let offload_req = detect_tx_offload(frame, self.hw.hw_offloads());
        let desc = H::encode_tx_desc(dst_phys, frame.len() as u16, offload_req);
        unsafe {
            let ring =
                core::slice::from_raw_parts_mut(self.tx_ring_virt as *mut H::TxDesc, H::RING_LEN);
            core::ptr::write_volatile(&mut ring[idx], desc);
        }
        fence(Ordering::Release);

        self.tx_tail = (idx + 1) % H::RING_LEN;
        self.hw.hw_ring_tx_doorbell(self.tx_tail as u16);

        // Poll descriptor-done (DD) bit
        let mut spins = 0u32;
        loop {
            let cur = unsafe {
                let ring =
                    core::slice::from_raw_parts(self.tx_ring_virt as *const H::TxDesc, H::RING_LEN);
                core::ptr::read_volatile(&ring[idx])
            };
            if H::tx_desc_done(&cur) {
                break;
            }
            core::hint::spin_loop();
            spins += 1;
            if spins > 20_000_000 {
                return Err(HalError::Exhausted);
            }
        }
        fence(Ordering::Acquire);
        self.tx_packets = self.tx_packets.saturating_add(1);
        Ok(())
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        let idx = self.rx_head;
        let cur = unsafe {
            let ring =
                core::slice::from_raw_parts(self.rx_ring_virt as *const H::RxDesc, H::RING_LEN);
            core::ptr::read_volatile(&ring[idx])
        };
        let Some(meta) = H::decode_rx_desc(&cur) else {
            return Ok(None);
        };
        fence(Ordering::Acquire);

        let n = (meta.len as usize).min(out.len()).min(DMA_SLOT_BYTES);
        let src_virt = self.rx_buf_virt[idx];
        let buf_phys = self.rx_buf_phys[idx];
        D::invalidate_from_device(VirtAddr::new(src_virt), n);
        unsafe {
            core::ptr::copy_nonoverlapping(src_virt as *const u8, out.as_mut_ptr(), n);
            let ring =
                core::slice::from_raw_parts_mut(self.rx_ring_virt as *mut H::RxDesc, H::RING_LEN);
            core::ptr::write_volatile(&mut ring[idx], H::encode_rx_desc(buf_phys));
        }
        fence(Ordering::Release);
        self.hw.hw_ring_rx_doorbell(idx as u16);
        self.rx_head = (idx + 1) % H::RING_LEN;
        self.rx_packets = self.rx_packets.saturating_add(1);
        Ok(Some(n))
    }
}
