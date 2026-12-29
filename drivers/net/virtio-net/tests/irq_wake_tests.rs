use core::sync::atomic::{AtomicUsize, Ordering};
use drv_virtio_net::device::{
    QUEUE_SIZE, RX_BUF_SIZE, TX_BUF_SIZE, VIRTQ_AVAIL_F_NO_INTERRUPT, VirtqAvail, VirtqUsed,
    VirtqUsedElem,
};
use drv_virtio_net::{VirtioNetDevice, VirtioNetHdrV1, VirtioNetHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::net_crtp::{IrqWakeSink, NetEngine};
use kernel_driver_kit::pci_crtp::VirtQueueMem;
use kernel_hal::{DmaCoherency, VirtAddr};
use kernel_net::nic::{NetDevice, NicOffloads};

struct CoherentDma;
impl DmaCoherency for CoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_addr: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_addr: VirtAddr, _len: usize) {}
}

struct MockWakeSink {
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
}

impl MockWakeSink {
    const fn new() -> Self {
        Self {
            rx_wakes: AtomicUsize::new(0),
            tx_wakes: AtomicUsize::new(0),
        }
    }
}

impl IrqWakeSink for MockWakeSink {
    fn wake_rx_waiters(&self, iface_idx: usize) {
        assert_eq!(iface_idx, 0);
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, iface_idx: usize) {
        assert_eq!(iface_idx, 0);
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

#[repr(align(4096))]
struct RingMem([u8; 4096]);

fn build_eth_ipv4_tcp_frame(payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 20 + 20 + payload.len()];
    f[0..6].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    f[6..12].copy_from_slice(&[0x02, 0xDF, 0x00, 0x00, 0x00, 0x01]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    let ip_len = (20 + 20 + payload.len()) as u16;
    f[16..18].copy_from_slice(&ip_len.to_be_bytes());
    f[23] = 6; // TCP
    f[46] = 0x50;
    f[47] = 0x10;
    f[54..].copy_from_slice(payload);
    f
}

#[test]
fn virtio_net_enable_interrupts_unmasks_rx_and_on_irq_wakes_sink() {
    let mut rx_desc = RingMem([0; 4096]);
    let mut rx_avail = RingMem([0; 4096]);
    let mut rx_used = RingMem([0; 4096]);
    let mut tx_desc = RingMem([0; 4096]);
    let mut tx_avail = RingMem([0; 4096]);
    let mut tx_used = RingMem([0; 4096]);
    let mut notify_rx = [0u16; 8];
    let mut notify_tx = [0u16; 8];
    let mut rx_bufs = [[0u8; RX_BUF_SIZE]; QUEUE_SIZE as usize];
    let mut tx_bufs = [[0u8; TX_BUF_SIZE]; QUEUE_SIZE as usize];

    let mut rx_bufs_virt = [0u64; QUEUE_SIZE as usize];
    let mut tx_bufs_phys = [0u64; QUEUE_SIZE as usize];
    let mut tx_bufs_virt = [0u64; QUEUE_SIZE as usize];
    for i in 0..(QUEUE_SIZE as usize) {
        rx_bufs_virt[i] = rx_bufs[i].as_mut_ptr() as u64;
        tx_bufs_phys[i] = tx_bufs[i].as_mut_ptr() as u64;
        tx_bufs_virt[i] = tx_bufs[i].as_mut_ptr() as u64;
    }

    // Start with VIRTQ_AVAIL_F_NO_INTERRUPT masked.
    unsafe {
        let avail = &mut *(rx_avail.0.as_mut_ptr() as *mut VirtqAvail);
        core::ptr::write_volatile(&mut avail.flags, VIRTQ_AVAIL_F_NO_INTERRUPT);
    }

    let mut isr_backing = [0u8; 4];
    let isr_region = MmioRegion::new(isr_backing.as_mut_ptr() as u64);

    let rx_q = VirtQueueMem {
        desc_virt: rx_desc.0.as_mut_ptr() as u64,
        avail_virt: rx_avail.0.as_mut_ptr() as u64,
        used_virt: rx_used.0.as_mut_ptr() as u64,
        notify_virt: notify_rx.as_mut_ptr() as u64,
    };
    let tx_q = VirtQueueMem {
        desc_virt: tx_desc.0.as_mut_ptr() as u64,
        avail_virt: tx_avail.0.as_mut_ptr() as u64,
        used_virt: tx_used.0.as_mut_ptr() as u64,
        notify_virt: notify_tx.as_mut_ptr() as u64,
    };

    let hw = VirtioNetHw::from_raw_rings(
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        NicOffloads::CSUM_TX,
        rx_q,
        rx_bufs_virt,
        tx_q,
        tx_bufs_phys,
        tx_bufs_virt,
    )
    .with_isr_region(isr_region);

    let mut dev: VirtioNetDevice<CoherentDma> = NetEngine::new(hw);
    assert!(!dev.hw.rx_interrupts_enabled());
    assert_eq!(dev.hw.rx_avail_flags(), Some(VIRTQ_AVAIL_F_NO_INTERRUPT));

    dev.enable_interrupts();
    assert!(dev.hw.rx_interrupts_enabled());
    assert_eq!(dev.hw.rx_avail_flags(), Some(0));

    let sink = MockWakeSink::new();
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 0);

    // Inject an Ethernet/IPv4/TCP packet into RX used ring and assert VirtIO ISR queue bit.
    let tcp_pkt = build_eth_ipv4_tcp_frame(b"SYNACK_DATA");
    let hdr_size = core::mem::size_of::<VirtioNetHdrV1>();
    unsafe {
        let buf = rx_bufs_virt[0] as *mut u8;
        core::ptr::write_bytes(buf, 0, hdr_size);
        core::ptr::copy_nonoverlapping(tcp_pkt.as_ptr(), buf.add(hdr_size), tcp_pkt.len());
        let used = &mut *(rx_used.0.as_mut_ptr() as *mut VirtqUsed);
        used.ring[0] = VirtqUsedElem {
            id: 0,
            len: (hdr_size + tcp_pkt.len()) as u32,
        };
        core::ptr::write_volatile(&mut used.idx, 1);
    }
    isr_region.write8(0, 0x01); // Queue interrupt

    let st = dev.on_irq(&sink, 0);
    assert!(st.rx_ready);
    assert_eq!(st.raw_cause, 0x01);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);

    let mut out = [0u8; 256];
    let n = dev.rx_poll(&mut out).unwrap().expect("RX frame ready");
    assert_eq!(&out[..n], tcp_pkt.as_slice());
}

#[test]
fn virtio_net_detached_none_mode_supports_enable_and_irq_wake() {
    let mut dev: VirtioNetDevice<CoherentDma> =
        NetEngine::new(VirtioNetHw::new_detached([0x02, 0xDF, 0x00, 0x10, 0x20, 0x30]));
    assert!(dev.hw.is_detached());
    assert!(!dev.hw.rx_interrupts_enabled());

    dev.enable_interrupts();
    assert!(dev.hw.rx_interrupts_enabled());

    let sink = MockWakeSink::new();
    dev.hw.inject_detached_rx();
    let st = dev.on_irq(&sink, 0);
    assert!(st.rx_ready);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);
}
