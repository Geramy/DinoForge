use core::sync::atomic::{AtomicUsize, Ordering};
use kernel_driver_kit::eth_ring_crtp::{
    EthernetRingEngine, EthernetRingHw, IrqStatus, IrqWakeSink, LinkState, RxMeta, TxOffloadReq,
};
use kernel_driver_kit::net_crtp::{NetEngine, NetHw};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PhysAddr, VirtAddr};
use kernel_net::nic::{NetDevice, NicOffloads};

struct CoherentDma;
impl DmaCoherency for CoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_addr: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_addr: VirtAddr, _len: usize) {}
}

struct MockWakeSink {
    rx_wakes: [AtomicUsize; 2],
    tx_wakes: [AtomicUsize; 2],
}

impl MockWakeSink {
    const fn new() -> Self {
        Self {
            rx_wakes: [AtomicUsize::new(0), AtomicUsize::new(0)],
            tx_wakes: [AtomicUsize::new(0), AtomicUsize::new(0)],
        }
    }

    fn rx_count(&self, iface_idx: usize) -> usize {
        self.rx_wakes[iface_idx].load(Ordering::Acquire)
    }

    fn tx_count(&self, iface_idx: usize) -> usize {
        self.tx_wakes[iface_idx].load(Ordering::Acquire)
    }
}

impl IrqWakeSink for MockWakeSink {
    fn wake_rx_waiters(&self, iface_idx: usize) {
        self.rx_wakes[iface_idx].fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, iface_idx: usize) {
        self.tx_wakes[iface_idx].fetch_add(1, Ordering::AcqRel);
    }
}

fn build_eth_ipv4_tcp_frame(payload: &[u8]) -> Vec<u8> {
    let total_len = 14 + 20 + 20 + payload.len();
    let mut frame = vec![0u8; total_len];
    // Ethernet header
    frame[0..6].copy_from_slice(&[0x02, 0xDF, 0x00, 0x00, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header
    frame[14] = 0x45;
    let ip_len = (20 + 20 + payload.len()) as u16;
    frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
    frame[22] = 64; // TTL
    frame[23] = 6; // TCP
    frame[26..30].copy_from_slice(&[10, 0, 2, 2]);
    frame[30..34].copy_from_slice(&[10, 0, 2, 15]);
    // TCP header (SYN/ACK)
    frame[34..36].copy_from_slice(&443u16.to_be_bytes());
    frame[36..38].copy_from_slice(&51500u16.to_be_bytes());
    frame[46] = 0x50; // data offset = 20B
    frame[47] = 0x18; // PSH | ACK
    frame[54..].copy_from_slice(payload);
    frame
}

struct MockNetIrqHw {
    irq_enabled: bool,
    pending_rx: Option<Vec<u8>>,
    pending_tx_done: bool,
}

impl MockNetIrqHw {
    const fn new() -> Self {
        Self {
            irq_enabled: false,
            pending_rx: None,
            pending_tx_done: false,
        }
    }
}

impl DriverMeta for MockNetIrqHw {
    const NAME: &'static str = "mock-net-irq";
    const KIND: DriverKind = DriverKind::Network;
}

impl NetHw for MockNetIrqHw {
    fn hw_mac_addr(&self) -> [u8; 6] {
        [0x02, 0xDF, 0x11, 0x22, 0x33, 0x44]
    }

    fn hw_offloads(&self) -> NicOffloads {
        NicOffloads::CSUM_TX
    }

    fn hw_tx_frame(&mut self, _frame: &[u8]) -> Result<(), HalError> {
        self.pending_tx_done = true;
        Ok(())
    }

    fn hw_rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        let Some(pkt) = self.pending_rx.take() else {
            return Ok(None);
        };
        let n = pkt.len().min(out.len());
        out[..n].copy_from_slice(&pkt[..n]);
        Ok(Some(n))
    }

    fn hw_enable_interrupts(&mut self) {
        self.irq_enabled = true;
    }

    fn hw_disable_interrupts(&mut self) {
        self.irq_enabled = false;
    }

    fn hw_ack_irq(&mut self) -> IrqStatus {
        let rx_ready = self.irq_enabled && self.pending_rx.is_some();
        let tx_done = self.irq_enabled && self.pending_tx_done;
        self.pending_tx_done = false;
        IrqStatus {
            rx_ready,
            tx_done,
            link_change: false,
            rx_overrun: false,
            raw_cause: (rx_ready as u32) | ((tx_done as u32) << 1),
        }
    }
}

#[repr(align(4096))]
#[allow(dead_code)]
struct Page([u8; 4096]);

struct ArenaAlloc {
    base: u64,
    next: usize,
    cap: usize,
}

impl FrameAllocator for ArenaAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if self.next >= self.cap {
            return None;
        }
        let pa = self.base + (self.next as u64) * 4096;
        self.next += 1;
        Some(PhysAddr::new(pa))
    }

    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if count == 0 || self.next + count > self.cap {
            return None;
        }
        let pa = self.base + (self.next as u64) * 4096;
        self.next += count;
        Some(PhysAddr::new(pa))
    }

    fn dealloc_frame(&mut self, _frame: PhysAddr) {}
}

#[derive(Clone, Copy)]
struct MockRingTxDesc {
    done: bool,
}

#[derive(Clone, Copy)]
struct MockRingRxDesc {
    len: u16,
    done: bool,
}

struct MockRingIrqHw {
    rx_ring_virt: u64,
    irq_mask: u32,
    pending_icr: u32,
}

impl DriverMeta for MockRingIrqHw {
    const NAME: &'static str = "mock-ring-irq";
    const KIND: DriverKind = DriverKind::Network;
}

impl EthernetRingHw for MockRingIrqHw {
    type TxDesc = MockRingTxDesc;
    type RxDesc = MockRingRxDesc;

    fn hw_mac_addr(&self) -> [u8; 6] {
        [0x02, 0xDF, 0xAA, 0xBB, 0xCC, 0xDD]
    }

    fn hw_offloads(&self) -> NicOffloads {
        NicOffloads::CSUM_RX
    }

    fn hw_link_state(&self) -> LinkState {
        LinkState {
            up: true,
            speed_mbps: 1000,
            full_duplex: true,
        }
    }

    fn encode_tx_desc(_buf_phys: u64, _len: u16, _offloads: TxOffloadReq) -> Self::TxDesc {
        MockRingTxDesc { done: true }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn encode_rx_desc(_buf_phys: u64) -> Self::RxDesc {
        MockRingRxDesc {
            len: 0,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<RxMeta> {
        desc.done.then_some(RxMeta {
            len: desc.len,
            csum_good: true,
        })
    }

    fn hw_program_rings(&mut self, _tx_ring_phys: u64, rx_ring_phys: u64, _ring_len: u16) {
        self.rx_ring_virt = rx_ring_phys;
    }

    fn hw_ring_tx_doorbell(&mut self, _tail: u16) {}
    fn hw_ring_rx_doorbell(&mut self, _tail: u16) {}

    fn hw_enable_interrupts(&mut self) {
        self.irq_mask = 0x85; // RXT0 | LSC | TXDW
    }

    fn hw_disable_interrupts(&mut self) {
        self.irq_mask = 0;
    }

    fn hw_ack_irq(&mut self) -> IrqStatus {
        let active = self.pending_icr & self.irq_mask;
        self.pending_icr = 0;
        IrqStatus {
            rx_ready: (active & 0x80) != 0,
            tx_done: (active & 0x01) != 0,
            link_change: (active & 0x04) != 0,
            rx_overrun: false,
            raw_cause: active,
        }
    }
}

#[test]
fn net_engine_crtp_irq_wake_sink_triggers_without_polling() {
    let sink = MockWakeSink::new();
    let mut engine: NetEngine<MockNetIrqHw, CoherentDma> = NetEngine::new(MockNetIrqHw::new());

    assert!(!engine.hw.irq_enabled);
    engine.enable_interrupts();
    assert!(engine.hw.irq_enabled);

    // No packet yet -> on_irq does not wake waiters.
    let idle = engine.on_irq(&sink, 0);
    assert!(!idle.rx_ready);
    assert_eq!(sink.rx_count(0), 0);

    // Inject an Ethernet/IPv4/TCP frame and deliver IRQ -> wakes RX waiters 0 -> 1.
    let tcp_pkt = build_eth_ipv4_tcp_frame(b"GET / HTTP/1.1\r\n");
    engine.hw.pending_rx = Some(tcp_pkt.clone());
    let status = engine.on_irq(&sink, 0);
    assert!(status.rx_ready);
    assert_eq!(sink.rx_count(0), 1);

    let mut out = [0u8; 256];
    let n = engine.rx_poll(&mut out).unwrap().expect("packet must drain");
    assert_eq!(&out[..n], tcp_pkt.as_slice());

    // TX completion IRQ wakes TX waiters 0 -> 1.
    engine.tx_frame(&tcp_pkt).unwrap();
    let tx_status = engine.on_irq(&sink, 0);
    assert!(tx_status.tx_done);
    assert_eq!(sink.tx_count(0), 1);

    engine.disable_interrupts();
    assert!(!engine.hw.irq_enabled);
}

#[test]
fn eth_ring_engine_crtp_irq_wake_sink_wakes_and_drains_tcp_packet() {
    let sink = MockWakeSink::new();
    let mut pages = [const { Page([0; 4096]) }; 36];
    let mut alloc = ArenaAlloc {
        base: pages.as_mut_ptr() as u64,
        next: 0,
        cap: pages.len(),
    };
    let hw = MockRingIrqHw {
        rx_ring_virt: 0,
        irq_mask: 0,
        pending_icr: 0,
    };
    let mut dev: EthernetRingEngine<MockRingIrqHw, CoherentDma> =
        EthernetRingEngine::init(hw, 0, &mut alloc).unwrap();

    assert_eq!(dev.hw.irq_mask, 0);
    dev.enable_interrupts();
    assert_ne!(dev.hw.irq_mask, 0);

    let tcp_pkt = build_eth_ipv4_tcp_frame(b"HTTP/1.1 200 OK\r\n");
    unsafe {
        let dst = dev.rx_buf_virt(0).unwrap() as *mut u8;
        core::ptr::copy_nonoverlapping(tcp_pkt.as_ptr(), dst, tcp_pkt.len());
        let ring = core::slice::from_raw_parts_mut(dev.hw.rx_ring_virt as *mut MockRingRxDesc, 32);
        ring[0] = MockRingRxDesc {
            len: tcp_pkt.len() as u16,
            done: true,
        };
    }
    dev.hw.pending_icr = 0x80; // RXT0

    assert_eq!(sink.rx_count(0), 0);
    let st = dev.on_irq(&sink, 0);
    assert!(st.rx_ready);
    assert_eq!(sink.rx_count(0), 1);

    let mut out = [0u8; 256];
    let n = dev.rx_poll(&mut out).unwrap().expect("RX frame ready");
    assert_eq!(&out[..n], tcp_pkt.as_slice());
}
