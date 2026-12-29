use kernel_driver_kit::eth_ring_crtp::*;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, FrameAllocator, PhysAddr, VirtAddr};
use kernel_net::nic::{NetDevice, NicOffloads};

struct CoherentDma;
impl DmaCoherency for CoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_addr: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_addr: VirtAddr, _len: usize) {}
}

#[repr(align(4096))]
#[allow(dead_code)]
struct AlignedPage([u8; 4096]);

struct ArenaFrameAllocator {
    base_ptr: u64,
    next_page: usize,
    total_pages: usize,
}

impl ArenaFrameAllocator {
    fn new(pages: &mut [AlignedPage]) -> Self {
        Self {
            base_ptr: pages.as_mut_ptr() as u64,
            next_page: 0,
            total_pages: pages.len(),
        }
    }
}

impl FrameAllocator for ArenaFrameAllocator {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if self.next_page >= self.total_pages {
            return None;
        }
        let addr = self.base_ptr + (self.next_page as u64) * 4096;
        self.next_page += 1;
        Some(PhysAddr::new(addr))
    }

    fn dealloc_frame(&mut self, _frame: PhysAddr) {}

    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if count == 0 || self.next_page + count > self.total_pages {
            return None;
        }
        let addr = self.base_ptr + (self.next_page as u64) * 4096;
        self.next_page += count;
        Some(PhysAddr::new(addr))
    }
}

#[derive(Clone, Copy)]
struct MockTxDesc {
    addr: u64,
    len: u16,
    csum_ip: bool,
    csum_l4: bool,
    done: bool,
}

#[derive(Clone, Copy)]
struct MockRxDesc {
    addr: u64,
    len: u16,
    done: bool,
}

struct MockRingNic {
    tx_ring_phys: u64,
    rx_ring_phys: u64,
    ring_len: u16,
    last_tx_tail: u16,
    last_rx_tail: u16,
    tx_db_count: usize,
    last_tx_offload: TxOffloadReq,
}

impl DriverMeta for MockRingNic {
    const NAME: &'static str = "mock-ring-nic";
    const KIND: DriverKind = DriverKind::Network;
}

impl EthernetRingHw for MockRingNic {
    type TxDesc = MockTxDesc;
    type RxDesc = MockRxDesc;

    fn hw_mac_addr(&self) -> [u8; 6] {
        [0x02, 0xDF, 0x00, 0x10, 0x20, 0x30]
    }

    fn hw_offloads(&self) -> NicOffloads {
        NicOffloads::CSUM_RX.union(NicOffloads::CSUM_TX)
    }

    fn hw_link_state(&self) -> LinkState {
        LinkState {
            up: true,
            speed_mbps: 1000,
            full_duplex: true,
        }
    }

    fn encode_tx_desc(buf_phys: u64, len: u16, offloads: TxOffloadReq) -> Self::TxDesc {
        MockTxDesc {
            addr: buf_phys,
            len,
            csum_ip: offloads.csum_ip,
            csum_l4: offloads.csum_l4,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn encode_rx_desc(buf_phys: u64) -> Self::RxDesc {
        MockRxDesc {
            addr: buf_phys,
            len: 0,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<RxMeta> {
        if desc.done {
            Some(RxMeta {
                len: desc.len,
                csum_good: true,
            })
        } else {
            None
        }
    }

    fn hw_program_rings(&mut self, tx_ring_phys: u64, rx_ring_phys: u64, ring_len: u16) {
        self.tx_ring_phys = tx_ring_phys;
        self.rx_ring_phys = rx_ring_phys;
        self.ring_len = ring_len;
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        self.last_tx_tail = tail;
        self.tx_db_count += 1;
        let prev_idx = ((tail as usize) + Self::RING_LEN - 1) % Self::RING_LEN;
        unsafe {
            let ring = core::slice::from_raw_parts_mut(
                self.tx_ring_phys as *mut MockTxDesc,
                Self::RING_LEN,
            );
            let mut d = core::ptr::read_volatile(&ring[prev_idx]);
            self.last_tx_offload = TxOffloadReq {
                csum_ip: d.csum_ip,
                csum_l4: d.csum_l4,
            };
            d.done = true;
            core::ptr::write_volatile(&mut ring[prev_idx], d);
        }
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        self.last_rx_tail = tail;
    }
}

#[test]
fn rx_and_tx_rings_have_32_distinct_buffers_and_full_wraparound() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 36];
    let mut alloc = ArenaFrameAllocator::new(&mut arena);
    let hw = MockRingNic {
        tx_ring_phys: 0,
        rx_ring_phys: 0,
        ring_len: 0,
        last_tx_tail: 0,
        last_rx_tail: 0,
        tx_db_count: 0,
        last_tx_offload: TxOffloadReq {
            csum_ip: false,
            csum_l4: false,
        },
    };

    let mut engine: EthernetRingEngine<MockRingNic, CoherentDma> =
        EthernetRingEngine::init(hw, 0, &mut alloc).expect("init must succeed");

    let mut rx_addrs = [0u64; 32];
    rx_addrs.copy_from_slice(engine.rx_buf_phys_addrs());
    let mut tx_addrs = [0u64; 32];
    tx_addrs.copy_from_slice(engine.tx_buf_phys_addrs());

    let (tx_ring_virt, rx_ring_virt) = engine.ring_virts();
    let rx_ring = unsafe { core::slice::from_raw_parts(rx_ring_virt as *const MockRxDesc, 32) };

    for i in 0..32 {
        assert_eq!(rx_ring[i].addr, rx_addrs[i]);
        for j in (i + 1)..32 {
            assert_ne!(
                rx_addrs[i], rx_addrs[j],
                "RX slots {} and {} must not alias!",
                i, j
            );
            assert!(
                rx_addrs[i].abs_diff(rx_addrs[j]) >= DMA_SLOT_BYTES as u64,
                "RX buffers must be spaced by >= 2048B"
            );
            assert_ne!(
                tx_addrs[i], tx_addrs[j],
                "TX slots {} and {} must not alias!",
                i, j
            );
            assert!(
                tx_addrs[i].abs_diff(tx_addrs[j]) >= DMA_SLOT_BYTES as u64,
                "TX buffers must be spaced by >= 2048B"
            );
        }
        for tx_a in tx_addrs {
            assert_ne!(rx_addrs[i], tx_a, "RX and TX buffers must never overlap!");
        }
    }

    for i in 0..32usize {
        let mut pkt = [0u8; 64];
        pkt[0] = 0xAA;
        pkt[1] = i as u8;
        pkt[63] = (i as u8).wrapping_mul(7);
        unsafe {
            let dst = rx_ring[i].addr as *mut u8;
            core::ptr::copy_nonoverlapping(pkt.as_ptr(), dst, pkt.len());
            let ring_mut = core::slice::from_raw_parts_mut(rx_ring_virt as *mut MockRxDesc, 32);
            core::ptr::write_volatile(
                &mut ring_mut[i],
                MockRxDesc {
                    addr: rx_addrs[i],
                    len: 64,
                    done: true,
                },
            );
        }
    }

    for wave in 0..2u8 {
        if wave == 1 {
            for i in 0..32usize {
                let mut pkt = [0u8; 80];
                pkt[0] = 0xBB;
                pkt[1] = (i as u8) + 100;
                pkt[79] = 0x55;
                unsafe {
                    let dst = rx_addrs[i] as *mut u8;
                    core::ptr::copy_nonoverlapping(pkt.as_ptr(), dst, pkt.len());
                    let ring_mut =
                        core::slice::from_raw_parts_mut(rx_ring_virt as *mut MockRxDesc, 32);
                    core::ptr::write_volatile(
                        &mut ring_mut[i],
                        MockRxDesc {
                            addr: rx_addrs[i],
                            len: 80,
                            done: true,
                        },
                    );
                }
            }
        }
        for i in 0..32usize {
            let mut out = [0u8; 128];
            let n = engine.rx_poll(&mut out).unwrap().expect("RX packet ready");
            if wave == 0 {
                assert_eq!(n, 64);
                assert_eq!(out[0], 0xAA);
                assert_eq!(out[1], i as u8);
                assert_eq!(out[63], (i as u8).wrapping_mul(7));
            } else {
                assert_eq!(n, 80);
                assert_eq!(out[0], 0xBB);
                assert_eq!(out[1], (i as u8) + 100);
                assert_eq!(out[79], 0x55);
            }
        }
        assert_eq!(engine.rx_poll(&mut [0u8; 64]).unwrap(), None);
    }

    for seq in 0..64u16 {
        let mut frame = [0u8; 64];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[23] = 17;
        frame[42..44].copy_from_slice(&seq.to_be_bytes());
        engine.tx_frame(&frame).unwrap();
        assert_eq!(
            engine.hw.last_tx_offload,
            TxOffloadReq {
                csum_ip: true,
                csum_l4: true,
            }
        );
        let slot_idx = (seq as usize) % 32;
        let tx_ring = unsafe { core::slice::from_raw_parts(tx_ring_virt as *const MockTxDesc, 32) };
        assert_eq!(tx_ring[slot_idx].addr, tx_addrs[slot_idx]);
        assert_eq!(tx_ring[slot_idx].len, 64);
    }

    assert_eq!(engine.stats(), (64, 64));
}
