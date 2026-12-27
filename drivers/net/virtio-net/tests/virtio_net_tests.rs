use drv_virtio_net::VirtioNetHdrV1;
use drv_virtio_net::VirtioNetHw;
use drv_virtio_net::device::{
    QUEUE_SIZE, RX_BUF_SIZE, TX_BUF_SIZE, VirtqAvail, VirtqDesc, VirtqUsed, VirtqUsedElem,
};
use drv_virtio_net::header::VIRTIO_NET_HDR_F_NEEDS_CSUM;
use kernel_driver_kit::net_crtp::NetHw;
use kernel_driver_kit::pci_crtp::VirtQueueMem;
use kernel_net::nic::NicOffloads;
use kernel_net::vpp::{PacketSlot, Verdict};

#[repr(align(4096))]
struct RingMem([u8; 4096]);

fn make_ipv4_frame(proto: u8, payload_len: usize) -> [u8; 128] {
    let mut f = [0u8; 128];
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    let ip_len = (20 + payload_len) as u16;
    f[16..18].copy_from_slice(&ip_len.to_be_bytes());
    f[23] = proto;
    f
}

#[test]
fn virtio_tx_rotates_16_descriptors_and_populates_csum_header() {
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

    let mut hw = VirtioNetHw::from_raw_rings(
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        NicOffloads::CSUM_TX,
        rx_q,
        rx_bufs_virt,
        tx_q,
        tx_bufs_phys,
        tx_bufs_virt,
    );

    // Pre-advance TX used.idx by 24 so synchronous spin returns immediately for 24 frames.
    unsafe {
        let used = &mut *(tx_used.0.as_mut_ptr() as *mut VirtqUsed);
        core::ptr::write_volatile(&mut used.idx, 24);
    }

    let tcp_frame = make_ipv4_frame(6, 20);
    let udp_frame = make_ipv4_frame(17, 16);

    for i in 0..24usize {
        let expected_desc = i % (QUEUE_SIZE as usize);
        assert_eq!(hw.tx_next_desc(), expected_desc as u16);
        if i % 2 == 0 {
            hw.hw_tx_frame(&tcp_frame[..54]).unwrap();
        } else {
            hw.hw_tx_frame(&udp_frame[..50]).unwrap();
        }
        unsafe {
            let descs = core::slice::from_raw_parts(
                tx_desc.0.as_ptr() as *const VirtqDesc,
                QUEUE_SIZE as usize,
            );
            assert_eq!(descs[expected_desc].addr, tx_bufs_phys[expected_desc]);

            let avail = &*(tx_avail.0.as_ptr() as *const VirtqAvail);
            let avail_slot = i % (QUEUE_SIZE as usize);
            assert_eq!(avail.ring[avail_slot], expected_desc as u16);

            let hdr = core::ptr::read_volatile(tx_bufs_virt[expected_desc] as *const VirtioNetHdrV1);
            assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
            assert_eq!(hdr.csum_start, 34);
            assert_eq!(hdr.csum_offset, if i % 2 == 0 { 16 } else { 6 });
        }
    }
    assert_eq!(hw.tx_next_desc(), 8);

    // Test rx_burst directly into VPP PacketSlots!
    let hdr_size = core::mem::size_of::<VirtioNetHdrV1>();
    unsafe {
        let used = &mut *(rx_used.0.as_mut_ptr() as *mut VirtqUsed);
        for k in 0..4usize {
            let buf = rx_bufs_virt[k] as *mut u8;
            core::ptr::write_bytes(buf, 0, hdr_size);
            let frame_dst = core::slice::from_raw_parts_mut(buf.add(hdr_size), 60);
            frame_dst[0] = 0xDE;
            frame_dst[1] = k as u8;
            frame_dst[12] = 0x08;
            frame_dst[13] = 0x00;
            used.ring[k] = VirtqUsedElem {
                id: k as u32,
                len: (hdr_size + 60) as u32,
            };
        }
        core::ptr::write_volatile(&mut used.idx, 4);
    }

    let mut slots = [PacketSlot::empty(); 8];
    let got = hw.rx_burst(&mut slots);
    assert_eq!(got, 4);
    for k in 0..4usize {
        assert_eq!(slots[k].len, 60);
        assert_eq!(slots[k].data[0], 0xDE);
        assert_eq!(slots[k].data[1], k as u8);
        assert_eq!(slots[k].verdict, Verdict::Pending);
    }
    assert_eq!(hw.rx_burst(&mut slots), 0);
}
