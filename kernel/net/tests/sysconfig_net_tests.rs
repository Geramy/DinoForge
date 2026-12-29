//! Dynamic `NetSlabLimits`, `TcpTimerConfig`, `ArpTable`, RX/TX ring resizing,
//! OOO segment limit, and RX batch limit tests for `kernel-net`.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use kernel_hal::HalError;
use kernel_net::eth_arp::{ArpTable, ETH_TYPE_IPV4, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_UDP, Ipv4Header};
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::sockets::{MAX_SOCKETS, NetSlabLimits, SocketTable};
use kernel_net::tcp_udp::{TCP_ACK, TCP_PSH, TcpSegment, TcpTimerConfig, build_udp};

struct QueueNic {
    mac: [u8; 6],
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl QueueNic {
    fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

impl NetDevice for QueueNic {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn offloads(&self) -> NicOffloads {
        NicOffloads::NONE
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        self.tx.push_back(frame.to_vec());
        Ok(())
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        let Some(pkt) = self.rx.pop_front() else {
            return Ok(None);
        };
        let n = pkt.len().min(out.len());
        out[..n].copy_from_slice(&pkt[..n]);
        Ok(Some(n))
    }
}

#[test]
fn socket_table_expands_beyond_default_max_sockets_and_resizes_active_rings() {
    let mut table = SocketTable::new();
    let local_ip = [10, 0, 2, 15];
    let remote_ip = [10, 0, 2, 2];

    // Raise capacity past legacy MAX_SOCKETS (128) -> 300 sockets with custom RX/TX sizes.
    let mut limits = NetSlabLimits::default_kernel();
    limits.max_sockets = 300;
    limits.rx_buf_size = 16_384;
    limits.tx_buf_size = 8_192;
    limits.ooo_seg_limit = 24;
    table.set_limits(limits);

    let mut allocated = Vec::new();
    for i in 0..300 {
        let idx = table
            .alloc_tcp(local_ip, 30_000 + i as u16, remote_ip, 443, 1000 + i as u32)
            .expect("expanded slab should allocate up to 300 sockets");
        allocated.push(idx);
    }
    assert_eq!(table.active_count(), 300);
    assert!(MAX_SOCKETS < 300);
    assert!(
        table
            .alloc_tcp(local_ip, 40_000, remote_ip, 443, 9999)
            .is_none()
    );

    // Push wraparound RX & TX data into slot 0, then expand ring sizes live without losing bytes!
    let s0 = allocated[0];
    let slot = table.get_mut(s0).unwrap();
    assert_eq!(slot.rx_cap(), 16_384);
    assert_eq!(slot.tx_cap(), 8_192);
    assert_eq!(slot.ooo_limit(), 24);

    let first_rx = vec![0xA1u8; 10_000];
    assert_eq!(slot.push_rx(&first_rx), 10_000);
    let mut drain = vec![0u8; 6_000];
    assert_eq!(slot.pop_rx(&mut drain), 6_000);
    // Now head=6000, len=4000; push 8000 bytes to wrap past 16_384 boundary.
    let second_rx = vec![0xB2u8; 8_000];
    assert_eq!(slot.push_rx(&second_rx), 8_000);
    assert_eq!(slot.rx_available(), 12_000);
    assert_eq!(slot.push_tx(b"LIVE_TX_KEEP"), 12);

    limits.rx_buf_size = 65_536;
    limits.tx_buf_size = 32_768;
    limits.timer_cfg = TcpTimerConfig {
        initial_rto_ns: 400_000_000,
        min_rto_ns: 50_000_000,
        max_rto_ns: 10_000_000_000,
        time_wait_2msl_ns: 500_000_000,
        max_retx_retries: 3,
        keepalive_enabled: true,
        keepalive_idle_ns: 15_000_000_000,
        ecn_enabled: true,
    };
    table.set_limits(limits);

    let slot_after = table.get_mut(s0).unwrap();
    assert_eq!(slot_after.rx_cap(), 65_536);
    assert_eq!(slot_after.tx_cap(), 32_768);
    assert_eq!(slot_after.conn.timer_cfg.max_retx_retries, 3);
    assert_eq!(slot_after.conn.timer_cfg.time_wait_2msl_ns, 500_000_000);

    let mut read_back = vec![0u8; 12_000];
    assert_eq!(slot_after.pop_rx(&mut read_back), 12_000);
    assert!(read_back[..4_000].iter().all(|&b| b == 0xA1));
    assert!(read_back[4_000..].iter().all(|&b| b == 0xB2));

    let mut tx_out = [0u8; 32];
    assert_eq!(slot_after.pop_tx(&mut tx_out), 12);
    assert_eq!(&tx_out[..12], b"LIVE_TX_KEEP");
}

#[test]
fn ooo_segment_limit_and_rx_batch_limit_and_arp_capacity_follow_limits() {
    let client_ip = [10, 0, 2, 15];
    let server_ip = [10, 0, 2, 2];

    let mut limits = NetSlabLimits::default_kernel();
    limits.rx_buf_size = 65_536;
    limits.tx_buf_size = 16_384;
    limits.ooo_seg_limit = 20;
    limits.rx_batch_limit = 12;

    let mut tbl = SocketTable::with_limits(limits);
    let c = tbl.alloc_tcp(client_ip, 50000, server_ip, 443, 1000).unwrap();
    let s = tbl.alloc_tcp(server_ip, 443, client_ip, 0, 5000).unwrap();
    tbl.get_mut(s).unwrap().conn.listen();

    let mut b1 = [0u8; 64];
    let mut b2 = [0u8; 64];
    let n_syn = tbl.get_mut(c).unwrap().conn.connect_syn(&mut b1).unwrap();
    let n_sa = tbl.get_mut(s).unwrap().on_tcp_segment(&b1[..n_syn], &mut b2).unwrap();
    let n_ack = tbl.get_mut(c).unwrap().on_tcp_segment(&b2[..n_sa], &mut b1).unwrap();
    assert!(tbl.get_mut(s).unwrap().on_tcp_segment(&b1[..n_ack], &mut b2).is_none());

    // Deliver 18 out-of-order 4-byte segments (exceeding old MAX_OOO_SEGMENTS = 8!).
    let base_seq = tbl.get(c).unwrap().conn.snd_nxt;
    let ack = tbl.get(c).unwrap().conn.rcv_nxt;
    let mut seg = [0u8; 128];
    let mut rep = [0u8; 64];
    for idx in (1u32..=18).rev() {
        let off = idx * 4;
        let payload = [(idx as u8); 4];
        let slen = TcpSegment::build(
            client_ip,
            server_ip,
            50000,
            443,
            base_seq + off,
            ack,
            TCP_PSH | TCP_ACK,
            65535,
            &payload,
            &mut seg,
        )
        .unwrap();
        let _ = tbl.get_mut(s).unwrap().on_tcp_segment(&seg[..slen], &mut rep);
    }
    // Deliver gap segment 0 -> reassembles ALL 19 segments (1 in-order + 18 OOO)!
    let slen0 = TcpSegment::build(
        client_ip,
        server_ip,
        50000,
        443,
        base_seq,
        ack,
        TCP_PSH | TCP_ACK,
        65535,
        &[0u8; 4],
        &mut seg,
    )
    .unwrap();
    let _ = tbl.get_mut(s).unwrap().on_tcp_segment(&seg[..slen0], &mut rep);
    assert_eq!(tbl.get(s).unwrap().rx_available(), 19 * 4);

    // Verify rx_batch_limit caps NIC RX draining per drive_nic() pass.
    let udp_srv = tbl.alloc_udp(server_ip, 9000, [0; 4], 0).unwrap();
    let mut nic = QueueNic::new([0x02, 0, 0, 0, 0, 2]);
    let mut arp = ArpTable::new();
    arp.set_max_entries(100);
    assert_eq!(arp.max_entries(), 100);
    for i in 0..80u8 {
        arp.insert([10, 1, 0, i], [0x02, 0, 0, 0, 1, i]);
    }
    assert_eq!(arp.len(), 80);
    assert_eq!(arp.lookup([10, 1, 0, 0]), Some([0x02, 0, 0, 0, 1, 0]));

    for seq in 0..25u8 {
        let mut frame = vec![0u8; 64];
        let el = EthHeader::write([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 1], ETH_TYPE_IPV4, &mut frame).unwrap();
        let mut udp_seg = [0u8; 32];
        let ul = build_udp(client_ip, server_ip, 41000, 9000, &[seq; 4], &mut udp_seg).unwrap();
        let il = Ipv4Header::write(client_ip, server_ip, IP_PROTO_UDP, ul, &mut frame[el..]).unwrap();
        frame[el + il..el + il + ul].copy_from_slice(&udp_seg[..ul]);
        frame.truncate(el + il + ul);
        nic.rx.push_back(frame);
    }

    let st1 = tbl.drive_nic(&mut nic, server_ip, &mut arp, 1_000_000);
    assert_eq!(st1.rx_frames, 12);
    assert_eq!(st1.udp_datagrams, 12);
    assert_eq!(tbl.get(udp_srv).unwrap().rx_available(), 12 * 4);
    assert_eq!(nic.rx.len(), 13);
}
