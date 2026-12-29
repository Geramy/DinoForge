//! Integration tests for `SocketTable` slot allocation, ring wraparound, and `drive_nic`.

extern crate alloc;

use kernel_hal::HalError;
use kernel_net::eth_arp::ArpTable;
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::sockets::{
    MAX_SOCKETS, MAX_TX_RETRIES, POLLIN, POLLOUT, SOCKET_RX_BUF_SIZE, SocketProto, SocketTable,
};
use kernel_net::tcp_udp::TcpState;

struct WireQueueNic {
    mac: [u8; 6],
    rx: [[u8; 2048]; 8],
    rx_lens: [usize; 8],
    rx_head: usize,
    rx_tail: usize,
    tx: [[u8; 2048]; 8],
    tx_lens: [usize; 8],
    tx_head: usize,
    tx_tail: usize,
}

impl WireQueueNic {
    const fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            rx: [[0; 2048]; 8],
            rx_lens: [0; 8],
            rx_head: 0,
            rx_tail: 0,
            tx: [[0; 2048]; 8],
            tx_lens: [0; 8],
            tx_head: 0,
            tx_tail: 0,
        }
    }

    fn push_rx_frame(&mut self, frame: &[u8]) {
        let slot = self.rx_tail % 8;
        self.rx[slot][..frame.len()].copy_from_slice(frame);
        self.rx_lens[slot] = frame.len();
        self.rx_tail += 1;
    }

    fn pop_tx_frame(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.tx_head == self.tx_tail {
            return None;
        }
        let slot = self.tx_head % 8;
        let len = self.tx_lens[slot].min(out.len());
        out[..len].copy_from_slice(&self.tx[slot][..len]);
        self.tx_head += 1;
        Some(len)
    }
}

impl NetDevice for WireQueueNic {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }
    fn offloads(&self) -> NicOffloads {
        NicOffloads::NONE
    }
    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        let slot = self.tx_tail % 8;
        self.tx[slot][..frame.len()].copy_from_slice(frame);
        self.tx_lens[slot] = frame.len();
        self.tx_tail += 1;
        Ok(())
    }
    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        if self.rx_head == self.rx_tail {
            return Ok(None);
        }
        let slot = self.rx_head % 8;
        let len = self.rx_lens[slot].min(out.len());
        out[..len].copy_from_slice(&self.rx[slot][..len]);
        self.rx_head += 1;
        Ok(Some(len))
    }
}

fn relay_frames(a: &mut WireQueueNic, b: &mut WireQueueNic) {
    let mut buf = [0u8; 2048];
    while let Some(n) = a.pop_tx_frame(&mut buf) {
        b.push_rx_frame(&buf[..n]);
    }
    while let Some(n) = b.pop_tx_frame(&mut buf) {
        a.push_rx_frame(&buf[..n]);
    }
}

#[test]
fn socket_allocation_capacity_and_cleanup() {
    let mut table = SocketTable::new();
    assert_eq!(table.active_count(), 0);

    let mut indices = [0usize; MAX_SOCKETS];
    for (i, slot_idx) in indices.iter_mut().enumerate() {
        let idx = table
            .alloc_tcp(
                [10, 0, 2, 15],
                40000 + i as u16,
                [93, 184, 216, 34],
                80,
                1000 + i as u32,
            )
            .expect("slot should allocate");
        *slot_idx = idx;
    }
    assert_eq!(table.active_count(), MAX_SOCKETS);
    assert_eq!(
        table.alloc_tcp([10, 0, 2, 15], 50000, [1, 1, 1, 1], 443, 99),
        None
    );

    assert!(table.close(indices[5]));
    assert!(!table.close(indices[5]));
    assert!(table.get_mut(indices[5]).is_none());
    assert_eq!(table.active_count(), MAX_SOCKETS - 1);

    let reused = table
        .alloc_udp([10, 0, 2, 15], 53000, [8, 8, 8, 8], 53)
        .expect("freed slot should be reusable");
    assert_eq!(reused, indices[5]);
    assert_eq!(table.get(reused).unwrap().proto, SocketProto::Udp);
    assert_eq!(table.find_udp(53000), Some(reused));
    assert_eq!(table.active_count(), MAX_SOCKETS);
}

#[test]
fn tcp_three_way_handshake_data_rx_buffering_and_close() {
    let mut table = SocketTable::new();
    let client_ip = [10, 0, 2, 15];
    let server_ip = [10, 0, 2, 2];

    let client_idx = table
        .alloc_tcp(client_ip, 49152, server_ip, 8080, 1000)
        .unwrap();
    let server_idx = table
        .alloc_tcp(server_ip, 8080, client_ip, 0, 5000)
        .unwrap();

    table.get_mut(server_idx).unwrap().conn.listen();
    assert_eq!(table.find_tcp(8080, client_ip, 49152), Some(server_idx));

    let mut syn_buf = [0u8; 64];
    let syn_len = {
        let client = table.get_mut(client_idx).unwrap();
        assert!(client.record_retransmit());
        assert_eq!(client.tx_retries, 1);
        client.conn.connect_syn(&mut syn_buf).unwrap()
    };
    assert_eq!(table.get(client_idx).unwrap().conn.state, TcpState::SynSent);

    let mut syn_ack_buf = [0u8; 64];
    let syn_ack_len = table
        .get_mut(server_idx)
        .unwrap()
        .on_tcp_segment(&syn_buf[..syn_len], &mut syn_ack_buf)
        .unwrap();
    assert_eq!(
        table.get(server_idx).unwrap().conn.state,
        TcpState::SynReceived
    );

    let mut ack_buf = [0u8; 64];
    let ack_len = table
        .get_mut(client_idx)
        .unwrap()
        .on_tcp_segment(&syn_ack_buf[..syn_ack_len], &mut ack_buf)
        .unwrap();
    assert_eq!(
        table.get(client_idx).unwrap().conn.state,
        TcpState::Established
    );
    assert_eq!(table.get(client_idx).unwrap().tx_retries, 0);

    assert!(
        table
            .get_mut(server_idx)
            .unwrap()
            .on_tcp_segment(&ack_buf[..ack_len], &mut [0u8; 64])
            .is_none()
    );
    assert_eq!(
        table.get(server_idx).unwrap().conn.state,
        TcpState::Established
    );

    let payload = b"GET / HTTP/1.1\r\nHost: dinoforge\r\n\r\n";
    let mut data_seg = [0u8; 128];
    let data_len = table
        .get_mut(client_idx)
        .unwrap()
        .conn
        .send_data(payload, &mut data_seg)
        .unwrap();

    let mut data_ack = [0u8; 64];
    let data_ack_len = table
        .get_mut(server_idx)
        .unwrap()
        .on_tcp_segment(&data_seg[..data_len], &mut data_ack)
        .unwrap();
    assert!(data_ack_len >= 20);

    let mut read_back = [0u8; 64];
    let n = {
        let server = table.get_mut(server_idx).unwrap();
        assert_eq!(server.rx_available(), payload.len());
        server.pop_rx(&mut read_back)
    };
    assert_eq!(&read_back[..n], payload);
    assert_eq!(table.get(server_idx).unwrap().rx_available(), 0);

    assert!(table.close(client_idx));
    assert!(table.close(server_idx));
    assert_eq!(table.active_count(), 0);
}

#[test]
fn rx_ring_buffer_wraparound_and_retransmit_limit() {
    let mut table = SocketTable::new();
    let idx = table
        .alloc_tcp([10, 0, 2, 15], 12345, [10, 0, 2, 2], 80, 1)
        .unwrap();
    let slot = table.get_mut(idx).unwrap();

    let chunk_a = [0xAAu8; 1500];
    assert_eq!(slot.push_rx(&chunk_a), 1500);
    let mut out_a = [0u8; 1000];
    assert_eq!(slot.pop_rx(&mut out_a), 1000);
    assert!(out_a.iter().all(|&b| b == 0xAA));
    assert_eq!(slot.rx_available(), 500);
    assert_eq!(slot.rx_free(), SOCKET_RX_BUF_SIZE - 500);

    let chunk_b = alloc::vec![0xBBu8; SOCKET_RX_BUF_SIZE];
    assert_eq!(slot.push_rx(&chunk_b), SOCKET_RX_BUF_SIZE - 500);
    assert_eq!(slot.rx_available(), SOCKET_RX_BUF_SIZE);
    assert_eq!(slot.rx_free(), 0);

    let mut drained = alloc::vec![0u8; SOCKET_RX_BUF_SIZE];
    assert_eq!(slot.pop_rx(&mut drained), SOCKET_RX_BUF_SIZE);
    assert!(drained[..500].iter().all(|&b| b == 0xAA));
    assert!(drained[500..].iter().all(|&b| b == 0xBB));
    assert_eq!(slot.rx_available(), 0);

    assert_eq!(slot.push_tx(&[0xCC; 1000]), 1000);
    let mut tx_out = [0u8; 600];
    assert_eq!(slot.pop_tx(&mut tx_out), 600);
    assert_eq!(slot.tx_available(), 400);

    for _ in 0..MAX_TX_RETRIES {
        assert!(slot.record_retransmit());
    }
    assert!(!slot.record_retransmit());
    slot.reset_retransmit();
    assert_eq!(slot.tx_retries, 0);
}

#[test]
fn live_drive_nic_bind_listen_accept_poll_and_udp_tcp_exchange() {
    let client_ip = [10, 0, 2, 15];
    let server_ip = [10, 0, 2, 2];
    let mut client_nic = WireQueueNic::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let mut server_nic = WireQueueNic::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    let mut client_arp = ArpTable::new();
    let mut server_arp = ArpTable::new();
    client_arp.insert(server_ip, server_nic.mac_addr());
    server_arp.insert(client_ip, client_nic.mac_addr());

    let mut client_tbl = SocketTable::new();
    let mut server_tbl = SocketTable::new();

    let listener = server_tbl.alloc_tcp([0; 4], 0, [0; 4], 0, 7000).unwrap();
    assert!(server_tbl.bind(listener, server_ip, 8080));
    assert!(server_tbl.listen(listener));
    assert_eq!(server_tbl.poll_events(listener), 0);

    let client_sock = client_tbl.alloc_tcp(client_ip, 50000, [0; 4], 0, 1000).unwrap();
    assert!(client_tbl.queue_connect(client_sock, server_ip, 8080));

    for step in 0..4u64 {
        client_tbl.drive_nic(&mut client_nic, client_ip, &mut client_arp, step * 1000);
        relay_frames(&mut client_nic, &mut server_nic);
        server_tbl.drive_nic(&mut server_nic, server_ip, &mut server_arp, step * 1000);
        relay_frames(&mut client_nic, &mut server_nic);
    }

    assert_ne!(server_tbl.poll_events(listener) & POLLIN, 0);
    let accepted = server_tbl.accept(listener).expect("accepted child socket");
    assert_eq!(
        server_tbl.get(accepted).unwrap().conn.state,
        TcpState::Established
    );
    assert_eq!(
        client_tbl.get(client_sock).unwrap().conn.state,
        TcpState::Established
    );
    assert_ne!(client_tbl.poll_events(client_sock) & POLLOUT, 0);

    let msg = b"LIVE_DRIVE_NIC_TCP_PAYLOAD";
    assert_eq!(client_tbl.get_mut(client_sock).unwrap().push_tx(msg), msg.len());
    client_tbl.drive_nic(&mut client_nic, client_ip, &mut client_arp, 10_000);
    relay_frames(&mut client_nic, &mut server_nic);
    let st = server_tbl.drive_nic(&mut server_nic, server_ip, &mut server_arp, 10_000);
    assert!(st.tcp_segments >= 1);
    assert_ne!(server_tbl.poll_events(accepted) & POLLIN, 0);

    let mut got = [0u8; 64];
    let n = server_tbl.get_mut(accepted).unwrap().pop_rx(&mut got);
    assert_eq!(&got[..n], msg);

    let u_cli = client_tbl.alloc_udp(client_ip, 4000, server_ip, 5000).unwrap();
    let u_srv = server_tbl.alloc_udp(server_ip, 5000, [0; 4], 0).unwrap();
    client_tbl.get_mut(u_cli).unwrap().push_tx(b"UDP_PING");
    client_tbl.drive_nic(&mut client_nic, client_ip, &mut client_arp, 20_000);
    relay_frames(&mut client_nic, &mut server_nic);
    let ust = server_tbl.drive_nic(&mut server_nic, server_ip, &mut server_arp, 20_000);
    assert_eq!(ust.udp_datagrams, 1);
    let un = server_tbl.get_mut(u_srv).unwrap().pop_rx(&mut got);
    assert_eq!(&got[..un], b"UDP_PING");
}

#[test]
fn closing_listener_drops_unaccepted_children_without_touching_claimed_children() {
    let client_ip = [10, 0, 2, 15];
    let server_ip = [10, 0, 2, 2];
    let mut client_nic = WireQueueNic::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let mut server_nic = WireQueueNic::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    let mut client_arp = ArpTable::new();
    let mut server_arp = ArpTable::new();
    client_arp.insert(server_ip, server_nic.mac_addr());
    server_arp.insert(client_ip, client_nic.mac_addr());

    let mut client_tbl = SocketTable::new();
    let mut server_tbl = SocketTable::new();

    // Listener #1 on slot `l1` accepts `claimed`, leaves `unclaimed` unaccepted in queue.
    let l1 = server_tbl.alloc_tcp([0; 4], 0, [0; 4], 0, 7000).unwrap();
    assert!(server_tbl.bind(l1, server_ip, 8081));
    assert!(server_tbl.listen(l1));

    let c1 = client_tbl.alloc_tcp(client_ip, 50001, [0; 4], 0, 1000).unwrap();
    assert!(client_tbl.queue_connect(c1, server_ip, 8081));
    let c2 = client_tbl.alloc_tcp(client_ip, 50002, [0; 4], 0, 2000).unwrap();
    assert!(client_tbl.queue_connect(c2, server_ip, 8081));

    for step in 0..4u64 {
        client_tbl.drive_nic(&mut client_nic, client_ip, &mut client_arp, step * 1000);
        relay_frames(&mut client_nic, &mut server_nic);
        server_tbl.drive_nic(&mut server_nic, server_ip, &mut server_arp, step * 1000);
        relay_frames(&mut client_nic, &mut server_nic);
    }

    let claimed = server_tbl.accept(l1).expect("first child claimed");
    assert_eq!(server_tbl.active_count(), 3); // l1 + claimed + unclaimed

    // Closing `l1` MUST drop the unaccepted child while keeping `claimed` active!
    assert!(server_tbl.close(l1));
    assert!(server_tbl.get(claimed).is_some(), "claimed child must survive listener close");
    assert_eq!(server_tbl.active_count(), 1, "unaccepted child must be reclaimed on listener close");

    // Reusing `l1`'s slot index for Listener #2 MUST NOT inherit any stale child!
    let l2 = server_tbl.alloc_tcp([0; 4], 0, [0; 4], 0, 7001).unwrap();
    assert_eq!(l2, l1);
    assert!(server_tbl.bind(l2, server_ip, 8082));
    assert!(server_tbl.listen(l2));
    assert_eq!(server_tbl.poll_events(l2), 0);
    assert_eq!(server_tbl.accept(l2), None);
}
