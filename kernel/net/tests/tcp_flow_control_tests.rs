//! Flow-control, `rcv_wnd` clamping, zero-loss overflow rejection, window-update pure ACK,
//! and bounded OOO reassembly tests for `kernel-net` (`dinoforge/kernel/net`).

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use kernel_hal::HalError;
use kernel_net::eth_arp::ArpTable;
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::sockets::{SOCKET_RX_BUF_SIZE, SocketTable};
use kernel_net::tcp_udp::{TCP_ACK, TCP_FIN, TCP_PSH, TcpSegment, TcpState};

struct BurstNic {
    mac: [u8; 6],
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl BurstNic {
    fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

impl NetDevice for BurstNic {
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

fn handshake_pair(tbl: &mut SocketTable) -> (usize, usize) {
    let client_ip = [10, 0, 2, 15];
    let server_ip = [10, 0, 2, 2];
    let c = tbl.alloc_tcp(client_ip, 50000, server_ip, 443, 1000).unwrap();
    let s = tbl.alloc_tcp(server_ip, 443, client_ip, 0, 5000).unwrap();
    tbl.get_mut(s).unwrap().conn.listen();

    let mut b1 = [0u8; 64];
    let mut b2 = [0u8; 64];
    let n_syn = tbl.get_mut(c).unwrap().conn.connect_syn(&mut b1).unwrap();
    let n_sa = tbl
        .get_mut(s)
        .unwrap()
        .on_tcp_segment(&b1[..n_syn], &mut b2)
        .unwrap();
    let n_ack = tbl
        .get_mut(c)
        .unwrap()
        .on_tcp_segment(&b2[..n_sa], &mut b1)
        .unwrap();
    assert!(
        tbl.get_mut(s)
            .unwrap()
            .on_tcp_segment(&b1[..n_ack], &mut b2)
            .is_none()
    );
    assert_eq!(tbl.get(c).unwrap().conn.state, TcpState::Established);
    assert_eq!(tbl.get(s).unwrap().conn.state, TcpState::Established);
    assert_eq!(tbl.get(c).unwrap().conn.rcv_wscale, 4);
    assert_eq!(tbl.get(s).unwrap().conn.rcv_wscale, 4);
    (c, s)
}

#[test]
fn one_mib_stream_with_slow_drain_never_overflows_or_acks_dropped_bytes() {
    assert!(SOCKET_RX_BUF_SIZE >= 512 * 1024);

    let mut tbl = SocketTable::new();
    let (client_idx, server_idx) = handshake_pair(&mut tbl);
    let client_ip = [10, 0, 2, 15];
    let server_ip = [10, 0, 2, 2];

    const TOTAL_BYTES: usize = 1024 * 1024;
    let mut expected = vec![0u8; TOTAL_BYTES];
    for (i, b) in expected.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(131) ^ (i >> 8)) & 0xFF) as u8;
    }

    let mut received = Vec::with_capacity(TOTAL_BYTES);
    let mut send_off = 0usize;
    let mut peer_seq = tbl.get(client_idx).unwrap().conn.snd_nxt;
    let peer_ack = tbl.get(client_idx).unwrap().conn.rcv_nxt;
    let mut seg_buf = [0u8; 1600];
    let mut reply_buf = [0u8; 128];
    let mut overflow_rejects = 0usize;
    let mut window_updates_sent = 0usize;

    let mut drain_toggle = 0usize;
    while send_off < TOTAL_BYTES {
        let is_final = send_off + 1460 >= TOTAL_BYTES;
        let chunk_len = if is_final {
            TOTAL_BYTES - send_off
        } else {
            1460
        };
        let flags = if is_final {
            TCP_PSH | TCP_ACK | TCP_FIN
        } else {
            TCP_PSH | TCP_ACK
        };
        let seg_len = TcpSegment::build(
            client_ip,
            server_ip,
            50000,
            443,
            peer_seq,
            peer_ack,
            flags,
            65535,
            &expected[send_off..send_off + chunk_len],
            &mut seg_buf,
        )
        .unwrap();

        let pre_nxt = tbl.get(server_idx).unwrap().conn.rcv_nxt;
        let pre_free = tbl.get(server_idx).unwrap().rx_free();
        let rep_len = tbl
            .get_mut(server_idx)
            .unwrap()
            .on_tcp_segment(&seg_buf[..seg_len], &mut reply_buf)
            .expect("receiver must emit ACK or dup-ACK");
        let rep = TcpSegment::parse(&reply_buf[..rep_len]).unwrap();

        let slot = tbl.get(server_idx).unwrap();
        let expected_wnd = ((slot.rx_free() >> slot.conn.rcv_wscale as usize).min(65535)) as u16;
        assert_eq!(slot.conn.rcv_wnd, expected_wnd);
        assert_eq!(rep.window, expected_wnd);

        if pre_free < chunk_len {
            // Must NOT advance rcv_nxt, must NOT drop bytes, and must NOT consume FIN!
            overflow_rejects += 1;
            assert_eq!(slot.conn.rcv_nxt, pre_nxt);
            assert_eq!(rep.ack, pre_nxt);
            assert_eq!(slot.conn.state, TcpState::Established);
            assert!(slot.window_update_needed);

            // Drain slowly in alternating 2 KiB / 4 KiB reads until window reopens (>= 16 KiB).
            while tbl.get(server_idx).unwrap().rx_free() < 16_384 {
                let mut tmp = vec![0u8; if drain_toggle % 2 == 0 { 2048 } else { 4096 }];
                drain_toggle += 1;
                let n = tbl.get_mut(server_idx).unwrap().pop_rx(&mut tmp);
                assert!(n > 0);
                received.extend_from_slice(&tmp[..n]);
            }
            let ack_len = tbl
                .get_mut(server_idx)
                .unwrap()
                .take_window_update_ack(&mut reply_buf)
                .expect("window reopening must emit pure window-update ACK");
            let win_ack = TcpSegment::parse(&reply_buf[..ack_len]).unwrap();
            assert_eq!(win_ack.ack, pre_nxt);
            assert!(win_ack.window >= (16_384 >> 4) as u16);
            window_updates_sent += 1;
            // Peer retransmits the un-ACKed `send_off` segment next iteration!
        } else {
            let expected_nxt = pre_nxt
                .wrapping_add(chunk_len as u32)
                .wrapping_add(if is_final { 1 } else { 0 });
            assert_eq!(slot.conn.rcv_nxt, expected_nxt);
            assert_eq!(rep.ack, expected_nxt);
            peer_seq = peer_seq.wrapping_add(chunk_len as u32);
            send_off += chunk_len;

            // Drain slowly (1 KiB every 4th packet) so the 512 KiB RX ring actually fills & backpressures!
            if send_off < TOTAL_BYTES && (send_off / 1460) % 4 == 0 {
                let mut tmp = [0u8; 1024];
                let n = tbl.get_mut(server_idx).unwrap().pop_rx(&mut tmp);
                received.extend_from_slice(&tmp[..n]);
            }
        }
    }

    assert!(overflow_rejects > 0, "expected RX ring backpressure to occur");
    assert!(window_updates_sent > 0, "expected window-update pure ACKs");
    assert_eq!(tbl.get(server_idx).unwrap().conn.state, TcpState::CloseWait);

    let mut tail_buf = [0u8; 4096];
    loop {
        let n = tbl.get_mut(server_idx).unwrap().pop_rx(&mut tail_buf);
        if n == 0 {
            break;
        }
        received.extend_from_slice(&tail_buf[..n]);
    }

    assert_eq!(received.len(), TOTAL_BYTES);
    assert_eq!(received, expected, "1 MiB stream had missing or corrupted bytes");
}

#[test]
fn out_of_order_burst_reassembly_and_drive_nic_window_update() {
    let mut tbl = SocketTable::new();
    let (client_idx, server_idx) = handshake_pair(&mut tbl);
    let client_ip = [10, 0, 2, 15];
    let server_ip = [10, 0, 2, 2];

    let base_seq = tbl.get(client_idx).unwrap().conn.snd_nxt;
    let peer_ack = tbl.get(client_idx).unwrap().conn.rcv_nxt;
    let mut s1 = [0u8; 128];
    let mut s2 = [0u8; 128];
    let mut s3 = [0u8; 128];
    let n1 = TcpSegment::build(client_ip, server_ip, 50000, 443, base_seq, peer_ack, TCP_PSH | TCP_ACK, 65535, b"PART1-", &mut s1).unwrap();
    let n2 = TcpSegment::build(client_ip, server_ip, 50000, 443, base_seq + 6, peer_ack, TCP_PSH | TCP_ACK, 65535, b"PART2-", &mut s2).unwrap();
    let n3 = TcpSegment::build(client_ip, server_ip, 50000, 443, base_seq + 12, peer_ack, TCP_PSH | TCP_ACK | TCP_FIN, 65535, b"PART3", &mut s3).unwrap();

    let mut reply = [0u8; 64];
    // Deliver PART3 and PART2 out of order first -> dup-ACKs for `base_seq`.
    let r3 = tbl.get_mut(server_idx).unwrap().on_tcp_segment(&s3[..n3], &mut reply).unwrap();
    assert_eq!(TcpSegment::parse(&reply[..r3]).unwrap().ack, base_seq);
    assert_eq!(tbl.get(server_idx).unwrap().rx_available(), 0);

    let r2 = tbl.get_mut(server_idx).unwrap().on_tcp_segment(&s2[..n2], &mut reply).unwrap();
    assert_eq!(TcpSegment::parse(&reply[..r2]).unwrap().ack, base_seq);
    assert_eq!(tbl.get(server_idx).unwrap().rx_available(), 0);

    // Now deliver PART1 -> drains PART1 + PART2 + PART3 + FIN in one cumulative ACK!
    let r1 = tbl.get_mut(server_idx).unwrap().on_tcp_segment(&s1[..n1], &mut reply).unwrap();
    let cum_ack = TcpSegment::parse(&reply[..r1]).unwrap();
    assert_eq!(cum_ack.ack, base_seq + 18); // 6 + 6 + 5 + 1(FIN)
    assert_eq!(tbl.get(server_idx).unwrap().conn.state, TcpState::CloseWait);

    let mut out = [0u8; 32];
    let got = tbl.get_mut(server_idx).unwrap().pop_rx(&mut out);
    assert_eq!(&out[..got], b"PART1-PART2-PART3");

    // Verify drive_nic automatically emits a pure window-update ACK after pop_rx reopens window.
    let mut nic = BurstNic::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x99]);
    let mut arp = ArpTable::new();
    arp.insert(client_ip, [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    tbl.get_mut(server_idx).unwrap().window_update_needed = true;
    let stats = tbl.drive_nic(&mut nic, server_ip, &mut arp, 10_000);
    assert_eq!(stats.tx_frames, 1);
    assert!(!tbl.get(server_idx).unwrap().window_update_needed);
}

#[test]
fn socket_slot_peek_rx_is_nondestructive_across_wraparound() {
    let mut tbl = SocketTable::new();
    let idx = tbl
        .alloc_udp([10, 0, 2, 15], 50_000, [10, 0, 2, 3], 53)
        .unwrap();
    {
        let slot = tbl.get_mut(idx).unwrap();
        slot.set_limits(4096, 4096, 4);
        // Advance rx_head near the end of the 4096-byte ring so subsequent push_rx wraps around.
        let fill = vec![0xAAu8; 4080];
        assert_eq!(slot.push_rx(&fill), 4080);
        let mut discard = vec![0u8; 4080];
        assert_eq!(slot.pop_rx(&mut discard), 4080);
        assert_eq!(slot.rx_available(), 0);
        // Now push 32 bytes while rx_head == 0 (Wait: pop_rx resets rx_head=0 when rx_len==0; leave 4 bytes!)
        assert_eq!(slot.push_rx(&fill[..4080]), 4080);
        assert_eq!(slot.pop_rx(&mut discard[..4076]), 4076);
        assert_eq!(slot.rx_available(), 4);

        let wrapped = b"0123456789ABCDEF";
        assert_eq!(slot.push_rx(wrapped), wrapped.len());
        assert_eq!(slot.rx_available(), 20);
    }

    let mut peek_a = [0u8; 10];
    let mut peek_b = [0u8; 20];
    {
        let slot = tbl.get(idx).unwrap();
        assert_eq!(slot.peek_rx(&mut peek_a), 10);
        assert_eq!(&peek_a[..4], &[0xAA; 4]);
        assert_eq!(&peek_a[4..10], b"012345");
        assert_eq!(slot.rx_available(), 20);
        assert_eq!(slot.peek_rx(&mut peek_b), 20);
        assert_eq!(&peek_b[..4], &[0xAA; 4]);
        assert_eq!(&peek_b[4..], b"0123456789ABCDEF");
        assert_eq!(slot.rx_available(), 20);
    }

    let mut drained = [0u8; 20];
    assert_eq!(tbl.get_mut(idx).unwrap().pop_rx(&mut drained), 20);
    assert_eq!(drained, peek_b);
    assert_eq!(tbl.get(idx).unwrap().rx_available(), 0);
}
