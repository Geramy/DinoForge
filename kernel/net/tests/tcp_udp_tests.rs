//! Integration tests for TCP 11-state lifecycle, options, AIMD congestion control, and RTO.

use kernel_net::tcp_udp::{
    DEFAULT_MSS, INITIAL_RTO_NS, TCP_ACK, TCP_PSH, TIME_WAIT_2MSL_NS, TcpConnection, TcpSegment,
    TcpState,
};

#[test]
fn full_11_state_tcp_lifecycle_options_checksum_cwnd_and_rto() {
    let cip = [10, 0, 2, 15];
    let sip = [10, 0, 2, 2];
    let mut client = TcpConnection::new(cip, 45000, sip, 443, 1000);
    let mut server = TcpConnection::new(sip, 443, cip, 45000, 5000);

    assert_eq!(client.state, TcpState::Closed);
    server.listen();
    assert_eq!(server.state, TcpState::Listen);

    let mut b1 = [0u8; 1600];
    let mut b2 = [0u8; 1600];

    let n_syn = client.connect_syn(&mut b1).unwrap();
    assert_eq!(client.state, TcpState::SynSent);
    assert_eq!(n_syn, 28);
    let parsed_syn = TcpSegment::parse(&b1[..n_syn]).unwrap();
    assert_eq!(parsed_syn.mss, Some(DEFAULT_MSS));
    assert_eq!(parsed_syn.wscale, Some(4));

    let mut bad_syn = [0u8; 64];
    bad_syn[..n_syn].copy_from_slice(&b1[..n_syn]);
    bad_syn[16] ^= 0xFF;
    assert!(server.on_segment(&bad_syn[..n_syn], &mut b2).is_none());
    assert_eq!(server.state, TcpState::Listen);

    let n_sa = server.on_segment(&b1[..n_syn], &mut b2).unwrap();
    assert_eq!(server.state, TcpState::SynReceived);
    assert_eq!(server.snd_wscale, 4);

    let n_ack = client.on_segment(&b2[..n_sa], &mut b1).unwrap();
    assert_eq!(client.state, TcpState::Established);
    assert_eq!(client.retx_queue_len(), 0);
    assert!(server.on_segment(&b1[..n_ack], &mut b2).is_none());
    assert_eq!(server.state, TcpState::Established);

    let init_cwnd = client.cwnd;
    let n_data = client.send_data(b"HELLO_TCP_9293", &mut b1).unwrap();
    assert_eq!(client.retx_queue_len(), 1);

    assert!(client.poll_retransmit(500_000_000, &mut b2).is_none());
    let n_retx = client
        .poll_retransmit(INITIAL_RTO_NS + 1, &mut b2)
        .expect("RTO must trigger retransmission");
    assert_eq!(n_retx, n_data);
    assert_eq!(client.cwnd, DEFAULT_MSS as u32);
    assert!(client.ssthresh < 65535);
    assert!(client.rto_ns >= INITIAL_RTO_NS * 2);

    let n_dack = server.on_segment(&b2[..n_retx], &mut b1).unwrap();
    assert!(client.on_segment(&b1[..n_dack], &mut b2).is_none());
    assert_eq!(client.retx_queue_len(), 0);
    assert!(client.cwnd > DEFAULT_MSS as u32);
    assert!(init_cwnd >= DEFAULT_MSS as u32);

    let expected_rcv = server.rcv_nxt;
    let bad_seq_len = TcpSegment::build(
        cip,
        sip,
        45000,
        443,
        client.snd_nxt.wrapping_add(100),
        client.rcv_nxt,
        TCP_PSH | TCP_ACK,
        65535,
        b"OOO",
        &mut b1,
    )
    .unwrap();
    let dup_ack_len = server.on_segment(&b1[..bad_seq_len], &mut b2).unwrap();
    assert_eq!(server.rcv_nxt, expected_rcv);
    assert_eq!(TcpSegment::parse(&b2[..dup_ack_len]).unwrap().ack, expected_rcv);

    let n_fin1 = client.close(&mut b1).unwrap();
    assert_eq!(client.state, TcpState::FinWait1);
    let n_fin1_ack = server.on_segment(&b1[..n_fin1], &mut b2).unwrap();
    assert_eq!(server.state, TcpState::CloseWait);
    assert!(client.on_segment(&b2[..n_fin1_ack], &mut b1).is_none());
    assert_eq!(client.state, TcpState::FinWait2);

    let n_fin2 = server.close(&mut b2).unwrap();
    assert_eq!(server.state, TcpState::LastAck);
    let n_fin2_ack = client.on_segment(&b2[..n_fin2], &mut b1).unwrap();
    assert_eq!(client.state, TcpState::TimeWait);
    assert!(server.on_segment(&b1[..n_fin2_ack], &mut b2).is_none());
    assert_eq!(server.state, TcpState::Closed);

    assert!(
        client
            .poll_retransmit(INITIAL_RTO_NS + TIME_WAIT_2MSL_NS + 100, &mut b1)
            .is_none()
    );
    assert_eq!(client.state, TcpState::Closed);
}

#[test]
fn simultaneous_close_enters_closing_then_time_wait() {
    let cip = [10, 0, 2, 15];
    let sip = [10, 0, 2, 2];
    let mut a = TcpConnection::new(cip, 50001, sip, 50002, 100);
    let mut b = TcpConnection::new(sip, 50002, cip, 50001, 200);
    b.listen();
    let mut s1 = [0u8; 64];
    let mut s2 = [0u8; 64];
    let n = a.connect_syn(&mut s1).unwrap();
    let n = b.on_segment(&s1[..n], &mut s2).unwrap();
    let n = a.on_segment(&s2[..n], &mut s1).unwrap();
    let _ = b.on_segment(&s1[..n], &mut s2);
    assert_eq!(a.state, TcpState::Established);
    assert_eq!(b.state, TcpState::Established);

    let n_fa = a.close(&mut s1).unwrap();
    let n_fb = b.close(&mut s2).unwrap();
    assert_eq!(a.state, TcpState::FinWait1);
    assert_eq!(b.state, TcpState::FinWait1);

    let mut ack_a = [0u8; 64];
    let mut ack_b = [0u8; 64];
    let na = a.on_segment(&s2[..n_fb], &mut ack_a).unwrap();
    let nb = b.on_segment(&s1[..n_fa], &mut ack_b).unwrap();
    assert_eq!(a.state, TcpState::Closing);
    assert_eq!(b.state, TcpState::Closing);

    assert!(a.on_segment(&ack_b[..nb], &mut s1).is_none());
    assert!(b.on_segment(&ack_a[..na], &mut s2).is_none());
    assert_eq!(a.state, TcpState::TimeWait);
    assert_eq!(b.state, TcpState::TimeWait);
}
