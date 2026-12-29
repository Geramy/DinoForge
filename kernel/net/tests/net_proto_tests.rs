//! Integration tests for RFC 1035 DNS codec and IPv4/ICMP checksum + incremental RFC 1624.

use kernel_net::dns::{DNS_CLASS_IN, DNS_TYPE_A, build_a_query, parse_a_response};
use kernel_net::ipv4_icmp::{
    IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Header, rfc1624_adjust_ip4, rfc1624_adjust_u16,
    transport_checksum, verify_ipv4_checksum,
};

#[test]
fn build_a_query_encodes_rfc1035_header_and_qname() {
    let mut buf = [0u8; 64];
    let len = build_a_query(0x1234, "example.com", &mut buf).expect("query should encode");

    let expected: [u8; 29] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
        3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
    ];

    assert_eq!(len, expected.len());
    assert_eq!(&buf[..len], &expected);
}

#[test]
fn build_a_query_handles_trailing_dot_and_rejects_invalid_inputs() {
    let mut buf = [0u8; 64];
    let mut buf_dot = [0u8; 64];
    let n1 = build_a_query(0xABCD, "api.dinoforge.org", &mut buf).unwrap();
    let n2 = build_a_query(0xABCD, "api.dinoforge.org.", &mut buf_dot).unwrap();
    assert_eq!(n1, n2);
    assert_eq!(&buf[..n1], &buf_dot[..n2]);

    assert_eq!(build_a_query(1, "", &mut buf), None);
    assert_eq!(build_a_query(1, ".", &mut buf), None);
    assert_eq!(build_a_query(1, "bad..host", &mut buf), None);
    let mut tiny = [0u8; 16];
    assert_eq!(build_a_query(1, "example.com", &mut tiny), None);
}

#[test]
fn round_trip_query_and_compressed_a_response() {
    let txid = 0xCAFE;
    let mut pkt = [0u8; 128];
    let qlen = build_a_query(txid, "example.com", &mut pkt).unwrap();

    pkt[2] = 0x81;
    pkt[3] = 0x80;
    pkt[6..8].copy_from_slice(&2u16.to_be_bytes());

    let mut pos = qlen;
    pkt[pos..pos + 2].copy_from_slice(&[0xC0, 0x0C]);
    pos += 2;
    pkt[pos..pos + 2].copy_from_slice(&5u16.to_be_bytes());
    pkt[pos + 2..pos + 4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pkt[pos + 4..pos + 8].copy_from_slice(&300u32.to_be_bytes());
    pkt[pos + 8..pos + 10].copy_from_slice(&6u16.to_be_bytes());
    pos += 10;
    let cname_rdata_off = pos;
    pkt[pos..pos + 6].copy_from_slice(&[3, b'c', b'd', b'n', 0xC0, 0x0C]);
    pos += 6;

    pkt[pos] = 0xC0;
    pkt[pos + 1] = cname_rdata_off as u8;
    pos += 2;
    pkt[pos..pos + 2].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
    pkt[pos + 2..pos + 4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pkt[pos + 4..pos + 8].copy_from_slice(&60u32.to_be_bytes());
    pkt[pos + 8..pos + 10].copy_from_slice(&4u16.to_be_bytes());
    pos += 10;
    pkt[pos..pos + 4].copy_from_slice(&[93, 184, 216, 34]);
    pos += 4;

    assert_eq!(parse_a_response(&pkt[..pos], txid), Some([93, 184, 216, 34]));
    assert_eq!(parse_a_response(&pkt[..pos], txid ^ 1), None);
}

#[test]
fn parse_a_response_rejects_queries_errors_and_truncation() {
    let mut pkt = [0u8; 64];
    let qlen = build_a_query(0x4242, "example.com", &mut pkt).unwrap();
    assert_eq!(parse_a_response(&pkt[..qlen], 0x4242), None);

    pkt[2] = 0x81;
    pkt[3] = 0x83;
    pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(parse_a_response(&pkt[..qlen], 0x4242), None);

    pkt[3] = 0x80;
    let mut pos = qlen;
    pkt[pos..pos + 2].copy_from_slice(&[0xC0, 0x0C]);
    pos += 2;
    pkt[pos..pos + 2].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
    pkt[pos + 2..pos + 4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pkt[pos + 4..pos + 8].copy_from_slice(&120u32.to_be_bytes());
    pkt[pos + 8..pos + 10].copy_from_slice(&4u16.to_be_bytes());
    pos += 10;
    pkt[pos..pos + 4].copy_from_slice(&[10, 0, 2, 15]);
    pos += 4;

    assert_eq!(parse_a_response(&pkt[..pos], 0x4242), Some([10, 0, 2, 15]));
    assert_eq!(parse_a_response(&pkt[..pos - 1], 0x4242), None);
    assert_eq!(parse_a_response(&pkt[..8], 0x4242), None);
}

#[test]
fn ipv4_checksum_verification_and_incrementing_id() {
    let mut buf1 = [0u8; 40];
    let mut buf2 = [0u8; 40];
    assert_eq!(
        Ipv4Header::write([10, 0, 2, 15], [10, 0, 2, 2], IP_PROTO_UDP, 16, &mut buf1),
        Some(20)
    );
    assert_eq!(
        Ipv4Header::write([10, 0, 2, 15], [10, 0, 2, 2], IP_PROTO_UDP, 16, &mut buf2),
        Some(20)
    );

    assert!(verify_ipv4_checksum(&buf1[..20]));
    let h1 = Ipv4Header::parse(&buf1[..36]).expect("valid ipv4 header");
    let h2 = Ipv4Header::parse(&buf2[..36]).expect("valid ipv4 header");
    assert_eq!(h2.id, h1.id.wrapping_add(1));
    assert_eq!(h1.ttl, 64);

    buf1[19] ^= 0x01;
    assert!(!verify_ipv4_checksum(&buf1[..20]));
    assert!(Ipv4Header::parse(&buf1[..36]).is_none());
}

#[test]
fn rfc1624_incremental_update_matches_full_recompute() {
    let old_src = [10, 0, 0, 10];
    let new_src = [203, 0, 113, 77];
    let dst = [172, 16, 1, 9];
    let mut tcp = [0u8; 24];
    tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[20..24].copy_from_slice(b"TEST");
    let orig_csum = transport_checksum(old_src, dst, IP_PROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&orig_csum.to_be_bytes());

    let mut inc = rfc1624_adjust_ip4(orig_csum, old_src, new_src, false);
    inc = rfc1624_adjust_u16(inc, 40000, 60000, false);

    tcp[0..2].copy_from_slice(&60000u16.to_be_bytes());
    tcp[16..18].copy_from_slice(&0u16.to_be_bytes());
    let full = transport_checksum(new_src, dst, IP_PROTO_TCP, &tcp);
    assert_eq!(inc, full);
}
