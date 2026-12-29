//! Synthetic Ethernet + IPv4 + L4 test packet builders for VPP / NAT self-tests.

use super::packet::{MAX_PKT_BYTES, PacketSlot};
use crate::ipv4_icmp::{
    IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Header, build_icmp_echo, internet_checksum,
    transport_checksum,
};

/// Builds a synthetic Ethernet + IPv4 + UDP + payload packet with valid IPv4 & UDP checksums
/// for VPP / Protocol Studio / NAT self-tests.
pub fn build_test_udp_packet(dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> PacketSlot {
    let mut slot = PacketSlot::empty();
    let total_len = 14 + 20 + 8 + payload.len();
    if total_len > MAX_PKT_BYTES {
        return slot;
    }
    let src_ip = [10, 0, 0, 10];
    slot.data[12] = 0x08;
    slot.data[13] = 0x00;
    let ip_len = (20 + 8 + payload.len()) as u16;
    slot.data[14] = 0x45;
    slot.data[16..18].copy_from_slice(&ip_len.to_be_bytes());
    slot.data[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
    slot.data[22] = 64;
    slot.data[23] = IP_PROTO_UDP;
    slot.data[26..30].copy_from_slice(&src_ip);
    slot.data[30..34].copy_from_slice(&dst_ip);
    let ip_csum = internet_checksum(&slot.data[14..34]);
    slot.data[24..26].copy_from_slice(&ip_csum.to_be_bytes());

    let udp_len = (8 + payload.len()) as u16;
    slot.data[34..36].copy_from_slice(&40000u16.to_be_bytes());
    slot.data[36..38].copy_from_slice(&dst_port.to_be_bytes());
    slot.data[38..40].copy_from_slice(&udp_len.to_be_bytes());
    slot.data[40..42].copy_from_slice(&0u16.to_be_bytes());
    slot.data[42..42 + payload.len()].copy_from_slice(payload);
    let mut udp_csum = transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, &slot.data[34..total_len]);
    if udp_csum == 0 {
        udp_csum = 0xFFFF;
    }
    slot.data[40..42].copy_from_slice(&udp_csum.to_be_bytes());
    slot.len = total_len as u16;
    slot
}

/// Builds a synthetic Ethernet + IPv4 + TCP + payload packet with valid IPv4 & TCP checksums.
pub fn build_test_tcp_packet(dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> PacketSlot {
    let mut slot = PacketSlot::empty();
    let total_len = 14 + 20 + 20 + payload.len();
    if total_len > MAX_PKT_BYTES {
        return slot;
    }
    let src_ip = [10, 0, 0, 10];
    slot.data[12] = 0x08;
    slot.data[13] = 0x00;
    let _ = Ipv4Header::write(src_ip, dst_ip, IP_PROTO_TCP, 20 + payload.len(), &mut slot.data[14..]);
    slot.data[34..36].copy_from_slice(&41000u16.to_be_bytes());
    slot.data[36..38].copy_from_slice(&dst_port.to_be_bytes());
    slot.data[46] = 5 << 4;
    slot.data[47] = 0x18; // PSH | ACK
    slot.data[48..50].copy_from_slice(&65535u16.to_be_bytes());
    slot.data[54..54 + payload.len()].copy_from_slice(payload);
    let tcp_csum = transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, &slot.data[34..total_len]);
    slot.data[50..52].copy_from_slice(&tcp_csum.to_be_bytes());
    slot.len = total_len as u16;
    slot
}

/// Builds a synthetic Ethernet + IPv4 + ICMP Echo Request packet.
pub fn build_test_icmp_packet(dst_ip: [u8; 4], payload: &[u8]) -> PacketSlot {
    let mut slot = PacketSlot::empty();
    let total_len = 14 + 20 + 8 + payload.len();
    if total_len > MAX_PKT_BYTES {
        return slot;
    }
    slot.data[12] = 0x08;
    slot.data[13] = 0x00;
    let icmp_len = build_icmp_echo(false, 1, 1, payload, &mut slot.data[34..]).unwrap_or(0);
    let _ = Ipv4Header::write([10, 0, 0, 10], dst_ip, IP_PROTO_ICMP, icmp_len, &mut slot.data[14..]);
    slot.len = (14 + 20 + icmp_len) as u16;
    slot
}
