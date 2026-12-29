use kernel_hal::{Arch, PlatformDevices};
use kernel_net::dns;
use kernel_net::eth_arp::{ArpPacket, ArpTable, ETH_BROADCAST, ETH_TYPE_ARP, ETH_TYPE_IPV4, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Header, build_icmp_echo};
use kernel_net::tcp_udp::{TCP_FIN, TCP_RST, TcpConnection, TcpSegment, TcpState, build_udp};
use runtime_abi::syscall::Errno;

use super::loopback_irq::wait_poll_cycle;
use super::protocols::reply_arp_if_for_us;

/// Performs live ARP resolution (if needed) + ICMPv4 Echo Request/Reply over the NIC.
pub(super) fn live_icmp_ping<A: Arch, P: PlatformDevices>(
    devs: &mut P,
    mac: [u8; 6],
    local_ip: [u8; 4],
    dst_ip: [u8; 4],
    seq: u16,
    arp_tbl: &mut ArpTable,
) -> Option<usize> {
    let mut rx = [0u8; 1600];

    let dst_mac = match arp_tbl.lookup(dst_ip) {
        Some(m) => m,
        None => {
            let mut arp_frame = [0u8; 60];
            let eth_len = EthHeader::write(ETH_BROADCAST, mac, ETH_TYPE_ARP, &mut arp_frame)?;
            let req = ArpPacket {
                op: 1,
                sender_mac: mac,
                sender_ip: local_ip,
                target_mac: [0; 6],
                target_ip: dst_ip,
            };
            req.encode(&mut arp_frame[eth_len..])?;
            devs.net_tx_frame(&arp_frame).ok()?;

            let mut resolved = None;
            let start_tick = A::now_ns() / 10_000_000;
            let mut last_ticks = start_tick;
            let mut stalled = 0u32;
            'arp_wait: loop {
                while let Ok(Some(n)) = devs.net_rx_poll(&mut rx) {
                    if let Some(eth) = EthHeader::parse(&rx[..n])
                        && eth.ethertype == ETH_TYPE_ARP
                        && let Some(pkt) = ArpPacket::decode(&rx[eth.payload_offset..n])
                    {
                        if pkt.op == 2 && pkt.sender_ip == dst_ip {
                            arp_tbl.insert(dst_ip, pkt.sender_mac);
                            resolved = Some(pkt.sender_mac);
                            break 'arp_wait;
                        }
                        reply_arp_if_for_us(devs, mac, local_ip, pkt);
                    }
                }
                if !wait_poll_cycle::<A>(&mut stalled, &mut last_ticks, start_tick, 200) {
                    break;
                }
            }
            resolved?
        }
    };

    let mut frame = [0u8; 128];
    let eth_len = EthHeader::write(dst_mac, mac, ETH_TYPE_IPV4, &mut frame)?;
    let icmp_len = build_icmp_echo(false, 0xD140, seq, b"dinoforge", &mut frame[eth_len + 20..])?;
    let ip_len = Ipv4Header::write(local_ip, dst_ip, IP_PROTO_ICMP, icmp_len, &mut frame[eth_len..])?;
    devs.net_tx_frame(&frame[..eth_len + ip_len + icmp_len]).ok()?;

    let start_tick = A::now_ns() / 10_000_000;
    let mut last_ticks = start_tick;
    let mut stalled = 0u32;
    loop {
        while let Ok(Some(n)) = devs.net_rx_poll(&mut rx) {
            if let Some(eth) = EthHeader::parse(&rx[..n]) {
                if eth.ethertype == ETH_TYPE_ARP {
                    if let Some(pkt) = ArpPacket::decode(&rx[eth.payload_offset..n]) {
                        reply_arp_if_for_us(devs, mac, local_ip, pkt);
                    }
                } else if eth.ethertype == ETH_TYPE_IPV4
                    && let Some(ip) = Ipv4Header::parse(&rx[eth.payload_offset..n])
                    && ip.proto == IP_PROTO_ICMP
                    && ip.src == dst_ip
                {
                    let icmp_off = eth.payload_offset + ip.ihl_bytes;
                    if n >= icmp_off + 8
                        && rx[icmp_off] == 0
                        && rx[icmp_off + 1] == 0
                        && u16::from_be_bytes([rx[icmp_off + 4], rx[icmp_off + 5]]) == 0xD140
                        && u16::from_be_bytes([rx[icmp_off + 6], rx[icmp_off + 7]]) == seq
                    {
                        return Some(ip.total_len as usize);
                    }
                }
            }
        }
        if !wait_poll_cycle::<A>(&mut stalled, &mut last_ticks, start_tick, 200) {
            break;
        }
    }
    None
}

pub(super) fn resolve_arp<A: Arch, P: PlatformDevices>(
    devs: &mut P,
    mac: [u8; 6],
    local_ip: [u8; 4],
    next_hop: [u8; 4],
    arp_tbl: &mut ArpTable,
) -> Option<[u8; 6]> {
    if let Some(m) = arp_tbl.lookup(next_hop) {
        return Some(m);
    }
    let mut arp_frame = [0u8; 60];
    let eth_len = EthHeader::write(ETH_BROADCAST, mac, ETH_TYPE_ARP, &mut arp_frame)?;
    let req = ArpPacket {
        op: 1,
        sender_mac: mac,
        sender_ip: local_ip,
        target_mac: [0; 6],
        target_ip: next_hop,
    };
    req.encode(&mut arp_frame[eth_len..])?;
    devs.net_tx_frame(&arp_frame).ok()?;
    let mut rx = [0u8; 1600];
    let start_tick = A::now_ns() / 10_000_000;
    let mut last_ticks = start_tick;
    let mut stalled = 0u32;
    loop {
        while let Ok(Some(n)) = devs.net_rx_poll(&mut rx) {
            if let Some(eth) = EthHeader::parse(&rx[..n])
                && eth.ethertype == ETH_TYPE_ARP
                && let Some(pkt) = ArpPacket::decode(&rx[eth.payload_offset..n])
            {
                if pkt.op == 2 && pkt.sender_ip == next_hop {
                    arp_tbl.insert(next_hop, pkt.sender_mac);
                    return Some(pkt.sender_mac);
                }
                reply_arp_if_for_us(devs, mac, local_ip, pkt);
            }
        }
        if !wait_poll_cycle::<A>(&mut stalled, &mut last_ticks, start_tick, 200) {
            break;
        }
    }
    None
}

pub(super) fn send_tcp_frame<P: PlatformDevices>(
    devs: &mut P,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    local_ip: [u8; 4],
    dst_ip: [u8; 4],
    tcp_seg: &[u8],
) -> bool {
    let mut frame = [0u8; 1518];
    let Some(eth_len) = EthHeader::write(dst_mac, src_mac, ETH_TYPE_IPV4, &mut frame) else {
        return false;
    };
    let Some(ip_len) =
        Ipv4Header::write(local_ip, dst_ip, IP_PROTO_TCP, tcp_seg.len(), &mut frame[eth_len..])
    else {
        return false;
    };
    let total = eth_len + ip_len + tcp_seg.len();
    if total > frame.len() {
        return false;
    }
    frame[eth_len + ip_len..total].copy_from_slice(tcp_seg);
    devs.net_tx_frame(&frame[..total]).is_ok()
}

/// Live RFC 9293 TCP connect -> send -> recv over the NIC (`Err(Perm)` = live remote RST,
/// `Err(Busy)` = timeout, `>= 0` = bytes received).
#[allow(clippy::too_many_arguments)]
pub(super) fn live_tcp_exchange<A: Arch, P: PlatformDevices>(
    devs: &mut P,
    mac: [u8; 6],
    local_ip: [u8; 4],
    gw_ip: [u8; 4],
    dst_ip: [u8; 4],
    dst_port: u16,
    tx: &[u8],
    rx_out: &mut [u8],
    arp_tbl: &mut ArpTable,
) -> isize {
    let next_hop = if dst_ip[0..3] == local_ip[0..3] || gw_ip == [0; 4] {
        dst_ip
    } else {
        gw_ip
    };
    let Some(dst_mac) = resolve_arp::<A, P>(devs, mac, local_ip, next_hop, arp_tbl) else {
        return Errno::Busy as isize;
    };

    let local_port = 49152u16.wrapping_add((A::timer_ticks() as u16) & 0x3FFF);
    let mut conn = TcpConnection::new(local_ip, local_port, dst_ip, dst_port, 0xD140_1000);
    let mut seg = [0u8; 1200];
    let Some(syn_len) = conn.connect_syn(&mut seg) else {
        return Errno::Inval as isize;
    };
    if !send_tcp_frame(devs, dst_mac, mac, local_ip, dst_ip, &seg[..syn_len]) {
        return Errno::Busy as isize;
    }

    let mut rx_frame = [0u8; 1600];
    let mut rx_total = 0usize;
    let mut sent_data = false;
    let start_tick = A::now_ns() / 10_000_000;
    let mut last_ticks = start_tick;
    let mut last_rx_tick = start_tick;
    let mut stalled = 0u32;

    loop {
        while let Ok(Some(n)) = devs.net_rx_poll(&mut rx_frame) {
            if let Some(eth) = EthHeader::parse(&rx_frame[..n]) {
                if eth.ethertype == ETH_TYPE_ARP {
                    if let Some(pkt) = ArpPacket::decode(&rx_frame[eth.payload_offset..n]) {
                        reply_arp_if_for_us(devs, mac, local_ip, pkt);
                    }
                } else if eth.ethertype == ETH_TYPE_IPV4
                    && let Some(ip) = Ipv4Header::parse(&rx_frame[eth.payload_offset..n])
                    && ip.proto == IP_PROTO_TCP
                    && ip.src == dst_ip
                {
                    let tcp_off = eth.payload_offset + ip.ihl_bytes;
                    let tcp_end = (eth.payload_offset + (ip.total_len as usize)).min(n);
                    if tcp_end > tcp_off
                        && let Some(parsed) = TcpSegment::parse(&rx_frame[tcp_off..tcp_end])
                        && parsed.dst_port == local_port
                        && parsed.src_port == dst_port
                    {
                        if (parsed.flags & TCP_RST) != 0 {
                            return if rx_total > 0 {
                                rx_total as isize
                            } else {
                                Errno::Perm as isize
                            };
                        }
                        let raw_tcp = &rx_frame[tcp_off..tcp_end];
                        let mut reply = [0u8; 128];
                        if let Some(rep_len) = conn.on_segment(raw_tcp, &mut reply) {
                            let _ = send_tcp_frame(
                                devs,
                                dst_mac,
                                mac,
                                local_ip,
                                dst_ip,
                                &reply[..rep_len],
                            );
                        }
                        if conn.state == TcpState::Established && !sent_data {
                            sent_data = true;
                            if !tx.is_empty()
                                && let Some(dlen) = conn.send_data(tx, &mut seg)
                            {
                                let _ = send_tcp_frame(
                                    devs,
                                    dst_mac,
                                    mac,
                                    local_ip,
                                    dst_ip,
                                    &seg[..dlen],
                                );
                            }
                        }
                        let payload = &raw_tcp[parsed.payload_off..];
                        if !payload.is_empty() {
                            let copy = payload.len().min(rx_out.len().saturating_sub(rx_total));
                            if copy > 0 {
                                rx_out[rx_total..rx_total + copy].copy_from_slice(&payload[..copy]);
                                rx_total += copy;
                                last_rx_tick = A::now_ns() / 10_000_000;
                            }
                        }
                        if (parsed.flags & TCP_FIN) != 0 || rx_total >= rx_out.len() {
                            return rx_total as isize;
                        }
                    }
                }
            }
        }
        let now = A::now_ns() / 10_000_000;
        if rx_total > 0 && now.wrapping_sub(last_rx_tick) >= 20 {
            break;
        }
        if !wait_poll_cycle::<A>(&mut stalled, &mut last_ticks, start_tick, 350) {
            break;
        }
    }
    if rx_total > 0 {
        rx_total as isize
    } else {
        Errno::Busy as isize
    }
}

/// Performs a live RFC 1035 UDP DNS A-record query over the NIC to `dns_ip:53`.
pub(super) fn live_dns_lookup<A: Arch, P: PlatformDevices>(
    devs: &mut P,
    mac: [u8; 6],
    local_ip: [u8; 4],
    dns_ip: [u8; 4],
    hostname: &str,
    arp_tbl: &mut ArpTable,
) -> Option<[u8; 4]> {
    let dst_mac = resolve_arp::<A, P>(devs, mac, local_ip, dns_ip, arp_tbl)?;
    let txid = 0xD140u16 ^ (A::timer_ticks() as u16);
    let src_port = 53000u16.wrapping_add((A::timer_ticks() as u16) & 0x0FFF);
    let mut dns_q = [0u8; 256];
    let qlen = dns::build_a_query(txid, hostname, &mut dns_q)?;

    let mut frame = [0u8; 512];
    let eth_len = EthHeader::write(dst_mac, mac, ETH_TYPE_IPV4, &mut frame)?;
    let udp_len = build_udp(
        local_ip,
        dns_ip,
        src_port,
        dns::DNS_PORT,
        &dns_q[..qlen],
        &mut frame[eth_len + 20..],
    )?;
    let ip_len = Ipv4Header::write(local_ip, dns_ip, IP_PROTO_UDP, udp_len, &mut frame[eth_len..])?;
    let total_len = eth_len + ip_len + udp_len;
    devs.net_tx_frame(&frame[..total_len]).ok()?;

    let start_tick = A::now_ns() / 10_000_000;
    let mut last_ticks = start_tick;
    let mut stalled = 0u32;
    let mut retried = false;
    let mut rx = [0u8; 1600];
    loop {
        while let Ok(Some(n)) = devs.net_rx_poll(&mut rx) {
            if let Some(eth) = EthHeader::parse(&rx[..n])
                && eth.ethertype == ETH_TYPE_IPV4
                && let Some(ip) = Ipv4Header::parse(&rx[eth.payload_offset..n])
                && ip.proto == IP_PROTO_UDP
            {
                let udp_off = eth.payload_offset + ip.ihl_bytes;
                if n >= udp_off + 8 {
                    let dst_port = u16::from_be_bytes([rx[udp_off + 2], rx[udp_off + 3]]);
                    if dst_port == src_port
                        && let Some(addr) = dns::parse_a_response(&rx[udp_off + 8..n], txid)
                    {
                        return Some(addr);
                    }
                }
            }
        }
        let elapsed = (A::now_ns() / 10_000_000).wrapping_sub(start_tick);
        if !retried && elapsed >= 100 {
            retried = true;
            let _ = devs.net_tx_frame(&frame[..total_len]);
        }
        if !wait_poll_cycle::<A>(&mut stalled, &mut last_ticks, start_tick, 300) {
            break;
        }
    }
    None
}

