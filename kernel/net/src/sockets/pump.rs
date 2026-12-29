//! Live Ethernet NIC RX/TX pump driving ARP, ICMP Echo, UDP, and TCP sockets.

use super::config::{DriveStats, SocketProto};
use super::table::SocketTable;
use crate::eth_arp::{ArpPacket, ArpTable, ETH_BROADCAST, ETH_TYPE_ARP, ETH_TYPE_IPV4, EthHeader};
use crate::ipv4_icmp::{IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Header, build_icmp_echo};
use crate::nic::NetDevice;
use crate::tcp_udp::{TCP_SYN, TcpSegment, TcpState, build_udp, verify_udp_checksum};

impl SocketTable {
    /// Pumps live Ethernet frames between `nic` and all open sockets in this table:
    /// 1. Polls incoming frames from `nic.rx_poll` (ARP, ICMP Echo, UDP, TCP including listener accept)
    /// 2. Transmits queued outbound SYNs, UDP datagrams, TCP TX buffers, FINs, and RTO retransmits!
    pub fn drive_nic<N: NetDevice>(
        &mut self,
        nic: &mut N,
        local_ip: [u8; 4],
        arp: &mut ArpTable,
        now_ns: u64,
    ) -> DriveStats {
        let mut stats = DriveStats::default();
        let local_mac = nic.mac_addr();
        let mut rx_frame = [0u8; 2048];
        let mut tx_frame = [0u8; 2048];

        let rx_batch = self.limits.rx_batch_limit.max(1);
        for _ in 0..rx_batch {
            let Ok(Some(n)) = nic.rx_poll(&mut rx_frame) else {
                break;
            };
            stats.rx_frames += 1;
            self.process_rx_frame(
                nic,
                local_ip,
                local_mac,
                arp,
                &rx_frame[..n],
                &mut tx_frame,
                &mut stats,
            );
        }

        self.pump_outbound(nic, local_ip, local_mac, arp, now_ns, &mut tx_frame, &mut stats);
        stats
    }

    #[allow(clippy::too_many_arguments)]
    fn process_rx_frame<N: NetDevice>(
        &mut self,
        nic: &mut N,
        local_ip: [u8; 4],
        local_mac: [u8; 6],
        arp: &mut ArpTable,
        frame: &[u8],
        tx_frame: &mut [u8; 2048],
        stats: &mut DriveStats,
    ) {
        let Some(eth) = EthHeader::parse(frame) else {
            return;
        };
        match eth.ethertype {
            ETH_TYPE_ARP => {
                if let Some(pkt) = ArpPacket::decode(&frame[eth.payload_offset..]) {
                    arp.insert(pkt.sender_ip, pkt.sender_mac);
                    if pkt.op == 1 && pkt.target_ip == local_ip {
                        let reply = ArpPacket {
                            op: 2,
                            sender_mac: local_mac,
                            sender_ip: local_ip,
                            target_mac: pkt.sender_mac,
                            target_ip: pkt.sender_ip,
                        };
                        if let Some(el) =
                            EthHeader::write(pkt.sender_mac, local_mac, ETH_TYPE_ARP, tx_frame)
                            && let Some(al) = reply.encode(&mut tx_frame[el..])
                            && nic.tx_frame(&tx_frame[..el + al]).is_ok()
                        {
                            stats.arp_replies += 1;
                            stats.tx_frames += 1;
                        }
                    }
                }
            }
            ETH_TYPE_IPV4 => {
                let Some(ip) = Ipv4Header::parse(&frame[eth.payload_offset..]) else {
                    return;
                };
                arp.insert(ip.src, eth.src);
                if ip.dst != local_ip && ip.dst != [255, 255, 255, 255] {
                    return;
                }
                let l4_start = eth.payload_offset + ip.ihl_bytes;
                let l4_end = (eth.payload_offset + (ip.total_len as usize)).min(frame.len());
                if l4_end <= l4_start {
                    return;
                }
                let l4 = &frame[l4_start..l4_end];
                match ip.proto {
                    IP_PROTO_ICMP => {
                        if l4.len() >= 8 && l4[0] == 8 {
                            let id = u16::from_be_bytes([l4[4], l4[5]]);
                            let seq = u16::from_be_bytes([l4[6], l4[7]]);
                            if let Some(el) = EthHeader::write(
                                eth.src,
                                local_mac,
                                ETH_TYPE_IPV4,
                                tx_frame,
                            ) && let Some(icmp_len) =
                                build_icmp_echo(true, id, seq, &l4[8..], &mut tx_frame[el + 20..])
                                && let Some(ip_len) = Ipv4Header::write(
                                    local_ip,
                                    ip.src,
                                    IP_PROTO_ICMP,
                                    icmp_len,
                                    &mut tx_frame[el..],
                                )
                                && nic.tx_frame(&tx_frame[..el + ip_len + icmp_len]).is_ok()
                            {
                                stats.icmp_replies += 1;
                                stats.tx_frames += 1;
                            }
                        }
                    }
                    IP_PROTO_UDP => {
                        if l4.len() >= 8 && verify_udp_checksum(ip.src, ip.dst, l4) {
                            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                            let udp_len =
                                (u16::from_be_bytes([l4[4], l4[5]]) as usize).min(l4.len());
                            if udp_len >= 8
                                && let Some(sidx) = self.find_udp(dst_port)
                                && let Some(slot) = self.get_mut(sidx)
                            {
                                slot.conn.remote_ip = ip.src;
                                slot.conn.remote_port = src_port;
                                slot.push_rx(&l4[8..udp_len]);
                                stats.udp_datagrams += 1;
                            }
                        }
                    }
                    IP_PROTO_TCP => {
                        let Some(seg) = TcpSegment::parse(l4) else {
                            return;
                        };
                        let Some(matched_idx) = self.find_tcp(seg.dst_port, ip.src, seg.src_port)
                        else {
                            return;
                        };
                        stats.tcp_segments += 1;
                        let target_idx = if self.slots[matched_idx].conn.state == TcpState::Listen
                            && (seg.flags & TCP_SYN) != 0
                        {
                            let isn = self.alloc_isn();
                            let listen_port = self.slots[matched_idx].conn.local_port;
                            let Some(child_idx) =
                                self.alloc_tcp(local_ip, listen_port, ip.src, seg.src_port, isn)
                            else {
                                return;
                            };
                            self.slots[child_idx].conn.listen();
                            self.slots[child_idx].accepted_from = Some(matched_idx);
                            child_idx
                        } else {
                            matched_idx
                        };
                        let mut reply_seg = [0u8; 128];
                        if let Some(rep_len) =
                            self.slots[target_idx].on_tcp_segment(l4, &mut reply_seg)
                            && send_ipv4_l4_frame(
                                nic,
                                eth.src,
                                local_mac,
                                local_ip,
                                ip.src,
                                IP_PROTO_TCP,
                                &reply_seg[..rep_len],
                                tx_frame,
                            )
                        {
                            stats.tx_frames += 1;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn pump_outbound<N: NetDevice>(
        &mut self,
        nic: &mut N,
        local_ip: [u8; 4],
        local_mac: [u8; 6],
        arp: &ArpTable,
        now_ns: u64,
        tx_frame: &mut [u8; 2048],
        stats: &mut DriveStats,
    ) {
        for idx in 0..self.slots.len() {
            if !self.slots[idx].in_use {
                continue;
            }
            let proto = self.slots[idx].proto;
            let dst_ip = self.slots[idx].conn.remote_ip;
            if dst_ip == [0; 4] {
                continue;
            }
            let dst_mac = arp.lookup(dst_ip).unwrap_or(ETH_BROADCAST);

            match proto {
                SocketProto::Udp => {
                    if self.slots[idx].tx_available() > 0 {
                        let mut payload = [0u8; 1472];
                        let n = self.slots[idx].pop_tx(&mut payload);
                        let sport = self.slots[idx].conn.local_port;
                        let dport = self.slots[idx].conn.remote_port;
                        let mut udp_seg = [0u8; 1480];
                        if let Some(ulen) =
                            build_udp(local_ip, dst_ip, sport, dport, &payload[..n], &mut udp_seg)
                            && send_ipv4_l4_frame(
                                nic,
                                dst_mac,
                                local_mac,
                                local_ip,
                                dst_ip,
                                IP_PROTO_UDP,
                                &udp_seg[..ulen],
                                tx_frame,
                            )
                        {
                            stats.tx_frames += 1;
                        }
                    }
                }
                SocketProto::Tcp => {
                    self.slots[idx].sync_rcv_wnd();
                    let mut win_ack_seg = [0u8; 64];
                    if let Some(alen) = self.slots[idx].take_window_update_ack(&mut win_ack_seg)
                        && send_ipv4_l4_frame(
                            nic,
                            dst_mac,
                            local_mac,
                            local_ip,
                            dst_ip,
                            IP_PROTO_TCP,
                            &win_ack_seg[..alen],
                            tx_frame,
                        )
                    {
                        stats.tx_frames += 1;
                    }

                    if self.slots[idx].pending_syn {
                        let mut syn_seg = [0u8; 64];
                        self.slots[idx].pending_syn = false;
                        if let Some(slen) = self.slots[idx].conn.connect_syn(&mut syn_seg)
                            && send_ipv4_l4_frame(
                                nic,
                                dst_mac,
                                local_mac,
                                local_ip,
                                dst_ip,
                                IP_PROTO_TCP,
                                &syn_seg[..slen],
                                tx_frame,
                            )
                        {
                            stats.tx_frames += 1;
                        }
                    }

                    if matches!(
                        self.slots[idx].conn.state,
                        TcpState::Established | TcpState::CloseWait
                    ) && self.slots[idx].tx_available() > 0
                    {
                        let avail_wnd = self.slots[idx].conn.available_send_window();
                        if avail_wnd > 0 {
                            let mut payload = [0u8; 1460];
                            let max_send = avail_wnd.min(payload.len());
                            let n = self.slots[idx].pop_tx(&mut payload[..max_send]);
                            let mut tcp_seg = [0u8; 1500];
                            if let Some(tlen) =
                                self.slots[idx].conn.send_data(&payload[..n], &mut tcp_seg)
                                && send_ipv4_l4_frame(
                                    nic,
                                    dst_mac,
                                    local_mac,
                                    local_ip,
                                    dst_ip,
                                    IP_PROTO_TCP,
                                    &tcp_seg[..tlen],
                                    tx_frame,
                                )
                            {
                                stats.tx_frames += 1;
                            }
                        }
                    }

                    if self.slots[idx].pending_fin && self.slots[idx].tx_available() == 0 {
                        self.slots[idx].pending_fin = false;
                        let mut fin_seg = [0u8; 64];
                        if let Some(flen) = self.slots[idx].conn.close(&mut fin_seg)
                            && send_ipv4_l4_frame(
                                nic,
                                dst_mac,
                                local_mac,
                                local_ip,
                                dst_ip,
                                IP_PROTO_TCP,
                                &fin_seg[..flen],
                                tx_frame,
                            )
                        {
                            stats.tx_frames += 1;
                        }
                    }

                    let mut retx_seg = [0u8; 1500];
                    if let Some(rlen) = self.slots[idx].conn.poll_retransmit(now_ns, &mut retx_seg)
                        && send_ipv4_l4_frame(
                            nic,
                            dst_mac,
                            local_mac,
                            local_ip,
                            dst_ip,
                            IP_PROTO_TCP,
                            &retx_seg[..rlen],
                            tx_frame,
                        )
                    {
                        stats.retransmits += 1;
                        stats.tx_frames += 1;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_ipv4_l4_frame<N: NetDevice>(
    nic: &mut N,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    l4: &[u8],
    frame_buf: &mut [u8],
) -> bool {
    let Some(eth_len) = EthHeader::write(dst_mac, src_mac, ETH_TYPE_IPV4, frame_buf) else {
        return false;
    };
    let Some(ip_len) = Ipv4Header::write(src_ip, dst_ip, proto, l4.len(), &mut frame_buf[eth_len..])
    else {
        return false;
    };
    let total = eth_len + ip_len + l4.len();
    if total > frame_buf.len() {
        return false;
    }
    frame_buf[eth_len + ip_len..total].copy_from_slice(l4);
    nic.tx_frame(&frame_buf[..total]).is_ok()
}
