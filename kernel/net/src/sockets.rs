//! Persistent 16-slot TCP/UDP socket table with per-socket 2048B RX + 2048B TX ring buffers,
//! POSIX-like `bind`/`listen`/`accept`/`connect_syn`/`poll_events`, and live `drive_nic` pump.

use crate::eth_arp::{ArpPacket, ArpTable, ETH_BROADCAST, ETH_TYPE_ARP, ETH_TYPE_IPV4, EthHeader};
use crate::ipv4_icmp::{
    IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Header, build_icmp_echo,
};
use crate::nic::NetDevice;
use crate::tcp_udp::{
    TCP_ACK, TCP_SYN, TcpConnection, TcpSegment, TcpState, build_udp, verify_udp_checksum,
};

pub const MAX_SOCKETS: usize = 16;
pub const SOCKET_RX_BUF_SIZE: usize = 2048;
pub const SOCKET_TX_BUF_SIZE: usize = 2048;
pub const MAX_TX_RETRIES: u8 = 5;

/// POSIX-compatible `poll()` event bitmask flags.
pub const POLLIN: u16 = 0x0001;
pub const POLLOUT: u16 = 0x0004;
pub const POLLERR: u16 = 0x0008;
pub const POLLHUP: u16 = 0x0010;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DriveStats {
    pub rx_frames: u32,
    pub tx_frames: u32,
    pub arp_replies: u32,
    pub icmp_replies: u32,
    pub tcp_segments: u32,
    pub udp_datagrams: u32,
    pub retransmits: u32,
}

pub struct SocketSlot {
    pub in_use: bool,
    pub proto: SocketProto,
    pub conn: TcpConnection,
    pub rx_buf: [u8; SOCKET_RX_BUF_SIZE],
    pub rx_len: usize,
    pub tx_buf: [u8; SOCKET_TX_BUF_SIZE],
    pub tx_len: usize,
    pub tx_retries: u8,
    rx_head: usize,
    tx_head: usize,
    accepted_from: Option<usize>,
    accepted_claimed: bool,
    pending_syn: bool,
    pending_fin: bool,
    error_flag: bool,
}

impl SocketSlot {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            proto: SocketProto::Tcp,
            conn: TcpConnection::new([0; 4], 0, [0; 4], 0, 0),
            rx_buf: [0; SOCKET_RX_BUF_SIZE],
            rx_len: 0,
            tx_buf: [0; SOCKET_TX_BUF_SIZE],
            tx_len: 0,
            tx_retries: 0,
            rx_head: 0,
            tx_head: 0,
            accepted_from: None,
            accepted_claimed: false,
            pending_syn: false,
            pending_fin: false,
            error_flag: false,
        }
    }

    /// Resets the slot back to an unused, clean state.
    pub fn reset(&mut self) {
        self.in_use = false;
        self.proto = SocketProto::Tcp;
        self.conn = TcpConnection::new([0; 4], 0, [0; 4], 0, 0);
        self.rx_len = 0;
        self.rx_head = 0;
        self.tx_len = 0;
        self.tx_head = 0;
        self.tx_retries = 0;
        self.accepted_from = None;
        self.accepted_claimed = false;
        self.pending_syn = false;
        self.pending_fin = false;
        self.error_flag = false;
    }

    /// Appends up to the available ring-buffer capacity into `rx_buf`, returning bytes written.
    pub fn push_rx(&mut self, data: &[u8]) -> usize {
        let avail = SOCKET_RX_BUF_SIZE.saturating_sub(self.rx_len);
        let to_write = data.len().min(avail);
        for &b in &data[..to_write] {
            let tail = (self.rx_head + self.rx_len) % SOCKET_RX_BUF_SIZE;
            self.rx_buf[tail] = b;
            self.rx_len += 1;
        }
        to_write
    }

    /// Drains up to `out.len()` bytes from the RX ring buffer into `out`, returning bytes read.
    pub fn pop_rx(&mut self, out: &mut [u8]) -> usize {
        let to_read = out.len().min(self.rx_len);
        for dst in &mut out[..to_read] {
            *dst = self.rx_buf[self.rx_head];
            self.rx_head = (self.rx_head + 1) % SOCKET_RX_BUF_SIZE;
            self.rx_len -= 1;
        }
        if self.rx_len == 0 {
            self.rx_head = 0;
        }
        to_read
    }

    /// Returns the number of unread RX bytes currently buffered.
    pub fn rx_available(&self) -> usize {
        self.rx_len
    }

    /// Returns remaining free capacity in the RX ring buffer.
    pub fn rx_free(&self) -> usize {
        SOCKET_RX_BUF_SIZE.saturating_sub(self.rx_len)
    }

    /// Appends outgoing bytes into the per-socket TX ring buffer, returning bytes queued.
    pub fn push_tx(&mut self, data: &[u8]) -> usize {
        let avail = SOCKET_TX_BUF_SIZE.saturating_sub(self.tx_len);
        let to_write = data.len().min(avail);
        for &b in &data[..to_write] {
            let tail = (self.tx_head + self.tx_len) % SOCKET_TX_BUF_SIZE;
            self.tx_buf[tail] = b;
            self.tx_len += 1;
        }
        to_write
    }

    /// Drains up to `out.len()` bytes from the per-socket TX ring buffer into `out`.
    pub fn pop_tx(&mut self, out: &mut [u8]) -> usize {
        let to_read = out.len().min(self.tx_len);
        for dst in &mut out[..to_read] {
            *dst = self.tx_buf[self.tx_head];
            self.tx_head = (self.tx_head + 1) % SOCKET_TX_BUF_SIZE;
            self.tx_len -= 1;
        }
        if self.tx_len == 0 {
            self.tx_head = 0;
        }
        to_read
    }

    /// Returns the number of unsent TX bytes currently queued.
    pub fn tx_available(&self) -> usize {
        self.tx_len
    }

    /// Returns remaining free capacity in the TX ring buffer.
    pub fn tx_free(&self) -> usize {
        SOCKET_TX_BUF_SIZE.saturating_sub(self.tx_len)
    }

    /// Records a retransmit attempt; returns `true` if within `MAX_TX_RETRIES`, `false` if exhausted.
    pub fn record_retransmit(&mut self) -> bool {
        if self.tx_retries >= MAX_TX_RETRIES {
            self.error_flag = true;
            return false;
        }
        self.tx_retries += 1;
        true
    }

    /// Resets retransmit counter after forward progress (e.g., valid ACK received).
    pub fn reset_retransmit(&mut self) {
        self.tx_retries = 0;
    }

    /// Processes an incoming TCP segment through the wrapped `TcpConnection`, buffering
    /// any in-sequence established-state payload into the RX ring buffer and resetting retries.
    pub fn on_tcp_segment(&mut self, raw: &[u8], reply_out: &mut [u8]) -> Option<usize> {
        if !self.in_use || self.proto != SocketProto::Tcp {
            return None;
        }
        let seg = TcpSegment::parse(raw)?;
        let prev_state = self.conn.state;
        let expected_seq = self.conn.rcv_nxt;
        let payload = &raw[seg.payload_off..];

        let reply = self.conn.on_segment(raw, reply_out);
        if (prev_state == TcpState::Established
            || prev_state == TcpState::FinWait1
            || prev_state == TcpState::FinWait2)
            && !payload.is_empty()
            && seg.seq == expected_seq
            && self.conn.rcv_nxt != expected_seq
        {
            self.push_rx(payload);
        }

        if self.conn.state != prev_state || (seg.flags & TCP_ACK) != 0 {
            self.tx_retries = 0;
        }
        if prev_state != TcpState::Closed && self.conn.state == TcpState::Closed && reply.is_none() {
            // Peer RST or timeout closure
            if (seg.flags & crate::tcp_udp::TCP_RST) != 0 {
                self.error_flag = true;
            }
        }
        reply
    }
}

pub struct SocketTable {
    slots: [SocketSlot; MAX_SOCKETS],
    next_isn: u32,
}

impl SocketTable {
    pub const fn new() -> Self {
        Self {
            slots: [const { SocketSlot::empty() }; MAX_SOCKETS],
            next_isn: 0xD140_1000,
        }
    }

    fn alloc_isn(&mut self) -> u32 {
        let isn = self.next_isn;
        self.next_isn = self.next_isn.wrapping_add(64_000);
        isn
    }

    /// Allocates a free slot for a TCP socket and returns its slot index.
    pub fn alloc_tcp(
        &mut self,
        local_ip: [u8; 4],
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
        isn: u32,
    ) -> Option<usize> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.in_use {
                slot.reset();
                slot.in_use = true;
                slot.proto = SocketProto::Tcp;
                slot.conn = TcpConnection::new(local_ip, local_port, remote_ip, remote_port, isn);
                return Some(idx);
            }
        }
        None
    }

    /// Allocates a free slot for a UDP socket and returns its slot index.
    pub fn alloc_udp(
        &mut self,
        local_ip: [u8; 4],
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
    ) -> Option<usize> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.in_use {
                slot.reset();
                slot.in_use = true;
                slot.proto = SocketProto::Udp;
                slot.conn = TcpConnection::new(local_ip, local_port, remote_ip, remote_port, 0);
                return Some(idx);
            }
        }
        None
    }

    /// Binds an active socket to `(local_ip, local_port)`.
    pub fn bind(&mut self, idx: usize, local_ip: [u8; 4], local_port: u16) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        slot.conn.local_ip = local_ip;
        slot.conn.local_port = local_port;
        true
    }

    /// Puts an active TCP socket into `TcpState::Listen`.
    pub fn listen(&mut self, idx: usize) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        if slot.proto != SocketProto::Tcp {
            return false;
        }
        slot.conn.listen();
        true
    }

    /// Accepts the first unclaimed established child socket spawned from `listener_idx`.
    pub fn accept(&mut self, listener_idx: usize) -> Option<usize> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.in_use
                && slot.proto == SocketProto::Tcp
                && slot.accepted_from == Some(listener_idx)
                && !slot.accepted_claimed
                && matches!(
                    slot.conn.state,
                    TcpState::Established | TcpState::CloseWait
                )
            {
                slot.accepted_claimed = true;
                return Some(idx);
            }
        }
        None
    }

    /// Initiates an outbound TCP SYN on `idx` toward `(remote_ip, remote_port)`, writing the SYN
    /// segment into `out` and marking the socket active.
    pub fn connect_syn(
        &mut self,
        idx: usize,
        remote_ip: [u8; 4],
        remote_port: u16,
        out: &mut [u8],
    ) -> Option<usize> {
        let slot = self.get_mut(idx)?;
        if slot.proto != SocketProto::Tcp {
            return None;
        }
        slot.conn.remote_ip = remote_ip;
        slot.conn.remote_port = remote_port;
        let n = slot.conn.connect_syn(out)?;
        slot.pending_syn = false;
        Some(n)
    }

    /// Queues an outbound TCP SYN to be transmitted automatically on the next `drive_nic()` pass.
    pub fn queue_connect(&mut self, idx: usize, remote_ip: [u8; 4], remote_port: u16) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        if slot.proto != SocketProto::Tcp {
            return false;
        }
        slot.conn.remote_ip = remote_ip;
        slot.conn.remote_port = remote_port;
        slot.pending_syn = true;
        true
    }

    /// Requests a graceful TCP FIN close to be transmitted on the next `drive_nic()` pass.
    pub fn queue_close_fin(&mut self, idx: usize) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        if slot.proto != SocketProto::Tcp {
            return false;
        }
        slot.pending_fin = true;
        true
    }

    /// Returns POSIX `poll()` readiness bitmask (`POLLIN | POLLOUT | POLLERR | POLLHUP`) for `idx`.
    pub fn poll_events(&self, idx: usize) -> u16 {
        let Some(slot) = self.get(idx) else {
            return POLLERR;
        };
        let mut ev = 0u16;
        if slot.error_flag {
            ev |= POLLERR;
        }
        match slot.proto {
            SocketProto::Udp => {
                if slot.rx_available() > 0 {
                    ev |= POLLIN;
                }
                if slot.tx_free() > 0 {
                    ev |= POLLOUT;
                }
            }
            SocketProto::Tcp => {
                if slot.conn.state == TcpState::Listen {
                    // Ready for accept() if any unclaimed child socket reached Established/CloseWait
                    let has_ready_child = self.slots.iter().any(|child| {
                        child.in_use
                            && child.accepted_from == Some(idx)
                            && !child.accepted_claimed
                            && matches!(
                                child.conn.state,
                                TcpState::Established | TcpState::CloseWait
                            )
                    });
                    if has_ready_child {
                        ev |= POLLIN;
                    }
                } else {
                    if slot.rx_available() > 0 || slot.conn.state == TcpState::CloseWait {
                        ev |= POLLIN;
                    }
                    if matches!(slot.conn.state, TcpState::Established | TcpState::CloseWait)
                        && slot.tx_free() > 0
                    {
                        ev |= POLLOUT;
                    }
                    if matches!(
                        slot.conn.state,
                        TcpState::Closed
                            | TcpState::CloseWait
                            | TcpState::LastAck
                            | TcpState::Closing
                            | TcpState::TimeWait
                    ) {
                        ev |= POLLHUP;
                    }
                }
            }
        }
        ev
    }

    /// Returns a shared reference to an active socket slot.
    pub fn get(&self, idx: usize) -> Option<&SocketSlot> {
        let slot = self.slots.get(idx)?;
        if slot.in_use { Some(slot) } else { None }
    }

    /// Returns a mutable reference to an active socket slot.
    pub fn get_mut(&mut self, idx: usize) -> Option<&mut SocketSlot> {
        let slot = self.slots.get_mut(idx)?;
        if slot.in_use { Some(slot) } else { None }
    }

    /// Finds an active TCP socket matching `(local_port, remote_ip, remote_port)`,
    /// falling back to a listening socket bound to `local_port`.
    pub fn find_tcp(&self, local_port: u16, remote_ip: [u8; 4], remote_port: u16) -> Option<usize> {
        let mut listener_idx = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if !slot.in_use || slot.proto != SocketProto::Tcp {
                continue;
            }
            if slot.conn.local_port == local_port
                && slot.conn.remote_ip == remote_ip
                && slot.conn.remote_port == remote_port
                && slot.conn.state != TcpState::Listen
            {
                return Some(idx);
            }
            if listener_idx.is_none()
                && slot.conn.local_port == local_port
                && slot.conn.state == TcpState::Listen
            {
                listener_idx = Some(idx);
            }
        }
        listener_idx
    }

    /// Finds an active UDP socket bound to `local_port`.
    pub fn find_udp(&self, local_port: u16) -> Option<usize> {
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.in_use && slot.proto == SocketProto::Udp && slot.conn.local_port == local_port {
                return Some(idx);
            }
        }
        None
    }

    /// Closes and frees the socket at `idx`. Returns `true` if the slot was active.
    pub fn close(&mut self, idx: usize) -> bool {
        if let Some(slot) = self.slots.get_mut(idx) {
            if slot.in_use {
                slot.reset();
                return true;
            }
        }
        false
    }

    /// Returns the number of currently active sockets in the table.
    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.in_use).count()
    }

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

        // 1. Poll incoming frames from NIC (up to 32 frames per pass)
        for _ in 0..32 {
            let Ok(Some(n)) = nic.rx_poll(&mut rx_frame) else {
                break;
            };
            stats.rx_frames += 1;
            let Some(eth) = EthHeader::parse(&rx_frame[..n]) else {
                continue;
            };

            match eth.ethertype {
                ETH_TYPE_ARP => {
                    if let Some(pkt) = ArpPacket::decode(&rx_frame[eth.payload_offset..n]) {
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
                                EthHeader::write(pkt.sender_mac, local_mac, ETH_TYPE_ARP, &mut tx_frame)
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
                    let Some(ip) = Ipv4Header::parse(&rx_frame[eth.payload_offset..n]) else {
                        continue;
                    };
                    arp.insert(ip.src, eth.src);
                    if ip.dst != local_ip && ip.dst != [255, 255, 255, 255] {
                        continue;
                    }
                    let l4_start = eth.payload_offset + ip.ihl_bytes;
                    let l4_end = (eth.payload_offset + (ip.total_len as usize)).min(n);
                    if l4_end <= l4_start {
                        continue;
                    }
                    let l4 = &rx_frame[l4_start..l4_end];

                    match ip.proto {
                        IP_PROTO_ICMP => {
                            if l4.len() >= 8 && l4[0] == 8 {
                                // ICMP Echo Request -> transmit Echo Reply
                                let id = u16::from_be_bytes([l4[4], l4[5]]);
                                let seq = u16::from_be_bytes([l4[6], l4[7]]);
                                let payload = &l4[8..];
                                if let Some(el) = EthHeader::write(
                                    eth.src,
                                    local_mac,
                                    ETH_TYPE_IPV4,
                                    &mut tx_frame,
                                ) && let Some(icmp_len) =
                                    build_icmp_echo(true, id, seq, payload, &mut tx_frame[el + 20..])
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
                                let udp_len = (u16::from_be_bytes([l4[4], l4[5]]) as usize)
                                    .min(l4.len());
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
                                continue;
                            };
                            let Some(matched_idx) =
                                self.find_tcp(seg.dst_port, ip.src, seg.src_port)
                            else {
                                continue;
                            };
                            stats.tcp_segments += 1;

                            // If matched a listening socket on SYN, spawn a dedicated child socket!
                            let target_idx = if self.slots[matched_idx].conn.state == TcpState::Listen
                                && (seg.flags & TCP_SYN) != 0
                            {
                                let isn = self.alloc_isn();
                                let listen_port = self.slots[matched_idx].conn.local_port;
                                let Some(child_idx) = self.alloc_tcp(
                                    local_ip,
                                    listen_port,
                                    ip.src,
                                    seg.src_port,
                                    isn,
                                ) else {
                                    continue;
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
                                    &mut tx_frame,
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

        // 2. Pump outbound queued frames (SYNs, UDP datagrams, TCP TX rings, FINs, RTO retransmits)
        for idx in 0..MAX_SOCKETS {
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
                                &mut tx_frame,
                            )
                        {
                            stats.tx_frames += 1;
                        }
                    }
                }
                SocketProto::Tcp => {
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
                                &mut tx_frame,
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
                                    &mut tx_frame,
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
                                &mut tx_frame,
                            )
                        {
                            stats.tx_frames += 1;
                        }
                    }

                    let mut retx_seg = [0u8; 1500];
                    if let Some(rlen) =
                        self.slots[idx].conn.poll_retransmit(now_ns, &mut retx_seg)
                        && send_ipv4_l4_frame(
                            nic,
                            dst_mac,
                            local_mac,
                            local_ip,
                            dst_ip,
                            IP_PROTO_TCP,
                            &retx_seg[..rlen],
                            &mut tx_frame,
                        )
                    {
                        stats.retransmits += 1;
                        stats.tx_frames += 1;
                    }
                }
            }
        }

        stats
    }
}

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

impl Default for SocketTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nic::NicOffloads;
    use kernel_hal::HalError;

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

        // Fill 1500 bytes, drain 1000 bytes (advancing rx_head), then push across wrap boundary.
        let chunk_a = [0xAAu8; 1500];
        assert_eq!(slot.push_rx(&chunk_a), 1500);
        let mut out_a = [0u8; 1000];
        assert_eq!(slot.pop_rx(&mut out_a), 1000);
        assert!(out_a.iter().all(|&b| b == 0xAA));
        assert_eq!(slot.rx_available(), 500);
        assert_eq!(slot.rx_free(), SOCKET_RX_BUF_SIZE - 500);

        let chunk_b = [0xBBu8; 1600];
        assert_eq!(slot.push_rx(&chunk_b), SOCKET_RX_BUF_SIZE - 500);
        assert_eq!(slot.rx_available(), SOCKET_RX_BUF_SIZE);
        assert_eq!(slot.rx_free(), 0);

        let mut drained = [0u8; SOCKET_RX_BUF_SIZE];
        assert_eq!(slot.pop_rx(&mut drained), SOCKET_RX_BUF_SIZE);
        assert!(drained[..500].iter().all(|&b| b == 0xAA));
        assert!(drained[500..].iter().all(|&b| b == 0xBB));
        assert_eq!(slot.rx_available(), 0);

        // Verify TX ring buffer too!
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

        // Bind + Listen on server
        let listener = server_tbl.alloc_tcp([0; 4], 0, [0; 4], 0, 7000).unwrap();
        assert!(server_tbl.bind(listener, server_ip, 8080));
        assert!(server_tbl.listen(listener));
        assert_eq!(server_tbl.poll_events(listener), 0);

        // Allocate client TCP socket + queue SYN
        let client_sock = client_tbl.alloc_tcp(client_ip, 50000, [0; 4], 0, 1000).unwrap();
        assert!(client_tbl.queue_connect(client_sock, server_ip, 8080));

        // Pump 3-way handshake over live WireQueueNic!
        for step in 0..4u64 {
            client_tbl.drive_nic(&mut client_nic, client_ip, &mut client_arp, step * 1000);
            relay_frames(&mut client_nic, &mut server_nic);
            server_tbl.drive_nic(&mut server_nic, server_ip, &mut server_arp, step * 1000);
            relay_frames(&mut client_nic, &mut server_nic);
        }

        // Listener MUST now signal POLLIN and accept() MUST return an Established child socket!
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

        // Client queues TCP payload into TX ring -> drive_nic transmits -> server receives in RX ring!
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

        // UDP exchange through drive_nic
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
}
