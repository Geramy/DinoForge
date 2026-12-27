//! Vector Packet Processing (VPP) batched graph engine for DinoForgeOS.
//!
//! Processes vectors of up to 64 full-MTU (2048B) packets per graph node
//! (`eth-input -> ipv4-lpm -> FlexibleOffloadFabric -> l4-parse (ARP/ICMP/TCP/UDP) ->
//! protocol-studio-l7 -> tx-burst`) for L1 I-cache locality and compile-time SIMD tuning.

use crate::eth_arp::{ETH_TYPE_ARP, ETH_TYPE_IPV4, ETH_TYPE_VLAN};
use crate::ipv4_icmp::{
    IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Header, build_icmp_echo, internet_checksum,
    transport_checksum,
};
use crate::nic::NetDevice;
use crate::offload_compiler::FlexibleOffloadFabric;
use crate::protocol_studio::{GcraLimiter, Outcome, Program, eval_program, rewrite_u16_with_csum};

pub const VECTOR_SIZE: usize = 64;
/// Full 1518B+ Ethernet / VLAN / Jumbo-headroom packet slot capacity (raised from 128B -> 2048B).
pub const MAX_PKT_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pending,
    Drop,
    RoutePool(u16),
    RateLimited,
    ShortMessage,
    ArpHandled,
    IcmpLocal,
}

#[derive(Clone, Copy)]
pub struct PacketSlot {
    pub data: [u8; MAX_PKT_BYTES],
    pub len: u16,
    pub l3_off: u16,
    pub l4_off: u16,
    pub payload_off: u16,
    pub dst_ip: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub next_hop_if: u16,
    pub verdict: Verdict,
    pub route_key: u64,
}

impl PacketSlot {
    pub const fn empty() -> Self {
        Self {
            data: [0; MAX_PKT_BYTES],
            len: 0,
            l3_off: 0,
            l4_off: 0,
            payload_off: 0,
            dst_ip: 0,
            dst_port: 0,
            proto: 0,
            next_hop_if: 0,
            verdict: Verdict::Pending,
            route_key: 0,
        }
    }

    /// Populates a `PacketSlot` in place from a raw Ethernet frame slice without allocating
    /// a temporary `PacketSlot` on the stack.
    pub fn load_from_slice(&mut self, frame: &[u8]) -> bool {
        if frame.is_empty() || frame.len() > MAX_PKT_BYTES {
            return false;
        }
        self.data[..frame.len()].copy_from_slice(frame);
        self.len = frame.len() as u16;
        self.l3_off = 0;
        self.l4_off = 0;
        self.payload_off = 0;
        self.dst_ip = 0;
        self.dst_port = 0;
        self.proto = 0;
        self.next_hop_if = 0;
        self.verdict = Verdict::Pending;
        self.route_key = 0;
        true
    }

    /// Returns the valid frame bytes stored in this slot.
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..(self.len as usize).min(MAX_PKT_BYTES)]
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RouteEntry {
    pub prefix: u32,
    pub mask: u32,
    pub out_if: u16,
}

pub struct VppRouteTable {
    entries: [Option<RouteEntry>; 16],
    count: usize,
}

impl VppRouteTable {
    pub const fn new() -> Self {
        Self {
            entries: [None; 16],
            count: 0,
        }
    }

    pub fn add_route(&mut self, prefix: u32, prefix_len: u8, out_if: u16) {
        if self.count >= self.entries.len() {
            return;
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            !0u32 << (32 - prefix_len.min(32))
        };
        self.entries[self.count] = Some(RouteEntry {
            prefix: prefix & mask,
            mask,
            out_if,
        });
        self.count += 1;
    }

    #[inline]
    pub fn lookup(&self, ip: u32) -> Option<u16> {
        let mut best_mask = 0u32;
        let mut best_if: Option<u16> = None;
        for entry in self.entries[..self.count].iter().flatten() {
            if (ip & entry.mask) == entry.prefix && (best_if.is_none() || entry.mask >= best_mask)
            {
                best_mask = entry.mask;
                best_if = Some(entry.out_if);
            }
        }
        best_if
    }

    /// Iterates over installed LPM route entries (used by `offload_compiler` to program NIC L3 hardware).
    pub fn entries(&self) -> impl Iterator<Item = &RouteEntry> {
        self.entries[..self.count].iter().flatten()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VppStats {
    pub total_packets: u32,
    pub routed_pool: u32,
    pub dropped_l7: u32,
    pub rate_limited: u32,
    pub short_messages: u32,
    pub rewritten_fields: u32,
    pub arp_packets: u32,
    pub icmp_packets: u32,
    pub tcp_packets: u32,
    pub udp_packets: u32,
    pub tx_forwarded: u32,
}

/// Runs a full batched VPP pipeline (`eth-input -> ipv4-lpm -> l4-parse (ARP/ICMP/TCP/UDP) ->
/// protocol-studio-l7`) over a caller-provided slice of `PacketSlot`s in place.
pub fn process_vector(
    pkts: &mut [PacketSlot],
    routes: &VppRouteTable,
    studio_prog: &Program<'_>,
    limiter: &mut GcraLimiter,
    now_ns: u64,
    rewrite_players_to: Option<u16>,
) -> VppStats {
    let mut stats = VppStats {
        total_packets: pkts.len() as u32,
        ..VppStats::default()
    };

    // Node 1: Vectorized eth-input (supports Ethernet II, 802.1Q VLAN, ARP, IPv4)
    for pkt in pkts.iter_mut() {
        if pkt.verdict != Verdict::Pending {
            continue;
        }
        let len = pkt.len as usize;
        if len < 14 {
            pkt.verdict = Verdict::Drop;
            continue;
        }
        let mut ethertype = u16::from_be_bytes([pkt.data[12], pkt.data[13]]);
        let mut l3_off = 14usize;
        if ethertype == ETH_TYPE_VLAN && len >= 18 {
            ethertype = u16::from_be_bytes([pkt.data[16], pkt.data[17]]);
            l3_off = 18;
        }
        match ethertype {
            ETH_TYPE_ARP => {
                if len >= l3_off + 28 {
                    pkt.l3_off = l3_off as u16;
                    pkt.verdict = Verdict::ArpHandled;
                    stats.arp_packets += 1;
                } else {
                    pkt.verdict = Verdict::Drop;
                }
            }
            ETH_TYPE_IPV4 => {
                pkt.l3_off = l3_off as u16;
            }
            _ => {
                pkt.verdict = Verdict::Drop;
            }
        }
    }

    // Node 2: Vectorized ipv4-input + LPM routing table lookup
    for pkt in pkts.iter_mut() {
        if pkt.verdict != Verdict::Pending {
            continue;
        }
        let l3 = pkt.l3_off as usize;
        let len = pkt.len as usize;
        if len < l3 + 20 || (pkt.data[l3] >> 4) != 4 {
            pkt.verdict = Verdict::Drop;
            continue;
        }
        let ihl = ((pkt.data[l3] & 0x0F) as usize) * 4;
        if ihl < 20 || len < l3 + ihl {
            pkt.verdict = Verdict::Drop;
            continue;
        }
        pkt.proto = pkt.data[l3 + 9];
        pkt.dst_ip = u32::from_be_bytes([
            pkt.data[l3 + 16],
            pkt.data[l3 + 17],
            pkt.data[l3 + 18],
            pkt.data[l3 + 19],
        ]);
        match routes.lookup(pkt.dst_ip) {
            Some(out_if) => {
                pkt.next_hop_if = out_if;
                pkt.l4_off = (l3 + ihl) as u16;
            }
            None => pkt.verdict = Verdict::Drop,
        }
    }

    // Node 3: Vectorized L4 parse (ICMP, TCP, UDP)
    for pkt in pkts.iter_mut() {
        if pkt.verdict != Verdict::Pending {
            continue;
        }
        let l4 = pkt.l4_off as usize;
        let len = pkt.len as usize;
        match pkt.proto {
            IP_PROTO_ICMP => {
                if len < l4 + 8 {
                    pkt.verdict = Verdict::Drop;
                    continue;
                }
                pkt.payload_off = (l4 + 8) as u16;
                pkt.verdict = Verdict::IcmpLocal;
                stats.icmp_packets += 1;
            }
            IP_PROTO_TCP => {
                if len < l4 + 20 {
                    pkt.verdict = Verdict::Drop;
                    continue;
                }
                let tcp_hdr = ((pkt.data[l4 + 12] >> 4) as usize) * 4;
                if tcp_hdr < 20 || len < l4 + tcp_hdr {
                    pkt.verdict = Verdict::Drop;
                    continue;
                }
                pkt.dst_port = u16::from_be_bytes([pkt.data[l4 + 2], pkt.data[l4 + 3]]);
                pkt.payload_off = (l4 + tcp_hdr) as u16;
                stats.tcp_packets += 1;
            }
            IP_PROTO_UDP => {
                if len < l4 + 8 {
                    pkt.verdict = Verdict::Drop;
                    continue;
                }
                pkt.dst_port = u16::from_be_bytes([pkt.data[l4 + 2], pkt.data[l4 + 3]]);
                pkt.payload_off = (l4 + 8) as u16;
                stats.udp_packets += 1;
            }
            _ => {
                pkt.verdict = Verdict::Drop;
            }
        }
    }

    // Node 4: Protocol Studio Inline L7 Match + GCRA Rate Limit + Field Rewrite + Route
    for (idx, pkt) in pkts.iter_mut().enumerate() {
        if pkt.verdict != Verdict::Pending {
            continue;
        }
        let p_off = pkt.payload_off as usize;
        let p_end = pkt.len as usize;
        let res = eval_program(studio_prog, &pkt.data[p_off..p_end]);

        match res.outcome {
            Outcome::Short => {
                pkt.verdict = Verdict::ShortMessage;
                stats.short_messages += 1;
            }
            Outcome::Error => {
                pkt.verdict = Verdict::Drop;
                stats.dropped_l7 += 1;
            }
            Outcome::Complete => {
                if !res.condition {
                    pkt.verdict = Verdict::Drop;
                    stats.dropped_l7 += 1;
                    continue;
                }
                let pkt_ts = now_ns.saturating_add((idx as u64) * 100);
                if !limiter.allow(pkt_ts) {
                    pkt.verdict = Verdict::RateLimited;
                    stats.rate_limited += 1;
                    continue;
                }
                if let Some(new_players) = rewrite_players_to {
                    let l4 = pkt.l4_off as usize;
                    let csum_off = if pkt.proto == IP_PROTO_TCP { 16 } else { 6 };
                    if l4 + csum_off + 2 <= p_end {
                        let mut csum = u16::from_be_bytes([
                            pkt.data[l4 + csum_off],
                            pkt.data[l4 + csum_off + 1],
                        ]);
                        if rewrite_u16_with_csum(
                            &mut pkt.data[p_off..p_end],
                            2,
                            new_players,
                            false,
                            &mut csum,
                        ) {
                            let cb = csum.to_be_bytes();
                            pkt.data[l4 + csum_off] = cb[0];
                            pkt.data[l4 + csum_off + 1] = cb[1];
                            stats.rewritten_fields += 1;
                        }
                    }
                }
                pkt.route_key = res.route_key;
                let pool_id = ((res.route_key % 4) as u16) + 1;
                pkt.verdict = Verdict::RoutePool(pool_id);
                stats.routed_pool += 1;
            }
        }
    }

    stats
}

/// Polls a live burst of frames from `nic`, runs the complete VPP graph:
/// `eth-input -> ipv4-lpm -> FlexibleOffloadFabric -> l4 (ARP/ICMP/TCP/UDP) -> protocol-studio-l7`,
/// and transmits all routed/rewritten frames (`Verdict::RoutePool(_)`) back out via `nic.tx_frame()`.
///
/// Takes caller-provided `slots: &mut [PacketSlot]` so callers control stack/heap placement cleanly.
#[allow(clippy::too_many_arguments)]
pub fn process_live_nic_burst<N: NetDevice>(
    nic: &mut N,
    slots: &mut [PacketSlot],
    routes: &VppRouteTable,
    fabric: &mut FlexibleOffloadFabric,
    studio_prog: &Program<'_>,
    limiter: &mut GcraLimiter,
    now_ns: u64,
    rewrite_players_to: Option<u16>,
) -> VppStats {
    let mut rx_count = 0usize;
    for slot in slots.iter_mut() {
        match nic.rx_poll(&mut slot.data) {
            Ok(Some(n)) if n > 0 => {
                slot.len = n.min(MAX_PKT_BYTES) as u16;
                slot.l3_off = 0;
                slot.l4_off = 0;
                slot.payload_off = 0;
                slot.dst_ip = 0;
                slot.dst_port = 0;
                slot.proto = 0;
                slot.next_hop_if = 0;
                slot.route_key = 0;
                slot.verdict = Verdict::Pending;
                rx_count += 1;
            }
            _ => break,
        }
    }

    if rx_count == 0 {
        return VppStats::default();
    }

    let burst = &mut slots[..rx_count];

    // Apply spilled / failed-over FlexibleOffloadFabric L3/NAT/ACL rules first!
    // Matched rules set Verdict::Drop or Verdict::RoutePool(_), while unmatched packets remain Pending.
    let _fabric_matched = fabric.process_vpp_fallback_vector(burst);

    // Run remaining Pending packets through eth-input -> ipv4-lpm -> l4 -> protocol-studio-l7
    let mut stats = process_vector(
        burst,
        routes,
        studio_prog,
        limiter,
        now_ns,
        rewrite_players_to,
    );

    // Count fabric-routed packets and transmit every RoutePool frame back out via nic.tx_frame()
    for pkt in burst.iter() {
        if let Verdict::RoutePool(_) = pkt.verdict {
            if nic.tx_frame(pkt.as_slice()).is_ok() {
                stats.tx_forwarded += 1;
            }
        }
    }

    stats
}

/// Builds a synthetic Ethernet + IPv4 + UDP + payload packet with valid IPv4 & UDP checksums
/// for VPP / Protocol Studio / NAT self-tests.
pub fn build_test_udp_packet(dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> PacketSlot {
    let mut slot = PacketSlot::empty();
    let total_len = 14 + 20 + 8 + payload.len();
    if total_len > MAX_PKT_BYTES {
        return slot;
    }
    let src_ip = [10, 0, 0, 10];
    // Ethernet header
    slot.data[12] = 0x08;
    slot.data[13] = 0x00;
    // IPv4 header with valid RFC 1071 checksum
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

    // UDP header with real RFC 768 checksum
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eth_arp::{ArpPacket, ETH_BROADCAST, EthHeader};
    use crate::nic::{HwFlowAction, HwFlowRule, NicOffloads};
    use crate::offload_compiler::RuleOrigin;
    use crate::protocol_studio::game_binary_program;
    use kernel_hal::HalError;

    struct BurstTestNic {
        rx_pkts: [PacketSlot; 6],
        rx_count: usize,
        rx_idx: usize,
        tx_count: usize,
        last_tx_len: usize,
        last_tx_dst_mac: [u8; 6],
    }

    impl NetDevice for BurstTestNic {
        fn mac_addr(&self) -> [u8; 6] {
            [0x02, 0xDF, 0x00, 0x00, 0x00, 0x01]
        }
        fn offloads(&self) -> NicOffloads {
            NicOffloads::NONE
        }
        fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
            self.tx_count += 1;
            self.last_tx_len = frame.len();
            if frame.len() >= 6 {
                self.last_tx_dst_mac.copy_from_slice(&frame[0..6]);
            }
            Ok(())
        }
        fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
            if self.rx_idx >= self.rx_count {
                return Ok(None);
            }
            let pkt = &self.rx_pkts[self.rx_idx];
            self.rx_idx += 1;
            let n = (pkt.len as usize).min(out.len());
            out[..n].copy_from_slice(&pkt.data[..n]);
            Ok(Some(n))
        }
    }

    #[test]
    fn vpp_supports_full_1518b_frames_arp_icmp_tcp_udp_and_live_nic_burst() {
        assert_eq!(MAX_PKT_BYTES, 2048);

        let mut routes = VppRouteTable::new();
        routes.add_route(0x0A14_0000, 16, 2); // 10.20.0.0/16
        routes.add_route(0xC0A8_3200, 24, 3); // 192.168.50.0/24

        let mut fabric = FlexibleOffloadFabric::new();
        fabric.add_rule(
            RuleOrigin::VppL3Route,
            100,
            HwFlowRule {
                rule_id: 1,
                src_ip: [0; 4],
                dst_ip: [192, 168, 50, 0],
                dst_prefix_len: 24,
                proto: 0,
                src_port: 0,
                dst_port: 0,
                action: HwFlowAction::RouteNextHop {
                    next_hop_mac: [0xDE, 0xAD, 0xBE, 0xEF, 0x50, 0x50],
                    vlan_id: 50,
                    dec_ttl: true,
                },
            },
            false,
            false,
        );

        // Build 5 diverse packets: full 1518B UDP, TCP with game_binary payload, ICMP, ARP, fabric-routed UDP
        let mut big_payload = [0u8; 1476]; // 14 + 20 + 8 + 1476 = 1518B Ethernet frame!
        big_payload[0] = 0xFE;
        big_payload[1] = 1;
        big_payload[2..4].copy_from_slice(&10u16.to_le_bytes());
        big_payload[4..6].copy_from_slice(&64u16.to_le_bytes());
        big_payload[6..10].copy_from_slice(&99u32.to_le_bytes());
        let big_udp = build_test_udp_packet([10, 20, 1, 5], 7777, &big_payload);
        assert_eq!(big_udp.len, 1518);

        let tcp_pkt = build_test_tcp_packet([10, 20, 1, 5], 7777, &big_payload[..10]);
        let icmp_pkt = build_test_icmp_packet([10, 20, 1, 5], b"ping");

        let mut arp_slot = PacketSlot::empty();
        let el = EthHeader::write(
            ETH_BROADCAST,
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            ETH_TYPE_ARP,
            &mut arp_slot.data,
        )
        .unwrap();
        let al = ArpPacket {
            op: 1,
            sender_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            sender_ip: [10, 20, 1, 9],
            target_mac: [0; 6],
            target_ip: [10, 20, 1, 1],
        }
        .encode(&mut arp_slot.data[el..])
        .unwrap();
        arp_slot.len = (el + al) as u16;

        let fabric_pkt = build_test_udp_packet([192, 168, 50, 42], 9000, b"FABRIC_ROUTE");

        let mut nic = BurstTestNic {
            rx_pkts: [
                big_udp,
                tcp_pkt,
                icmp_pkt,
                arp_slot,
                fabric_pkt,
                PacketSlot::empty(),
            ],
            rx_count: 5,
            rx_idx: 0,
            tx_count: 0,
            last_tx_len: 0,
            last_tx_dst_mac: [0; 6],
        };

        let prog = game_binary_program();
        let mut limiter = GcraLimiter::new(100, 16);
        let mut slots = [PacketSlot::empty(); 6];
        let stats = process_live_nic_burst(
            &mut nic,
            &mut slots,
            &routes,
            &mut fabric,
            &prog,
            &mut limiter,
            10_000,
            Some(11),
        );

        assert_eq!(stats.total_packets, 5);
        assert_eq!(stats.arp_packets, 1);
        assert_eq!(stats.icmp_packets, 1);
        assert_eq!(stats.tcp_packets, 1);
        assert_eq!(stats.udp_packets, 1); // big_udp went through L4+L7; fabric_pkt was handled by fabric!
        assert_eq!(stats.routed_pool, 2); // big_udp + tcp_pkt
        assert_eq!(stats.rewritten_fields, 2);
        assert_eq!(stats.tx_forwarded, 3); // big_udp + tcp_pkt + fabric_pkt
        assert_eq!(nic.tx_count, 3);
        assert_eq!(nic.last_tx_dst_mac, [0xDE, 0xAD, 0xBE, 0xEF, 0x50, 0x50]);
    }
}
