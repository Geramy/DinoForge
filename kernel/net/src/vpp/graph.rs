//! VPP batched graph nodes (`eth-input -> ipv4-lpm -> l4-parse -> protocol-studio-l7`)
//! and live NIC burst execution.

use super::packet::{MAX_PKT_BYTES, PacketSlot, Verdict, VppRouteTable, VppStats};
use crate::eth_arp::{ETH_TYPE_ARP, ETH_TYPE_IPV4, ETH_TYPE_VLAN};
use crate::ipv4_icmp::{IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP};
use crate::nic::NetDevice;
use crate::offload_compiler::FlexibleOffloadFabric;
use crate::protocol_studio::{GcraLimiter, Outcome, Program, eval_program, rewrite_u16_with_csum};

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
    let _fabric_matched = fabric.process_vpp_fallback_vector(burst);

    let mut stats = process_vector(
        burst,
        routes,
        studio_prog,
        limiter,
        now_ns,
        rewrite_players_to,
    );

    for pkt in burst.iter() {
        if let Verdict::RoutePool(_) = pkt.verdict
            && nic.tx_frame(pkt.as_slice()).is_ok()
        {
            stats.tx_forwarded += 1;
        }
    }

    stats
}
