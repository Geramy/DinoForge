//! VPP software fallback dataplane executing spilled/failed-over L3 routing, NAT, ACLs, and steering.

use super::fabric::{ActiveLocus, FlexibleOffloadFabric, FlexibleRule, SpilloverReason};
use crate::ipv4_icmp::{rfc1624_adjust_ip4, rfc1624_adjust_u16};
use crate::nic::{HwFlowAction, HwFlowRule};
use crate::vpp::{PacketSlot, Verdict};

impl FlexibleOffloadFabric {
    /// Executes every `ActiveLocus::VppSoftware` rule directly over a live VPP `PacketSlot`
    /// vector! Any L3 route, NAT rewrite, ACL drop, or queue-steer rule that spilled out of
    /// hardware TCAM or failed over from a dead NIC executes transparently in software here.
    pub fn process_vpp_fallback_vector(&mut self, pkts: &mut [PacketSlot]) -> u32 {
        let mut matched_total = 0u32;

        for pkt in pkts.iter_mut() {
            let len = pkt.len as usize;
            if len < 34 || pkt.data[12] != 0x08 || pkt.data[13] != 0x00 {
                continue;
            }
            let ihl = ((pkt.data[14] & 0x0F) as usize) * 4;
            if ihl < 20 || len < 14 + ihl {
                continue;
            }
            let l4_off = 14 + ihl;
            let proto = pkt.data[14 + 9];
            let src_ip = [pkt.data[26], pkt.data[27], pkt.data[28], pkt.data[29]];
            let dst_ip = [pkt.data[30], pkt.data[31], pkt.data[32], pkt.data[33]];
            let (src_port, dst_port) = if (proto == 6 || proto == 17) && len >= l4_off + 4 {
                (
                    u16::from_be_bytes([pkt.data[l4_off], pkt.data[l4_off + 1]]),
                    u16::from_be_bytes([pkt.data[l4_off + 2], pkt.data[l4_off + 3]]),
                )
            } else {
                (0, 0)
            };

            let mut best: Option<FlexibleRule> = None;
            for rule in self.rules[..self.count].iter().flatten() {
                if rule.locus != ActiveLocus::VppSoftware
                    || rule.reason == SpilloverReason::RequiresL7Inspection
                {
                    continue;
                }
                if !flow_matches(&rule.hw_rule, src_ip, dst_ip, proto, src_port, dst_port) {
                    continue;
                }
                if best.is_none_or(|b| rule.priority > b.priority) {
                    best = Some(*rule);
                }
            }

            let Some(chosen) = best else {
                continue;
            };
            matched_total += 1;

            match chosen.hw_rule.action {
                HwFlowAction::Drop => {
                    pkt.verdict = Verdict::Drop;
                    self.stats.sw_packets_dropped += 1;
                }
                HwFlowAction::SteerQueue(q) => {
                    pkt.verdict = Verdict::RoutePool(q);
                    self.stats.sw_packets_steered += 1;
                }
                HwFlowAction::ForwardPort(port) => {
                    pkt.next_hop_if = port;
                    pkt.verdict = Verdict::RoutePool(port);
                    self.stats.sw_packets_routed += 1;
                }
                HwFlowAction::RouteNextHop {
                    next_hop_mac,
                    vlan_id,
                    dec_ttl,
                } => {
                    pkt.data[0..6].copy_from_slice(&next_hop_mac);
                    if dec_ttl && pkt.data[22] > 1 {
                        pkt.data[22] -= 1;
                        recompute_ipv4_hdr_csum(&mut pkt.data[14..14 + ihl]);
                    }
                    pkt.next_hop_if = vlan_id;
                    pkt.verdict = Verdict::RoutePool(vlan_id);
                    self.stats.sw_packets_routed += 1;
                }
                HwFlowAction::NatTranslate {
                    new_ip,
                    new_port,
                    is_snat,
                } => {
                    let old_ip = if is_snat { src_ip } else { dst_ip };
                    let old_port = if is_snat { src_port } else { dst_port };

                    if is_snat {
                        pkt.data[26..30].copy_from_slice(&new_ip);
                        if new_port != 0 && (proto == 6 || proto == 17) && len >= l4_off + 2 {
                            pkt.data[l4_off..l4_off + 2].copy_from_slice(&new_port.to_be_bytes());
                        }
                    } else {
                        pkt.data[30..34].copy_from_slice(&new_ip);
                        if new_port != 0 && (proto == 6 || proto == 17) && len >= l4_off + 4 {
                            pkt.data[l4_off + 2..l4_off + 4]
                                .copy_from_slice(&new_port.to_be_bytes());
                        }
                    }
                    recompute_ipv4_hdr_csum(&mut pkt.data[14..14 + ihl]);

                    if proto == 6 && len >= l4_off + 18 {
                        let csum = u16::from_be_bytes([pkt.data[l4_off + 16], pkt.data[l4_off + 17]]);
                        let mut updated = rfc1624_adjust_ip4(csum, old_ip, new_ip, false);
                        if new_port != 0 {
                            updated = rfc1624_adjust_u16(updated, old_port, new_port, false);
                        }
                        pkt.data[l4_off + 16..l4_off + 18].copy_from_slice(&updated.to_be_bytes());
                    } else if proto == 17 && len >= l4_off + 8 {
                        let csum = u16::from_be_bytes([pkt.data[l4_off + 6], pkt.data[l4_off + 7]]);
                        let mut updated = rfc1624_adjust_ip4(csum, old_ip, new_ip, true);
                        if new_port != 0 {
                            updated = rfc1624_adjust_u16(updated, old_port, new_port, true);
                        }
                        pkt.data[l4_off + 6..l4_off + 8].copy_from_slice(&updated.to_be_bytes());
                    }

                    pkt.verdict = Verdict::RoutePool(1);
                    self.stats.sw_packets_natted += 1;
                }
            }
        }

        matched_total
    }
}

fn flow_matches(
    r: &HwFlowRule,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    src_port: u16,
    dst_port: u16,
) -> bool {
    if r.proto != 0 && r.proto != proto {
        return false;
    }
    if r.src_port != 0 && r.src_port != src_port {
        return false;
    }
    if r.dst_port != 0 && r.dst_port != dst_port {
        return false;
    }
    if r.src_ip != [0; 4] && r.src_ip != src_ip {
        let mut ok = true;
        for i in 0..4 {
            if r.src_ip[i] != 0 && r.src_ip[i] != src_ip[i] {
                ok = false;
                break;
            }
        }
        if !ok {
            return false;
        }
    }
    if r.dst_prefix_len > 0 {
        let mask = !0u32 << (32 - r.dst_prefix_len.min(32));
        let want = u32::from_be_bytes(r.dst_ip) & mask;
        let got = u32::from_be_bytes(dst_ip) & mask;
        if want != got {
            return false;
        }
    } else if r.dst_ip != [0; 4] && r.dst_ip != dst_ip {
        return false;
    }
    true
}

fn recompute_ipv4_hdr_csum(hdr: &mut [u8]) {
    if hdr.len() < 20 {
        return;
    }
    hdr[10] = 0;
    hdr[11] = 0;
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
}
