//! Integration tests for batched VPP vector processing and live NIC bursts.

use kernel_hal::HalError;
use kernel_net::eth_arp::{ArpPacket, ETH_BROADCAST, ETH_TYPE_ARP, EthHeader};
use kernel_net::nic::{HwFlowAction, HwFlowRule, NetDevice, NicOffloads};
use kernel_net::offload_compiler::{FlexibleOffloadFabric, RuleOrigin};
use kernel_net::protocol_studio::{GcraLimiter, game_binary_program};
use kernel_net::vpp::{
    MAX_PKT_BYTES, PacketSlot, VppRouteTable, build_test_icmp_packet, build_test_tcp_packet,
    build_test_udp_packet, process_live_nic_burst,
};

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
    assert_eq!(stats.udp_packets, 1);
    assert_eq!(stats.routed_pool, 2);
    assert_eq!(stats.rewritten_fields, 2);
    assert_eq!(stats.tx_forwarded, 3);
    assert_eq!(nic.tx_count, 3);
    assert_eq!(nic.last_tx_dst_mac, [0xDE, 0xAD, 0xBE, 0xEF, 0x50, 0x50]);
}
