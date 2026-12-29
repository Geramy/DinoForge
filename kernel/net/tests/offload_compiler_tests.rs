//! Integration tests for Protocol Studio + iptables + VPP offload compiler & elastic fabric.

use kernel_hal::HalError;
use kernel_net::ipv4_icmp::{IP_PROTO_TCP, IP_PROTO_UDP, transport_checksum, verify_ipv4_checksum};
use kernel_net::nic::{HwFlowAction, HwFlowRule, NicControlKnob, NicOffloads};
use kernel_net::offload_compiler::{
    FlexibleOffloadFabric, IptablesChain, IptablesMatch, IptablesRule, IptablesTarget,
    IrOffloadClass, NicOffloadSink, OffloadCompiler, RuleOrigin, extract_hw_prefix_from_ir,
    sample_hybrid_l4_l7_program, sample_l3_l4_offload_program,
};
use kernel_net::protocol_studio::game_binary_program;
use kernel_net::vpp::{Verdict, VppRouteTable, build_test_tcp_packet, build_test_udp_packet};

struct FakeSmartNic {
    offloads: NicOffloads,
    max_rules: u32,
    installed: u32,
}

impl NicOffloadSink for FakeSmartNic {
    fn nic_offloads(&self) -> NicOffloads {
        self.offloads
    }
    fn nic_max_flow_rules(&self) -> u32 {
        self.max_rules
    }
    fn nic_apply_knob(&mut self, knob: NicControlKnob) -> Result<usize, HalError> {
        match knob {
            NicControlKnob::InstallFlowRule(_) => {
                self.installed += 1;
                Ok(40)
            }
            _ => Ok(16),
        }
    }
}

#[test]
fn protocol_studio_ir_extracts_l3_l4_hybrid_and_l7_classes() {
    let l3_l4 = extract_hw_prefix_from_ir(&sample_l3_l4_offload_program());
    assert_eq!(l3_l4.class, IrOffloadClass::FullHardwareL3L4);
    assert_eq!(l3_l4.matcher.proto, 17);
    assert_eq!(l3_l4.matcher.dst_ip, [10, 20, 30, 0]);
    assert_eq!(l3_l4.matcher.dst_prefix_len, 24);
    assert_eq!(l3_l4.matcher.dst_port, 7777);
    assert!(!l3_l4.touches_l7_payload);

    let hybrid = extract_hw_prefix_from_ir(&sample_hybrid_l4_l7_program());
    assert_eq!(hybrid.class, IrOffloadClass::HybridHwPreFilterSwL7);
    assert_eq!(hybrid.matcher.proto, 6);
    assert_eq!(hybrid.matcher.dst_port, 443);
    assert!(hybrid.touches_l7_payload);

    let l7 = extract_hw_prefix_from_ir(&game_binary_program());
    assert_eq!(l7.class, IrOffloadClass::SoftwareOnlyL7);
    assert!(l7.touches_l7_payload);
}

#[test]
fn compiler_lowers_vpp_routes_iptables_and_protocol_studio_to_smartnic_vs_basic_nic() {
    let mut routes = VppRouteTable::new();
    routes.add_route(0x0A00_0000, 8, 1);
    routes.add_route(0xC0A8_0100, 24, 2);

    let ipt_rules = [
        IptablesRule {
            id: 100,
            chain: IptablesChain::Input,
            matcher: IptablesMatch {
                proto: 6,
                dst_port: 22,
                ..IptablesMatch::any()
            },
            target: IptablesTarget::Drop,
        },
        IptablesRule {
            id: 101,
            chain: IptablesChain::Postrouting,
            matcher: IptablesMatch {
                src_ip: [10, 0, 2, 0],
                src_prefix_len: 24,
                ..IptablesMatch::any()
            },
            target: IptablesTarget::Snat {
                ip: [203, 0, 113, 10],
                port: 0,
            },
        },
    ];

    let mut smartnic = FakeSmartNic {
        offloads: NicOffloads::HW_FLOW_OFFLOAD.union(NicOffloads::SR_IOV_ESWITCH),
        max_rules: 65_536,
        installed: 0,
    };
    let mut cc = OffloadCompiler::for_nic(&smartnic);
    cc.compile_vpp_routes(&routes, [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01], 100);
    cc.compile_iptables_rules(&ipt_rules);
    cc.compile_protocol_studio_program(
        &sample_l3_l4_offload_program(),
        HwFlowAction::ForwardPort(3),
        0,
    );
    cc.compile_protocol_studio_program(
        &sample_hybrid_l4_l7_program(),
        HwFlowAction::SteerQueue(4),
        4,
    );
    cc.compile_protocol_studio_program(&game_binary_program(), HwFlowAction::SteerQueue(5), 5);
    let plan = cc.finish();
    assert_eq!(plan.report.hw_l3_routes, 2);
    assert_eq!(plan.report.hw_iptables_acls, 1);
    assert_eq!(plan.report.hw_nat_rules, 1);
    assert_eq!(plan.report.hw_studio_rules, 2);
    assert_eq!(plan.report.sw_vpp_fallbacks, 1);
    assert_eq!(plan.report.total_hw_rules, 6);

    let (committed, wire_bytes) = plan.commit_to_nic(&mut smartnic).unwrap();
    assert_eq!(committed, 6);
    assert_eq!(smartnic.installed, 6);
    assert_eq!(wire_bytes, 240);

    let mut basic_nic = FakeSmartNic {
        offloads: NicOffloads::CSUM_RX
            .union(NicOffloads::CSUM_TX)
            .union(NicOffloads::RSS),
        max_rules: 0,
        installed: 0,
    };
    let mut cc_sw = OffloadCompiler::for_nic(&basic_nic);
    cc_sw.compile_vpp_routes(&routes, [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01], 100);
    cc_sw.compile_iptables_rules(&ipt_rules);
    cc_sw.compile_protocol_studio_program(
        &sample_l3_l4_offload_program(),
        HwFlowAction::ForwardPort(3),
        0,
    );
    cc_sw.compile_protocol_studio_program(
        &sample_hybrid_l4_l7_program(),
        HwFlowAction::SteerQueue(4),
        4,
    );
    cc_sw.compile_protocol_studio_program(&game_binary_program(), HwFlowAction::SteerQueue(5), 5);
    let sw_plan = cc_sw.finish();
    assert_eq!(sw_plan.report.total_hw_rules, 0);
    assert_eq!(sw_plan.report.sw_vpp_fallbacks, 7);
    let (c2, _) = sw_plan.commit_to_nic(&mut basic_nic).unwrap();
    assert_eq!(c2, 0);
}

struct ElasticTestNic {
    offloads: NicOffloads,
    max_rules: u32,
    available: bool,
    installed: u32,
    deleted: u32,
}

impl NicOffloadSink for ElasticTestNic {
    fn nic_offloads(&self) -> NicOffloads {
        self.offloads
    }
    fn nic_max_flow_rules(&self) -> u32 {
        self.max_rules
    }
    fn nic_is_available(&self) -> bool {
        self.available
    }
    fn nic_apply_knob(&mut self, knob: NicControlKnob) -> Result<usize, HalError> {
        if !self.available {
            return Err(HalError::Exhausted);
        }
        match knob {
            NicControlKnob::InstallFlowRule(_) => {
                self.installed += 1;
                Ok(40)
            }
            NicControlKnob::DeleteFlowRule { .. } => {
                self.deleted += 1;
                Ok(12)
            }
            _ => Ok(16),
        }
    }
}

#[test]
fn flexible_tcam_spillover_priority_eviction_and_live_vpp_execution() {
    let mut primary = ElasticTestNic {
        offloads: NicOffloads::HW_FLOW_OFFLOAD.union(NicOffloads::SR_IOV_ESWITCH),
        max_rules: 2,
        available: true,
        installed: 0,
        deleted: 0,
    };
    let mut no_backup: Option<&mut ElasticTestNic> = None;

    let mut fabric = FlexibleOffloadFabric::new();
    fabric.add_rule(
        RuleOrigin::IptablesAcl,
        200,
        HwFlowRule {
            rule_id: 1,
            src_ip: [0; 4],
            dst_ip: [10, 99, 0, 1],
            dst_prefix_len: 32,
            proto: 17,
            src_port: 0,
            dst_port: 9999,
            action: HwFlowAction::Drop,
        },
        false,
        false,
    );
    fabric.add_rule(
        RuleOrigin::VppL3Route,
        150,
        HwFlowRule {
            rule_id: 2,
            src_ip: [0; 4],
            dst_ip: [10, 10, 0, 0],
            dst_prefix_len: 16,
            proto: 0,
            src_port: 0,
            dst_port: 0,
            action: HwFlowAction::RouteNextHop {
                next_hop_mac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01],
                vlan_id: 10,
                dec_ttl: true,
            },
        },
        false,
        false,
    );
    fabric.add_rule(
        RuleOrigin::VppL3Route,
        100,
        HwFlowRule {
            rule_id: 3,
            src_ip: [0; 4],
            dst_ip: [192, 168, 50, 0],
            dst_prefix_len: 24,
            proto: 0,
            src_port: 0,
            dst_port: 0,
            action: HwFlowAction::RouteNextHop {
                next_hop_mac: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                vlan_id: 50,
                dec_ttl: true,
            },
        },
        false,
        false,
    );
    fabric.add_rule(
        RuleOrigin::IptablesNat,
        90,
        HwFlowRule {
            rule_id: 4,
            src_ip: [10, 0, 0, 10],
            dst_ip: [172, 16, 0, 0],
            dst_prefix_len: 16,
            proto: 17,
            src_port: 0,
            dst_port: 51820,
            action: HwFlowAction::NatTranslate {
                new_ip: [203, 0, 113, 77],
                new_port: 60000,
                is_snat: true,
            },
        },
        true,
        false,
    );

    fabric.rebalance(Some(&mut primary), no_backup.as_deref_mut());
    assert_eq!(fabric.stats.primary_hw_rules, 2);
    assert_eq!(fabric.stats.vpp_sw_rules, 2);
    assert_eq!(fabric.stats.spillovers_tcam, 2);

    let mut pkts = [
        build_test_udp_packet([192, 168, 50, 42], 8080, b"HELLO_ROUTE"),
        build_test_udp_packet([172, 16, 1, 9], 51820, b"HELLO_SNAT"),
    ];
    let matched = fabric.process_vpp_fallback_vector(&mut pkts);
    assert_eq!(matched, 2);
    assert_eq!(&pkts[0].data[0..6], &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    assert_eq!(pkts[0].data[22], 63);
    assert_eq!(pkts[0].verdict, Verdict::RoutePool(50));
    assert_eq!(&pkts[1].data[26..30], &[203, 0, 113, 77]);
    assert_eq!(
        u16::from_be_bytes([pkts[1].data[34], pkts[1].data[35]]),
        60000
    );
    assert_eq!(fabric.stats.sw_packets_routed, 1);
    assert_eq!(fabric.stats.sw_packets_natted, 1);

    fabric.add_rule(
        RuleOrigin::IptablesAcl,
        500,
        HwFlowRule {
            rule_id: 5,
            src_ip: [0; 4],
            dst_ip: [198, 51, 100, 1],
            dst_prefix_len: 32,
            proto: 6,
            src_port: 0,
            dst_port: 443,
            action: HwFlowAction::SteerQueue(7),
        },
        false,
        false,
    );
    fabric.rebalance(Some(&mut primary), no_backup.as_deref_mut());
    assert_eq!(fabric.stats.primary_hw_rules, 2);
    assert_eq!(fabric.stats.vpp_sw_rules, 3);
    assert!(primary.deleted >= 1);

    primary.available = false;
    fabric.rebalance(Some(&mut primary), no_backup.as_deref_mut());
    assert_eq!(fabric.stats.primary_hw_rules, 0);
    assert_eq!(fabric.stats.vpp_sw_rules, 5);
    assert!(fabric.stats.failovers_to_vpp >= 2);

    let mut drop_pkt = [build_test_udp_packet([10, 99, 0, 1], 9999, b"BAD")];
    assert_eq!(fabric.process_vpp_fallback_vector(&mut drop_pkt), 1);
    assert_eq!(drop_pkt[0].verdict, Verdict::Drop);
    assert_eq!(fabric.stats.sw_packets_dropped, 1);

    primary.available = true;
    fabric.rebalance(Some(&mut primary), no_backup.as_deref_mut());
    assert_eq!(fabric.stats.primary_hw_rules, 2);
    assert_eq!(fabric.stats.vpp_sw_rules, 3);
    assert!(fabric.stats.failbacks_to_hw >= 2);
}

#[test]
fn vpp_fallback_nat_updates_tcp_and_udp_l4_checksums_per_rfc1624() {
    let mut fabric = FlexibleOffloadFabric::new();
    fabric.add_rule(
        RuleOrigin::IptablesNat,
        100,
        HwFlowRule {
            rule_id: 10,
            src_ip: [10, 0, 0, 10],
            dst_ip: [172, 16, 1, 9],
            dst_prefix_len: 32,
            proto: IP_PROTO_UDP,
            src_port: 0,
            dst_port: 51820,
            action: HwFlowAction::NatTranslate {
                new_ip: [203, 0, 113, 77],
                new_port: 60000,
                is_snat: true,
            },
        },
        true,
        false,
    );
    fabric.add_rule(
        RuleOrigin::IptablesNat,
        100,
        HwFlowRule {
            rule_id: 11,
            src_ip: [10, 0, 0, 10],
            dst_ip: [198, 51, 100, 1],
            dst_prefix_len: 32,
            proto: IP_PROTO_TCP,
            src_port: 0,
            dst_port: 443,
            action: HwFlowAction::NatTranslate {
                new_ip: [10, 99, 0, 5],
                new_port: 8443,
                is_snat: false,
            },
        },
        true,
        false,
    );

    let mut pkts = [
        build_test_udp_packet([172, 16, 1, 9], 51820, b"SNAT_UDP_CSUM_TEST"),
        build_test_tcp_packet([198, 51, 100, 1], 443, b"DNAT_TCP_CSUM_TEST"),
    ];
    assert_eq!(fabric.process_vpp_fallback_vector(&mut pkts), 2);

    let ulen = pkts[0].len as usize;
    assert!(verify_ipv4_checksum(&pkts[0].data[14..34]));
    assert_eq!(
        transport_checksum(
            [203, 0, 113, 77],
            [172, 16, 1, 9],
            IP_PROTO_UDP,
            &pkts[0].data[34..ulen]
        ),
        0
    );

    let tlen = pkts[1].len as usize;
    assert!(verify_ipv4_checksum(&pkts[1].data[14..34]));
    assert_eq!(
        transport_checksum(
            [10, 0, 0, 10],
            [10, 99, 0, 5],
            IP_PROTO_TCP,
            &pkts[1].data[34..tlen]
        ),
        0
    );
}
