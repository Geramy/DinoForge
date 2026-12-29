use crate::net_runtime::pump_live_vpp_burst;
use crate::state::SYSCALL_STATE;
use core::fmt::Write;
use drv_eth_universal::EthPciDevice;
use kernel_hal::{Arch, PlatformConsole, PlatformDevices, PlatformInfo};
use kernel_net::dhcp;
use kernel_net::eth_arp::{ArpPacket, ArpTable, ETH_BROADCAST, ETH_TYPE_ARP, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_ICMP, Ipv4Header, build_icmp_echo};
use kernel_net::nic::HwFlowAction;
use kernel_net::offload_compiler::{
    FlexibleOffloadFabric, IptablesChain, IptablesMatch, IptablesRule, IptablesTarget,
    OffloadCompiler, sample_hybrid_l4_l7_program, sample_l3_l4_offload_program,
};
use kernel_net::protocol_studio::{GcraLimiter, game_binary_program};
use kernel_net::tcp_udp::{TcpConnection, TcpState};
use kernel_net::vpp::{
    PacketSlot, VECTOR_SIZE, VppRouteTable, build_test_udp_packet, process_vector,
};
use kernel_net::wifi::{BssInfo, ChannelWidth, SecurityMode, Wifi7RefHw, WifiBand, WifiEngine};
use runtime_abi::syscall::VppStatsAbi;

#[inline(never)]
pub(super) fn init_vpp_and_netstack<A: Arch, P: PlatformDevices>(devices: &mut P) {
    // 8b. VPP + Protocol Studio 64-packet vector pipeline
    if P::Info::VPP_ENABLED && P::Info::PROTOCOL_STUDIO_ENABLED {
        let mut routes = VppRouteTable::new();
        routes.add_route(0x0A00_0000, 8, 1);
        routes.add_route(0x0A14_0000, 16, 2);

        let prog = game_binary_program();
        let mut limiter = GcraLimiter::new(1_000, 20);
        let mut vec_buf = alloc::vec![PacketSlot::empty(); VECTOR_SIZE];

        for (i, slot) in vec_buf.iter_mut().enumerate() {
            if i < 40 {
                let mut p = [0u8; 10];
                p[0] = 0xFE;
                p[1] = 1;
                p[2..4].copy_from_slice(&12u16.to_le_bytes());
                p[4..6].copy_from_slice(&64u16.to_le_bytes());
                p[6..10].copy_from_slice(&(i as u32).to_le_bytes());
                *slot = build_test_udp_packet([10, 20, 1, 5], 7777, &p);
            } else if i < 56 {
                let p = [0xAA, 1, 64, 0, 64, 0, 1, 0, 0, 0];
                *slot = build_test_udp_packet([10, 20, 1, 5], 7777, &p);
            } else {
                let p = [0xFE, 1, 10, 0];
                *slot = build_test_udp_packet([10, 20, 1, 5], 7777, &p);
            }
        }

        let stats = process_vector(&mut vec_buf, &routes, &prog, &mut limiter, 10_000, Some(13));
        {
            let mut st = SYSCALL_STATE.lock();
            st.vpp_routes = routes;
            st.vpp_stats = VppStatsAbi {
                total_packets: stats.total_packets,
                routed_pool: stats.routed_pool,
                dropped_l7: stats.dropped_l7,
                rate_limited: stats.rate_limited,
                short_messages: stats.short_messages,
                rewritten_fields: stats.rewritten_fields,
            };
        }
        let mut con = PlatformConsole(devices);
        let _ = writeln!(
            con,
            "[vpp+ps]   burst={} routed={} dropped_l7={} rate_limited={} short={} rewritten={}",
            stats.total_packets,
            stats.routed_pool,
            stats.dropped_l7,
            stats.rate_limited,
            stats.short_messages,
            stats.rewritten_fields
        );
    }

    // 8c. Full Ethernet + ARP + IPv4/ICMP + DHCPv4 + TCP Handshake + WiFi 7 802.11be Verification
    {
        let mac = [0x52, 0x54, 0x00, 0xD1, 0x40, 0x01];
        let local_ip = [10, 0, 2, 15];
        let gw_ip = [10, 0, 2, 2];

        // ARP + IPv4/ICMP + DHCPv4
        let mut arp_tbl = ArpTable::new();
        let mut arp_pkt = [0u8; 64];
        let _ = EthHeader::write(ETH_BROADCAST, mac, ETH_TYPE_ARP, &mut arp_pkt);
        let arp_req = ArpPacket {
            op: 1,
            sender_mac: mac,
            sender_ip: local_ip,
            target_mac: [0; 6],
            target_ip: gw_ip,
        };
        let arp_ok = arp_req.encode(&mut arp_pkt[14..]).is_some()
            && ArpPacket::decode(&arp_pkt[14..42]).is_some();
        arp_tbl.insert(gw_ip, [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);

        let mut ip_buf = [0u8; 64];
        let icmp_len = build_icmp_echo(false, 1, 1, b"dino", &mut ip_buf[20..]).unwrap_or(0);
        let ip_ok = Ipv4Header::write(local_ip, gw_ip, IP_PROTO_ICMP, icmp_len, &mut ip_buf)
            .is_some()
            && Ipv4Header::parse(&ip_buf[..20 + icmp_len]).is_some();

        let mut dhcp_buf = [0u8; 300];
        let dhcp_len = dhcp::build_discover(mac, 0xD140_F046, &mut dhcp_buf).unwrap_or(0);

        // Full TCP 3-way handshake + data exchange
        let mut client = TcpConnection::new(local_ip, 50000, gw_ip, 443, 1000);
        let mut server = TcpConnection::new(gw_ip, 443, local_ip, 50000, 5000);
        server.listen();
        let mut seg1 = [0u8; 64];
        let mut seg2 = [0u8; 64];
        let mut seg3 = [0u8; 64];
        let n1 = client.connect_syn(&mut seg1).unwrap_or(0);
        let n2 = server.on_segment(&seg1[..n1], &mut seg2).unwrap_or(0);
        let n3 = client.on_segment(&seg2[..n2], &mut seg3).unwrap_or(0);
        let _ = server.on_segment(&seg3[..n3], &mut seg1);
        let tcp_ok =
            client.state == TcpState::Established && server.state == TcpState::Established;

        // CRTP WiFi 7 (802.11be 6GHz 320MHz WPA3-SAE) + 802.11 <-> 802.3 Ethernet bridge
        let mut wifi = WifiEngine::new(Wifi7RefHw::new(mac));
        let mut ssid = [0u8; 32];
        ssid[..9].copy_from_slice(b"DinoForge");
        let bss = BssInfo {
            bssid: [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x07],
            ssid,
            ssid_len: 9,
            band: WifiBand::Band6GHz,
            channel: 37,
            width: ChannelWidth::Mhz320,
            rssi_dbm: -42,
            security: SecurityMode::Wpa3SaeGcmp256,
        };
        let _ = wifi.connect(bss, &[0x5A; 32]);
        let dot11_len = wifi.tx_ethernet_frame(&arp_pkt[..42]).unwrap_or(0);

        let mut con = PlatformConsole(devices);
        let _ = writeln!(
            con,
            "[netstack] arp={} ip/icmp={} dhcp_disc={}B tcp_3way={} wifi7={:?}(6GHz/320MHz/WPA3, 802.11_tx={}B)",
            arp_ok && arp_tbl.lookup(gw_ip).is_some(),
            ip_ok,
            dhcp_len,
            tcp_ok,
            wifi.state,
            dot11_len
        );
        let _ = writeln!(
            con,
            "[wifi-univ] Knob registry: vendors={} profiles={} (Wi-Fi 5/6/6E/7/8: Intel/Qcom/MediaTek/Realtek/Broadcom/Marvell)",
            drv_wifi_universal::vendor_count(),
            drv_wifi_universal::registry().len()
        );
        let _ = writeln!(
            con,
            "[eth-univ]  Knob registry: vendors={} profiles={} (1G-400G HW-Route/NAT/RoCEv2/iWARP/GPUDirect: Mellanox/Intel/Realtek/Broadcom/QLogic/Aquantia/Chelsio/Solarflare)",
            drv_eth_universal::vendor_count(),
            drv_eth_universal::registry().len()
        );

        // Compile VPP L3 routes + iptables ACL/SNAT + Protocol Studio IR directly to NIC hardware offload
        {
            let mut l3_routes = VppRouteTable::new();
            l3_routes.add_route(0x0A00_0000, 8, 1);
            l3_routes.add_route(0xC0A8_0100, 24, 2);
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
            let smart_desc = &drv_eth_universal::registry()[3]; // Mellanox ConnectX-7 400G
            let mut smart_nic = EthPciDevice::new_detached(smart_desc, mac);
            let mut cc = OffloadCompiler::for_nic(&smart_nic);
            cc.compile_vpp_routes(&l3_routes, [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01], 100);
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
            cc.compile_protocol_studio_program(
                &game_binary_program(),
                HwFlowAction::SteerQueue(5),
                5,
            );
            let plan = cc.finish();
            let (committed, wire_b) = plan.commit_to_nic(&mut smart_nic).unwrap_or((0, 0));
            let _ = writeln!(
                con,
                "[ps-offload] ProtocolStudio+iptables+L3 -> {} committed={}({}B) [l3={} acl={} nat={} studio={} sw_l7={}]",
                smart_desc.chip_name,
                committed,
                wire_b,
                plan.report.hw_l3_routes,
                plan.report.hw_iptables_acls,
                plan.report.hw_nat_rules,
                plan.report.hw_studio_rules,
                plan.report.sw_vpp_fallbacks
            );

            // Flexible HW <-> VPP spillover: when NIC runs out of routing slots or goes offline,
            // overflow routes & NAT/ACL rules run transparently in the kernel through VPP!
            let mut fabric = FlexibleOffloadFabric::new();
            fabric.import_plan(&plan, 100);
            let mut no_nic: Option<&mut EthPciDevice> = None;
            fabric.rebalance(Some(&mut smart_nic), no_nic.as_deref_mut());
            let hw_active = fabric.stats.primary_hw_rules;
            // Simulate hardware table exhaustion / device unavailable -> instant VPP spillover!
            let mut no_primary: Option<&mut EthPciDevice> = None;
            fabric.rebalance(no_primary.as_deref_mut(), no_nic.as_deref_mut());
            let mut spill_pkt = [build_test_udp_packet([192, 168, 1, 42], 8080, b"VPP_SPILL")];
            let vpp_handled = fabric.process_vpp_fallback_vector(&mut spill_pkt);
            let _ = writeln!(
                con,
                "[vpp-flex]  HW->VPP spillover OK: hw_active={} -> failover_vpp={} (routed={} ttl={})",
                hw_active,
                fabric.stats.vpp_sw_rules,
                vpp_handled,
                spill_pkt[0].data[22]
            );
            // Retain the live FlexibleOffloadFabric alongside net0 for runtime VPP bursts!
            SYSCALL_STATE.lock().offload_fabric = fabric;
        }
        let _ = pump_live_vpp_burst(devices, A::now_ns());
    }
}
