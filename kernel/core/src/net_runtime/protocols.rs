use alloc::vec;
use core::sync::atomic::Ordering;

use kernel_hal::{Arch, PlatformDevices};
use kernel_net::dhcp::{self, DHCP_CLIENT_PORT, DHCP_MSG_ACK, DHCP_MSG_OFFER, DHCP_SERVER_PORT};
use kernel_net::eth_arp::{ArpPacket, ETH_BROADCAST, ETH_TYPE_ARP, ETH_TYPE_IPV4, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_UDP, Ipv4Header};
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::protocol_studio::{GcraLimiter, game_binary_program};
use kernel_net::tcp_udp::build_udp;
use kernel_net::vpp::{PacketSlot, VppStats, process_live_nic_burst};
use runtime_abi::syscall::{Errno, NetStatus, VppStatsAbi};

use crate::state::{
    ActiveSyscallState, PlatformNicAdapter, SYSCALL_STATE, current_caller_pid, valid_user_range,
};
use crate::syscall::sec_perm::try_auto_consent_net;
use super::dns_icmp::{live_dns_lookup, live_icmp_ping, live_tcp_exchange};
use super::loopback_irq::{register_net_poll_ops, wait_poll_cycle};

/// Drains a live burst of Ethernet frames from `nic` through the retained kernel
/// `VppRouteTable` + `FlexibleOffloadFabric` + Protocol Studio pipeline, accumulating
/// telemetry into `SYSCALL_STATE.vpp_stats`.
pub fn pump_live_vpp_burst_on_nic<N: NetDevice>(nic: &mut N, now_ns: u64) -> VppStats {
    let batch = if crate::sysconfig_rt::live_slabs_active() {
        (crate::sysconfig_rt::live_hooks()
            .rx_batch_limit
            .load(Ordering::Acquire) as usize)
            .clamp(16, 1024)
    } else {
        16
    };
    let mut slots = vec![PacketSlot::empty(); batch];
    let prog = game_binary_program();
    let mut limiter = GcraLimiter::new(1_000, 32);
    let mut st = SYSCALL_STATE.lock();
    let ActiveSyscallState {
        ref vpp_routes,
        ref mut offload_fabric,
        ref mut vpp_stats,
        ..
    } = *st;
    let stats = process_live_nic_burst(
        nic,
        &mut slots,
        vpp_routes,
        offload_fabric,
        &prog,
        &mut limiter,
        now_ns,
        Some(13),
    );
    vpp_stats.total_packets = vpp_stats.total_packets.saturating_add(stats.total_packets);
    vpp_stats.routed_pool = vpp_stats.routed_pool.saturating_add(stats.routed_pool);
    vpp_stats.dropped_l7 = vpp_stats.dropped_l7.saturating_add(stats.dropped_l7);
    vpp_stats.rate_limited = vpp_stats.rate_limited.saturating_add(stats.rate_limited);
    vpp_stats.short_messages = vpp_stats.short_messages.saturating_add(stats.short_messages);
    vpp_stats.rewritten_fields = vpp_stats
        .rewritten_fields
        .saturating_add(stats.rewritten_fields);
    stats
}

/// Drains a live VPP burst directly from the platform's `net0` interface.
pub fn pump_live_vpp_burst<P: PlatformDevices>(devs: &mut P, now_ns: u64) -> VppStats {
    let (mac, offloads) = {
        let st = SYSCALL_STATE.lock();
        (st.net_status.mac, NicOffloads(st.net_status.offloads))
    };
    let mut adapter = PlatformNicAdapter {
        devs,
        mac,
        offloads,
    };
    pump_live_vpp_burst_on_nic(&mut adapter, now_ns)
}

// --- Network & Socket Syscall Handlers ---

pub(crate) fn handle_net_info(a0: u64) -> isize {
    if !valid_user_range(a0, core::mem::size_of::<NetStatus>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let st = SYSCALL_STATE.lock();
    unsafe { core::ptr::write_unaligned(a0 as *mut NetStatus, st.net_status) };
    0
}

pub(crate) fn handle_net_dhcp<A: Arch, P: PlatformDevices>(a0: u64) -> isize {
    register_net_poll_ops::<A, P>();
    if !valid_user_range(a0, core::mem::size_of::<NetStatus>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let caller_pid = current_caller_pid::<A>();
    let mut st = SYSCALL_STATE.lock();
    if !st.sandbox_for(caller_pid).allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st, caller_pid) {
            return e as isize;
        }
    }
    let dev_ptr = st.devices_ptr;
    let mac = st.net_status.mac;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    match live_dhcp_handshake::<A, P>(devs, mac) {
        Some(lease) => {
            st.net_status.ipv4 = lease.your_ip;
            st.net_status.gateway = if lease.router_ip != [0; 4] {
                lease.router_ip
            } else {
                lease.server_ip
            };
            if lease.dns_ip != [0; 4] {
                st.dhcp_dns_ip = lease.dns_ip;
            }
            unsafe { core::ptr::write_unaligned(a0 as *mut NetStatus, st.net_status) };
            0
        }
        None => Errno::Busy as isize,
    }
}

pub(crate) fn handle_net_ping<A: Arch, P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    register_net_poll_ops::<A, P>();
    let dst_ip = (a0 as u32).to_be_bytes();
    let seq = a1 as u16;
    let caller_pid = current_caller_pid::<A>();
    let mut st = SYSCALL_STATE.lock();
    if !st.sandbox_for(caller_pid).allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st, caller_pid) {
            return e as isize;
        }
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let mac = st.net_status.mac;
    let local_ip = st.net_status.ipv4;
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    match live_icmp_ping::<A, P>(devs, mac, local_ip, dst_ip, seq, &mut st.arp_table) {
        Some(reply_bytes) => reply_bytes as isize,
        None => Errno::Busy as isize,
    }
}

pub(crate) fn handle_vpp_stats(a0: u64) -> isize {
    if !valid_user_range(a0, core::mem::size_of::<VppStatsAbi>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let st = SYSCALL_STATE.lock();
    unsafe { core::ptr::write_unaligned(a0 as *mut VppStatsAbi, st.vpp_stats) };
    0
}

pub(crate) fn handle_net_tcp_exchange<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    register_net_poll_ops::<A, P>();
    let dst_ip = (a0 as u32).to_be_bytes();
    let dst_port = a1 as u16;
    if (a3 > 0 && !valid_user_range(a2, a3, 1024)) || (a5 > 0 && !valid_user_range(a4, a5, 2048)) {
        return Errno::Inval as isize;
    }
    let tx_slice = if a3 > 0 {
        unsafe { core::slice::from_raw_parts(a2 as *const u8, a3 as usize) }
    } else {
        &[]
    };
    let rx_slice = if a5 > 0 {
        unsafe { core::slice::from_raw_parts_mut(a4 as *mut u8, a5 as usize) }
    } else {
        &mut []
    };
    let caller_pid = current_caller_pid::<A>();
    let mut st = SYSCALL_STATE.lock();
    if !st.sandbox_for(caller_pid).allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st, caller_pid) {
            return e as isize;
        }
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let mac = st.net_status.mac;
    let local_ip = st.net_status.ipv4;
    let gw_ip = st.net_status.gateway;
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    live_tcp_exchange::<A, P>(
        devs,
        mac,
        local_ip,
        gw_ip,
        dst_ip,
        dst_port,
        tx_slice,
        rx_slice,
        &mut st.arp_table,
    )
}


pub(crate) fn handle_net_dns_lookup<A: Arch, P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    register_net_poll_ops::<A, P>();
    if !valid_user_range(a0, a1, 256) || a1 == 0 {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(host) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let caller_pid = current_caller_pid::<A>();
    let mut st = SYSCALL_STATE.lock();
    if !st.sandbox_for(caller_pid).allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st, caller_pid) {
            return e as isize;
        }
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let mac = st.net_status.mac;
    let local_ip = st.net_status.ipv4;
    let dns_ip = if st.dhcp_dns_ip != [0; 4] {
        st.dhcp_dns_ip
    } else {
        [10, 0, 2, 3]
    };
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    match live_dns_lookup::<A, P>(devs, mac, local_ip, dns_ip, host, &mut st.arp_table) {
        Some(ip) => u32::from_be_bytes(ip) as isize,
        None => Errno::Busy as isize,
    }
}

// --- Live Wire Protocol Helpers (DHCP / ARP / ICMP / TCP / DNS) ---

fn send_dhcp_udp<P: PlatformDevices>(devs: &mut P, mac: [u8; 6], payload: &[u8]) -> bool {
    let mut frame = [0u8; 512];
    let Some(eth_len) = EthHeader::write(ETH_BROADCAST, mac, ETH_TYPE_IPV4, &mut frame) else {
        return false;
    };
    let Some(udp_len) = build_udp(
        [0, 0, 0, 0],
        [255, 255, 255, 255],
        DHCP_CLIENT_PORT,
        DHCP_SERVER_PORT,
        payload,
        &mut frame[eth_len + 20..],
    ) else {
        return false;
    };
    let Some(ip_len) = Ipv4Header::write(
        [0, 0, 0, 0],
        [255, 255, 255, 255],
        IP_PROTO_UDP,
        udp_len,
        &mut frame[eth_len..],
    ) else {
        return false;
    };
    devs.net_tx_frame(&frame[..eth_len + ip_len + udp_len]).is_ok()
}

fn poll_dhcp_msg<A: Arch, P: PlatformDevices>(
    devs: &mut P,
    xid: u32,
    want_type: u8,
) -> Option<dhcp::DhcpLease> {
    let mut rx = [0u8; 1600];
    let start_tick = A::now_ns() / 10_000_000;
    let mut last_ticks = start_tick;
    let mut stalled = 0u32;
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
                    if dst_port == DHCP_CLIENT_PORT
                        && let Some(lease) = dhcp::parse_offer_or_ack(&rx[udp_off + 8..n])
                        && lease.xid == xid
                        && lease.msg_type == want_type
                    {
                        return Some(lease);
                    }
                }
            }
        }
        if !wait_poll_cycle::<A>(&mut stalled, &mut last_ticks, start_tick, 300) {
            break;
        }
    }
    None
}

/// Performs a live 4-way DHCPv4 Discover -> Offer -> Request -> Ack handshake over the NIC.
fn live_dhcp_handshake<A: Arch, P: PlatformDevices>(
    devs: &mut P,
    mac: [u8; 6],
) -> Option<dhcp::DhcpLease> {
    let xid = 0xD140_0001u32;
    let mut buf = [0u8; 300];
    let disc_len = dhcp::build_discover(mac, xid, &mut buf)?;
    if !send_dhcp_udp(devs, mac, &buf[..disc_len]) {
        return None;
    }
    let offer = poll_dhcp_msg::<A, P>(devs, xid, DHCP_MSG_OFFER)?;
    let server_ip = if offer.server_ip != [0; 4] {
        offer.server_ip
    } else {
        offer.router_ip
    };
    let req_len = dhcp::build_request(mac, xid, offer.your_ip, server_ip, &mut buf)?;
    if !send_dhcp_udp(devs, mac, &buf[..req_len]) {
        return None;
    }
    poll_dhcp_msg::<A, P>(devs, xid, DHCP_MSG_ACK)
}

pub(super) fn reply_arp_if_for_us<P: PlatformDevices>(
    devs: &mut P,
    my_mac: [u8; 6],
    my_ip: [u8; 4],
    arp: ArpPacket,
) {
    if arp.op == 1 && arp.target_ip == my_ip {
        let mut frame = [0u8; 60];
        if let Some(eth_len) = EthHeader::write(arp.sender_mac, my_mac, ETH_TYPE_ARP, &mut frame) {
            let rep = ArpPacket {
                op: 2,
                sender_mac: my_mac,
                sender_ip: my_ip,
                target_mac: arp.sender_mac,
                target_ip: arp.sender_ip,
            };
            if rep.encode(&mut frame[eth_len..]).is_some() {
                let _ = devs.net_tx_frame(&frame);
            }
        }
    }
}


/// Snapshot of live network slab bounds & slot telemetry for diagnostics/tests.
pub fn net_slab_telemetry(slot_idx: usize) -> (usize, usize, Option<(usize, usize, usize, bool)>) {
    let st = SYSCALL_STATE.lock();
    let slot = st.sockets.get(slot_idx).map(|s| {
        (
            s.rx_cap(),
            s.tx_cap(),
            s.ooo_limit(),
            s.conn.timer_cfg.ecn_enabled,
        )
    });
    (st.arp_table.max_entries(), st.sockets.slot_count(), slot)
}

