//! Live VPP packet burst runtime, DHCP/ARP/ICMP/TCP/DNS engines, and socket syscalls.

use crate::cap::CapObject;
use crate::state::{ActiveSyscallState, PlatformNicAdapter, SYSCALL_STATE, valid_user_range};
use crate::syscall::sec_perm::try_auto_consent_net;
use alloc::vec;
use kernel_hal::{Arch, PlatformDevices};
use kernel_net::dhcp::{self, DHCP_CLIENT_PORT, DHCP_MSG_ACK, DHCP_MSG_OFFER, DHCP_SERVER_PORT};
use kernel_net::dns;
use kernel_net::eth_arp::{ArpPacket, ArpTable, ETH_BROADCAST, ETH_TYPE_ARP, ETH_TYPE_IPV4, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Header, build_icmp_echo};
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::protocol_studio::{GcraLimiter, game_binary_program};
use kernel_net::sockets::{POLLERR, SocketProto};
use kernel_net::tcp_udp::{TCP_FIN, TCP_RST, TcpConnection, TcpSegment, TcpState, build_udp};
use kernel_net::vpp::{PacketSlot, VppStats, process_live_nic_burst};
use runtime_abi::syscall::{CapId, CapRights, Errno, NetStatus, VppStatsAbi};

/// Drains a live burst of Ethernet frames from `nic` through the retained kernel
/// `VppRouteTable` + `FlexibleOffloadFabric` + Protocol Studio pipeline, accumulating
/// telemetry into `SYSCALL_STATE.vpp_stats`.
pub fn pump_live_vpp_burst_on_nic<N: NetDevice>(nic: &mut N, now_ns: u64) -> VppStats {
    let mut slots = vec![PacketSlot::empty(); 16];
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
    if !valid_user_range(a0, core::mem::size_of::<NetStatus>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st) {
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
    let dst_ip = (a0 as u32).to_be_bytes();
    let seq = a1 as u16;
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st) {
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
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st) {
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

pub(crate) fn handle_net_socket<A: Arch, P: PlatformDevices>(a0: u64) -> isize {
    let proto = if a0 == 0 { 6 } else { a0 as u32 };
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st) {
            return e as isize;
        }
    }
    let local_ip = st.net_status.ipv4;
    let local_port = st.alloc_ephemeral_port();
    let isn = 0xD140_1000u32.wrapping_add((A::timer_ticks() as u32) << 8);
    let slot_idx = if proto == IP_PROTO_UDP as u32 {
        st.sockets.alloc_udp(local_ip, local_port, [0; 4], 0)
    } else {
        st.sockets.alloc_tcp(local_ip, local_port, [0; 4], 0, isn)
    };
    let Some(slot_idx) = slot_idx else {
        return Errno::NoMem as isize;
    };
    match st.caps.insert(
        CapObject::Socket {
            proto,
            dst_ip: [0; 4],
            dst_port: 0,
            connected: false,
        },
        CapRights(CapRights::READ.0 | CapRights::WRITE.0),
    ) {
        Some(cid) => {
            st.socket_cap_slots[slot_idx] = Some(cid);
            cid.0 as isize
        }
        None => {
            let _ = st.sockets.close(slot_idx);
            Errno::NoMem as isize
        }
    }
}

pub(crate) fn handle_net_connect<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
) -> isize {
    let cap_id = CapId(a0 as u32);
    let dst_ip = (a1 as u32).to_be_bytes();
    let dst_port = a2 as u16;
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st) {
            return e as isize;
        }
    }
    let proto = match st.caps.get(cap_id, CapRights::WRITE) {
        Some(e) => match e.object {
            CapObject::Socket { proto, .. } => proto,
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let Some(slot_idx) = st.find_socket_slot(cap_id) else {
        return Errno::BadCap as isize;
    };
    let dev_ptr = st.devices_ptr;
    let mac = st.net_status.mac;
    let local_ip = st.net_status.ipv4;
    let gw_ip = st.net_status.gateway;
    let offloads = NicOffloads(st.net_status.offloads);

    if let Some(slot) = st.sockets.get_mut(slot_idx) {
        slot.conn.local_ip = local_ip;
    }

    if proto == IP_PROTO_UDP as u32 {
        if let Some(slot) = st.sockets.get_mut(slot_idx) {
            slot.conn.remote_ip = dst_ip;
            slot.conn.remote_port = dst_port;
        }
        if let Some(e) = st.caps.get_mut(cap_id, CapRights::WRITE)
            && let CapObject::Socket {
                dst_ip: ref mut dip,
                dst_port: ref mut dport,
                ref mut connected,
                ..
            } = e.object
        {
            *dip = dst_ip;
            *dport = dst_port;
            *connected = true;
        }
        return 0;
    }

    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let next_hop = if dst_ip[0..3] == local_ip[0..3] || gw_ip == [0; 4] {
        dst_ip
    } else {
        gw_ip
    };
    let Some(dst_mac) = resolve_arp::<A, P>(devs, mac, local_ip, next_hop, &mut st.arp_table)
    else {
        return Errno::Busy as isize;
    };
    // Ensure SocketTable::drive_nic can resolve dst_ip directly to the next-hop MAC.
    st.arp_table.insert(dst_ip, dst_mac);

    let mut syn_seg = [0u8; 64];
    let Some(syn_len) = st
        .sockets
        .connect_syn(slot_idx, dst_ip, dst_port, &mut syn_seg)
    else {
        return Errno::Inval as isize;
    };
    if !send_tcp_frame(devs, dst_mac, mac, local_ip, dst_ip, &syn_seg[..syn_len]) {
        return Errno::Busy as isize;
    }

    // Drive the persistent SocketTable until TCP reaches Established or live RST/timeout.
    let mut adapter = PlatformNicAdapter {
        devs,
        mac,
        offloads,
    };
    for _ in 0..4_000_000u32 {
        let now_ns = A::timer_ticks().saturating_mul(10_000_000);
        let ActiveSyscallState {
            ref mut sockets,
            ref mut arp_table,
            ..
        } = *st;
        let drive = sockets.drive_nic(&mut adapter, local_ip, arp_table, now_ns);
        let state = sockets
            .get(slot_idx)
            .map(|s| s.conn.state)
            .unwrap_or(TcpState::Closed);
        if state == TcpState::Established {
            if let Some(e) = st.caps.get_mut(cap_id, CapRights::WRITE)
                && let CapObject::Socket {
                    dst_ip: ref mut dip,
                    dst_port: ref mut dport,
                    ref mut connected,
                    ..
                } = e.object
            {
                *dip = dst_ip;
                *dport = dst_port;
                *connected = true;
            }
            return 0;
        }
        if state == TcpState::Closed {
            return Errno::Perm as isize; // Live TCP RST from remote peer
        }
        if drive.rx_frames == 0 {
            A::spin_hint();
        }
    }
    Errno::Busy as isize
}

pub(crate) fn handle_net_send<A: Arch, P: PlatformDevices>(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a1, a2, 2048) {
        return Errno::Inval as isize;
    }
    let cap_id = CapId(a0 as u32);
    let tx = unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
    let mut st = SYSCALL_STATE.lock();
    match st.caps.get(cap_id, CapRights::WRITE) {
        Some(e) => match e.object {
            CapObject::Socket {
                connected: true, ..
            } => {}
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    }
    let Some(slot_idx) = st.find_socket_slot(cap_id) else {
        return Errno::BadCap as isize;
    };
    let queued = match st.sockets.get_mut(slot_idx) {
        Some(slot) => slot.push_tx(tx),
        None => return Errno::BadCap as isize,
    };
    if queued == 0 && !tx.is_empty() {
        return Errno::Again as isize;
    }
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let mac = st.net_status.mac;
    let local_ip = st.net_status.ipv4;
    let offloads = NicOffloads(st.net_status.offloads);
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let mut adapter = PlatformNicAdapter {
        devs,
        mac,
        offloads,
    };
    let now_ns = A::timer_ticks().saturating_mul(10_000_000);
    let ActiveSyscallState {
        ref mut sockets,
        ref mut arp_table,
        ..
    } = *st;
    let _ = sockets.drive_nic(&mut adapter, local_ip, arp_table, now_ns);
    queued as isize
}

pub(crate) fn handle_net_recv<A: Arch, P: PlatformDevices>(a0: u64, a1: u64, a2: u64) -> isize {
    if !valid_user_range(a1, a2, 2048) {
        return Errno::Inval as isize;
    }
    let cap_id = CapId(a0 as u32);
    let rx = unsafe { core::slice::from_raw_parts_mut(a1 as *mut u8, a2 as usize) };
    let mut st = SYSCALL_STATE.lock();
    match st.caps.get(cap_id, CapRights::READ) {
        Some(e) => match e.object {
            CapObject::Socket {
                connected: true, ..
            } => {}
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    }
    let Some(slot_idx) = st.find_socket_slot(cap_id) else {
        return Errno::BadCap as isize;
    };

    // Fast path: return already-buffered RX ring data immediately!
    if let Some(slot) = st.sockets.get_mut(slot_idx)
        && slot.rx_available() > 0
    {
        return slot.pop_rx(rx) as isize;
    }

    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let mac = st.net_status.mac;
    let local_ip = st.net_status.ipv4;
    let offloads = NicOffloads(st.net_status.offloads);
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let mut adapter = PlatformNicAdapter {
        devs,
        mac,
        offloads,
    };

    for _ in 0..4_000_000u32 {
        let now_ns = A::timer_ticks().saturating_mul(10_000_000);
        let ActiveSyscallState {
            ref mut sockets,
            ref mut arp_table,
            ..
        } = *st;
        let drive = sockets.drive_nic(&mut adapter, local_ip, arp_table, now_ns);
        if let Some(slot) = sockets.get_mut(slot_idx) {
            if slot.rx_available() > 0 {
                return slot.pop_rx(rx) as isize;
            }
            if slot.proto == SocketProto::Tcp
                && matches!(slot.conn.state, TcpState::CloseWait | TcpState::Closed)
            {
                let ev = sockets.poll_events(slot_idx);
                return if (ev & POLLERR) != 0 {
                    Errno::Perm as isize
                } else {
                    0
                };
            }
        } else {
            return Errno::BadCap as isize;
        }
        if drive.rx_frames == 0 {
            A::spin_hint();
        }
    }
    Errno::Again as isize
}

pub(crate) fn handle_net_close<A: Arch, P: PlatformDevices>(a0: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    let mut st = SYSCALL_STATE.lock();
    if let Some(slot_idx) = st.find_socket_slot(cap_id) {
        let _ = st.sockets.queue_close_fin(slot_idx);
        let dev_ptr = st.devices_ptr;
        if dev_ptr != 0 {
            let mac = st.net_status.mac;
            let local_ip = st.net_status.ipv4;
            let offloads = NicOffloads(st.net_status.offloads);
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            let mut adapter = PlatformNicAdapter {
                devs,
                mac,
                offloads,
            };
            let now_ns = A::timer_ticks().saturating_mul(10_000_000);
            let ActiveSyscallState {
                ref mut sockets,
                ref mut arp_table,
                ..
            } = *st;
            let _ = sockets.drive_nic(&mut adapter, local_ip, arp_table, now_ns);
        }
        let _ = st.sockets.close(slot_idx);
        st.socket_cap_slots[slot_idx] = None;
    }
    if st.caps.remove(cap_id).is_some() {
        0
    } else {
        Errno::BadCap as isize
    }
}

pub(crate) fn handle_net_dns_lookup<A: Arch, P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 128) || a1 == 0 {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(host) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st) {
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
    for _ in 0..4_000_000u32 {
        if let Ok(Some(n)) = devs.net_rx_poll(&mut rx) {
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
        } else {
            A::spin_hint();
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

fn reply_arp_if_for_us<P: PlatformDevices>(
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

/// Performs live ARP resolution (if needed) + ICMPv4 Echo Request/Reply over the NIC.
fn live_icmp_ping<A: Arch, P: PlatformDevices>(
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
            for _ in 0..4_000_000u32 {
                if let Ok(Some(n)) = devs.net_rx_poll(&mut rx) {
                    if let Some(eth) = EthHeader::parse(&rx[..n])
                        && eth.ethertype == ETH_TYPE_ARP
                        && let Some(pkt) = ArpPacket::decode(&rx[eth.payload_offset..n])
                    {
                        if pkt.op == 2 && pkt.sender_ip == dst_ip {
                            arp_tbl.insert(dst_ip, pkt.sender_mac);
                            resolved = Some(pkt.sender_mac);
                            break;
                        }
                        reply_arp_if_for_us(devs, mac, local_ip, pkt);
                    }
                } else {
                    A::spin_hint();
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

    for _ in 0..4_000_000u32 {
        if let Ok(Some(n)) = devs.net_rx_poll(&mut rx) {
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
        } else {
            A::spin_hint();
        }
    }
    None
}

fn resolve_arp<A: Arch, P: PlatformDevices>(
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
    for _ in 0..4_000_000u32 {
        if let Ok(Some(n)) = devs.net_rx_poll(&mut rx) {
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
        } else {
            A::spin_hint();
        }
    }
    None
}

fn send_tcp_frame<P: PlatformDevices>(
    devs: &mut P,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    local_ip: [u8; 4],
    dst_ip: [u8; 4],
    tcp_seg: &[u8],
) -> bool {
    let mut frame = [0u8; 1500];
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
fn live_tcp_exchange<A: Arch, P: PlatformDevices>(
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
    let start_tick = A::timer_ticks();
    let mut last_rx_tick = start_tick;

    for iter in 0..80_000_000u32 {
        if (iter & 0x3FF) == 0 {
            let now = A::timer_ticks();
            // Hard wall-clock timeout: 3.5s (350 ticks @ 100Hz), or 200ms (20 ticks) idle after payload arrived.
            if now.wrapping_sub(start_tick) >= 350 {
                break;
            }
            if rx_total > 0 && now.wrapping_sub(last_rx_tick) >= 20 {
                break;
            }
        }
        if let Ok(Some(n)) = devs.net_rx_poll(&mut rx_frame) {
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
                                Errno::Perm as isize // Live TCP RST received from remote host!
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
                                last_rx_tick = A::timer_ticks();
                            }
                        }
                        if (parsed.flags & TCP_FIN) != 0 || rx_total >= rx_out.len() {
                            return rx_total as isize;
                        }
                    }
                }
            }
        } else {
            A::spin_hint();
        }
    }
    if rx_total > 0 {
        rx_total as isize
    } else {
        Errno::Busy as isize
    }
}

/// Performs a live RFC 1035 UDP DNS A-record query over the NIC to `dns_ip:53`.
fn live_dns_lookup<A: Arch, P: PlatformDevices>(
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

    let start_tick = A::timer_ticks();
    let mut retried = false;
    let mut rx = [0u8; 1600];
    for iter in 0..80_000_000u32 {
        if (iter & 0x3FF) == 0 {
            let elapsed = A::timer_ticks().wrapping_sub(start_tick);
            if elapsed >= 300 {
                break;
            }
            if !retried && elapsed >= 100 {
                retried = true;
                let _ = devs.net_tx_frame(&frame[..total_len]);
            }
        }
        if let Ok(Some(n)) = devs.net_rx_poll(&mut rx) {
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
        } else {
            A::spin_hint();
        }
    }
    None
}
