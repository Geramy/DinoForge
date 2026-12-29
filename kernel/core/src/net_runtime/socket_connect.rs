use kernel_hal::{Arch, PlatformDevices};
use kernel_net::eth_arp::ETH_BROADCAST;
use kernel_net::ipv4_icmp::{IP_PROTO_TCP, IP_PROTO_UDP};
use kernel_net::nic::NicOffloads;
use kernel_net::sockets::SocketProto;
use kernel_net::tcp_udp::TcpState;
use runtime_abi::syscall::{
    AF_INET, AF_UNIX, CapId, CapRights, Errno, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK,
};

use crate::cap::CapObject;
use crate::state::{
    ActiveSyscallState, PlatformNicAdapter, SYSCALL_STATE, commit_current_net_rx_block,
    current_caller_pid, current_cpu_id_u16, execute_switch_plan, valid_user_range,
};
use crate::syscall::ipc::{
    create_unix_socket, current_pid_and_tid, notify_epoll_net_ready, register_cap_for_pid,
    unix_connect_with_sandbox,
};
use crate::syscall::sec_perm::try_auto_consent_net;
use super::register_net_poll_ops;
use super::dns_icmp::{resolve_arp, send_tcp_frame};
use super::loopback_irq::{is_loopback_dst, pump_loopback_sockets, wait_poll_cycle};

pub(crate) fn handle_net_socket<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
) -> isize {
    register_net_poll_ops::<A, P>();
    let domain_or_proto = a0 as u32;
    let raw_type_flags = a1 as u32;
    let raw_proto = a2 as u32;

    if domain_or_proto == AF_UNIX {
        return match create_unix_socket(raw_type_flags | raw_proto) {
            Ok(cid) => cid.0 as isize,
            Err(e) => e as isize,
        };
    }

    let (proto, flags) = if domain_or_proto == AF_INET {
        let base_type = raw_type_flags & 0xF;
        let p = if raw_proto == IP_PROTO_UDP as u32 || base_type == SOCK_DGRAM {
            IP_PROTO_UDP as u32
        } else {
            IP_PROTO_TCP as u32
        };
        (p, raw_type_flags & (SOCK_NONBLOCK | SOCK_CLOEXEC))
    } else if domain_or_proto == 0
        || domain_or_proto == IP_PROTO_TCP as u32
        || domain_or_proto == IP_PROTO_UDP as u32
    {
        let p = if domain_or_proto == 0 {
            IP_PROTO_TCP as u32
        } else {
            domain_or_proto
        };
        (p, raw_type_flags & (SOCK_NONBLOCK | SOCK_CLOEXEC))
    } else {
        return Errno::AfNoSupport as isize;
    };

    let (pid, _) = current_pid_and_tid();
    let caller_pid = current_caller_pid::<A>();
    let mut st = SYSCALL_STATE.lock();
    if !st.sandbox_for(caller_pid).allows_net() {
        if let Err(e) = try_auto_consent_net::<P>(&mut st, caller_pid) {
            return e as isize;
        }
    }
    st.sync_net_slabs_from_sysconfig();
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
    let _ = st.sockets.set_nonblocking(slot_idx, (flags & SOCK_NONBLOCK) != 0);
    let obj = CapObject::Socket {
        slot_idx: slot_idx as u32,
        proto,
        dst_ip: [0; 4],
        dst_port: 0,
        connected: false,
    };
    let rights = CapRights(CapRights::READ.0 | CapRights::WRITE.0 | CapRights::TRANSFER.0);
    let fd_flags = flags & (SOCK_NONBLOCK | SOCK_CLOEXEC);
    match st.caps.insert_with_flags(obj, rights, fd_flags) {
        Some(cid) => {
            st.set_socket_cap_slot(slot_idx, Some(cid));
            drop(st);
            register_cap_for_pid(pid, cid, obj, rights, fd_flags);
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
    register_net_poll_ops::<A, P>();
    let cap_id = CapId(a0 as u32);
    let caller_pid = current_caller_pid::<A>();
    let (obj, caller_sb) = {
        let mut st = SYSCALL_STATE.lock();
        let Some(entry) = st.caps.get(cap_id, CapRights::WRITE) else {
            return Errno::BadCap as isize;
        };
        let obj = entry.object;
        if matches!(obj, CapObject::Socket { .. }) && !st.sandbox_for(caller_pid).allows_net() {
            if let Err(e) = try_auto_consent_net::<P>(&mut st, caller_pid) {
                return e as isize;
            }
        }
        (obj, *st.sandbox_for(caller_pid))
    };

    if let CapObject::UnixSocket { sock_id, .. } = obj {
        if !valid_user_range(a1, a2, 256) || a2 == 0 {
            return Errno::Inval as isize;
        }
        let addr = unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
        return match unix_connect_with_sandbox(sock_id, addr, &caller_sb) {
            Ok(()) => 0,
            Err(e) => e as isize,
        };
    }

    let CapObject::Socket { proto, .. } = obj else {
        return Errno::BadCap as isize;
    };

    let (dst_ip, dst_port) = ((a1 as u32).to_be_bytes(), a2 as u16);
    let mut st = SYSCALL_STATE.lock();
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

    let is_nb = st.sockets.is_nonblocking(slot_idx);
    if is_loopback_dst(dst_ip, local_ip) {
        let has_listener = (0..st.sockets.slot_count()).any(|i| {
            st.sockets.get(i).is_some_and(|s| {
                s.proto == SocketProto::Tcp
                    && s.conn.state == TcpState::Listen
                    && s.conn.local_port == dst_port
            })
        });
        if !has_listener {
            return Errno::Perm as isize;
        }
        if let Some(slot) = st.sockets.get_mut(slot_idx) {
            slot.conn.local_ip = dst_ip;
        }
        if !st.sockets.queue_connect(slot_idx, dst_ip, dst_port) {
            return Errno::Inval as isize;
        }
        let now_ns = A::now_ns();
        st.sync_net_slabs_from_sysconfig();
        {
            let ActiveSyscallState {
                ref mut sockets,
                ref mut arp_table,
                ..
            } = *st;
            pump_loopback_sockets(sockets, arp_table, local_ip, now_ns);
        }
        let established = st
            .sockets
            .get(slot_idx)
            .is_some_and(|s| s.conn.state == TcpState::Established);
        if established {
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
            drop(st);
            notify_epoll_net_ready();
            return 0;
        }
        return if is_nb {
            Errno::Again as isize
        } else {
            Errno::Perm as isize
        };
    }
    if dev_ptr == 0 {
        if is_nb {
            let _ = st.sockets.queue_connect(slot_idx, dst_ip, dst_port);
            return Errno::Again as isize;
        }
        return Errno::NoEnt as isize;
    }
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let next_hop = if dst_ip[0..3] == local_ip[0..3] || gw_ip == [0; 4] {
        dst_ip
    } else {
        gw_ip
    };

    let dst_mac_opt = if is_nb {
        st.arp_table.lookup(next_hop).or(Some(ETH_BROADCAST))
    } else {
        resolve_arp::<A, P>(devs, mac, local_ip, next_hop, &mut st.arp_table)
    };
    let Some(dst_mac) = dst_mac_opt else {
        return Errno::Busy as isize;
    };
    st.arp_table.insert(dst_ip, dst_mac);

    let mut syn_seg = [0u8; 64];
    let Some(syn_len) = st
        .sockets
        .connect_syn(slot_idx, dst_ip, dst_port, &mut syn_seg)
    else {
        return Errno::Inval as isize;
    };
    let sent_syn = send_tcp_frame(devs, dst_mac, mac, local_ip, dst_ip, &syn_seg[..syn_len]);
    if !sent_syn && !is_nb {
        return Errno::Busy as isize;
    }
    if is_nb {
        let mut adapter = PlatformNicAdapter {
            devs,
            mac,
            offloads,
        };
        let now_ns = A::now_ns();
        st.sync_net_slabs_from_sysconfig();
        let ActiveSyscallState {
            ref mut sockets,
            ref mut arp_table,
            ..
        } = *st;
        let _ = sockets.drive_nic(&mut adapter, local_ip, arp_table, now_ns);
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
            drop(st);
            notify_epoll_net_ready();
            return 0;
        }
        return Errno::Again as isize;
    }

    drop(st);

    let start_tick = A::now_ns() / 10_000_000;
    let mut last_ticks = start_tick;
    let mut stalled = 0u32;

    loop {
        {
            let mut st = SYSCALL_STATE.lock();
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
            let now_ns = A::now_ns();
            st.sync_net_slabs_from_sysconfig();
            let ActiveSyscallState {
                ref mut sockets,
                ref mut arp_table,
                ..
            } = *st;
            let _ = sockets.drive_nic(&mut adapter, local_ip, arp_table, now_ns);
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
                drop(st);
                notify_epoll_net_ready();
                return 0;
            }
            if state == TcpState::Closed {
                return Errno::Perm as isize;
            }
        }

        let cpu_id = current_cpu_id_u16();
        let (preemptive, plan_opt) = commit_current_net_rx_block::<A>(cpu_id);
        if preemptive {
            if let Some(plan) = plan_opt {
                execute_switch_plan::<A>(cpu_id, plan, 0);
            } else {
                A::halt_once();
            }
            if (A::now_ns() / 10_000_000).wrapping_sub(start_tick) >= 300 {
                return Errno::Busy as isize;
            }
        } else if !wait_poll_cycle::<A>(&mut stalled, &mut last_ticks, start_tick, 300) {
            return Errno::Busy as isize;
        }
    }
}

