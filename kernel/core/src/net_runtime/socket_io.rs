use kernel_hal::{Arch, PlatformDevices};
use kernel_net::ipv4_icmp::IP_PROTO_UDP;
use kernel_net::sockets::{POLLERR, SocketProto};
use kernel_net::tcp_udp::TcpState;
use runtime_abi::syscall::{CapId, CapRights, Errno, MSG_DONTWAIT, MSG_PEEK, SOCK_NONBLOCK};

use crate::cap::CapObject;
use crate::state::{
    ActiveSyscallState, SCHEDULER, SYSCALL_STATE, arm_current_net_rx_block,
    current_caller_pid, current_cpu_id_u16, finish_armed_net_rx_block, valid_user_range,
};
use crate::syscall::ipc::{notify_epoll_net_ready, unix_recv_bytes, unix_send_bytes};
use crate::syscall::sec_perm::try_auto_consent_net;
use super::{register_net_poll_ops, zc_net_io_chunk_limit};
use super::dns_icmp::resolve_arp;
use super::loopback_irq::{
    drive_active_nic, is_loopback_dst, publish_net_pending_queue_hint, pump_loopback_sockets,
    wait_poll_cycle, zc_owns_live_queues,
};
use super::socket_ctrl::maybe_send_window_update;

pub(crate) fn handle_net_send<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    register_net_poll_ops::<A, P>();
    super::zc::zc_reclaim_pending_if_needed::<A>();
    let limit = zc_net_io_chunk_limit();
    let tx_len = a2.min(limit);
    if !valid_user_range(a1, tx_len, limit) {
        return Errno::Inval as isize;
    }
    let cap_id = CapId(a0 as u32);
    let flags = a3 as u32;
    let force_nb = (flags & MSG_DONTWAIT) != 0;
    let udp_dst = if a4 != 0 && (a5 as u16) != 0 {
        Some(((a4 as u32).to_be_bytes(), a5 as u16))
    } else {
        None
    };
    let tx = unsafe { core::slice::from_raw_parts(a1 as *const u8, tx_len as usize) };
    let caller_pid = current_caller_pid::<A>();
    let mut st = SYSCALL_STATE.lock();
    let obj_proto = match st.caps.get(cap_id, CapRights::WRITE) {
        Some(e) => match e.object {
            CapObject::UnixSocket { sock_id, flags: sflags } => {
                let nb = ((sflags | e.fd_flags) & SOCK_NONBLOCK) != 0 || force_nb;
                drop(st);
                return match unix_send_bytes(sock_id, tx, nb) {
                    Ok(n) => n as isize,
                    Err(e) => e as isize,
                };
            }
            CapObject::Socket { proto, .. } => proto,
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let Some(slot_idx) = st.find_socket_slot(cap_id) else {
        return Errno::BadCap as isize;
    };
    if obj_proto == IP_PROTO_UDP as u32
        && let Some((dst_ip, dst_port)) = udp_dst
    {
        if !st.sandbox_for(caller_pid).allows_net()
            && let Err(e) = try_auto_consent_net::<P>(&mut st, caller_pid)
        {
            return e as isize;
        }
        let local_ip = st.net_status.ipv4;
        if let Some(slot) = st.sockets.get_mut(slot_idx) {
            slot.conn.local_ip = local_ip;
            slot.conn.remote_ip = dst_ip;
            slot.conn.remote_port = dst_port;
        }
    }
    let (proto, conn_state, remote_ip, queued) = match st.sockets.get_mut(slot_idx) {
        Some(slot) => {
            if slot.proto == SocketProto::Udp && slot.conn.remote_ip == [0; 4] {
                return Errno::Inval as isize;
            }
            (slot.proto, slot.conn.state, slot.conn.remote_ip, slot.push_tx(tx))
        }
        None => return Errno::BadCap as isize,
    };
    if proto == SocketProto::Tcp
        && !matches!(conn_state, TcpState::Established | TcpState::CloseWait)
    {
        return Errno::Again as isize;
    }
    if queued == 0 && !tx.is_empty() {
        return Errno::Again as isize;
    }
    publish_net_pending_queue_hint(&st.sockets);
    let local_ip = st.net_status.ipv4;
    if is_loopback_dst(remote_ip, local_ip) {
        let now_ns = A::now_ns();
        st.sync_net_slabs_from_sysconfig();
        let ActiveSyscallState {
            ref mut sockets,
            ref mut arp_table,
            ..
        } = *st;
        pump_loopback_sockets(sockets, arp_table, local_ip, now_ns);
        drop(st);
        notify_epoll_net_ready();
        return queued as isize;
    }
    let zc_owns_queues = zc_owns_live_queues();
    let dev_ptr = st.devices_ptr;
    let has_nic = dev_ptr != 0
        || (!zc_owns_queues && st.virtio_net.is_some())
        || st.e1000e_nic.is_some()
        || zc_owns_queues;
    if !has_nic {
        drop(st);
        notify_epoll_net_ready();
        return queued as isize;
    }
    let mac = st.net_status.mac;
    let gw_ip = st.net_status.gateway;
    if dev_ptr != 0
        && proto == SocketProto::Udp
        && remote_ip != [0; 4]
        && st.arp_table.lookup(remote_ip).is_none()
    {
        let devs = unsafe { &mut *(dev_ptr as *mut P) };
        if devs.net_mac().is_some() {
            let next_hop = if remote_ip[0..3] == local_ip[0..3] || gw_ip == [0; 4] {
                remote_ip
            } else {
                gw_ip
            };
            if let Some(mac_res) =
                resolve_arp::<A, P>(devs, mac, local_ip, next_hop, &mut st.arp_table)
            {
                st.arp_table.insert(remote_ip, mac_res);
            }
        }
    }
    let now_ns = A::now_ns();
    st.sync_net_slabs_from_sysconfig();
    drive_active_nic::<P>(&mut st, zc_owns_queues, now_ns);
    drop(st);
    notify_epoll_net_ready();
    queued as isize
}

pub(crate) fn handle_net_recv<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
) -> isize {
    register_net_poll_ops::<A, P>();
    super::zc::zc_reclaim_pending_if_needed::<A>();
    let limit = zc_net_io_chunk_limit();
    let rx_len = a2.min(limit);
    if !valid_user_range(a1, rx_len, limit) {
        return Errno::Inval as isize;
    }
    let cap_id = CapId(a0 as u32);
    let flags = a3 as u32;
    let peek = (flags & MSG_PEEK) != 0;
    let force_nb = (flags & MSG_DONTWAIT) != 0;
    let rx = unsafe { core::slice::from_raw_parts_mut(a1 as *mut u8, rx_len as usize) };
    {
        let st = SYSCALL_STATE.lock();
        match st.caps.get(cap_id, CapRights::READ) {
            Some(e) => match e.object {
                CapObject::UnixSocket { sock_id, flags: sflags } => {
                    let nb = ((sflags | e.fd_flags) & SOCK_NONBLOCK) != 0 || force_nb;
                    drop(st);
                    return match unix_recv_bytes(sock_id, rx, nb, flags & (MSG_PEEK | MSG_DONTWAIT))
                    {
                        Ok(n) => n as isize,
                        Err(e) => e as isize,
                    };
                }
                CapObject::Socket { .. } => {}
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        }
    }

    let start_tick = A::now_ns() / 10_000_000;
    let mut last_ticks = start_tick;
    let mut stalled = 0u32;

    loop {
        let is_nb = {
            let mut st = SYSCALL_STATE.lock();
            let Some(slot_idx) = st.find_socket_slot(cap_id) else {
                return Errno::BadCap as isize;
            };
            let local_ip = st.net_status.ipv4;
            if let Some(slot) = st.sockets.get_mut(slot_idx)
                && slot.rx_available() > 0
            {
                if peek {
                    return slot.peek_rx(rx) as isize;
                }
                let is_lo = is_loopback_dst(slot.conn.remote_ip, local_ip);
                let n = slot.pop_rx(rx);
                if is_lo {
                    let now_ns = A::now_ns();
                    let ActiveSyscallState {
                        ref mut sockets,
                        ref mut arp_table,
                        ..
                    } = *st;
                    pump_loopback_sockets(sockets, arp_table, local_ip, now_ns);
                } else {
                    maybe_send_window_update::<P>(&mut st, slot_idx);
                }
                drop(st);
                notify_epoll_net_ready();
                return n as isize;
            }
            let zc_owns_queues = zc_owns_live_queues();
            let dev_ptr = st.devices_ptr;
            let has_nic = dev_ptr != 0
                || (!zc_owns_queues && st.virtio_net.is_some())
                || st.e1000e_nic.is_some()
                || zc_owns_queues;
            let is_nb = st.sockets.is_nonblocking(slot_idx) || force_nb;
            if has_nic {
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
                drive_active_nic::<P>(&mut st, zc_owns_queues, now_ns);
            }
            if let Some(slot) = st.sockets.get_mut(slot_idx) {
                if slot.rx_available() > 0 {
                    if peek {
                        return slot.peek_rx(rx) as isize;
                    }
                    let is_lo = is_loopback_dst(slot.conn.remote_ip, local_ip);
                    let n = slot.pop_rx(rx);
                    if is_lo {
                        let now_ns = A::now_ns();
                        let ActiveSyscallState {
                            ref mut sockets,
                            ref mut arp_table,
                            ..
                        } = *st;
                        pump_loopback_sockets(sockets, arp_table, local_ip, now_ns);
                    } else {
                        maybe_send_window_update::<P>(&mut st, slot_idx);
                    }
                    drop(st);
                    notify_epoll_net_ready();
                    return n as isize;
                }
                if slot.proto == SocketProto::Tcp
                    && matches!(slot.conn.state, TcpState::CloseWait | TcpState::Closed)
                {
                    let ev = st.sockets.poll_events(slot_idx);
                    return if (ev & POLLERR) != 0 {
                        Errno::Perm as isize
                    } else {
                        0
                    };
                }
            } else {
                return Errno::BadCap as isize;
            }
            if is_nb || !has_nic {
                return Errno::Again as isize;
            }
            is_nb
        };
        let _ = is_nb;

        let cpu_id = current_cpu_id_u16();
        let (preemptive, armed, tid) = arm_current_net_rx_block::<A>(cpu_id);
        if preemptive {
            if armed {
                // Re-check once after arming BlockedNetRx (with switching_away = true) to
                // eliminate any wakeup race; restore `tid` in-place rather than `wake_net_rx`.
                let ready = {
                    let st = SYSCALL_STATE.lock();
                    st.find_socket_slot(cap_id)
                        .and_then(|slot_idx| st.sockets.get(slot_idx))
                        .is_some_and(|slot| slot.rx_available() > 0)
                };
                if ready {
                    SCHEDULER.lock().restore_current_running_tid(cpu_id, tid);
                    continue;
                }
                finish_armed_net_rx_block::<A>(cpu_id, tid);
            } else {
                A::halt_once();
            }
            if (A::now_ns() / 10_000_000).wrapping_sub(start_tick) >= 300 {
                return Errno::Again as isize;
            }
        } else if !wait_poll_cycle::<A>(&mut stalled, &mut last_ticks, start_tick, 300) {
            return Errno::Again as isize;
        }
    }
}

pub(crate) fn net_socket_tx_free(slot_idx: usize) -> Result<usize, Errno> {
    let st = SYSCALL_STATE.lock();
    let slot = st.sockets.get(slot_idx).ok_or(Errno::BadCap)?;
    if slot.proto == SocketProto::Tcp
        && !matches!(slot.conn.state, TcpState::Established | TcpState::CloseWait)
    {
        return Err(Errno::Again);
    }
    if slot.proto == SocketProto::Udp && slot.conn.remote_ip == [0; 4] {
        return Err(Errno::Inval);
    }
    let free = slot.tx_free();
    if free == 0 {
        return Err(Errno::Again);
    }
    Ok(free)
}

pub(crate) fn net_socket_sendfile_bytes<A: Arch, P: PlatformDevices>(
    slot_idx: usize,
    tx: &[u8],
) -> Result<usize, Errno> {
    register_net_poll_ops::<A, P>();
    super::zc::zc_reclaim_pending_if_needed::<A>();
    let mut st = SYSCALL_STATE.lock();
    let (proto, conn_state, remote_ip, queued) = match st.sockets.get_mut(slot_idx) {
        Some(slot) => {
            if slot.proto == SocketProto::Tcp
                && !matches!(slot.conn.state, TcpState::Established | TcpState::CloseWait)
            {
                return Err(Errno::Again);
            }
            if slot.proto == SocketProto::Udp && slot.conn.remote_ip == [0; 4] {
                return Err(Errno::Inval);
            }
            (slot.proto, slot.conn.state, slot.conn.remote_ip, slot.push_tx(tx))
        }
        None => return Err(Errno::BadCap),
    };
    let _ = (proto, conn_state);
    if queued == 0 && !tx.is_empty() {
        return Err(Errno::Again);
    }
    publish_net_pending_queue_hint(&st.sockets);
    let local_ip = st.net_status.ipv4;
    if is_loopback_dst(remote_ip, local_ip) {
        let now_ns = A::now_ns();
        st.sync_net_slabs_from_sysconfig();
        let ActiveSyscallState {
            ref mut sockets,
            ref mut arp_table,
            ..
        } = *st;
        pump_loopback_sockets(sockets, arp_table, local_ip, now_ns);
        drop(st);
        notify_epoll_net_ready();
        return Ok(queued);
    }
    let zc_owns_queues = zc_owns_live_queues();
    let dev_ptr = st.devices_ptr;
    let has_nic = dev_ptr != 0
        || (!zc_owns_queues && st.virtio_net.is_some())
        || st.e1000e_nic.is_some()
        || zc_owns_queues;
    if !has_nic {
        drop(st);
        notify_epoll_net_ready();
        return Ok(queued);
    }
    let now_ns = A::now_ns();
    st.sync_net_slabs_from_sysconfig();
    drive_active_nic::<P>(&mut st, zc_owns_queues, now_ns);
    drop(st);
    notify_epoll_net_ready();
    Ok(queued)
}

