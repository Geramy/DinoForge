use kernel_hal::{Arch, PlatformDevices};
use kernel_net::eth_arp::ETH_BROADCAST;
use kernel_net::nic::NicOffloads;
use kernel_net::sockets::{POLLERR, SocketProto};
use kernel_net::tcp_udp::TcpState;
use runtime_abi::syscall::{CapId, Errno};

use crate::cap::CapObject;
use crate::state::{ActiveSyscallState, PlatformNicAdapter, SYSCALL_STATE};
use crate::syscall::ipc::{current_pid_and_tid, notify_epoll_net_ready, remove_cap_for_pid};
use super::register_net_poll_ops;
use super::dns_icmp::send_tcp_frame;
use super::loopback_irq::{is_loopback_dst, poll_net_nonblocking, pump_loopback_sockets};

pub(crate) fn set_inet_socket_nonblocking(sock_idx: usize, nb: bool) {
    let mut st = SYSCALL_STATE.lock();
    let _ = st.sockets.set_nonblocking(sock_idx, nb);
}

pub(crate) fn net_socket_send_bytes(sock_idx: usize, data: &[u8]) -> Result<usize, Errno> {
    {
        let mut st = SYSCALL_STATE.lock();
        let slot = st.sockets.get_mut(sock_idx).ok_or(Errno::BadCap)?;
        if slot.tx_free() == 0 && !data.is_empty() {
            return Err(Errno::Again);
        }
        let queued = slot.push_tx(data);
        if queued == 0 && !data.is_empty() {
            return Err(Errno::Again);
        }
        drop(st);
        poll_net_nonblocking();
        notify_epoll_net_ready();
        Ok(queued)
    }
}

pub(super) fn maybe_send_window_update<P: PlatformDevices>(st: &mut ActiveSyscallState, slot_idx: usize) {
    let dev_ptr = st.devices_ptr;
    if dev_ptr == 0 {
        return;
    }
    let mac = st.net_status.mac;
    let local_ip = st.net_status.ipv4;
    let gw_ip = st.net_status.gateway;
    let mut ack_seg = [0u8; 64];
    let (dst_ip, ack_len) = {
        let Some(slot) = st.sockets.get_mut(slot_idx) else {
            return;
        };
        let Some(len) = slot.take_window_update_ack(&mut ack_seg) else {
            return;
        };
        (slot.conn.remote_ip, len)
    };
    if dst_ip == [0; 4] {
        return;
    }
    let next_hop = if dst_ip[0..3] == local_ip[0..3] || gw_ip == [0; 4] {
        dst_ip
    } else {
        gw_ip
    };
    let dst_mac = st
        .arp_table
        .lookup(dst_ip)
        .or_else(|| st.arp_table.lookup(next_hop))
        .unwrap_or(ETH_BROADCAST);
    let devs = unsafe { &mut *(dev_ptr as *mut P) };
    let _ = send_tcp_frame(devs, dst_mac, mac, local_ip, dst_ip, &ack_seg[..ack_len]);
}

pub(crate) fn net_socket_recv_bytes(sock_idx: usize, out: &mut [u8]) -> Result<usize, Errno> {
    poll_net_nonblocking();
    let mut st = SYSCALL_STATE.lock();
    let slot = st.sockets.get_mut(sock_idx).ok_or(Errno::BadCap)?;
    if slot.rx_available() > 0 {
        let n = slot.pop_rx(out);
        let need_win_ack = slot.window_update_needed && slot.rx_free() >= 16_384;
        drop(st);
        if need_win_ack {
            poll_net_nonblocking();
        }
        notify_epoll_net_ready();
        return Ok(n);
    }
    if slot.proto == SocketProto::Tcp
        && matches!(slot.conn.state, TcpState::CloseWait | TcpState::Closed)
    {
        let ev = st.sockets.poll_events(sock_idx);
        return if (ev & POLLERR) != 0 {
            Err(Errno::Perm)
        } else {
            Ok(0)
        };
    }
    Err(Errno::Again)
}

pub(crate) fn close_inet_socket(sock_idx: usize) {
    {
        let mut st = SYSCALL_STATE.lock();
        let _ = st.sockets.queue_close_fin(sock_idx);
    }
    poll_net_nonblocking();
    {
        let mut st = SYSCALL_STATE.lock();
        let _ = st.sockets.close(sock_idx);
        st.set_socket_cap_slot(sock_idx, None);
    }
    notify_epoll_net_ready();
}


pub(crate) fn handle_net_close<A: Arch, P: PlatformDevices>(a0: u64) -> isize {
    register_net_poll_ops::<A, P>();
    let cap_id = CapId(a0 as u32);
    let (pid, _) = current_pid_and_tid();
    let (close_sock_idx, removed) = {
        let mut st = SYSCALL_STATE.lock();
        let close_sock_idx = st.release_socket_cap_ref(cap_id);
        if let Some(slot_idx) = close_sock_idx {
            let is_lo = st
                .sockets
                .get(slot_idx)
                .is_some_and(|s| is_loopback_dst(s.conn.remote_ip, st.net_status.ipv4));
            let _ = st.sockets.queue_close_fin(slot_idx);
            let now_ns = A::now_ns();
            st.sync_net_slabs_from_sysconfig();
            let local_ip = st.net_status.ipv4;
            let dev_ptr = st.devices_ptr;
            if is_lo {
                let ActiveSyscallState {
                    ref mut sockets,
                    ref mut arp_table,
                    ..
                } = *st;
                pump_loopback_sockets(sockets, arp_table, local_ip, now_ns);
            } else if dev_ptr != 0 {
                let mac = st.net_status.mac;
                let offloads = NicOffloads(st.net_status.offloads);
                let devs = unsafe { &mut *(dev_ptr as *mut P) };
                let mut adapter = PlatformNicAdapter {
                    devs,
                    mac,
                    offloads,
                };
                let ActiveSyscallState {
                    ref mut sockets,
                    ref mut arp_table,
                    ..
                } = *st;
                let _ = sockets.drive_nic(&mut adapter, local_ip, arp_table, now_ns);
            }
            let _ = st.sockets.close(slot_idx);
            st.set_socket_cap_slot(slot_idx, None);
        }
        let removed = st.caps.remove(cap_id);
        (close_sock_idx, removed)
    };
    remove_cap_for_pid(pid, cap_id);
    match removed {
        Some(entry) => {
            if let CapObject::UnixSocket { sock_id, .. } = entry.object {
                crate::syscall::ipc::unix_close(sock_id);
            } else if close_sock_idx.is_some() {
                notify_epoll_net_ready();
            }
            0
        }
        None => Errno::BadCap as isize,
    }
}

