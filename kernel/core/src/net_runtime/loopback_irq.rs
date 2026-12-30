use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_hal::{Arch, PlatformDevices};
use kernel_net::eth_arp::ArpTable;
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::sockets::{POLLERR, POLLHUP, POLLIN, POLLOUT, SocketProto};
use kernel_net::tcp_udp::TcpState;
use runtime_abi::syscall::{CapRights, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT};

use crate::cap::CapObject;
use crate::state::{ActiveSyscallState, PlatformNicAdapter, SCHEDULER, SYSCALL_STATE};
use crate::syscall::ipc::notify_epoll_net_ready;

static POLL_NET_FN: AtomicU64 = AtomicU64::new(0);

#[inline]
pub(super) fn zc_owns_live_queues() -> bool {
    super::zc::ZC_NET_RUNTIME
        .try_lock()
        .is_some_and(|g| g.as_ref().is_some_and(|rt| rt.channel.has_live_virtqueues()))
}

pub(super) fn publish_net_pending_queue_hint(sockets: &kernel_net::sockets::SocketTable) {
    let mut pending_ops = 0u32;
    let mut pending_bytes = 0u32;
    for idx in 0..sockets.slot_count() {
        if let Some(slot) = sockets.get(idx) {
            let queued = slot.tx_available().saturating_add(slot.rx_available());
            if queued > 0 {
                pending_ops = pending_ops.saturating_add(1);
                pending_bytes =
                    pending_bytes.saturating_add(queued.min(u32::MAX as usize) as u32);
            }
        }
    }
    kernel_driver_kit::power_crtp::record_pending_queue_hint(
        kernel_driver_kit::power_crtp::ClockDomain::Bus,
        pending_ops,
        pending_bytes,
    );
}

pub(super) fn drive_active_nic<P: PlatformDevices>(
    st: &mut ActiveSyscallState,
    zc_owns_queues: bool,
    now_ns: u64,
) {
    let local_ip = st.net_status.ipv4;
    let mac = st.net_status.mac;
    let offloads = NicOffloads(st.net_status.offloads);
    let dev_ptr = st.devices_ptr;
    let devs_has_net = dev_ptr != 0 && unsafe { (&*(dev_ptr as *const P)).net_mac().is_some() };
    let ActiveSyscallState {
        ref mut sockets,
        ref mut arp_table,
        ref mut virtio_net,
        ref mut e1000e_nic,
        ..
    } = *st;
    publish_net_pending_queue_hint(sockets);
    if devs_has_net {
        let devs = unsafe { &mut *(dev_ptr as *mut P) };
        let mut adapter = PlatformNicAdapter {
            devs,
            mac,
            offloads,
        };
        let _ = sockets.drive_nic(&mut adapter, local_ip, arp_table, now_ns);
    } else if !zc_owns_queues {
        if let Some(nic) = virtio_net.as_mut() {
            let _ = sockets.drive_nic(nic, local_ip, arp_table, now_ns);
        } else if let Some(nic) = e1000e_nic.as_mut() {
            let _ = sockets.drive_nic(nic, local_ip, arp_table, now_ns);
        }
    }
    publish_net_pending_queue_hint(sockets);
}

/// Registers the monomorphized platform NIC pump helper for non-generic callers (`epoll_wait`, `irq`).
pub fn register_net_poll_ops<A: Arch, P: PlatformDevices>() {
    fn pump_fn<A: Arch, P: PlatformDevices>() {
        let zc_owns_queues = zc_owns_live_queues();
        let mut st = match SYSCALL_STATE.try_lock() {
            Some(g) => g,
            None => return,
        };
        let local_ip = st.net_status.ipv4;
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
        sync_connected_socket_caps(&mut st);
        drop(st);
        super::zc::zc_reclaim_pending_if_needed::<A>();
    }

    POLL_NET_FN.store(pump_fn::<A, P> as *const () as usize as u64, Ordering::Release);
}

pub(super) fn sync_connected_socket_caps(st: &mut ActiveSyscallState) {
    let slot_count = st.sockets.slot_count();
    for slot_idx in 0..slot_count {
        let Some(cid) = st.get_socket_cap_slot(slot_idx) else {
            continue;
        };
        let Some(slot) = st.sockets.get(slot_idx) else {
            continue;
        };
        if slot.proto == SocketProto::Tcp && slot.conn.state == TcpState::Established {
            let dip = slot.conn.remote_ip;
            let dport = slot.conn.remote_port;
            if let Some(entry) = st.caps.get_mut(cid, CapRights::WRITE)
                && let CapObject::Socket {
                    dst_ip,
                    dst_port,
                    connected,
                    ..
                } = &mut entry.object
                && !*connected
            {
                *dst_ip = dip;
                *dst_port = dport;
                *connected = true;
            }
        }
    }
}

/// Seeds interface MAC/IPv4/gateway and an ARP neighbor entry for deterministic tests.
pub fn test_seed_net_arp(
    local_ip: [u8; 4],
    gw_ip: [u8; 4],
    mac: [u8; 6],
    peer_ip: [u8; 4],
    peer_mac: [u8; 6],
) {
    let mut st = SYSCALL_STATE.lock();
    st.net_status.mac = mac;
    st.net_status.ipv4 = local_ip;
    st.net_status.gateway = gw_ip;
    st.net_status.link_up = 1;
    st.arp_table.insert(peer_ip, peer_mac);
}

/// Non-blocking single-pass NIC pump callable from `epoll_wait`, `accept`, or IRQ context.
pub(crate) fn poll_net_nonblocking() {
    let addr = POLL_NET_FN.load(Ordering::Acquire);
    if addr != 0 {
        let f: fn() = unsafe { core::mem::transmute(addr as usize) };
        f();
    }
}

struct LoopbackFrameQueue {
    frames: VecDeque<Vec<u8>>,
    mac: [u8; 6],
}

impl NetDevice for LoopbackFrameQueue {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn offloads(&self) -> NicOffloads {
        NicOffloads::NONE
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), kernel_hal::HalError> {
        if self.frames.len() < 128 {
            self.frames.push_back(frame.to_vec());
        }
        Ok(())
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, kernel_hal::HalError> {
        let Some(pkt) = self.frames.pop_front() else {
            return Ok(None);
        };
        let n = pkt.len().min(out.len());
        out[..n].copy_from_slice(&pkt[..n]);
        Ok(Some(n))
    }
}

#[inline]
pub(super) fn is_loopback_dst(dst_ip: [u8; 4], st_local_ip: [u8; 4]) -> bool {
    dst_ip[0] == 127 || (st_local_ip != [0; 4] && dst_ip == st_local_ip)
}

pub(super) fn pump_loopback_sockets(
    sockets: &mut kernel_net::sockets::SocketTable,
    arp_table: &mut ArpTable,
    st_local_ip: [u8; 4],
    now_ns: u64,
) {
    let sc = sockets.slot_count();
    let mut lo_ips: Vec<[u8; 4]> = Vec::new();
    for idx in 0..sc {
        if let Some(slot) = sockets.get(idx)
            && is_loopback_dst(slot.conn.remote_ip, st_local_ip)
            && !lo_ips.contains(&slot.conn.remote_ip)
        {
            lo_ips.push(slot.conn.remote_ip);
        }
    }
    if lo_ips.is_empty() {
        return;
    }

    for drive_ip in lo_ips {
        let mut saved_remotes: Vec<(usize, [u8; 4])> = Vec::new();
        for idx in 0..sc {
            if let Some(slot) = sockets.get_mut(idx)
                && slot.conn.remote_ip != [0; 4]
                && slot.conn.remote_ip != drive_ip
            {
                saved_remotes.push((idx, slot.conn.remote_ip));
                slot.conn.remote_ip = [0; 4];
            }
        }
        let mut lo_nic = LoopbackFrameQueue {
            frames: VecDeque::new(),
            mac: [0x02, 0xDF, 0x00, 0x00, 0x00, 0x01],
        };
        for _ in 0..6 {
            let stats = sockets.drive_nic(&mut lo_nic, drive_ip, arp_table, now_ns);
            if lo_nic.frames.is_empty() && stats.tx_frames == 0 {
                break;
            }
        }
        for (idx, rip) in saved_remotes {
            if let Some(slot) = sockets.get_mut(idx) {
                slot.conn.remote_ip = rip;
            }
        }
    }
}

/// Zero-`dyn` CRTP interrupt wakeup sink wired into NIC drivers (`VirtioNetDevice`, `IntelE1000eDevice`).
pub struct KernelIrqWakeSink;

impl IrqWakeSink for KernelIrqWakeSink {
    fn wake_rx_waiters(&self, iface_idx: usize) {
        if let Some(mut sched) = SCHEDULER.try_lock() {
            let _ = sched.wake_net_rx(iface_idx);
        }
        notify_epoll_net_ready();
    }

    fn wake_tx_waiters(&self, iface_idx: usize) {
        if let Some(mut sched) = SCHEDULER.try_lock() {
            let _ = sched.wake_net_tx(iface_idx);
        }
        notify_epoll_net_ready();
    }
}

/// Stack-local `IrqWakeSink` used while `SYSCALL_STATE` is held so `SCHEDULER` and
/// `EPOLL_REGISTRY` are never touched inside `SYSCALL_STATE` (zero lock-order inversion).
struct DeferredNicWakeSink {
    rx_woke: AtomicBool,
    tx_woke: AtomicBool,
}

impl DeferredNicWakeSink {
    const fn new() -> Self {
        Self {
            rx_woke: AtomicBool::new(false),
            tx_woke: AtomicBool::new(false),
        }
    }
}

impl IrqWakeSink for DeferredNicWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_woke.store(true, Ordering::Release);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_woke.store(true, Ordering::Release);
    }
}

/// Interrupt-handler entry point acknowledging NIC IRQ status, driving `IrqWakeSink`, and
/// waking both `BlockedNetRx`/`BlockedNetTx` tasks and any `epoll` monitors.
pub fn handle_nic_irq(iface_idx: usize) {
    let zc_owns_queues = zc_owns_live_queues();
    let zc_res = super::zc::handle_zc_nic_irq_targeted(iface_idx);
    let wake_sink = DeferredNicWakeSink::new();
    let mut handled_hw = zc_owns_queues;
    if let Some(mut st) = SYSCALL_STATE.try_lock() {
        if !zc_owns_queues
            && let Some(ref mut nic) = st.virtio_net
        {
            let _ = nic.on_irq(&wake_sink, iface_idx);
            handled_hw = true;
        }
        if let Some(ref mut nic) = st.e1000e_nic {
            let _ = nic.on_irq(&wake_sink, iface_idx);
            handled_hw = true;
        }
    }
    let zc_rx = zc_res.is_some_and(|(st, _)| st.rx_ready);
    let zc_tx = zc_res.is_some_and(|(st, _)| st.tx_done);
    let rx_woke = !handled_hw || zc_rx || wake_sink.rx_woke.load(Ordering::Acquire);
    let tx_woke = !handled_hw || zc_tx || wake_sink.tx_woke.load(Ordering::Acquire);

    poll_net_nonblocking();

    if (rx_woke || tx_woke)
        && let Some(mut sched) = SCHEDULER.try_lock()
    {
        if rx_woke {
            let _ = sched.wake_net_rx(iface_idx);
        }
        if tx_woke {
            let _ = sched.wake_net_tx(iface_idx);
        }
    }
    notify_epoll_net_ready();
}

#[inline]
pub(super) fn wait_poll_cycle<A: Arch>(
    stalled: &mut u32,
    last_ticks: &mut u64,
    start_tick: u64,
    timeout_ticks: u64,
) -> bool {
    let min_ticks = timeout_ticks.max(50); // >= 500 ms @ 100 Hz for real SLIRP/LAN DNS & TCP RTTs
    A::halt_once();
    A::spin_hint();
    let now = A::now_ns() / 10_000_000;
    if now.wrapping_sub(start_tick) >= min_ticks {
        return false;
    }
    if now == *last_ticks {
        *stalled += 1;
        // Tolerate spurious/non-timer halt wakeups between 10ms timer ticks without spinning infinitely
        if *stalled >= 200_000 {
            return false;
        }
    } else {
        *last_ticks = now;
        *stalled = 0;
    }
    true
}

#[inline]
pub(super) fn posix_poll_to_epoll(ev: u16) -> u32 {
    let mut out = 0u32;
    if (ev & POLLIN) != 0 {
        out |= EPOLLIN;
    }
    if (ev & POLLOUT) != 0 {
        out |= EPOLLOUT;
    }
    if (ev & POLLERR) != 0 {
        out |= EPOLLERR;
    }
    if (ev & POLLHUP) != 0 {
        out |= EPOLLHUP;
    }
    out
}

pub(crate) fn try_poll_net_socket(sock_idx: usize) -> u32 {
    let Some(st) = SYSCALL_STATE.try_lock() else {
        return 0;
    };
    posix_poll_to_epoll(st.sockets.poll_events(sock_idx))
}

