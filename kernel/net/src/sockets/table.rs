//! Heap-allocated `SocketTable` slot management, POSIX options/state, and poll readiness.

extern crate alloc;

use alloc::vec::Vec;
use super::config::{NetSlabLimits, POLLERR, POLLHUP, POLLIN, POLLOUT, SocketProto};
use super::slot::SocketSlot;
use crate::tcp_udp::{TcpConnection, TcpState};

pub struct SocketTable {
    pub(super) slots: Vec<SocketSlot>,
    next_isn: u32,
    pub(super) limits: NetSlabLimits,
}

impl SocketTable {
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            next_isn: 0xD140_1000,
            limits: NetSlabLimits::default_kernel(),
        }
    }

    pub fn with_limits(limits: NetSlabLimits) -> Self {
        let mut tbl = Self::new();
        tbl.set_limits(limits);
        tbl
    }

    #[inline]
    pub fn limits(&self) -> NetSlabLimits {
        self.limits
    }

    #[inline]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    pub fn set_limits(&mut self, mut limits: NetSlabLimits) {
        limits.max_sockets = limits.max_sockets.clamp(1, 65_536);
        limits.rx_buf_size = limits.rx_buf_size.clamp(4096, 16 * 1024 * 1024);
        limits.tx_buf_size = limits.tx_buf_size.clamp(4096, 8 * 1024 * 1024);
        limits.udp_rx_buf_size = limits.udp_rx_buf_size.clamp(4096, 16 * 1024 * 1024);
        limits.rx_batch_limit = limits.rx_batch_limit.clamp(1, 4096);
        limits.ooo_seg_limit = limits.ooo_seg_limit.clamp(1, 4096);
        self.limits = limits;
        for slot in &mut self.slots {
            if slot.in_use {
                let rx = if slot.proto == SocketProto::Udp {
                    limits.udp_rx_buf_size
                } else {
                    limits.rx_buf_size
                };
                slot.set_limits(rx, limits.tx_buf_size, limits.ooo_seg_limit);
                let mut tcfg = limits.timer_cfg;
                tcfg.keepalive_enabled = slot.conn.timer_cfg.keepalive_enabled;
                slot.conn.set_timer_config(tcfg);
            }
        }
    }

    fn ensure_free_slot(&mut self) -> Option<usize> {
        let cap = self.limits.max_sockets;
        for (idx, slot) in self.slots.iter().enumerate().take(cap) {
            if !slot.in_use {
                return Some(idx);
            }
        }
        if self.slots.len() < cap {
            let new_len = (self.slots.len() + 32).min(cap);
            let idx = self.slots.len();
            self.slots.resize_with(new_len, SocketSlot::empty);
            return Some(idx);
        }
        None
    }

    pub(super) fn alloc_isn(&mut self) -> u32 {
        let isn = self.next_isn;
        self.next_isn = self.next_isn.wrapping_add(64_000);
        isn
    }

    /// Allocates a free slot for a TCP socket and returns its slot index.
    pub fn alloc_tcp(
        &mut self,
        local_ip: [u8; 4],
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
        isn: u32,
    ) -> Option<usize> {
        let idx = self.ensure_free_slot()?;
        let limits = self.limits;
        let slot = &mut self.slots[idx];
        slot.reset();
        slot.in_use = true;
        slot.proto = SocketProto::Tcp;
        slot.conn = TcpConnection::new(local_ip, local_port, remote_ip, remote_port, isn);
        slot.conn.set_timer_config(limits.timer_cfg);
        slot.set_limits(limits.rx_buf_size, limits.tx_buf_size, limits.ooo_seg_limit);
        slot.ensure_buffers();
        Some(idx)
    }

    /// Allocates a free slot for a UDP socket and returns its slot index.
    pub fn alloc_udp(
        &mut self,
        local_ip: [u8; 4],
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
    ) -> Option<usize> {
        let idx = self.ensure_free_slot()?;
        let limits = self.limits;
        let slot = &mut self.slots[idx];
        slot.reset();
        slot.in_use = true;
        slot.proto = SocketProto::Udp;
        slot.conn = TcpConnection::new(local_ip, local_port, remote_ip, remote_port, 0);
        slot.conn.set_timer_config(limits.timer_cfg);
        slot.set_limits(limits.udp_rx_buf_size, limits.tx_buf_size, limits.ooo_seg_limit);
        slot.ensure_buffers();
        Some(idx)
    }

    /// Binds an active socket to `(local_ip, local_port)`.
    pub fn bind(&mut self, idx: usize, local_ip: [u8; 4], local_port: u16) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        slot.conn.local_ip = local_ip;
        slot.conn.local_port = local_port;
        slot.bound = true;
        true
    }

    pub fn set_nonblocking(&mut self, idx: usize, nb: bool) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        slot.nonblocking = nb;
        true
    }

    pub fn is_nonblocking(&self, idx: usize) -> bool {
        self.get(idx).map(|s| s.nonblocking).unwrap_or(false)
    }

    pub fn set_reuse_addr(&mut self, idx: usize, enable: bool) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        slot.reuse_addr = enable;
        true
    }

    pub fn set_nodelay(&mut self, idx: usize, enable: bool) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        slot.nodelay = enable;
        true
    }

    pub fn take_so_error(&mut self, idx: usize) -> i32 {
        let Some(slot) = self.get_mut(idx) else {
            return -9;
        };
        let err = slot.so_error;
        slot.so_error = 0;
        slot.error_flag = false;
        err
    }

    pub fn local_addr(&self, idx: usize) -> Option<([u8; 4], u16)> {
        let slot = self.get(idx)?;
        Some((slot.conn.local_ip, slot.conn.local_port))
    }

    pub fn peer_addr(&self, idx: usize) -> Option<([u8; 4], u16)> {
        let slot = self.get(idx)?;
        Some((slot.conn.remote_ip, slot.conn.remote_port))
    }

    /// Puts an active TCP socket into `TcpState::Listen`.
    pub fn listen(&mut self, idx: usize) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        if slot.proto != SocketProto::Tcp {
            return false;
        }
        slot.conn.listen();
        true
    }

    /// Accepts the first unclaimed established child socket spawned from `listener_idx`.
    pub fn accept(&mut self, listener_idx: usize) -> Option<usize> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.in_use
                && slot.proto == SocketProto::Tcp
                && slot.accepted_from == Some(listener_idx)
                && !slot.accepted_claimed
                && matches!(
                    slot.conn.state,
                    TcpState::Established | TcpState::CloseWait
                )
            {
                slot.accepted_claimed = true;
                return Some(idx);
            }
        }
        None
    }

    /// Initiates an outbound TCP SYN on `idx` toward `(remote_ip, remote_port)`, writing the SYN
    /// segment into `out` and marking the socket active.
    pub fn connect_syn(
        &mut self,
        idx: usize,
        remote_ip: [u8; 4],
        remote_port: u16,
        out: &mut [u8],
    ) -> Option<usize> {
        let slot = self.get_mut(idx)?;
        if slot.proto != SocketProto::Tcp {
            return None;
        }
        slot.conn.remote_ip = remote_ip;
        slot.conn.remote_port = remote_port;
        let n = slot.conn.connect_syn(out)?;
        slot.pending_syn = false;
        Some(n)
    }

    /// Queues an outbound TCP SYN to be transmitted automatically on the next `drive_nic()` pass.
    pub fn queue_connect(&mut self, idx: usize, remote_ip: [u8; 4], remote_port: u16) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        if slot.proto != SocketProto::Tcp {
            return false;
        }
        slot.conn.remote_ip = remote_ip;
        slot.conn.remote_port = remote_port;
        slot.pending_syn = true;
        true
    }

    /// Requests a graceful TCP FIN close to be transmitted on the next `drive_nic()` pass.
    pub fn queue_close_fin(&mut self, idx: usize) -> bool {
        let Some(slot) = self.get_mut(idx) else {
            return false;
        };
        if slot.proto != SocketProto::Tcp {
            return false;
        }
        slot.pending_fin = true;
        true
    }

    /// Returns POSIX `poll()` readiness bitmask (`POLLIN | POLLOUT | POLLERR | POLLHUP`) for `idx`.
    pub fn poll_events(&self, idx: usize) -> u16 {
        let Some(slot) = self.get(idx) else {
            return POLLERR;
        };
        let mut ev = 0u16;
        if slot.error_flag {
            ev |= POLLERR;
        }
        match slot.proto {
            SocketProto::Udp => {
                if slot.rx_available() > 0 {
                    ev |= POLLIN;
                }
                if slot.tx_free() > 0 {
                    ev |= POLLOUT;
                }
            }
            SocketProto::Tcp => {
                if slot.conn.state == TcpState::Listen {
                    let has_ready_child = self.slots.iter().any(|child| {
                        child.in_use
                            && child.accepted_from == Some(idx)
                            && !child.accepted_claimed
                            && matches!(
                                child.conn.state,
                                TcpState::Established | TcpState::CloseWait
                            )
                    });
                    if has_ready_child {
                        ev |= POLLIN;
                    }
                } else {
                    if slot.rx_available() > 0 || slot.conn.state == TcpState::CloseWait {
                        ev |= POLLIN;
                    }
                    if matches!(slot.conn.state, TcpState::Established | TcpState::CloseWait)
                        && slot.tx_free() > 0
                    {
                        ev |= POLLOUT;
                    }
                    if matches!(
                        slot.conn.state,
                        TcpState::Closed
                            | TcpState::CloseWait
                            | TcpState::LastAck
                            | TcpState::Closing
                            | TcpState::TimeWait
                    ) {
                        ev |= POLLHUP;
                    }
                }
            }
        }
        ev
    }

    /// Returns a shared reference to an active socket slot.
    pub fn get(&self, idx: usize) -> Option<&SocketSlot> {
        let slot = self.slots.get(idx)?;
        if slot.in_use { Some(slot) } else { None }
    }

    /// Returns a mutable reference to an active socket slot.
    pub fn get_mut(&mut self, idx: usize) -> Option<&mut SocketSlot> {
        let slot = self.slots.get_mut(idx)?;
        if slot.in_use { Some(slot) } else { None }
    }

    /// Finds an active TCP socket matching `(local_port, remote_ip, remote_port)`,
    /// falling back to a listening socket bound to `local_port`.
    pub fn find_tcp(&self, local_port: u16, remote_ip: [u8; 4], remote_port: u16) -> Option<usize> {
        let mut listener_idx = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if !slot.in_use || slot.proto != SocketProto::Tcp {
                continue;
            }
            if slot.conn.local_port == local_port
                && slot.conn.remote_ip == remote_ip
                && slot.conn.remote_port == remote_port
                && slot.conn.state != TcpState::Listen
            {
                return Some(idx);
            }
            if listener_idx.is_none()
                && slot.conn.local_port == local_port
                && slot.conn.state == TcpState::Listen
            {
                listener_idx = Some(idx);
            }
        }
        listener_idx
    }

    /// Finds an active UDP socket bound to `local_port`.
    pub fn find_udp(&self, local_port: u16) -> Option<usize> {
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.in_use && slot.proto == SocketProto::Udp && slot.conn.local_port == local_port {
                return Some(idx);
            }
        }
        None
    }

    /// Closes and frees the socket at `idx` (and any unaccepted child slots queued for it).
    /// Returns `true` if the slot was active.
    pub fn close(&mut self, idx: usize) -> bool {
        let was_listener = match self.slots.get_mut(idx) {
            Some(slot) if slot.in_use => {
                let is_l = slot.proto == SocketProto::Tcp && slot.conn.state == TcpState::Listen;
                slot.reset();
                is_l
            }
            _ => return false,
        };
        if was_listener {
            for child in &mut self.slots {
                if child.in_use && child.accepted_from == Some(idx) && !child.accepted_claimed {
                    child.reset();
                }
            }
        }
        true
    }

    /// Returns the number of currently active sockets in the table.
    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.in_use).count()
    }
}

impl Default for SocketTable {
    fn default() -> Self {
        Self::new()
    }
}
