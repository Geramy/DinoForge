//! Per-socket slot state and lazy heap-allocated RX/TX ring buffer operations.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use super::config::{
    MAX_OOO_SEGMENTS, MAX_TX_RETRIES, SOCKET_RX_BUF_SIZE, SOCKET_TX_BUF_SIZE, SocketProto,
    WINDOW_UPDATE_REOPEN_BYTES,
};
use crate::tcp_udp::{TcpConnection, TcpState};

pub(super) struct OooSegment {
    pub(super) seq: u32,
    pub(super) data: Vec<u8>,
    pub(super) fin: bool,
}

pub struct SocketSlot {
    pub in_use: bool,
    pub proto: SocketProto,
    pub conn: TcpConnection,
    pub rx_buf: Vec<u8>,
    pub rx_len: usize,
    pub tx_buf: Vec<u8>,
    pub tx_len: usize,
    pub tx_retries: u8,
    pub nonblocking: bool,
    pub so_error: i32,
    pub bound: bool,
    pub reuse_addr: bool,
    pub nodelay: bool,
    pub window_update_needed: bool,
    rx_head: usize,
    tx_head: usize,
    pub(super) accepted_from: Option<usize>,
    pub(super) accepted_claimed: bool,
    pub(super) pending_syn: bool,
    pub(super) pending_fin: bool,
    pub(super) error_flag: bool,
    pub(super) rx_cap: usize,
    pub(super) tx_cap: usize,
    pub(super) ooo_limit: usize,
    pub(super) ooo: Vec<OooSegment>,
}

fn reallocate_ring(buf: &mut Vec<u8>, head: &mut usize, len: usize, new_cap: usize) {
    let target = new_cap.max(len).max(1);
    if buf.len() == target {
        return;
    }
    let old_cap = buf.len();
    let mut next = vec![0u8; target];
    if len > 0 && old_cap > 0 {
        let h = *head % old_cap;
        let first = len.min(old_cap - h);
        next[..first].copy_from_slice(&buf[h..h + first]);
        let second = len - first;
        if second > 0 {
            next[first..len].copy_from_slice(&buf[..second]);
        }
    }
    *buf = next;
    *head = 0;
}

impl SocketSlot {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            proto: SocketProto::Tcp,
            conn: TcpConnection::new([0; 4], 0, [0; 4], 0, 0),
            rx_buf: Vec::new(),
            rx_len: 0,
            tx_buf: Vec::new(),
            tx_len: 0,
            tx_retries: 0,
            nonblocking: false,
            so_error: 0,
            bound: false,
            reuse_addr: false,
            nodelay: false,
            window_update_needed: false,
            rx_head: 0,
            tx_head: 0,
            accepted_from: None,
            accepted_claimed: false,
            pending_syn: false,
            pending_fin: false,
            error_flag: false,
            rx_cap: SOCKET_RX_BUF_SIZE,
            tx_cap: SOCKET_TX_BUF_SIZE,
            ooo_limit: MAX_OOO_SEGMENTS,
            ooo: Vec::new(),
        }
    }

    #[inline]
    pub fn rx_cap(&self) -> usize {
        self.rx_cap
    }

    #[inline]
    pub fn tx_cap(&self) -> usize {
        self.tx_cap
    }

    #[inline]
    pub fn ooo_limit(&self) -> usize {
        self.ooo_limit
    }

    pub fn set_limits(&mut self, rx_cap: usize, tx_cap: usize, ooo_limit: usize) {
        let next_rx = rx_cap.max(4096).max(self.rx_len);
        let next_tx = tx_cap.max(4096).max(self.tx_len);
        self.rx_cap = next_rx;
        self.tx_cap = next_tx;
        self.ooo_limit = ooo_limit.max(1);
        if !self.rx_buf.is_empty() && self.rx_buf.len() != next_rx {
            reallocate_ring(&mut self.rx_buf, &mut self.rx_head, self.rx_len, next_rx);
            self.sync_rcv_wnd();
        }
        if !self.tx_buf.is_empty() && self.tx_buf.len() != next_tx {
            reallocate_ring(&mut self.tx_buf, &mut self.tx_head, self.tx_len, next_tx);
        }
    }

    pub(super) fn ensure_buffers(&mut self) {
        let target_rx = self.rx_cap.max(1024);
        let target_tx = self.tx_cap.max(1024);
        if self.rx_buf.len() != target_rx {
            reallocate_ring(&mut self.rx_buf, &mut self.rx_head, self.rx_len, target_rx);
        }
        if self.tx_buf.len() != target_tx {
            reallocate_ring(&mut self.tx_buf, &mut self.tx_head, self.tx_len, target_tx);
        }
    }

    /// Resets the slot back to an unused, clean state and frees backing ring buffers.
    pub fn reset(&mut self) {
        self.in_use = false;
        self.proto = SocketProto::Tcp;
        self.conn = TcpConnection::new([0; 4], 0, [0; 4], 0, 0);
        self.rx_buf = Vec::new();
        self.rx_len = 0;
        self.rx_head = 0;
        self.tx_buf = Vec::new();
        self.tx_len = 0;
        self.tx_head = 0;
        self.tx_retries = 0;
        self.nonblocking = false;
        self.so_error = 0;
        self.bound = false;
        self.reuse_addr = false;
        self.nodelay = false;
        self.window_update_needed = false;
        self.accepted_from = None;
        self.accepted_claimed = false;
        self.pending_syn = false;
        self.pending_fin = false;
        self.error_flag = false;
        self.rx_cap = SOCKET_RX_BUF_SIZE;
        self.tx_cap = SOCKET_TX_BUF_SIZE;
        self.ooo_limit = MAX_OOO_SEGMENTS;
        self.ooo = Vec::new();
    }

    #[inline]
    pub(super) fn compute_rcv_wnd(&self, free_bytes: usize) -> u16 {
        if matches!(
            self.conn.state,
            TcpState::Closed | TcpState::Listen | TcpState::SynSent
        ) {
            free_bytes.min(65535) as u16
        } else {
            (free_bytes >> (self.conn.rcv_wscale as usize)).min(65535) as u16
        }
    }

    /// Synchronizes `self.conn.rcv_wnd` with the live RX ring buffer free space (respecting `rcv_wscale`).
    #[inline]
    pub fn sync_rcv_wnd(&mut self) {
        self.conn.rcv_wnd = self.compute_rcv_wnd(self.rx_free());
    }

    /// Appends up to the available ring-buffer capacity into `rx_buf`, returning bytes written.
    pub fn push_rx(&mut self, data: &[u8]) -> usize {
        self.ensure_buffers();
        let cap = self.rx_buf.len();
        let avail = cap.saturating_sub(self.rx_len);
        let to_write = data.len().min(avail);
        if to_write > 0 && cap > 0 {
            let tail = (self.rx_head + self.rx_len) % cap;
            let first = to_write.min(cap - tail);
            self.rx_buf[tail..tail + first].copy_from_slice(&data[..first]);
            let second = to_write - first;
            if second > 0 {
                self.rx_buf[..second].copy_from_slice(&data[first..to_write]);
            }
            self.rx_len += to_write;
        }
        self.sync_rcv_wnd();
        to_write
    }

    /// Drains up to `out.len()` bytes from the RX ring buffer into `out`, returning bytes read.
    pub fn pop_rx(&mut self, out: &mut [u8]) -> usize {
        let cap = self.rx_buf.len();
        if cap == 0 {
            return 0;
        }
        let to_read = out.len().min(self.rx_len);
        if to_read > 0 {
            let first = to_read.min(cap - self.rx_head);
            out[..first].copy_from_slice(&self.rx_buf[self.rx_head..self.rx_head + first]);
            let second = to_read - first;
            if second > 0 {
                out[first..to_read].copy_from_slice(&self.rx_buf[..second]);
            }
            self.rx_head = (self.rx_head + to_read) % cap;
            self.rx_len -= to_read;
        }
        if self.rx_len == 0 {
            self.rx_head = 0;
        }
        self.sync_rcv_wnd();
        to_read
    }

    /// Non-destructively copies up to `out.len()` bytes from the RX ring buffer into `out`
    /// without advancing `rx_head`, decrementing `rx_len`, or altering `rcv_wnd` (`MSG_PEEK`).
    pub fn peek_rx(&self, out: &mut [u8]) -> usize {
        let cap = self.rx_buf.len();
        if cap == 0 || self.rx_len == 0 || out.is_empty() {
            return 0;
        }
        let to_read = out.len().min(self.rx_len);
        let first = to_read.min(cap - self.rx_head);
        out[..first].copy_from_slice(&self.rx_buf[self.rx_head..self.rx_head + first]);
        let second = to_read - first;
        if second > 0 {
            out[first..to_read].copy_from_slice(&self.rx_buf[..second]);
        }
        to_read
    }

    /// Emits a pure window-update ACK into `out` when a low-window/zero-window condition has
    /// reopened to `>= WINDOW_UPDATE_REOPEN_BYTES` after `pop_rx` drained bytes.
    pub fn take_window_update_ack(&mut self, out: &mut [u8]) -> Option<usize> {
        if !self.in_use || self.proto != SocketProto::Tcp || !self.window_update_needed {
            return None;
        }
        if !matches!(
            self.conn.state,
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2 | TcpState::CloseWait
        ) {
            self.window_update_needed = false;
            return None;
        }
        if self.rx_free() < WINDOW_UPDATE_REOPEN_BYTES {
            return None;
        }
        self.sync_rcv_wnd();
        self.window_update_needed = false;
        self.conn.build_pure_ack(out)
    }

    /// Returns the number of unread RX bytes currently buffered.
    pub fn rx_available(&self) -> usize {
        self.rx_len
    }

    /// Returns remaining free capacity in the RX ring buffer.
    pub fn rx_free(&self) -> usize {
        let cap = if self.rx_buf.is_empty() {
            self.rx_cap
        } else {
            self.rx_buf.len()
        };
        cap.saturating_sub(self.rx_len)
    }

    /// Appends outgoing bytes into the per-socket TX ring buffer, returning bytes queued.
    pub fn push_tx(&mut self, data: &[u8]) -> usize {
        self.ensure_buffers();
        let cap = self.tx_buf.len();
        let avail = cap.saturating_sub(self.tx_len);
        let to_write = data.len().min(avail);
        if cap > 0 {
            for &b in &data[..to_write] {
                let tail = (self.tx_head + self.tx_len) % cap;
                self.tx_buf[tail] = b;
                self.tx_len += 1;
            }
        }
        to_write
    }

    /// Drains up to `out.len()` bytes from the per-socket TX ring buffer into `out`.
    pub fn pop_tx(&mut self, out: &mut [u8]) -> usize {
        let cap = self.tx_buf.len();
        if cap == 0 {
            return 0;
        }
        let to_read = out.len().min(self.tx_len);
        for dst in &mut out[..to_read] {
            *dst = self.tx_buf[self.tx_head];
            self.tx_head = (self.tx_head + 1) % cap;
            self.tx_len -= 1;
        }
        if self.tx_len == 0 {
            self.tx_head = 0;
        }
        to_read
    }

    /// Returns the number of unsent TX bytes currently queued.
    pub fn tx_available(&self) -> usize {
        self.tx_len
    }

    /// Returns remaining free capacity in the TX ring buffer.
    pub fn tx_free(&self) -> usize {
        let cap = if self.tx_buf.is_empty() {
            self.tx_cap
        } else {
            self.tx_buf.len()
        };
        cap.saturating_sub(self.tx_len)
    }

    /// Records a retransmit attempt; returns `true` if within `MAX_TX_RETRIES`, `false` if exhausted.
    pub fn record_retransmit(&mut self) -> bool {
        if self.tx_retries >= MAX_TX_RETRIES {
            self.error_flag = true;
            if self.so_error == 0 {
                self.so_error = -110;
            }
            return false;
        }
        self.tx_retries += 1;
        true
    }

    /// Resets retransmit counter after forward progress (e.g., valid ACK received).
    pub fn reset_retransmit(&mut self) {
        self.tx_retries = 0;
    }
}
