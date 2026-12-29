//! Contiguous slice-copying PTY ring buffer with lazy heap allocation.

use alloc::vec;
use alloc::vec::Vec;
use super::types::PTY_BUF_CAP;

pub(super) struct PtyRing {
    buf: Vec<u8>,
    head: usize,
    len: usize,
}

impl PtyRing {
    pub(super) const fn new() -> Self {
        Self {
            buf: Vec::new(),
            head: 0,
            len: 0,
        }
    }

    pub(super) fn ensure_alloc(&mut self) {
        if self.buf.len() != PTY_BUF_CAP {
            self.buf = vec![0u8; PTY_BUF_CAP];
            self.head = 0;
            self.len = 0;
        }
    }

    pub(super) fn reset_free(&mut self) {
        self.buf = Vec::new();
        self.head = 0;
        self.len = 0;
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(super) fn free(&self) -> usize {
        PTY_BUF_CAP.saturating_sub(self.len)
    }

    pub(super) fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    pub(super) fn push(&mut self, data: &[u8]) -> usize {
        if data.is_empty() {
            return 0;
        }
        self.ensure_alloc();
        let cap = self.buf.len();
        let avail = cap.saturating_sub(self.len);
        let n = data.len().min(avail);
        if n == 0 {
            return 0;
        }
        let tail = (self.head + self.len) % cap;
        let first = n.min(cap - tail);
        self.buf[tail..tail + first].copy_from_slice(&data[..first]);
        let second = n - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&data[first..n]);
        }
        self.len += n;
        n
    }

    pub(super) fn push_byte(&mut self, b: u8) -> bool {
        self.push(&[b]) == 1
    }

    pub(super) fn pop(&mut self, out: &mut [u8]) -> usize {
        if out.is_empty() || self.len == 0 || self.buf.is_empty() {
            return 0;
        }
        let cap = self.buf.len();
        let n = out.len().min(self.len);
        let first = n.min(cap - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        let second = n - first;
        if second > 0 {
            out[first..n].copy_from_slice(&self.buf[..second]);
        }
        self.head = (self.head + n) % cap;
        self.len -= n;
        if self.len == 0 {
            self.head = 0;
        }
        n
    }
}
