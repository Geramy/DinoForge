//! Heap-allocated kernel ring-buffer pipes (`65536B` per pipe, up to 128 active pipes).
//!
//! Generation-tagged pipe IDs prevent ABA reuse across close/reopen cycles.
//! Integrates cleanly with `SyscallNr::PipeCreate`, `FsRead`, `FsWrite`, `FsClose`,
//! and `EpollCreate`/`EpollCtl`/`EpollWait`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use runtime_abi::syscall::{Errno, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT};

/// Maximum concurrent kernel pipes.
pub const MAX_PIPES: usize = 128;

/// Ring-buffer byte capacity per pipe (64 KiB).
pub const PIPE_CAPACITY: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeError {
    InvalidPipe,
    TableFull,
    WouldBlock,
    BrokenPipe,
}

impl PipeError {
    pub const fn to_errno(self) -> Errno {
        match self {
            Self::InvalidPipe => Errno::BadCap,
            Self::TableFull => Errno::NoMem,
            Self::WouldBlock => Errno::Again,
            Self::BrokenPipe => Errno::NoEnt,
        }
    }
}

#[inline]
const fn encode_pipe_id(slot_idx: usize, gen_id: u16) -> u32 {
    ((gen_id as u32) << 16) | ((slot_idx as u32) & 0xFFFF)
}

#[inline]
const fn decode_pipe_id(id: u32) -> (usize, u16) {
    ((id & 0xFFFF) as usize, (id >> 16) as u16)
}

#[inline]
const fn next_gen_id(curr: u16) -> u16 {
    let next = curr.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

struct PipeSlot {
    gen_id: u16,
    readers: u16,
    writers: u16,
    head: usize,
    tail: usize,
    len: usize,
    buf: Vec<u8>,
}

impl PipeSlot {
    const fn empty() -> Self {
        Self {
            gen_id: 1,
            readers: 0,
            writers: 0,
            head: 0,
            tail: 0,
            len: 0,
            buf: Vec::new(),
        }
    }

    #[inline]
    const fn is_free(&self) -> bool {
        self.readers == 0 && self.writers == 0
    }

    fn reset_and_free_buf(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
        self.buf = Vec::new();
        self.gen_id = next_gen_id(self.gen_id);
    }
}

/// Bounded heap-allocated kernel ring-buffer pipe table (`MAX_PIPES` x `PIPE_CAPACITY` bytes).
pub struct PipeTable {
    slots: Vec<PipeSlot>,
}

impl PipeTable {
    /// Const constructor requiring zero `.bss` backing buffers.
    pub const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    fn ensure_slots(&mut self) {
        if self.slots.len() < MAX_PIPES {
            self.slots.resize_with(MAX_PIPES, PipeSlot::empty);
        }
    }

    /// Allocates a new pipe with 1 open reader and 1 open writer, returning its generation-tagged ID.
    pub fn create_pipe(&mut self) -> Result<u32, PipeError> {
        self.ensure_slots();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_free() {
                slot.readers = 1;
                slot.writers = 1;
                slot.head = 0;
                slot.tail = 0;
                slot.len = 0;
                if slot.buf.len() != PIPE_CAPACITY {
                    slot.buf = vec![0u8; PIPE_CAPACITY];
                }
                return Ok(encode_pipe_id(idx, slot.gen_id));
            }
        }
        Err(PipeError::TableFull)
    }

    /// Writes up to `data.len()` bytes into the pipe ring buffer without blocking.
    ///
    /// Returns `Err(PipeError::BrokenPipe)` if all readers have closed, or
    /// `Err(PipeError::WouldBlock)` if the ring buffer is currently full.
    pub fn write(&mut self, pipe_id: u32, data: &[u8]) -> Result<usize, PipeError> {
        let (idx, gen_id) = decode_pipe_id(pipe_id);
        let slot = self.slots.get_mut(idx).ok_or(PipeError::InvalidPipe)?;
        if slot.gen_id != gen_id || slot.is_free() || slot.writers == 0 {
            return Err(PipeError::InvalidPipe);
        }
        if slot.readers == 0 {
            return Err(PipeError::BrokenPipe);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let cap = slot.buf.len();
        if cap == 0 {
            return Err(PipeError::InvalidPipe);
        }
        let avail = cap - slot.len;
        if avail == 0 {
            return Err(PipeError::WouldBlock);
        }
        let n = data.len().min(avail);
        let first = n.min(cap - slot.tail);
        slot.buf[slot.tail..slot.tail + first].copy_from_slice(&data[..first]);
        let second = n - first;
        if second > 0 {
            slot.buf[..second].copy_from_slice(&data[first..n]);
        }
        slot.tail = (slot.tail + n) % cap;
        slot.len += n;
        Ok(n)
    }

    /// Reads up to `out.len()` bytes from the pipe ring buffer.
    ///
    /// Returns `Ok(0)` (EOF) when empty and all writers have closed, or
    /// `Err(PipeError::WouldBlock)` when empty with writers still open.
    pub fn read(&mut self, pipe_id: u32, out: &mut [u8]) -> Result<usize, PipeError> {
        let (idx, gen_id) = decode_pipe_id(pipe_id);
        let slot = self.slots.get_mut(idx).ok_or(PipeError::InvalidPipe)?;
        if slot.gen_id != gen_id || slot.is_free() || slot.readers == 0 {
            return Err(PipeError::InvalidPipe);
        }
        if out.is_empty() {
            return Ok(0);
        }
        if slot.len == 0 {
            return if slot.writers == 0 {
                Ok(0)
            } else {
                Err(PipeError::WouldBlock)
            };
        }
        let cap = slot.buf.len();
        if cap == 0 {
            return Err(PipeError::InvalidPipe);
        }
        let n = out.len().min(slot.len);
        let first = n.min(cap - slot.head);
        out[..first].copy_from_slice(&slot.buf[slot.head..slot.head + first]);
        let second = n - first;
        if second > 0 {
            out[first..n].copy_from_slice(&slot.buf[..second]);
        }
        slot.head = (slot.head + n) % cap;
        slot.len -= n;
        Ok(n)
    }

    /// Increments the reader or writer reference count when duplicating/inheriting a pipe handle.
    pub fn retain_end(&mut self, pipe_id: u32, is_write: bool) -> Result<(), PipeError> {
        let (idx, gen_id) = decode_pipe_id(pipe_id);
        let slot = self.slots.get_mut(idx).ok_or(PipeError::InvalidPipe)?;
        if slot.gen_id != gen_id || slot.is_free() {
            return Err(PipeError::InvalidPipe);
        }
        if is_write {
            slot.writers = slot.writers.saturating_add(1);
        } else {
            slot.readers = slot.readers.saturating_add(1);
        }
        Ok(())
    }

    /// Closes one read handle; reclaims the slot and frees its buffer when both ends reach 0.
    pub fn close_read(&mut self, pipe_id: u32) -> Result<(), PipeError> {
        let (idx, gen_id) = decode_pipe_id(pipe_id);
        let slot = self.slots.get_mut(idx).ok_or(PipeError::InvalidPipe)?;
        if slot.gen_id != gen_id || slot.readers == 0 {
            return Err(PipeError::InvalidPipe);
        }
        slot.readers -= 1;
        if slot.is_free() {
            slot.reset_and_free_buf();
        }
        Ok(())
    }

    /// Closes one write handle; reclaims the slot and frees its buffer when both ends reach 0.
    pub fn close_write(&mut self, pipe_id: u32) -> Result<(), PipeError> {
        let (idx, gen_id) = decode_pipe_id(pipe_id);
        let slot = self.slots.get_mut(idx).ok_or(PipeError::InvalidPipe)?;
        if slot.gen_id != gen_id || slot.writers == 0 {
            return Err(PipeError::InvalidPipe);
        }
        slot.writers -= 1;
        if slot.is_free() {
            slot.reset_and_free_buf();
        }
        Ok(())
    }

    /// Computes epoll readiness flags (`EPOLLIN` / `EPOLLOUT` / `EPOLLHUP` / `EPOLLERR`)
    /// for either the read or write end of `pipe_id`.
    pub fn poll_events(&self, pipe_id: u32, is_write_end: bool) -> u32 {
        let (idx, gen_id) = decode_pipe_id(pipe_id);
        let Some(slot) = self.slots.get(idx) else {
            return EPOLLERR | EPOLLHUP;
        };
        if slot.gen_id != gen_id || slot.is_free() {
            return EPOLLERR | EPOLLHUP;
        }
        let mut ev = 0u32;
        if is_write_end {
            if slot.readers == 0 {
                ev |= EPOLLERR | EPOLLHUP;
            } else if slot.len < slot.buf.len() {
                ev |= EPOLLOUT;
            }
        } else {
            if slot.len > 0 {
                ev |= EPOLLIN;
            }
            if slot.writers == 0 {
                ev |= EPOLLHUP;
            }
        }
        ev
    }

    pub fn available_bytes(&self, pipe_id: u32) -> usize {
        let (idx, gen_id) = decode_pipe_id(pipe_id);
        match self.slots.get(idx) {
            Some(slot) if slot.gen_id == gen_id && !slot.is_free() => slot.len,
            _ => 0,
        }
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| !s.is_free()).count()
    }
}
