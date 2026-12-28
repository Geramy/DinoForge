//! Fixed-capacity kernel ring-buffer pipes (`4096B` per pipe, up to 16 active pipes).
//!
//! Generation-tagged pipe IDs prevent ABA reuse across close/reopen cycles.
//! Integrates cleanly with `SyscallNr::PipeCreate`, `FsRead`, `FsWrite`, and `FsClose`.

use runtime_abi::syscall::Errno;

/// Maximum concurrent kernel pipes.
pub const MAX_PIPES: usize = 16;

/// Ring-buffer byte capacity per pipe (4 KiB).
pub const PIPE_CAPACITY: usize = 4096;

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
    buf: [u8; PIPE_CAPACITY],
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
            buf: [0u8; PIPE_CAPACITY],
        }
    }

    #[inline]
    const fn is_free(&self) -> bool {
        self.readers == 0 && self.writers == 0
    }
}

/// Bounded kernel ring-buffer pipe table (`MAX_PIPES` x `PIPE_CAPACITY` bytes).
pub struct PipeTable {
    slots: [PipeSlot; MAX_PIPES],
}

impl PipeTable {
    pub const fn new() -> Self {
        Self {
            slots: [const { PipeSlot::empty() }; MAX_PIPES],
        }
    }

    /// Allocates a new pipe with 1 open reader and 1 open writer, returning its generation-tagged ID.
    pub fn create_pipe(&mut self) -> Result<u32, PipeError> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_free() {
                slot.readers = 1;
                slot.writers = 1;
                slot.head = 0;
                slot.tail = 0;
                slot.len = 0;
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
        let avail = PIPE_CAPACITY - slot.len;
        if avail == 0 {
            return Err(PipeError::WouldBlock);
        }
        let n = data.len().min(avail);
        let first = n.min(PIPE_CAPACITY - slot.tail);
        slot.buf[slot.tail..slot.tail + first].copy_from_slice(&data[..first]);
        let second = n - first;
        if second > 0 {
            slot.buf[..second].copy_from_slice(&data[first..n]);
        }
        slot.tail = (slot.tail + n) % PIPE_CAPACITY;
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
        let n = out.len().min(slot.len);
        let first = n.min(PIPE_CAPACITY - slot.head);
        out[..first].copy_from_slice(&slot.buf[slot.head..slot.head + first]);
        let second = n - first;
        if second > 0 {
            out[first..n].copy_from_slice(&slot.buf[..second]);
        }
        slot.head = (slot.head + n) % PIPE_CAPACITY;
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

    /// Closes one read handle; reclaims the slot and bumps generation when both ends reach 0.
    pub fn close_read(&mut self, pipe_id: u32) -> Result<(), PipeError> {
        let (idx, gen_id) = decode_pipe_id(pipe_id);
        let slot = self.slots.get_mut(idx).ok_or(PipeError::InvalidPipe)?;
        if slot.gen_id != gen_id || slot.readers == 0 {
            return Err(PipeError::InvalidPipe);
        }
        slot.readers -= 1;
        if slot.is_free() {
            slot.head = 0;
            slot.tail = 0;
            slot.len = 0;
            slot.gen_id = next_gen_id(slot.gen_id);
        }
        Ok(())
    }

    /// Closes one write handle; reclaims the slot and bumps generation when both ends reach 0.
    pub fn close_write(&mut self, pipe_id: u32) -> Result<(), PipeError> {
        let (idx, gen_id) = decode_pipe_id(pipe_id);
        let slot = self.slots.get_mut(idx).ok_or(PipeError::InvalidPipe)?;
        if slot.gen_id != gen_id || slot.writers == 0 {
            return Err(PipeError::InvalidPipe);
        }
        slot.writers -= 1;
        if slot.is_free() {
            slot.head = 0;
            slot.tail = 0;
            slot.len = 0;
            slot.gen_id = next_gen_id(slot.gen_id);
        }
        Ok(())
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
