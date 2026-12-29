//! Kernel Pseudoterminal (PTY) subsystem (`/dev/ptmx` + `/dev/pts/<N>`) with
//! POSIX/musl `termios`, canonical/raw line discipline, `ISIG` signal generation,
//! `winsize`, `TIOCSPTLCK` slave lock, `epoll` readiness predicates, and `ioctl` support.
//!
//! All storage is lazily heap-allocated via `const fn PtyTable::new()` with empty `Vec`
//! backing so kernel `.bss` stays minimal until PTYs are opened.

mod io;
mod ldisc;
mod ring;
mod types;

pub use ldisc::PtySlot;
pub use types::*;

use alloc::vec::Vec;
use crate::sync::SpinLock;
use runtime_abi::syscall::{EPOLLERR, EPOLLHUP, Errno};

/// Heap-backed global PTY table (`const fn new()` -> zero `.bss` buffers).
pub struct PtyTable {
    slots: Vec<PtySlot>,
}

impl PtyTable {
    pub const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    fn ensure_slots(&mut self) {
        if self.slots.len() < MAX_PTYS {
            for idx in self.slots.len()..MAX_PTYS {
                self.slots.push(PtySlot::empty(idx));
            }
        }
    }

    fn get_idx(&self, pty_id: u32) -> Result<usize, Errno> {
        let (idx, gen_id) = decode_pty_id(pty_id);
        let slot = self.slots.get(idx).ok_or(Errno::BadCap)?;
        if !slot.in_use || slot.gen_id != gen_id {
            return Err(Errno::BadCap);
        }
        Ok(idx)
    }

    /// Allocates a new PTY master (`/dev/ptmx`), returning `(pty_id, pts_index)`.
    /// Slave side starts locked (`TIOCSPTLCK(0)` required before `open_slave`).
    pub fn open_master(&mut self, owner_pid: u32) -> Result<(u32, u32), Errno> {
        self.ensure_slots();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.in_use {
                slot.in_use = true;
                slot.locked = true;
                slot.slave_ever_opened = false;
                slot.master_refs = 1;
                slot.slave_refs = 0;
                slot.fg_pgid = owner_pid;
                slot.session_pid = owner_pid;
                slot.winch_seq = 0;
                slot.termios = Termios::default_pty();
                slot.winsize = Winsize::default_pty();
                slot.m2s.ensure_alloc();
                slot.m2s.clear();
                slot.s2m.ensure_alloc();
                slot.s2m.clear();
                slot.canon_line.clear();
                slot.eof_pending = false;
                let pty_id = encode_pty_id(idx, slot.gen_id);
                return Ok((pty_id, idx as u32));
            }
        }
        Err(Errno::NoMem)
    }

    /// Opens the slave terminal corresponding to `/dev/pts/<pts_index>`, returning `pty_id`.
    /// Fails with `Errno::Perm` if locked (`TIOCSPTLCK`) or `Errno::NoEnt` if no master exists.
    pub fn open_slave(&mut self, pts_index: u32, caller_pid: u32) -> Result<u32, Errno> {
        self.ensure_slots();
        let slot = self
            .slots
            .get_mut(pts_index as usize)
            .ok_or(Errno::NoEnt)?;
        if !slot.in_use || slot.master_refs == 0 {
            return Err(Errno::NoEnt);
        }
        if slot.locked {
            return Err(Errno::Perm);
        }
        slot.slave_refs = slot.slave_refs.saturating_add(1);
        slot.slave_ever_opened = true;
        if slot.fg_pgid == 0 && caller_pid != 0 {
            slot.fg_pgid = caller_pid;
        }
        if slot.session_pid == 0 && caller_pid != 0 {
            slot.session_pid = caller_pid;
        }
        Ok(encode_pty_id(pts_index as usize, slot.gen_id))
    }

    pub fn retain_end(&mut self, pty_id: u32, is_master: bool) -> Result<(), Errno> {
        let idx = self.get_idx(pty_id)?;
        let slot = &mut self.slots[idx];
        if is_master {
            slot.master_refs = slot.master_refs.saturating_add(1);
        } else {
            slot.slave_refs = slot.slave_refs.saturating_add(1);
        }
        Ok(())
    }

    pub fn close_end(&mut self, pty_id: u32, is_master: bool) -> Result<(), Errno> {
        let idx = self.get_idx(pty_id)?;
        let slot = &mut self.slots[idx];
        if is_master {
            slot.master_refs = slot.master_refs.saturating_sub(1);
        } else {
            slot.slave_refs = slot.slave_refs.saturating_sub(1);
        }
        if slot.master_refs == 0 && slot.slave_refs == 0 {
            slot.reset();
        }
        Ok(())
    }

    pub fn master_write(&mut self, pty_id: u32, data: &[u8]) -> Result<PtyWriteResult, Errno> {
        let idx = self.get_idx(pty_id)?;
        self.slots[idx].process_master_input(data)
    }

    pub fn master_read(&mut self, pty_id: u32, out: &mut [u8]) -> Result<usize, Errno> {
        let idx = self.get_idx(pty_id)?;
        self.slots[idx].master_read(out)
    }

    pub fn slave_write(&mut self, pty_id: u32, data: &[u8]) -> Result<usize, Errno> {
        let idx = self.get_idx(pty_id)?;
        self.slots[idx].process_slave_output(data)
    }

    pub fn slave_read(&mut self, pty_id: u32, out: &mut [u8]) -> Result<usize, Errno> {
        let idx = self.get_idx(pty_id)?;
        self.slots[idx].slave_read(out)
    }

    pub fn poll_events(&self, pty_id: u32, is_master: bool) -> u32 {
        let Ok(idx) = self.get_idx(pty_id) else {
            return EPOLLERR | EPOLLHUP;
        };
        self.slots[idx].poll_events(is_master)
    }

    pub fn ioctl(
        &mut self,
        pty_id: u32,
        is_master: bool,
        req: PtyIoctlReq,
    ) -> Result<PtyIoctlReply, Errno> {
        let idx = self.get_idx(pty_id)?;
        let slot = &mut self.slots[idx];
        match req {
            PtyIoctlReq::GetTermios => Ok(PtyIoctlReply::Termios(slot.termios)),
            PtyIoctlReq::SetTermios {
                termios,
                flush_input,
            } => {
                let prev_canon = (slot.termios.c_lflag & ICANON) != 0;
                let next_canon = (termios.c_lflag & ICANON) != 0;
                slot.termios = termios;
                if flush_input {
                    slot.m2s.clear();
                    slot.canon_line.clear();
                    slot.eof_pending = false;
                } else if prev_canon && !next_canon {
                    // Switching ICANON -> raw flushes any buffered canonical bytes to slave immediately.
                    let _ = slot.flush_canon_to_m2s();
                }
                Ok(PtyIoctlReply::Ack)
            }
            PtyIoctlReq::Flush { queue } => {
                if queue == TCIFLUSH || queue == TCIOFLUSH {
                    if is_master {
                        slot.s2m.clear();
                    } else {
                        slot.m2s.clear();
                        slot.canon_line.clear();
                        slot.eof_pending = false;
                    }
                }
                if queue == TCOFLUSH || queue == TCIOFLUSH {
                    if is_master {
                        slot.m2s.clear();
                        slot.canon_line.clear();
                        slot.eof_pending = false;
                    } else {
                        slot.s2m.clear();
                    }
                }
                if queue > TCIOFLUSH {
                    return Err(Errno::Inval);
                }
                Ok(PtyIoctlReply::Ack)
            }
            PtyIoctlReq::GetWinsize => Ok(PtyIoctlReply::Winsize(slot.winsize)),
            PtyIoctlReq::SetWinsize(ws) => {
                let changed = slot.winsize != ws;
                slot.winsize = ws;
                if changed {
                    slot.winch_seq = slot.winch_seq.saturating_add(1);
                }
                if changed && slot.fg_pgid != 0 {
                    Ok(PtyIoctlReply::Signal(PtySignalEvent {
                        target_pid: slot.fg_pgid,
                        signal: SIGWINCH,
                    }))
                } else {
                    Ok(PtyIoctlReply::Ack)
                }
            }
            PtyIoctlReq::GetPtsIndex => Ok(PtyIoctlReply::IntVal(slot.pts_index)),
            PtyIoctlReq::SetPtsLock(locked) => {
                if !is_master {
                    return Err(Errno::Inval);
                }
                slot.locked = locked;
                Ok(PtyIoctlReply::Ack)
            }
            PtyIoctlReq::GetPtsLock => {
                if !is_master {
                    return Err(Errno::Inval);
                }
                Ok(PtyIoctlReply::IntVal(u32::from(slot.locked)))
            }
            PtyIoctlReq::GetPgrp => Ok(PtyIoctlReply::IntVal(slot.fg_pgid)),
            PtyIoctlReq::SetPgrp(pgid) => {
                slot.fg_pgid = pgid;
                Ok(PtyIoctlReply::Ack)
            }
            PtyIoctlReq::GetSid => Ok(PtyIoctlReply::IntVal(slot.session_pid)),
            PtyIoctlReq::SetCtty { caller_pid } => {
                if caller_pid != 0 {
                    slot.session_pid = caller_pid;
                    slot.fg_pgid = caller_pid;
                }
                Ok(PtyIoctlReply::Ack)
            }
            PtyIoctlReq::Notty => {
                slot.session_pid = 0;
                slot.fg_pgid = 0;
                Ok(PtyIoctlReply::Ack)
            }
            PtyIoctlReq::FionRead => {
                let n = if is_master {
                    slot.s2m.len()
                } else {
                    slot.m2s.len()
                };
                Ok(PtyIoctlReply::IntVal(n as u32))
            }
            PtyIoctlReq::OutQueueLen => {
                let n = if is_master {
                    slot.m2s.len() + slot.canon_line.len()
                } else {
                    slot.s2m.len()
                };
                Ok(PtyIoctlReply::IntVal(n as u32))
            }
            PtyIoctlReq::SendSig(sig) => {
                if !is_master || sig == 0 || sig > 64 {
                    return Err(Errno::Inval);
                }
                if slot.fg_pgid != 0 {
                    Ok(PtyIoctlReply::Signal(PtySignalEvent {
                        target_pid: slot.fg_pgid,
                        signal: sig,
                    }))
                } else {
                    Ok(PtyIoctlReply::Ack)
                }
            }
        }
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.in_use).count()
    }

    pub fn is_pts_active(&self, pts_index: u32) -> bool {
        self.slots
            .get(pts_index as usize)
            .is_some_and(|s| s.in_use && s.master_refs > 0)
    }

    pub fn winch_count(&self, pty_id: u32) -> u64 {
        self.get_idx(pty_id)
            .map(|idx| self.slots[idx].winch_seq)
            .unwrap_or(0)
    }
}

impl Default for PtyTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Global lazy-allocated PTY table (`const fn new()`).
pub static PTY_TABLE: SpinLock<PtyTable> = SpinLock::new(PtyTable::new());

/// Parses `/dev/pts/<N>` (or `dev/pts/<N>`) returning the numeric PTY index `N` if valid.
pub fn parse_dev_pts_index(path: &str) -> Option<u32> {
    let trimmed = path.trim_start_matches('/');
    let rest = trimmed.strip_prefix("dev/pts/")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx = rest.parse::<u32>().ok()?;
    if (idx as usize) < MAX_PTYS {
        Some(idx)
    } else {
        None
    }
}

/// Returns `true` if `path` refers to `/dev/ptmx` (`dev/ptmx`).
pub fn is_dev_ptmx_path(path: &str) -> bool {
    path.trim_start_matches('/') == "dev/ptmx"
}
