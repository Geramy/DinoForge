//! `AF_UNIX` + `SCM_RIGHTS` socket table lifecycle (bind, listen, connect, accept, close).

use super::{DEFAULT_MAX_UNIX_SOCKETS, MAX_UNIX_PATH_LEN, decode_gen_id, encode_gen_id, next_gen};
use crate::cap::CapObject;
use crate::sandbox::SandboxContext;
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use runtime_abi::syscall::{
    CapRights, Errno, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM,
};

pub(super) struct UnixMsg {
    pub(super) data: Vec<u8>,
    pub(super) rights: Vec<(CapObject, CapRights)>,
}

impl Drop for UnixMsg {
    fn drop(&mut self) {
        for (obj, _) in self.rights.drain(..) {
            super::cap_stdio::release_cap_object(&obj);
        }
    }
}

pub(super) struct UnixSocketSlot {
    pub(super) in_use: bool,
    pub(super) gen_id: u16,
    pub(super) refcount: u16,
    pub(super) sock_type: u32,
    pub(super) nonblocking: bool,
    pub(super) so_error: i32,
    pub(super) peer_id: Option<u32>,
    pub(super) peer_closed: bool,
    pub(super) listening: bool,
    pub(super) backlog: usize,
    pub(super) bound_path: Vec<u8>,
    pub(super) bound_raw_sockaddr: bool,
    pub(super) peer_path: Vec<u8>,
    pub(super) owner_sandbox: SandboxContext,
    pub(super) rx_queue: VecDeque<UnixMsg>,
    pub(super) rx_queued_bytes: usize,
    pub(super) pending_accept: VecDeque<u32>,
}

impl UnixSocketSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            gen_id: 1,
            refcount: 0,
            sock_type: SOCK_STREAM,
            nonblocking: false,
            so_error: 0,
            peer_id: None,
            peer_closed: false,
            listening: false,
            backlog: 0,
            bound_path: Vec::new(),
            bound_raw_sockaddr: false,
            peer_path: Vec::new(),
            owner_sandbox: SandboxContext::unrestricted_root(),
            rx_queue: VecDeque::new(),
            rx_queued_bytes: 0,
            pending_accept: VecDeque::new(),
        }
    }

    fn take_and_reset(&mut self) -> VecDeque<UnixMsg> {
        self.in_use = false;
        self.refcount = 0;
        self.sock_type = SOCK_STREAM;
        self.nonblocking = false;
        self.so_error = 0;
        self.peer_id = None;
        self.peer_closed = false;
        self.listening = false;
        self.backlog = 0;
        self.bound_path.clear();
        self.bound_raw_sockaddr = false;
        self.peer_path.clear();
        self.owner_sandbox = SandboxContext::unrestricted_root();
        let msgs = core::mem::take(&mut self.rx_queue);
        self.rx_queued_bytes = 0;
        self.pending_accept.clear();
        self.gen_id = next_gen(self.gen_id);
        msgs
    }
}

pub(super) struct UnixSocketTable {
    pub(super) slots: Vec<UnixSocketSlot>,
    pub(super) max_slots: usize,
}

impl UnixSocketTable {
    pub(super) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            max_slots: DEFAULT_MAX_UNIX_SOCKETS,
        }
    }

    pub(super) fn sync_cap(&mut self) {
        self.max_slots = crate::sysconfig_rt::current_ipc_limits().0;
    }

    fn ensure_slots(&mut self) {
        self.sync_cap();
        let cap = self.max_slots;
        let scan = self.slots.len().min(cap);
        if self.slots[..scan].iter().any(|s| !s.in_use) {
            return;
        }
        if self.slots.len() < cap {
            let next_len = (self.slots.len() + 32).min(cap);
            self.slots.resize_with(next_len, UnixSocketSlot::empty);
        }
    }

    fn alloc_slot(&mut self, sock_type: u32, nonblocking: bool) -> Result<u32, Errno> {
        self.ensure_slots();
        let cap = self.max_slots;
        for (idx, s) in self.slots.iter_mut().take(cap).enumerate() {
            if !s.in_use {
                s.in_use = true;
                s.refcount = 1;
                s.sock_type = sock_type;
                s.nonblocking = nonblocking;
                s.so_error = 0;
                s.peer_id = None;
                s.peer_closed = false;
                s.listening = false;
                s.backlog = 0;
                s.bound_path.clear();
                s.bound_raw_sockaddr = false;
                s.peer_path.clear();
                s.owner_sandbox = SandboxContext::unrestricted_root();
                debug_assert!(s.rx_queue.is_empty());
                s.rx_queued_bytes = 0;
                s.pending_accept.clear();
                return Ok(encode_gen_id(idx, s.gen_id));
            }
        }
        Err(Errno::NoMem)
    }

    pub(super) fn get_idx(&self, sock_id: u32) -> Result<usize, Errno> {
        let (idx, gen_id) = decode_gen_id(sock_id);
        let s = self.slots.get(idx).ok_or(Errno::BadCap)?;
        if !s.in_use || s.gen_id != gen_id {
            return Err(Errno::BadCap);
        }
        Ok(idx)
    }

    pub(super) fn create_single(&mut self, raw_type_flags: u32) -> Result<u32, Errno> {
        let base_type = raw_type_flags & 0xF;
        if !matches!(base_type, 0 | SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) {
            return Err(Errno::Inval);
        }
        let stype = if base_type == 0 {
            SOCK_STREAM
        } else {
            base_type
        };
        let nb = (raw_type_flags & SOCK_NONBLOCK) != 0;
        self.alloc_slot(stype, nb)
    }

    pub(super) fn create_pair(&mut self, raw_type_flags: u32) -> Result<(u32, u32), Errno> {
        let base_type = raw_type_flags & 0xF;
        if !matches!(base_type, 0 | SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) {
            return Err(Errno::Inval);
        }
        let stype = if base_type == 0 {
            SOCK_STREAM
        } else {
            base_type
        };
        let nb = (raw_type_flags & SOCK_NONBLOCK) != 0;
        let a = self.alloc_slot(stype, nb)?;
        let b = match self.alloc_slot(stype, nb) {
            Ok(id) => id,
            Err(e) => {
                let _ = self.close_collecting(a);
                return Err(e);
            }
        };
        let ia = decode_gen_id(a).0;
        let ib = decode_gen_id(b).0;
        self.slots[ia].peer_id = Some(b);
        self.slots[ib].peer_id = Some(a);
        self.slots[ia].bound_raw_sockaddr = true;
        self.slots[ib].bound_raw_sockaddr = true;
        Ok((a, b))
    }

    pub(super) fn retain(&mut self, sock_id: u32) {
        if let Ok(idx) = self.get_idx(sock_id) {
            self.slots[idx].refcount = self.slots[idx].refcount.saturating_add(1);
        }
    }

    /// Closes one reference; returns `(notify_peers, dropped_rx_queues)` so unread `UnixMsg`s
    /// (and their `SCM_RIGHTS` capabilities) are NEVER dropped while `UNIX_SOCKETS` is locked.
    pub(super) fn close_collecting(
        &mut self,
        sock_id: u32,
    ) -> (Vec<u32>, Vec<VecDeque<UnixMsg>>) {
        let mut notify_peers = Vec::new();
        let mut dropped_queues = Vec::new();
        let mut to_close = alloc::vec![sock_id];
        while let Some(cur_id) = to_close.pop() {
            let Ok(idx) = self.get_idx(cur_id) else {
                continue;
            };
            if self.slots[idx].refcount > 1 {
                self.slots[idx].refcount -= 1;
                continue;
            }
            let peer_id = self.slots[idx].peer_id;
            let pending: Vec<u32> = self.slots[idx].pending_accept.drain(..).collect();
            let msgs = self.slots[idx].take_and_reset();
            if !msgs.is_empty() {
                dropped_queues.push(msgs);
            }
            if let Some(pid) = peer_id
                && let Ok(pidx) = self.get_idx(pid)
            {
                self.slots[pidx].peer_closed = true;
                self.slots[pidx].peer_id = None;
                notify_peers.push(pid);
            }
            to_close.extend(pending);
        }
        (notify_peers, dropped_queues)
    }

    pub(super) fn bind(
        &mut self,
        sock_id: u32,
        path: &[u8],
        raw_sockaddr: bool,
        owner_sandbox: SandboxContext,
    ) -> Result<(), Errno> {
        if path.is_empty() || path.len() > MAX_UNIX_PATH_LEN {
            return Err(Errno::Inval);
        }
        let idx = self.get_idx(sock_id)?;
        if !self.slots[idx].bound_path.is_empty() {
            return Err(Errno::Busy);
        }
        for (other_idx, s) in self.slots.iter().enumerate() {
            if other_idx != idx && s.in_use && s.bound_path.as_slice() == path {
                return Err(Errno::Busy);
            }
        }
        self.slots[idx].bound_path.clear();
        self.slots[idx].bound_path.extend_from_slice(path);
        self.slots[idx].bound_raw_sockaddr = raw_sockaddr;
        self.slots[idx].owner_sandbox = owner_sandbox;
        Ok(())
    }

    pub(super) fn listen(&mut self, sock_id: u32, backlog: usize) -> Result<(), Errno> {
        let idx = self.get_idx(sock_id)?;
        if self.slots[idx].bound_path.is_empty() {
            return Err(Errno::Inval);
        }
        if self.slots[idx].sock_type == SOCK_DGRAM {
            return Err(Errno::Inval);
        }
        self.slots[idx].listening = true;
        self.slots[idx].backlog = backlog.clamp(1, 64);
        Ok(())
    }

    /// Connects `client_id` to a listening socket bound to `path`, enforcing Tier-3
    /// same-publisher IPC binding between `caller_sandbox` and `listener.owner_sandbox`.
    pub(super) fn connect(
        &mut self,
        client_id: u32,
        path: &[u8],
        caller_sandbox: &SandboxContext,
    ) -> Result<(u32, u32), Errno> {
        if path.is_empty() || path.len() > MAX_UNIX_PATH_LEN {
            return Err(Errno::Inval);
        }
        let cidx = self.get_idx(client_id)?;
        if self.slots[cidx].listening || self.slots[cidx].peer_id.is_some() {
            return Err(Errno::Busy);
        }
        let listener_idx = self
            .slots
            .iter()
            .position(|s| s.in_use && s.listening && s.bound_path.as_slice() == path)
            .ok_or(Errno::NoEnt)?;
        if !caller_sandbox.can_ipc_connect(&self.slots[listener_idx].owner_sandbox) {
            return Err(Errno::Perm);
        }
        if self.slots[listener_idx].pending_accept.len() >= self.slots[listener_idx].backlog {
            return Err(Errno::Again);
        }
        let listener_id = encode_gen_id(listener_idx, self.slots[listener_idx].gen_id);
        let child_type = self.slots[listener_idx].sock_type;
        let child_id = self.alloc_slot(child_type, false)?;
        let child_idx = decode_gen_id(child_id).0;
        let client_path = self.slots[cidx].bound_path.clone();

        self.slots[child_idx].peer_id = Some(client_id);
        self.slots[child_idx].bound_path = self.slots[listener_idx].bound_path.clone();
        self.slots[child_idx].bound_raw_sockaddr = self.slots[listener_idx].bound_raw_sockaddr;
        self.slots[child_idx].peer_path = client_path;

        self.slots[cidx].peer_id = Some(child_id);
        self.slots[cidx].peer_closed = false;
        self.slots[cidx].peer_path.clear();
        self.slots[cidx].peer_path.extend_from_slice(path);

        self.slots[listener_idx].pending_accept.push_back(child_id);
        Ok((listener_id, child_id))
    }

    pub(super) fn accept(
        &mut self,
        listener_id: u32,
        accept_flags: u32,
    ) -> Result<(u32, Vec<u8>, bool), Errno> {
        let lidx = self.get_idx(listener_id)?;
        if !self.slots[lidx].listening {
            return Err(Errno::Inval);
        }
        let Some(child_id) = self.slots[lidx].pending_accept.pop_front() else {
            return Err(Errno::Again);
        };
        let child_idx = self.get_idx(child_id)?;
        if (accept_flags & SOCK_NONBLOCK) != 0 {
            self.slots[child_idx].nonblocking = true;
        }
        let peer_addr = self.slots[child_idx].peer_path.clone();
        let raw_sa = self.slots[child_idx].bound_raw_sockaddr;
        Ok((child_id, peer_addr, raw_sa))
    }
}

pub(super) static UNIX_SOCKETS: SpinLock<UnixSocketTable> = SpinLock::new(UnixSocketTable::new());
