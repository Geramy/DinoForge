//! `AF_UNIX` socket data transfer, `poll_events`, address parsers, and exported socket helpers.

use super::MAX_UNIX_PAYLOAD_BYTES;
use super::cap_stdio::{register_cap_for_pid, release_cap_object, retain_cap_object};
use super::current_pid_and_tid;
use super::epoll_reg::notify_epoll_unix_ready;
use super::unix_table::{UNIX_SOCKETS, UnixMsg, UnixSocketTable};
use crate::cap::CapObject;
use crate::sandbox::SandboxContext;
use crate::state::{SCHEDULER, SYSCALL_STATE};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use runtime_abi::syscall::{
    AF_INET, AF_UNIX, CapId, CapRights, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, Errno,
    MSG_PEEK, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM,
};

impl UnixSocketTable {
    pub(super) fn is_seq_or_dgram(&self, sock_id: u32) -> bool {
        self.get_idx(sock_id)
            .is_ok_and(|idx| matches!(self.slots[idx].sock_type, SOCK_DGRAM | SOCK_SEQPACKET))
    }

    pub(super) fn send(
        &mut self,
        sock_id: u32,
        data: &[u8],
        rights: &mut Option<Vec<(CapObject, CapRights)>>,
        _flags: u32,
    ) -> Result<(usize, u32), Errno> {
        let idx = self.get_idx(sock_id)?;
        if self.slots[idx].peer_closed {
            return Err(Errno::NoEnt);
        }
        let peer_id = self.slots[idx].peer_id.ok_or(Errno::NoEnt)?;
        let pidx = self.get_idx(peer_id).map_err(|_| Errno::NoEnt)?;
        let has_rights = rights.as_ref().is_some_and(|r| !r.is_empty());
        if data.is_empty() && !has_rights {
            return Ok((0, peer_id));
        }
        let is_seq_or_dgram = matches!(self.slots[idx].sock_type, SOCK_DGRAM | SOCK_SEQPACKET);
        let avail = MAX_UNIX_PAYLOAD_BYTES.saturating_sub(self.slots[pidx].rx_queued_bytes);
        let take = if is_seq_or_dgram {
            if data.len() > MAX_UNIX_PAYLOAD_BYTES {
                return Err(Errno::Inval);
            }
            if data.len() > avail {
                return Err(Errno::Again);
            }
            data.len()
        } else {
            if avail == 0 && !data.is_empty() {
                return Err(Errno::Again);
            }
            data.len().min(avail)
        };
        let attached = rights.take().unwrap_or_default();
        self.slots[pidx].rx_queued_bytes += take;
        self.slots[pidx].rx_queue.push_back(UnixMsg {
            data: data[..take].to_vec(),
            rights: attached,
        });
        Ok((take, peer_id))
    }

    pub(super) fn recv(
        &mut self,
        sock_id: u32,
        dst_total: usize,
        out_chunks: &mut [u8],
        flags: u32,
    ) -> Result<(usize, Vec<(CapObject, CapRights)>, Option<u32>), Errno> {
        let idx = self.get_idx(sock_id)?;
        if self.slots[idx].rx_queue.is_empty() {
            if self.slots[idx].peer_closed || self.slots[idx].peer_id.is_none() {
                return Ok((0, Vec::new(), None));
            }
            return Err(Errno::Again);
        }
        let is_seq_or_dgram = matches!(self.slots[idx].sock_type, SOCK_DGRAM | SOCK_SEQPACKET);
        let max_copy = dst_total.min(out_chunks.len());
        let mut copied = 0usize;
        let mut out_rights: Vec<(CapObject, CapRights)> = Vec::new();
        let peer_id = self.slots[idx].peer_id;
        let peek = (flags & MSG_PEEK) != 0;

        if peek {
            let mut sock_retains: Vec<u32> = Vec::new();
            for front in self.slots[idx].rx_queue.iter() {
                if !out_rights.is_empty() && !front.rights.is_empty() {
                    break;
                }
                if !front.rights.is_empty() {
                    out_rights = front.rights.clone();
                    for (o, _) in out_rights.iter() {
                        if let CapObject::UnixSocket {
                            sock_id: inner_id, ..
                        } = *o
                        {
                            sock_retains.push(inner_id);
                        } else {
                            retain_cap_object(o);
                        }
                    }
                }
                let avail_in_msg = front.data.len();
                let space = max_copy.saturating_sub(copied);
                let take = avail_in_msg.min(space);
                if take > 0 {
                    out_chunks[copied..copied + take].copy_from_slice(&front.data[..take]);
                    copied += take;
                }
                if is_seq_or_dgram || !out_rights.is_empty() || copied >= max_copy {
                    break;
                }
            }
            for inner_id in sock_retains {
                self.retain(inner_id);
            }
            return Ok((copied, out_rights, peer_id));
        }

        while let Some(front) = self.slots[idx].rx_queue.front_mut() {
            if !out_rights.is_empty() && !front.rights.is_empty() {
                // Never merge two messages carrying separate SCM_RIGHTS control payloads.
                break;
            }
            if !front.rights.is_empty() {
                out_rights = core::mem::take(&mut front.rights);
            }
            let avail_in_msg = front.data.len();
            let space = max_copy.saturating_sub(copied);
            if avail_in_msg <= space {
                out_chunks[copied..copied + avail_in_msg].copy_from_slice(&front.data);
                copied += avail_in_msg;
                self.slots[idx].rx_queued_bytes =
                    self.slots[idx].rx_queued_bytes.saturating_sub(avail_in_msg);
                self.slots[idx].rx_queue.pop_front();
                if is_seq_or_dgram || !out_rights.is_empty() {
                    break;
                }
            } else {
                if space > 0 {
                    out_chunks[copied..copied + space].copy_from_slice(&front.data[..space]);
                    copied += space;
                if is_seq_or_dgram {
                    self.slots[idx].rx_queued_bytes = self.slots[idx].rx_queued_bytes.saturating_sub(avail_in_msg);
                    self.slots[idx].rx_queue.pop_front();
                } else {
                    front.data.drain(..space);
                    self.slots[idx].rx_queued_bytes = self.slots[idx].rx_queued_bytes.saturating_sub(space);
                }
                }
                break;
            }
        }
        Ok((copied, out_rights, peer_id))
    }

    pub(super) fn set_nonblocking(&mut self, sock_id: u32, nb: bool) {
        if let Ok(idx) = self.get_idx(sock_id) {
            self.slots[idx].nonblocking = nb;
        }
    }

    pub(super) fn is_nonblocking(&self, sock_id: u32) -> bool {
        self.get_idx(sock_id)
            .map(|idx| self.slots[idx].nonblocking)
            .unwrap_or(false)
    }

    pub(super) fn take_so_error(&mut self, sock_id: u32) -> i32 {
        if let Ok(idx) = self.get_idx(sock_id) {
            let e = self.slots[idx].so_error;
            self.slots[idx].so_error = 0;
            e
        } else {
            Errno::BadCap as i32
        }
    }

    pub(super) fn getsockname(&self, sock_id: u32, peer: bool) -> Result<(Vec<u8>, bool), Errno> {
        let idx = self.get_idx(sock_id)?;
        let s = &self.slots[idx];
        if peer
            && let Some(pid) = s.peer_id
            && let Ok(pidx) = self.get_idx(pid)
            && !self.slots[pidx].bound_path.is_empty()
        {
            let ps = &self.slots[pidx];
            return Ok((ps.bound_path.clone(), ps.bound_raw_sockaddr));
        }
        Ok((
            if peer { s.peer_path.clone() } else { s.bound_path.clone() },
            s.bound_raw_sockaddr,
        ))
    }

    pub(super) fn poll_events(&self, sock_id: u32) -> u32 {
        let Ok(idx) = self.get_idx(sock_id) else {
            return EPOLLERR | EPOLLHUP;
        };
        let s = &self.slots[idx];
        let mut ev = 0u32;
        if s.so_error != 0 {
            ev |= EPOLLERR;
        }
        if s.listening {
            if !s.pending_accept.is_empty() {
                ev |= EPOLLIN;
            }
            return ev;
        }
        if !s.rx_queue.is_empty() {
            ev |= EPOLLIN;
        }
        if s.peer_closed {
            ev |= EPOLLRDHUP | EPOLLIN;
            if s.rx_queue.is_empty() {
                ev |= EPOLLHUP;
            }
        } else if let Some(pid) = s.peer_id
            && let Ok(pidx) = self.get_idx(pid)
            && self.slots[pidx].rx_queued_bytes < MAX_UNIX_PAYLOAD_BYTES
        {
            ev |= EPOLLOUT;
        }
        ev
    }
}

pub(super) static UNIX_IO_WAKE_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) fn wake_unix_waiters(sock_id: u32) {
    UNIX_IO_WAKE_SEQ.fetch_add(1, Ordering::AcqRel);
    let wake_chan = 0xFFFF_0000 | (sock_id & 0xFFFF);
    let _ = SCHEDULER.lock().wake_ipc_waiters(wake_chan, usize::MAX);
}

pub(crate) fn create_unix_socket(raw_type_flags: u32) -> Result<CapId, Errno> {
    let sock_id = UNIX_SOCKETS.lock().create_single(raw_type_flags)?;
    let (pid, _) = current_pid_and_tid();
    let fd_flags = if (raw_type_flags & SOCK_CLOEXEC) != 0 { SOCK_CLOEXEC } else { 0 };
    let obj_flags = raw_type_flags & (SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET | SOCK_NONBLOCK);
    let obj = CapObject::UnixSocket { sock_id, flags: obj_flags };
    let rights = CapRights(CapRights::READ.0 | CapRights::WRITE.0 | CapRights::TRANSFER.0);
    let cid = {
        let mut st = SYSCALL_STATE.lock();
        st.caps.insert_with_flags(obj, rights, fd_flags)
    };
    let Some(cid) = cid else {
        unix_close(sock_id);
        return Err(Errno::NoMem);
    };
    register_cap_for_pid(pid, cid, obj, rights, fd_flags);
    Ok(cid)
}

pub(super) fn parse_unix_addr(raw: &[u8]) -> Option<(&[u8], bool)> {
    if raw.is_empty() { return None; }
    if raw.len() >= 3 && u16::from_le_bytes([raw[0], raw[1]]) == AF_UNIX as u16 {
        let rest = &raw[2..];
        let end = if rest.first() == Some(&0) {
            rest[1..].iter().position(|&b| b == 0).map_or(rest.len(), |p| 1 + p)
        } else {
            rest.iter().position(|&b| b == 0).unwrap_or(rest.len())
        };
        let trimmed = &rest[..end];
        return (!trimmed.is_empty()).then_some((trimmed, true));
    }
    let end = if raw.first() == Some(&0) { raw.len() } else { raw.iter().position(|&b| b == 0).unwrap_or(raw.len()) };
    (!raw[..end].is_empty()).then_some((&raw[..end], false))
}

pub(super) fn parse_inet_addr(raw: &[u8]) -> Option<([u8; 4], u16)> {
    if raw.len() >= 8 && u16::from_le_bytes([raw[0], raw[1]]) == AF_INET as u16 {
        return Some(([raw[4], raw[5], raw[6], raw[7]], u16::from_be_bytes([raw[2], raw[3]])));
    }
    if raw.len() == 6 || raw.len() == 8 {
        return Some(([raw[0], raw[1], raw[2], raw[3]], u16::from_be_bytes([raw[4], raw[5]])));
    }
    None
}

pub(crate) fn unix_connect_with_sandbox(
    sock_id: u32,
    addr_bytes: &[u8],
    caller_sandbox: &SandboxContext,
) -> Result<(), Errno> {
    let (path, _) = parse_unix_addr(addr_bytes).ok_or(Errno::Inval)?;
    let (listener_id, _child_id) = UNIX_SOCKETS.lock().connect(sock_id, path, caller_sandbox)?;
    notify_epoll_unix_ready(listener_id);
    notify_epoll_unix_ready(sock_id);
    wake_unix_waiters(listener_id);
    Ok(())
}

pub(crate) fn unix_close(sock_id: u32) {
    let mut pending_sockets = alloc::vec![sock_id];
    while let Some(cur_id) = pending_sockets.pop() {
        let (notify_peers, dropped_queues) = UNIX_SOCKETS.lock().close_collecting(cur_id);
        notify_epoll_unix_ready(cur_id);
        wake_unix_waiters(cur_id);
        for pid in notify_peers {
            notify_epoll_unix_ready(pid);
            wake_unix_waiters(pid);
        }
        for mut q in dropped_queues {
            while let Some(mut msg) = q.pop_front() {
                for (obj, _) in msg.rights.drain(..) {
                    if let CapObject::UnixSocket {
                        sock_id: inner_id, ..
                    } = obj
                    {
                        pending_sockets.push(inner_id);
                    } else {
                        release_cap_object(&obj);
                    }
                }
            }
        }
    }
}

pub(crate) fn unix_set_nonblocking(sock_id: u32, nb: bool) {
    UNIX_SOCKETS.lock().set_nonblocking(sock_id, nb);
}
