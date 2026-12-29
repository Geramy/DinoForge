//! Per-process capability ownership mirrors, kernel object refcounting, and stdio inheritance.

use super::epoll_reg::{
    close_epoll, notify_epoll_channel_ready, notify_epoll_pipe_ready, notify_epoll_pty_ready,
};
use super::eventfd::{EVENTFDS, close_eventfd};
use super::unix_io::{unix_close, wake_unix_waiters};
use super::unix_table::UNIX_SOCKETS;
use crate::cap::{CapEntry, CapObject, CapTable};
use crate::net_runtime::close_inet_socket;
use crate::state::{ActiveSyscallState, CHANNELS, PIPES, SYSCALL_STATE};
use crate::sync::SpinLock;
use crate::syscall::pty::PTY_TABLE;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use runtime_abi::syscall::{
    CapId, CapRights, ChildExtraFdDesc, Errno, SOCK_CLOEXEC, STDIO_CAP_CLOSED, STDIO_KIND_CONSOLE,
    STDIO_KIND_DEVNULL, STDIO_KIND_FILE, STDIO_KIND_PIPE, STDIO_KIND_PTY, STDIO_KIND_SOCKET,
    SpawnFdMap, StdioSlotDesc,
};

pub(super) static PROCESS_CAPS: SpinLock<BTreeMap<u32, CapTable>> =
    SpinLock::new(BTreeMap::new());

pub(crate) fn process_cap_lookup(pid: u32, cap_id: CapId) -> Option<(CapObject, CapRights)> {
    let pcaps = PROCESS_CAPS.lock();
    pcaps
        .get(&pid)
        .and_then(|t| t.get_any(cap_id))
        .map(|e| (e.object, e.rights))
}

pub(crate) fn register_cap_for_pid(
    pid: u32,
    cid: CapId,
    obj: CapObject,
    rights: CapRights,
    fd_flags: u32,
) {
    let mut pcaps = PROCESS_CAPS.lock();
    let tbl = pcaps.entry(pid.max(1)).or_insert_with(CapTable::new);
    let _ = tbl.install_mirror(
        cid,
        CapEntry {
            object: obj,
            rights,
            fd_flags,
        },
    );
}

pub(crate) fn remove_cap_for_pid(pid: u32, cid: CapId) {
    let mut pcaps = PROCESS_CAPS.lock();
    if let Some(tbl) = pcaps.get_mut(&pid.max(1)) {
        let _ = tbl.remove(cid);
    }
}

/// Retains an underlying kernel object reference when a `CapObject` is duplicated or sent via `SCM_RIGHTS`.
pub(crate) fn retain_cap_object(obj: &CapObject) {
    match *obj {
        CapObject::PipeRead { pipe_id, .. } => {
            let _ = PIPES.lock().retain_end(pipe_id, false);
        }
        CapObject::PipeWrite { pipe_id, .. } => {
            let _ = PIPES.lock().retain_end(pipe_id, true);
        }
        CapObject::Channel { channel_id } => {
            let _ = CHANNELS.lock().retain(channel_id);
        }
        CapObject::EventFd { efd_id } => {
            EVENTFDS.lock().retain(efd_id);
        }
        CapObject::UnixSocket { sock_id, .. } => {
            UNIX_SOCKETS.lock().retain(sock_id);
        }
        CapObject::EpollFd { ep_id, .. } => {
            super::epoll_reg::EPOLL_REGISTRY.lock().retain(ep_id);
        }
        CapObject::PtyMaster { pty_id } => {
            let _ = PTY_TABLE.lock().retain_end(pty_id, true);
        }
        CapObject::PtySlave { pty_id } => {
            let _ = PTY_TABLE.lock().retain_end(pty_id, false);
        }
        CapObject::Socket { slot_idx, .. } => {
            SYSCALL_STATE.lock().retain_socket_slot_ref(slot_idx as usize);
        }
        CapObject::Memfd { vmo_key, .. } => {
            SYSCALL_STATE.lock().retain_memfd_ref(vmo_key);
        }
        _ => {}
    }
}

/// Drops one kernel object reference when a duplicate/unclaimed `CapObject` is discarded.
pub(crate) fn release_cap_object(obj: &CapObject) {
    match *obj {
        CapObject::PipeRead { pipe_id, .. } => {
            let _ = PIPES.lock().close_read(pipe_id);
            notify_epoll_pipe_ready(pipe_id);
        }
        CapObject::PipeWrite { pipe_id, .. } => {
            let _ = PIPES.lock().close_write(pipe_id);
            notify_epoll_pipe_ready(pipe_id);
        }
        CapObject::Channel { channel_id } => {
            let _ = CHANNELS.lock().close(channel_id);
            notify_epoll_channel_ready(channel_id);
        }
        CapObject::EventFd { efd_id } => {
            close_eventfd(efd_id);
        }
        CapObject::UnixSocket { sock_id, .. } => {
            unix_close(sock_id);
            let _ = wake_unix_waiters;
        }
        CapObject::EpollFd { ep_id, .. } => {
            close_epoll(ep_id);
        }
        CapObject::PtyMaster { pty_id } => {
            let _ = PTY_TABLE.lock().close_end(pty_id, true);
            notify_epoll_pty_ready(pty_id);
        }
        CapObject::PtySlave { pty_id } => {
            let _ = PTY_TABLE.lock().close_end(pty_id, false);
            notify_epoll_pty_ready(pty_id);
        }
        CapObject::Socket { slot_idx, .. } => {
            let close_sock = SYSCALL_STATE.lock().release_socket_slot_ref(slot_idx as usize);
            if close_sock {
                close_inet_socket(slot_idx as usize);
            }
        }
        CapObject::Memfd { vmo_key, .. } => {
            SYSCALL_STATE.lock().release_memfd_ref(vmo_key);
        }
        _ => {}
    }
}

#[inline]
pub(crate) fn stdio_kind_for_cap_object(obj: &CapObject) -> Option<u32> {
    match obj {
        CapObject::Console => Some(STDIO_KIND_CONSOLE),
        CapObject::File { .. } | CapObject::EventFd { .. } | CapObject::Memfd { .. } => {
            Some(STDIO_KIND_FILE)
        }
        CapObject::PipeRead { .. } | CapObject::PipeWrite { .. } => Some(STDIO_KIND_PIPE),
        CapObject::UnixSocket { .. }
        | CapObject::Socket { .. }
        | CapObject::Channel { .. } => Some(STDIO_KIND_SOCKET),
        CapObject::PtyMaster { .. } | CapObject::PtySlave { .. } => Some(STDIO_KIND_PTY),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(crate) struct RemovedStdioCap {
    pub(crate) cap_id: CapId,
    pub(crate) object: CapObject,
    pub(crate) close_sock_idx: Option<usize>,
}

/// Removes any still-open stdio capabilities in `slots` from `st.caps` and resets `slot.cap_id`
/// to `0` so subsequent reap passes never double-release. Caller must call
/// [`release_removed_stdio_caps`] AFTER dropping `SYSCALL_STATE`.
pub(crate) fn collect_and_remove_stdio_caps(
    st: &mut ActiveSyscallState,
    slots: &mut [StdioSlotDesc; 3],
) -> [Option<RemovedStdioCap>; 3] {
    let mut out = [None; 3];
    for (i, slot) in slots.iter_mut().enumerate() {
        let cid_raw = slot.cap_id;
        if cid_raw == 0 {
            continue;
        }
        slot.cap_id = 0;
        let cap_id = CapId(cid_raw);
        let close_sock_idx = st.release_socket_cap_ref(cap_id);
        if let Some(entry) = st.caps.remove(cap_id) {
            out[i] = Some(RemovedStdioCap {
                cap_id,
                object: entry.object,
                close_sock_idx,
            });
        }
    }
    out
}

#[inline]
fn release_one_removed_cap(pid: u32, item: RemovedStdioCap) {
    if pid != 0 {
        remove_cap_for_pid(pid, item.cap_id);
    }
    match item.object {
        CapObject::Socket { .. } => {
            if let Some(sock_idx) = item.close_sock_idx {
                close_inet_socket(sock_idx);
            }
        }
        _ => release_cap_object(&item.object),
    }
}

/// Drops underlying kernel object references for capabilities collected by
/// [`collect_and_remove_stdio_caps`]. Must be called WITHOUT holding `SYSCALL_STATE`.
pub(crate) fn release_removed_stdio_caps(pid: u32, removed: [Option<RemovedStdioCap>; 3]) {
    for item in removed.into_iter().flatten() {
        release_one_removed_cap(pid, item);
    }
}

/// Removes any still-open extra inherited capabilities in `extra_fds` from `st.caps`.
/// Caller must call [`release_removed_extra_caps`] AFTER dropping `SYSCALL_STATE`.
pub(crate) fn collect_and_remove_extra_fds(
    st: &mut ActiveSyscallState,
    extra_fds: &mut Vec<ChildExtraFdDesc>,
) -> Vec<RemovedStdioCap> {
    let entries = core::mem::take(extra_fds);
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.cap_id == 0 {
            continue;
        }
        let cap_id = CapId(entry.cap_id);
        let close_sock_idx = st.release_socket_cap_ref(cap_id);
        if let Some(cap_entry) = st.caps.remove(cap_id) {
            out.push(RemovedStdioCap {
                cap_id,
                object: cap_entry.object,
                close_sock_idx,
            });
        }
    }
    out
}

/// Drops underlying kernel object references for capabilities collected by
/// [`collect_and_remove_extra_fds`]. Must be called WITHOUT holding `SYSCALL_STATE`.
pub(crate) fn release_removed_extra_caps(pid: u32, removed: Vec<RemovedStdioCap>) {
    for item in removed {
        release_one_removed_cap(pid, item);
    }
}

/// Drains any remaining per-PID open capability entries from `st.caps` on process reap.
/// Caller must pass the returned list to [`release_removed_extra_caps`] AFTER dropping `SYSCALL_STATE`.
pub(crate) fn collect_and_remove_process_caps(
    st: &mut ActiveSyscallState,
    pid: u32,
) -> Vec<RemovedStdioCap> {
    let mut out = Vec::new();
    let Some(mut tbl) = PROCESS_CAPS.lock().remove(&pid) else {
        return out;
    };
    for (cap_id, _) in tbl.drain_all() {
        let close_sock_idx = st.release_socket_cap_ref(cap_id);
        if let Some(cap_entry) = st.caps.remove(cap_id) {
            out.push(RemovedStdioCap {
                cap_id,
                object: cap_entry.object,
                close_sock_idx,
            });
        }
    }
    out
}

fn dup_single_cap_for_child(child_pid: u32, parent_cap: CapId) -> Result<(CapId, u32), Errno> {
    let lookup = {
        let st = SYSCALL_STATE.lock();
        let Some(entry) = st.caps.get_any(parent_cap) else {
            return Err(Errno::BadCap);
        };
        let Some(kind) = stdio_kind_for_cap_object(&entry.object) else {
            return Err(Errno::BadCap);
        };
        let sock_idx_opt = if matches!(entry.object, CapObject::Socket { .. }) {
            let idx = st.find_socket_slot(parent_cap).ok_or(Errno::BadCap)?;
            Some(idx)
        } else {
            None
        };
        let child_flags = entry.fd_flags & !SOCK_CLOEXEC;
        (entry.object, entry.rights, child_flags, kind, sock_idx_opt)
    };
    let (obj, rights, child_flags, kind, sock_idx_opt) = lookup;
    if !matches!(obj, CapObject::Socket { .. }) {
        retain_cap_object(&obj);
    }
    let new_cid_opt = {
        let mut st = SYSCALL_STATE.lock();
        let cid_opt = st.caps.insert_with_flags(obj, rights, child_flags);
        if let Some(new_cid) = cid_opt
            && let Some(sock_idx) = sock_idx_opt
        {
            st.retain_socket_alias(sock_idx, new_cid);
        }
        cid_opt
    };
    let Some(new_cid) = new_cid_opt else {
        if !matches!(obj, CapObject::Socket { .. }) {
            release_cap_object(&obj);
        }
        return Err(Errno::NoMem);
    };
    register_cap_for_pid(child_pid, new_cid, obj, rights, child_flags);
    Ok((new_cid, kind))
}

/// Duplicates parent stdio handles `[stdin_h, stdout_h, stderr_h]` into fresh child
/// capabilities with retained kernel object refcounts. Rolls back cleanly on error.
/// Must be called WITHOUT holding `SYSCALL_STATE`.
pub(crate) fn dup_stdio_slots_for_child(
    child_pid: u32,
    raw_handles: [u32; 3],
) -> Result<[StdioSlotDesc; 3], Errno> {
    let mut out = [StdioSlotDesc::empty(); 3];
    for (i, &raw_h) in raw_handles.iter().enumerate() {
        if raw_h == 0 {
            out[i] = StdioSlotDesc {
                cap_id: 0,
                kind: STDIO_KIND_CONSOLE,
            };
            continue;
        }
        if raw_h == STDIO_CAP_CLOSED {
            out[i] = StdioSlotDesc {
                cap_id: 0,
                kind: STDIO_KIND_DEVNULL,
            };
            continue;
        }
        match dup_single_cap_for_child(child_pid, CapId(raw_h)) {
            Ok((new_cid, kind)) => {
                out[i] = StdioSlotDesc {
                    cap_id: new_cid.0,
                    kind,
                };
            }
            Err(e) => {
                let removed = {
                    let mut st = SYSCALL_STATE.lock();
                    collect_and_remove_stdio_caps(&mut st, &mut out)
                };
                release_removed_stdio_caps(child_pid, removed);
                return Err(e);
            }
        }
    }
    Ok(out)
}

/// Duplicates extra parent FD mappings (`child_fd >= 3`) into fresh child capabilities.
/// Rolls back cleanly on error. Must be called WITHOUT holding `SYSCALL_STATE`.
pub(crate) fn dup_extra_fds_for_child(
    child_pid: u32,
    maps: &[SpawnFdMap],
) -> Result<Vec<ChildExtraFdDesc>, Errno> {
    let mut out = Vec::with_capacity(maps.len());
    for m in maps {
        match dup_single_cap_for_child(child_pid, CapId(m.cap_id)) {
            Ok((new_cid, kind)) => {
                out.push(ChildExtraFdDesc {
                    child_fd: m.child_fd,
                    cap_id: new_cid.0,
                    kind,
                    _pad: 0,
                });
            }
            Err(e) => {
                let removed = {
                    let mut st = SYSCALL_STATE.lock();
                    collect_and_remove_extra_fds(&mut st, &mut out)
                };
                release_removed_extra_caps(child_pid, removed);
                return Err(e);
            }
        }
    }
    Ok(out)
}
