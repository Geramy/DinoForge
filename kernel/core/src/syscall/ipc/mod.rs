//! Capability IPC channels, timeline fences, `eventfd`, `epoll`, `AF_UNIX` + `SCM_RIGHTS`,
//! socket lifecycle syscalls (`110..=120`, `124`), and compositor layer syscalls (`74, 75, 77`).

mod cap_stdio;
mod chan_fence;
mod epoll_reg;
mod epoll_sys;
mod eventfd;
mod gfx_layers;
mod socket_conn;
mod socket_opt;
mod socket_recv;
mod socket_send;
mod unix_io;
mod unix_table;
mod unix_wait;

use crate::cap::CapObject;
use crate::state::{MAX_GFX_LAYERS, SCHEDULER, SYSCALL_STATE, current_cpu_id_u16};
use crate::syscall::pty::{PTY_TABLE, PtyTable};
use runtime_abi::syscall::CapId;

use cap_stdio::PROCESS_CAPS;
use epoll_reg::{EPOLL_REGISTRY, EpollRegistry};
use eventfd::{EVENTFDS, EventFdTable};
use gfx_layers::HEAP_LAYER_BUFS;
use unix_table::{UNIX_SOCKETS, UnixSocketTable};

pub(crate) use cap_stdio::{
    RemovedStdioCap, collect_and_remove_extra_fds, collect_and_remove_process_caps,
    collect_and_remove_stdio_caps, dup_extra_fds_for_child, dup_stdio_slots_for_child,
    register_cap_for_pid, release_cap_object, release_removed_extra_caps,
    release_removed_stdio_caps, remove_cap_for_pid, retain_cap_object, stdio_kind_for_cap_object,
};
pub(crate) use chan_fence::{
    handle_channel_create, handle_channel_recv, handle_channel_send, handle_fence_create,
    handle_fence_signal, handle_fence_wait,
};
pub(crate) use epoll_reg::{
    close_epoll, notify_epoll_channel_ready, notify_epoll_net_ready, notify_epoll_pipe_ready,
    notify_epoll_pty_ready,
};
pub(crate) use epoll_sys::{handle_epoll_create, handle_epoll_ctl, handle_epoll_wait};
pub(crate) use eventfd::{
    close_eventfd, handle_eventfd, read_eventfd, set_eventfd_nonblocking, write_eventfd,
};
pub(crate) use gfx_layers::{
    handle_gfx_create_layer, handle_gfx_destroy_layer, handle_gfx_set_layer_props,
};
pub(crate) use socket_conn::{handle_socket_accept, handle_socket_bind, handle_socket_listen};
pub(crate) use socket_opt::{handle_socket_getsockname, handle_socket_setopt};
pub(crate) use socket_recv::handle_socket_recvmsg;
pub(crate) use socket_send::{handle_socket_sendmsg, handle_socketpair};
pub(crate) use unix_io::{
    create_unix_socket, unix_close, unix_connect_with_sandbox, unix_set_nonblocking,
};
pub(crate) use unix_wait::{unix_recv_bytes, unix_send_bytes};

pub(super) const DEFAULT_MAX_EVENTFDS: usize = 256;
pub(super) const DEFAULT_MAX_UNIX_SOCKETS: usize = 256;
pub(super) const MAX_UNIX_PATH_LEN: usize = 256;
pub(super) const MAX_UNIX_PAYLOAD_BYTES: usize = 524_288;
pub(super) const DEFAULT_MAX_EPOLLS: usize = 128;

pub(super) const SOL_IPPROTO_TCP: u32 = 6;
pub(super) const SO_REUSEADDR: u32 = 2;
pub(super) const SO_ERROR: u32 = 4;
pub(super) const SO_SNDBUF: u32 = 7;
pub(super) const SO_RCVBUF: u32 = 8;
pub(super) const SO_KEEPALIVE: u32 = 9;
pub(super) const TCP_NODELAY: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct KernelIoVec {
    pub(super) base: u64,
    pub(super) len: usize,
}

#[inline]
pub(super) const fn encode_gen_id(idx: usize, gen_id: u16) -> u32 {
    ((gen_id as u32) << 16) | ((idx as u32) & 0xFFFF)
}

#[inline]
pub(super) const fn decode_gen_id(id: u32) -> (usize, u16) {
    ((id & 0xFFFF) as usize, (id >> 16) as u16)
}

#[inline]
pub(super) const fn next_gen(g: u16) -> u16 {
    let n = g.wrapping_add(1);
    if n == 0 { 1 } else { n }
}

/// Canonical `(pid, tid)` resolver matching `handle_get_pid_tid` without holding two heavy locks.
pub(crate) fn current_pid_and_tid() -> (u32, u64) {
    let cpu_id = current_cpu_id_u16();
    {
        let sched = SCHEDULER.lock();
        if let Some(idx) = sched.current_task(cpu_id)
            && let Some(tcb) = sched.task(idx)
        {
            return (tcb.pid.0.max(1), tcb.tid.0.max(1) as u64);
        }
    }
    let pid = SYSCALL_STATE.lock().active_pid.max(1);
    (pid, 1)
}

/// Clears all IPC/eventfd/unix/epoll/per-process tables for deterministic integration tests.
pub fn clear_ipc_tables_for_test() {
    PROCESS_CAPS.lock().clear();
    *EVENTFDS.lock() = EventFdTable::new();
    let old_unix = core::mem::replace(&mut *UNIX_SOCKETS.lock(), UnixSocketTable::new());
    drop(old_unix);
    *EPOLL_REGISTRY.lock() = EpollRegistry::new();
    *PTY_TABLE.lock() = PtyTable::new();
    *HEAP_LAYER_BUFS.lock() = [const { None }; MAX_GFX_LAYERS];
}

pub fn test_set_active_pid(pid: u32) {
    SYSCALL_STATE.lock().active_pid = pid;
}

pub fn test_cap_vmo_virt(cap_id: CapId) -> Option<(u64, u64)> {
    let st = SYSCALL_STATE.lock();
    match st.caps.get_any(cap_id)?.object {
        CapObject::Vmo {
            phys_base,
            size_bytes,
        } => {
            let pa = st
                .vmo_store
                .get(&phys_base)
                .and_then(|b| b.contiguous_phys.or_else(|| b.pages.first().copied().flatten()))
                .map(|p| p.as_u64())?;
            Some((st.hhdm_offset + pa, size_bytes))
        }
        _ => None,
    }
}

pub fn test_epoll_id(ep_cap: CapId) -> Option<u32> {
    let st = SYSCALL_STATE.lock();
    match st.caps.get_any(ep_cap)?.object {
        CapObject::EpollFd { ep_id, .. } => Some(ep_id),
        _ => None,
    }
}

/// Synchronizes IPC table ceilings (`unix`, `eventfd`, `epoll`) from active `SysConfig` without blocking.
pub fn try_sync_ipc_slabs_from_sysconfig() {
    if let Some(mut g) = UNIX_SOCKETS.try_lock() {
        g.sync_cap();
    }
    if let Some(mut g) = EVENTFDS.try_lock() {
        g.sync_cap();
    }
    if let Some(mut g) = EPOLL_REGISTRY.try_lock() {
        g.sync_cap();
    }
}

/// Returns current live `(max_unix_sockets, max_eventfds, max_epolls)` IPC slab ceilings.
pub fn ipc_slab_limits() -> (usize, usize, usize) {
    let mut u = UNIX_SOCKETS.lock();
    u.sync_cap();
    let uc = u.max_slots;
    drop(u);
    let mut e = EVENTFDS.lock();
    e.sync_cap();
    let ec = e.max_slots;
    drop(e);
    let mut p = EPOLL_REGISTRY.lock();
    p.sync_cap();
    let pc = p.max_slots;
    drop(p);
    (uc, ec, pc)
}

/// Returns allocated backing vector slot lengths `(unix_slots, eventfd_slots, epoll_slots)`.
pub fn ipc_allocated_slots() -> (usize, usize, usize) {
    let u = UNIX_SOCKETS.lock().slots.len();
    let e = EVENTFDS.lock().slots.len();
    let p = EPOLL_REGISTRY.lock().slots.len();
    (u, e, p)
}
