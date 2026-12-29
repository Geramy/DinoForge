//! Blocking/preemptive `AF_UNIX` I/O wait helpers and stream chunked send/recv loops.

use super::MAX_UNIX_PAYLOAD_BYTES;
use super::cap_stdio::release_cap_object;
use super::epoll_reg::notify_epoll_unix_ready;
use super::unix_io::{UNIX_IO_WAKE_SEQ, wake_unix_waiters};
use super::unix_table::UNIX_SOCKETS;
use crate::cap::CapObject;
use crate::state::{
    SCHEDULER, current_cpu_id_u16, ensure_current_tid_on, execute_plan_registered,
    prepare_switch_ctx_registered,
};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use runtime_abi::syscall::{CapRights, Errno, MSG_DONTWAIT, MSG_PEEK};

fn block_until_unix_ready<T, F: FnMut() -> Result<T, Errno>>(
    sock_id: u32,
    mut try_op: F,
) -> Result<Option<T>, Errno> {
    let observed_seq = UNIX_IO_WAKE_SEQ.load(Ordering::Acquire);
    match try_op() {
        Ok(val) => return Ok(Some(val)),
        Err(Errno::Again) => {}
        Err(e) => return Err(e),
    }
    let cpu_id = current_cpu_id_u16();
    let cur_tls = prepare_switch_ctx_registered(cpu_id);
    let wake_chan = 0xFFFF_0000 | (sock_id & 0xFFFF);
    let plan_opt = {
        let mut sched = SCHEDULER.lock();
        if !sched.is_preemptive_mode() {
            return Err(Errno::Again);
        }
        if UNIX_IO_WAKE_SEQ.load(Ordering::Acquire) != observed_seq {
            return Ok(None);
        }
        let Some(tid) = sched.current_tid(cpu_id) else {
            drop(sched);
            let _ = ensure_current_tid_on(cpu_id);
            return Ok(None);
        };
        if sched.block_on_ipc(tid, wake_chan).is_err() {
            return Err(Errno::Again);
        }
        if let Some(idx) = sched.find_by_tid(tid)
            && let Some(tcb) = sched.task_mut(idx)
        {
            tcb.user_tls = cur_tls;
        }
        let plan = sched.prepare_context_switch(cpu_id, Some(tid));
        if plan.is_none() {
            sched.restore_current_running_tid(cpu_id, tid);
            return Err(Errno::Again);
        }
        plan
    };
    if let Some(plan) = plan_opt {
        execute_plan_registered(cpu_id, plan);
    }
    Ok(None)
}

#[inline]
fn release_rights_opt(rights_opt: &mut Option<Vec<(CapObject, CapRights)>>) {
    if let Some(rem) = rights_opt.take() {
        for (o, _) in rem {
            release_cap_object(&o);
        }
    }
}

pub(super) fn unix_send_with_rights(
    sock_id: u32,
    data: &[u8],
    rights: Vec<(CapObject, CapRights)>,
    nonblock_override: bool,
) -> Result<usize, Errno> {
    let send_flags = if nonblock_override { MSG_DONTWAIT } else { 0 };
    let (is_stream, sock_nb) = {
        let u = UNIX_SOCKETS.lock();
        (!u.is_seq_or_dgram(sock_id), u.is_nonblocking(sock_id))
    };
    let mut rights_opt = (!rights.is_empty()).then_some(rights);
    if !is_stream && data.len() > MAX_UNIX_PAYLOAD_BYTES {
        release_rights_opt(&mut rights_opt);
        return Err(Errno::Inval);
    }
    if data.is_empty() && rights_opt.is_none() {
        let (n, peer_id) = UNIX_SOCKETS.lock().send(sock_id, data, &mut None, send_flags)?;
        notify_epoll_unix_ready(peer_id);
        wake_unix_waiters(peer_id);
        return Ok(n);
    }
    let mut sent = 0usize;
    loop {
        let res = UNIX_SOCKETS
            .lock()
            .send(sock_id, &data[sent..], &mut rights_opt, send_flags);
        match res {
            Ok((n, peer_id)) => {
                notify_epoll_unix_ready(peer_id);
                wake_unix_waiters(peer_id);
                sent += n;
                if !is_stream || sent >= data.len() || nonblock_override || sock_nb {
                    return Ok(sent);
                }
            }
            Err(Errno::Again) => {
                if nonblock_override || sock_nb {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    release_rights_opt(&mut rights_opt);
                    return Err(Errno::Again);
                }
                match block_until_unix_ready(sock_id, || {
                    UNIX_SOCKETS
                        .lock()
                        .send(sock_id, &data[sent..], &mut rights_opt, send_flags)
                }) {
                    Ok(Some((n, peer_id))) => {
                        notify_epoll_unix_ready(peer_id);
                        wake_unix_waiters(peer_id);
                        sent += n;
                        if !is_stream || sent >= data.len() {
                            return Ok(sent);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        if sent > 0 {
                            return Ok(sent);
                        }
                        release_rights_opt(&mut rights_opt);
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                if sent > 0 {
                    return Ok(sent);
                }
                release_rights_opt(&mut rights_opt);
                return Err(e);
            }
        }
    }
}

pub(crate) fn unix_send_bytes(
    sock_id: u32,
    data: &[u8],
    nonblock_override: bool,
) -> Result<usize, Errno> {
    unix_send_with_rights(sock_id, data, Vec::new(), nonblock_override)
}

pub(crate) fn unix_recv_bytes(
    sock_id: u32,
    out: &mut [u8],
    nonblock_override: bool,
    extra_flags: u32,
) -> Result<usize, Errno> {
    let flags = (if nonblock_override { MSG_DONTWAIT } else { 0 }) | extra_flags;
    let peek = (flags & MSG_PEEK) != 0;
    let (n, rights, peer_opt) = loop {
        let res = UNIX_SOCKETS.lock().recv(sock_id, out.len(), out, flags);
        match res {
            Ok(res) => break res,
            Err(Errno::Again) => {
                let nb = nonblock_override
                    || (flags & MSG_DONTWAIT) != 0
                    || UNIX_SOCKETS.lock().is_nonblocking(sock_id);
                if nb {
                    return Err(Errno::Again);
                }
                if let Some(res) = block_until_unix_ready(sock_id, || {
                    UNIX_SOCKETS.lock().recv(sock_id, out.len(), out, flags)
                })? {
                    break res;
                }
            }
            Err(e) => return Err(e),
        }
    };
    for (obj, _) in rights {
        release_cap_object(&obj);
    }
    if !peek {
        notify_epoll_unix_ready(sock_id);
        if let Some(pid) = peer_opt {
            notify_epoll_unix_ready(pid);
            wake_unix_waiters(pid);
        }
    }
    Ok(n)
}
