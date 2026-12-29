//! `socketpair` and `sendmsg` syscalls (`AF_UNIX` + `SCM_RIGHTS` and `AF_INET`).

use super::{KernelIoVec, MAX_UNIX_PAYLOAD_BYTES};
use super::cap_stdio::{
    process_cap_lookup, register_cap_for_pid, release_cap_object, retain_cap_object,
};
use super::current_pid_and_tid;
use super::epoll_reg::notify_epoll_net_ready;
use super::unix_wait::unix_send_with_rights;
use super::unix_io::unix_close;
use super::unix_table::UNIX_SOCKETS;
use crate::cap::CapObject;
use crate::net_runtime::poll_net_nonblocking;
use crate::state::{SCHEDULER, SYSCALL_STATE, valid_user_range};
use alloc::vec::Vec;
use runtime_abi::syscall::{
    AF_UNIX, CapId, CapRights, Errno, MAX_SCM_RIGHTS, MSG_DONTWAIT, SOCK_CLOEXEC, SOCK_DGRAM,
    SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM, SocketMsgDesc,
};

const MAX_STREAM_SENDMSG_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn handle_socketpair(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let domain = a0 as u32;
    let sock_type = a1 as u32;
    let _protocol = a2 as u32;
    if domain != AF_UNIX || !valid_user_range(a3, 8, 8) {
        return Errno::Inval as isize;
    }
    let pair_res = UNIX_SOCKETS.lock().create_pair(sock_type);
    let (id_a, id_b) = match pair_res {
        Ok(pair) => pair,
        Err(e) => return e as isize,
    };
    let (pid, _) = current_pid_and_tid();
    let fd_flags = if (sock_type & SOCK_CLOEXEC) != 0 {
        SOCK_CLOEXEC
    } else {
        0
    };
    let obj_flags = sock_type & (SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET | SOCK_NONBLOCK);
    let obj_a = CapObject::UnixSocket {
        sock_id: id_a,
        flags: obj_flags,
    };
    let obj_b = CapObject::UnixSocket {
        sock_id: id_b,
        flags: obj_flags,
    };
    let rights = CapRights(CapRights::READ.0 | CapRights::WRITE.0 | CapRights::TRANSFER.0);
    let pair_caps = {
        let mut st = SYSCALL_STATE.lock();
        if let Some(ca) = st.caps.insert_with_flags(obj_a, rights, fd_flags) {
            if let Some(cb) = st.caps.insert_with_flags(obj_b, rights, fd_flags) {
                Some((ca, cb))
            } else {
                let _ = st.caps.remove(ca);
                None
            }
        } else {
            None
        }
    };
    let Some((cap_a, cap_b)) = pair_caps else {
        unix_close(id_a);
        unix_close(id_b);
        return Errno::NoMem as isize;
    };
    register_cap_for_pid(pid, cap_a, obj_a, rights, fd_flags);
    register_cap_for_pid(pid, cap_b, obj_b, rights, fd_flags);
    unsafe {
        core::ptr::write_unaligned(a3 as *mut u32, cap_a.0);
        core::ptr::write_unaligned((a3 as *mut u32).add(1), cap_b.0);
    }
    0
}

pub(crate) fn handle_socket_sendmsg(a0: u64, a1: u64, a2: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    if !valid_user_range(a1, core::mem::size_of::<SocketMsgDesc>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let desc = unsafe { core::ptr::read_unaligned(a1 as *const SocketMsgDesc) };
    let flags = (a2 as u32) | desc.flags;
    if desc.rights_count > MAX_SCM_RIGHTS || desc.iov_count > 64 {
        return Errno::Inval as isize;
    }
    if desc.iov_count > 0
        && !valid_user_range(
            desc.iov_ptr,
            (desc.iov_count * core::mem::size_of::<KernelIoVec>()) as u64,
            1024,
        )
    {
        return Errno::Inval as isize;
    }
    if desc.rights_count > 0
        && !valid_user_range(
            desc.rights_caps_ptr,
            (desc.rights_count * core::mem::size_of::<u32>()) as u64,
            64,
        )
    {
        return Errno::Inval as isize;
    }

    let (sender_pid, _) = current_pid_and_tid();
    let target_obj = {
        let st = SYSCALL_STATE.lock();
        let Some(entry) = st.caps.get(cap_id, CapRights::WRITE) else {
            return Errno::BadCap as isize;
        };
        entry.object
    };

    match target_obj {
        CapObject::UnixSocket {
            sock_id,
            flags: obj_flags,
        } => {
            let is_stream = !UNIX_SOCKETS.lock().is_seq_or_dgram(sock_id);
            let nb = (flags & MSG_DONTWAIT) != 0
                || (obj_flags & SOCK_NONBLOCK) != 0
                || UNIX_SOCKETS.lock().is_nonblocking(sock_id);
            let preemptive = SCHEDULER.lock().is_preemptive_mode();
            let iov_range_limit = if is_stream {
                MAX_STREAM_SENDMSG_BYTES
            } else {
                MAX_UNIX_PAYLOAD_BYTES
            };
            let gather_cap = if !is_stream || nb || !preemptive {
                MAX_UNIX_PAYLOAD_BYTES
            } else {
                MAX_STREAM_SENDMSG_BYTES
            };

            let mut payload = Vec::new();
            for i in 0..desc.iov_count {
                let iov =
                    unsafe { core::ptr::read_unaligned((desc.iov_ptr as *const KernelIoVec).add(i)) };
                if iov.len > 0 {
                    if !valid_user_range(iov.base, iov.len as u64, iov_range_limit as u64)
                        || (!is_stream
                            && payload.len().saturating_add(iov.len) > MAX_UNIX_PAYLOAD_BYTES)
                    {
                        return Errno::Inval as isize;
                    }
                    let room = gather_cap.saturating_sub(payload.len());
                    if room == 0 {
                        break;
                    }
                    let take = iov.len.min(room);
                    let slice = unsafe { core::slice::from_raw_parts(iov.base as *const u8, take) };
                    payload.extend_from_slice(slice);
                }
            }

            // Snapshot and retain transferred capabilities (`SCM_RIGHTS`)
            let mut rights_objs: Vec<(CapObject, CapRights)> = Vec::with_capacity(desc.rights_count);
            if desc.rights_count > 0 {
                for i in 0..desc.rights_count {
                    let raw_c = unsafe {
                        core::ptr::read_unaligned((desc.rights_caps_ptr as *const u32).add(i))
                    };
                    let src_cid = CapId(raw_c);
                    let entry_opt = process_cap_lookup(sender_pid, src_cid).or_else(|| {
                        let st = SYSCALL_STATE.lock();
                        st.caps.get_any(src_cid).map(|e| (e.object, e.rights))
                    });
                    let Some((obj, rights)) = entry_opt else {
                        for (o, _) in rights_objs.drain(..) {
                            release_cap_object(&o);
                        }
                        return Errno::BadCap as isize;
                    };
                    retain_cap_object(&obj);
                    rights_objs.push((obj, rights));
                }
            }
            match unix_send_with_rights(sock_id, &payload, rights_objs, nb) {
                Ok(n) => n as isize,
                Err(e) => e as isize,
            }
        }
        CapObject::Socket { .. } => {
            if desc.rights_count > 0 {
                // SCM_RIGHTS is only supported on AF_UNIX sockets.
                return Errno::Inval as isize;
            }
            let mut payload = Vec::new();
            for i in 0..desc.iov_count {
                let iov =
                    unsafe { core::ptr::read_unaligned((desc.iov_ptr as *const KernelIoVec).add(i)) };
                if iov.len > 0 {
                    if !valid_user_range(iov.base, iov.len as u64, MAX_UNIX_PAYLOAD_BYTES as u64)
                        || payload.len().saturating_add(iov.len) > MAX_UNIX_PAYLOAD_BYTES
                    {
                        return Errno::Inval as isize;
                    }
                    let slice = unsafe { core::slice::from_raw_parts(iov.base as *const u8, iov.len) };
                    payload.extend_from_slice(slice);
                }
            }
            let sent = {
                let mut st = SYSCALL_STATE.lock();
                let Some(sock_idx) = st.find_socket_slot(cap_id) else {
                    return Errno::BadCap as isize;
                };
                let Some(slot) = st.sockets.get_mut(sock_idx) else {
                    return Errno::BadCap as isize;
                };
                if slot.tx_free() == 0 && !payload.is_empty() {
                    return Errno::Again as isize;
                }
                slot.push_tx(&payload)
            };
            poll_net_nonblocking();
            notify_epoll_net_ready();
            sent as isize
        }
        _ => Errno::BadCap as isize,
    }
}
