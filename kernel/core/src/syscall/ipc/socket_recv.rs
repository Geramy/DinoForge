//! `socket_recvmsg` syscall handler supporting `AF_UNIX` (with `SCM_RIGHTS`) and `AF_INET`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use crate::cap::CapObject;
use crate::net_runtime::poll_net_nonblocking;
use crate::state::{
    SCHEDULER, SYSCALL_STATE, current_cpu_id_u16, ensure_cpu_idle_ctx, ensure_current_tid_on,
    execute_switch_plan, valid_user_range,
};
use core::sync::atomic::Ordering;
use kernel_hal::Arch;
use kernel_net::sockets::SocketProto;
use kernel_net::tcp_udp::TcpState;
use runtime_abi::syscall::{
    CapId, CapRights, Errno, MAX_SCM_RIGHTS, MSG_DONTWAIT, MSG_PEEK, SocketMsgDesc,
};

use super::cap_stdio::{register_cap_for_pid, release_cap_object};
use super::epoll_reg::{notify_epoll_net_ready, notify_epoll_unix_ready};
use super::unix_io::{UNIX_IO_WAKE_SEQ, wake_unix_waiters};
use super::unix_table::UNIX_SOCKETS;
use super::{KernelIoVec, MAX_UNIX_PAYLOAD_BYTES, current_pid_and_tid};

pub(crate) fn handle_socket_recvmsg<A: Arch>(a0: u64, a1: u64, a2: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    if !valid_user_range(a1, core::mem::size_of::<SocketMsgDesc>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let mut desc = unsafe { core::ptr::read_unaligned(a1 as *const SocketMsgDesc) };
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

    let mut total_iov_len = 0usize;
    let mut iovs = Vec::with_capacity(desc.iov_count);
    for i in 0..desc.iov_count {
        let iov = unsafe { core::ptr::read_unaligned((desc.iov_ptr as *const KernelIoVec).add(i)) };
        if iov.len > 0 {
            if !valid_user_range(iov.base, iov.len as u64, MAX_UNIX_PAYLOAD_BYTES as u64)
                || total_iov_len.saturating_add(iov.len) > MAX_UNIX_PAYLOAD_BYTES
            {
                return Errno::Inval as isize;
            }
            total_iov_len += iov.len;
        }
        iovs.push(iov);
    }

    let target_obj = {
        let st = SYSCALL_STATE.lock();
        let Some(entry) = st.caps.get(cap_id, CapRights::READ) else {
            return Errno::BadCap as isize;
        };
        entry.object
    };

    match target_obj {
        CapObject::UnixSocket { sock_id, .. } => {
            let peek = (flags & MSG_PEEK) != 0;
            let mut tmp = vec![0u8; total_iov_len];
            let (read_n, mut rights, peer_opt) = loop {
                let observed_seq = UNIX_IO_WAKE_SEQ.load(Ordering::Acquire);
                let recv_res = UNIX_SOCKETS
                    .lock()
                    .recv(sock_id, total_iov_len, &mut tmp, flags);
                match recv_res {
                    Ok(res) => break res,
                    Err(Errno::Again) => {
                        let nb =
                            UNIX_SOCKETS.lock().is_nonblocking(sock_id) || (flags & MSG_DONTWAIT) != 0;
                        if nb {
                            return Errno::Again as isize;
                        }
                        let cpu_id = current_cpu_id_u16();
                        let cur_tls = A::get_user_tls();
                        let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);
                        enum RecvWait {
                            NotPreemptive,
                            Retry,
                            Switch(Option<crate::sched::SwitchPlan>),
                        }
                        let action = {
                            let mut sched = SCHEDULER.lock();
                            if !sched.is_preemptive_mode() {
                                RecvWait::NotPreemptive
                            } else if UNIX_IO_WAKE_SEQ.load(Ordering::Acquire) != observed_seq {
                                RecvWait::Retry
                            } else if let Some(tid) = sched.current_tid(cpu_id) {
                                let wake_chan = 0xFFFF_0000 | (sock_id & 0xFFFF);
                                RecvWait::Switch(sched.commit_ipc_block(
                                    cpu_id,
                                    tid,
                                    wake_chan,
                                    cur_tls,
                                ))
                            } else {
                                drop(sched);
                                let tid = ensure_current_tid_on(cpu_id);
                                if tid.0 == 0 {
                                    RecvWait::Switch(None)
                                } else {
                                    let wake_chan = 0xFFFF_0000 | (sock_id & 0xFFFF);
                                    RecvWait::Switch(SCHEDULER.lock().commit_ipc_block(
                                        cpu_id,
                                        tid,
                                        wake_chan,
                                        cur_tls,
                                    ))
                                }
                            }
                        };
                        match action {
                            RecvWait::NotPreemptive => return Errno::Again as isize,
                            RecvWait::Retry => continue,
                            RecvWait::Switch(Some(plan)) => {
                                execute_switch_plan::<A>(cpu_id, plan, 0);
                            }
                            RecvWait::Switch(None) => A::halt_once(),
                        }
                    }
                    Err(e) => return e as isize,
                }
            };

            // Scatter received bytes across caller iovecs
            let mut off = 0usize;
            for iov in &iovs {
                if off >= read_n {
                    break;
                }
                let take = iov.len.min(read_n - off);
                if take > 0 {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            tmp.as_ptr().add(off),
                            iov.base as *mut u8,
                            take,
                        );
                    }
                    off += take;
                }
            }

            // Install fresh receiver-local CapIds for SCM_RIGHTS transfers
            let (recv_pid, _) = current_pid_and_tid();
            let max_rights_out = desc.rights_count;
            let delivered = rights.len().min(max_rights_out);
            let mut installed_caps: Vec<u32> = Vec::with_capacity(delivered);
            for (obj, r) in rights.drain(..delivered) {
                let cid_opt = {
                    let mut st = SYSCALL_STATE.lock();
                    let cid_opt = st.caps.insert_with_flags(obj, r, 0);
                    if let Some(new_cid) = cid_opt
                        && let CapObject::Socket { slot_idx, .. } = obj
                    {
                        st.link_socket_alias(slot_idx as usize, new_cid);
                    }
                    cid_opt
                };
                if let Some(new_cid) = cid_opt {
                    register_cap_for_pid(recv_pid, new_cid, obj, r, 0);
                    installed_caps.push(new_cid.0);
                } else {
                    release_cap_object(&obj);
                }
            }
            for (obj, _) in rights.drain(..) {
                release_cap_object(&obj);
            }
            for (i, &c) in installed_caps.iter().enumerate() {
                unsafe {
                    core::ptr::write_unaligned((desc.rights_caps_ptr as *mut u32).add(i), c);
                }
            }
            desc.rights_count = installed_caps.len();
            unsafe { core::ptr::write_unaligned(a1 as *mut SocketMsgDesc, desc) };

            if !peek {
                notify_epoll_unix_ready(sock_id);
                if let Some(pid) = peer_opt {
                    notify_epoll_unix_ready(pid);
                    wake_unix_waiters(pid);
                }
            }
            read_n as isize
        }
        CapObject::Socket { .. } => {
            poll_net_nonblocking();
            let peek = (flags & MSG_PEEK) != 0;
            let mut tmp = vec![0u8; total_iov_len];
            let got = {
                let mut st = SYSCALL_STATE.lock();
                let Some(sock_idx) = st.find_socket_slot(cap_id) else {
                    return Errno::BadCap as isize;
                };
                let Some(slot) = st.sockets.get_mut(sock_idx) else {
                    return Errno::BadCap as isize;
                };
                if slot.rx_available() == 0 {
                    if slot.proto == SocketProto::Tcp
                        && (slot.conn.state == TcpState::CloseWait
                            || slot.conn.state == TcpState::Closed)
                    {
                        0
                    } else {
                        return Errno::Again as isize;
                    }
                } else if peek {
                    slot.peek_rx(&mut tmp)
                } else {
                    slot.pop_rx(&mut tmp)
                }
            };
            let mut off = 0usize;
            for iov in &iovs {
                if off >= got {
                    break;
                }
                let take = iov.len.min(got - off);
                if take > 0 {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            tmp.as_ptr().add(off),
                            iov.base as *mut u8,
                            take,
                        );
                    }
                    off += take;
                }
            }
            desc.rights_count = 0;
            unsafe { core::ptr::write_unaligned(a1 as *mut SocketMsgDesc, desc) };
            notify_epoll_net_ready();
            got as isize
        }
        _ => Errno::BadCap as isize,
    }
}
