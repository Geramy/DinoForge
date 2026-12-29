//! Socket lifecycle syscalls: `bind`, `listen`, and `accept` (`AF_UNIX` & `AF_INET`).

use crate::cap::CapObject;
use crate::net_runtime::poll_net_nonblocking;
use crate::state::{
    SCHEDULER, SYSCALL_STATE, current_caller_pid, current_caller_pid_registered,
    current_cpu_id_u16, ensure_cpu_idle_ctx, ensure_current_tid_on, execute_switch_plan,
    valid_user_range,
};
use core::sync::atomic::Ordering;
use crate::syscall::sec_perm::try_auto_consent_socket;
use kernel_hal::{Arch, PlatformDevices};
use runtime_abi::syscall::{CapId, CapRights, Errno, SOCK_CLOEXEC, SOCK_NONBLOCK};

use super::cap_stdio::register_cap_for_pid;
use super::epoll_reg::{notify_epoll_net_ready, notify_epoll_unix_ready};
use super::socket_opt::{write_inet_addr_out, write_unix_addr_out};
use super::unix_io::{UNIX_IO_WAKE_SEQ, parse_inet_addr, parse_unix_addr, unix_close};
use super::unix_table::UNIX_SOCKETS;
use super::{MAX_UNIX_PATH_LEN, current_pid_and_tid};

pub(crate) fn handle_socket_bind<P: PlatformDevices>(a0: u64, a1: u64, a2: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    if !valid_user_range(a1, a2, MAX_UNIX_PATH_LEN as u64) || a2 == 0 {
        return Errno::Inval as isize;
    }
    let addr = unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) };
    let caller_pid = current_caller_pid_registered();
    let mut st = SYSCALL_STATE.lock();
    let Some(obj) = st.caps.get(cap_id, CapRights::WRITE).map(|e| e.object) else {
        return Errno::BadCap as isize;
    };
    match obj {
        CapObject::UnixSocket { sock_id, .. } => {
            let owner_sandbox = *st.sandbox_for(caller_pid);
            drop(st);
            let Some((path, raw_sa)) = parse_unix_addr(addr) else {
                return Errno::Inval as isize;
            };
            let bind_res = UNIX_SOCKETS.lock().bind(sock_id, path, raw_sa, owner_sandbox);
            match bind_res {
                Ok(()) => 0,
                Err(e) => e as isize,
            }
        }
        CapObject::Socket { .. } => {
            if let Err(e) = try_auto_consent_socket::<P>(&mut st, caller_pid) {
                return e as isize;
            }
            let Some(sock_idx) = st.find_socket_slot(cap_id) else {
                return Errno::BadCap as isize;
            };
            let Some((ip, port)) = parse_inet_addr(addr) else {
                return Errno::Inval as isize;
            };
            let local_ip = if ip == [0, 0, 0, 0] {
                st.net_status.ipv4
            } else {
                ip
            };
            let final_port = if port == 0 {
                st.alloc_ephemeral_port()
            } else {
                port
            };
            if st.sockets.bind(sock_idx, local_ip, final_port) {
                0
            } else {
                Errno::BadCap as isize
            }
        }
        _ => Errno::BadCap as isize,
    }
}

pub(crate) fn handle_socket_listen<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    let backlog = (a1 as usize).max(1);
    let caller_pid = current_caller_pid_registered();
    let mut st = SYSCALL_STATE.lock();
    let Some(obj) = st.caps.get(cap_id, CapRights::WRITE).map(|e| e.object) else {
        return Errno::BadCap as isize;
    };
    match obj {
        CapObject::UnixSocket { sock_id, .. } => {
            drop(st);
            let listen_res = UNIX_SOCKETS.lock().listen(sock_id, backlog);
            match listen_res {
                Ok(()) => 0,
                Err(e) => e as isize,
            }
        }
        CapObject::Socket { .. } => {
            if let Err(e) = try_auto_consent_socket::<P>(&mut st, caller_pid) {
                return e as isize;
            }
            let Some(sock_idx) = st.find_socket_slot(cap_id) else {
                return Errno::BadCap as isize;
            };
            if st.sockets.listen(sock_idx) {
                0
            } else {
                Errno::Inval as isize
            }
        }
        _ => Errno::BadCap as isize,
    }
}

pub(crate) fn handle_socket_accept<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
) -> isize {
    let cap_id = CapId(a0 as u32);
    let accept_flags = a3 as u32;
    if (a1 != 0) != (a2 != 0) {
        return Errno::Inval as isize;
    }
    if a2 != 0 && !valid_user_range(a2, 4, 4) {
        return Errno::Inval as isize;
    }
    let max_out_len = if a2 != 0 {
        let l = unsafe { core::ptr::read_unaligned(a2 as *const u32) };
        if l > 0 && !valid_user_range(a1, l as u64, MAX_UNIX_PATH_LEN as u64) {
            return Errno::Inval as isize;
        }
        l as usize
    } else {
        0
    };

    let caller_pid = current_caller_pid::<A>();
    let target_obj = {
        let mut st = SYSCALL_STATE.lock();
        let Some(entry) = st.caps.get(cap_id, CapRights::READ) else {
            return Errno::BadCap as isize;
        };
        let obj = entry.object;
        if matches!(obj, CapObject::Socket { .. })
            && let Err(e) = try_auto_consent_socket::<P>(&mut st, caller_pid)
        {
            return e as isize;
        }
        obj
    };

    let (pid, _) = current_pid_and_tid();
    let fd_flags = if (accept_flags & SOCK_CLOEXEC) != 0 {
        SOCK_CLOEXEC
    } else {
        0
    };
    let rights = CapRights(CapRights::READ.0 | CapRights::WRITE.0 | CapRights::TRANSFER.0);

    match target_obj {
        CapObject::UnixSocket { sock_id, .. } => {
            let (child_id, peer_path, raw_sa) = loop {
                let observed_seq = UNIX_IO_WAKE_SEQ.load(Ordering::Acquire);
                let accept_res = UNIX_SOCKETS.lock().accept(sock_id, accept_flags);
                match accept_res {
                    Ok(res) => break res,
                    Err(Errno::Again) => {
                        let nb = UNIX_SOCKETS.lock().is_nonblocking(sock_id)
                            || (accept_flags & SOCK_NONBLOCK) != 0;
                        if nb {
                            return Errno::Again as isize;
                        }
                        let cpu_id = current_cpu_id_u16();
                        let cur_tls = A::get_user_tls();
                        let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);
                        enum AcceptWait {
                            NotPreemptive,
                            Retry,
                            Switch(Option<crate::sched::SwitchPlan>),
                        }
                        let action = {
                            let mut sched = SCHEDULER.lock();
                            if !sched.is_preemptive_mode() {
                                AcceptWait::NotPreemptive
                            } else if UNIX_IO_WAKE_SEQ.load(Ordering::Acquire) != observed_seq {
                                AcceptWait::Retry
                            } else if let Some(tid) = sched.current_tid(cpu_id) {
                                let wake_chan = 0xFFFF_0000 | (sock_id & 0xFFFF);
                                AcceptWait::Switch(sched.commit_ipc_block(
                                    cpu_id,
                                    tid,
                                    wake_chan,
                                    cur_tls,
                                ))
                            } else {
                                drop(sched);
                                let tid = ensure_current_tid_on(cpu_id);
                                if tid.0 == 0 {
                                    AcceptWait::Switch(None)
                                } else {
                                    let wake_chan = 0xFFFF_0000 | (sock_id & 0xFFFF);
                                    AcceptWait::Switch(SCHEDULER.lock().commit_ipc_block(
                                        cpu_id,
                                        tid,
                                        wake_chan,
                                        cur_tls,
                                    ))
                                }
                            }
                        };
                        match action {
                            AcceptWait::NotPreemptive => return Errno::Again as isize,
                            AcceptWait::Retry => continue,
                            AcceptWait::Switch(Some(plan)) => {
                                execute_switch_plan::<A>(cpu_id, plan, 0);
                            }
                            AcceptWait::Switch(None) => A::halt_once(),
                        }
                    }
                    Err(e) => return e as isize,
                }
            };
            let child_obj = CapObject::UnixSocket {
                sock_id: child_id,
                flags: accept_flags & SOCK_NONBLOCK,
            };
            let new_cid = {
                let mut st = SYSCALL_STATE.lock();
                st.caps.insert_with_flags(child_obj, rights, fd_flags)
            };
            let Some(new_cid) = new_cid else {
                unix_close(child_id);
                return Errno::NoMem as isize;
            };
            register_cap_for_pid(pid, new_cid, child_obj, rights, fd_flags);
            if a1 != 0 && a2 != 0 {
                write_unix_addr_out(a1, a2, max_out_len, &peer_path, raw_sa);
            }
            notify_epoll_unix_ready(sock_id);
            new_cid.0 as isize
        }
        CapObject::Socket { .. } => {
            poll_net_nonblocking();
            let mut st = SYSCALL_STATE.lock();
            let Some(sock_idx) = st.find_socket_slot(cap_id) else {
                return Errno::BadCap as isize;
            };
            let Some(child_idx) = st.sockets.accept(sock_idx) else {
                return Errno::Again as isize;
            };
            if (accept_flags & SOCK_NONBLOCK) != 0 {
                let _ = st.sockets.set_nonblocking(child_idx, true);
            }
            let peer = st.sockets.peer_addr(child_idx).unwrap_or(([0; 4], 0));
            let child_obj = CapObject::Socket {
                slot_idx: child_idx as u32,
                proto: 6,
                dst_ip: peer.0,
                dst_port: peer.1,
                connected: true,
            };
            let Some(new_cid) = st.caps.insert_with_flags(child_obj, rights, fd_flags) else {
                if let Some(s) = st.sockets.get_mut(child_idx) {
                    s.reset();
                }
                return Errno::NoMem as isize;
            };
            st.set_socket_cap_slot(child_idx, Some(new_cid));
            let peer = st.sockets.peer_addr(child_idx).unwrap_or(([0; 4], 0));
            drop(st);
            register_cap_for_pid(pid, new_cid, child_obj, rights, fd_flags);
            if a1 != 0 && a2 != 0 {
                write_inet_addr_out(a1, a2, max_out_len, peer.0, peer.1);
            }
            notify_epoll_net_ready();
            new_cid.0 as isize
        }
        _ => Errno::BadCap as isize,
    }
}
