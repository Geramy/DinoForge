//! Socket options and address introspection syscalls (`setsockopt` / `getsockname`).

use crate::cap::CapObject;
use crate::state::{SYSCALL_STATE, valid_user_range};
use runtime_abi::syscall::{AF_INET, AF_UNIX, CapId, Errno, SOCK_NONBLOCK, SOL_SOCKET};

use super::unix_table::UNIX_SOCKETS;
use super::{
    MAX_UNIX_PATH_LEN, SO_ERROR, SO_KEEPALIVE, SO_RCVBUF, SO_REUSEADDR, SO_SNDBUF,
    SOL_IPPROTO_TCP, TCP_NODELAY,
};

pub(crate) fn handle_socket_setopt(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
) -> isize {
    let cap_id = CapId(a0 as u32);
    let level = a1 as u32;
    let optname = a2 as u32;
    let optval_ptr = a3;
    let optlen = a4 as usize;

    let val_u32 = if optlen >= 4 && optval_ptr != 0 {
        if !valid_user_range(optval_ptr, 4, 64) {
            return Errno::Inval as isize;
        }
        unsafe { core::ptr::read_unaligned(optval_ptr as *const u32) }
    } else if optlen == 0 && optval_ptr != 0 {
        optval_ptr as u32
    } else {
        0
    };

    let st_obj = {
        let st = SYSCALL_STATE.lock();
        let Some(entry) = st.caps.get_any(cap_id) else {
            return Errno::BadCap as isize;
        };
        entry.object
    };

    match st_obj {
        CapObject::Socket { .. } => {
            let mut st = SYSCALL_STATE.lock();
            let Some(sock_idx) = st.find_socket_slot(cap_id) else {
                return Errno::BadCap as isize;
            };
            if level == SOL_SOCKET && optname == SO_ERROR {
                let err = st.sockets.take_so_error(sock_idx);
                if optval_ptr != 0 && optlen >= 4 && valid_user_range(optval_ptr, 4, 64) {
                    unsafe { core::ptr::write_unaligned(optval_ptr as *mut i32, err) };
                }
                return err as isize;
            }
            match (level, optname) {
                (SOL_SOCKET, SOCK_NONBLOCK) => {
                    st.sockets.set_nonblocking(sock_idx, val_u32 != 0);
                    0
                }
                (SOL_SOCKET, SO_REUSEADDR) => {
                    st.sockets.set_reuse_addr(sock_idx, val_u32 != 0);
                    0
                }
                (SOL_SOCKET, SO_KEEPALIVE) => {
                    if let Some(slot) = st.sockets.get_mut(sock_idx) {
                        slot.conn.set_keepalive(val_u32 != 0, 0);
                    }
                    0
                }
                (SOL_SOCKET, SO_RCVBUF | SO_SNDBUF) => {
                    let lim = crate::sysconfig_rt::current_net_slab_limits();
                    if let Some(slot) = st.sockets.get_mut(sock_idx) {
                        let req = (val_u32 as usize).max(4096);
                        let rx_cap = if optname == SO_RCVBUF {
                            req.min(lim.rx_buf_size.max(4096))
                        } else {
                            slot.rx_cap()
                        };
                        let tx_cap = if optname == SO_SNDBUF {
                            req.min(lim.tx_buf_size.max(4096))
                        } else {
                            slot.tx_cap()
                        };
                        let ooo_limit = slot.ooo_limit();
                        slot.set_limits(rx_cap, tx_cap, ooo_limit);
                    }
                    0
                }
                (SOL_IPPROTO_TCP, TCP_NODELAY) => {
                    st.sockets.set_nodelay(sock_idx, val_u32 != 0);
                    0
                }
                _ => Errno::Inval as isize,
            }
        }
        CapObject::UnixSocket { sock_id, .. } => {
            if level == SOL_SOCKET && optname == SO_ERROR {
                let err = UNIX_SOCKETS.lock().take_so_error(sock_id);
                if optval_ptr != 0 && optlen >= 4 && valid_user_range(optval_ptr, 4, 64) {
                    unsafe { core::ptr::write_unaligned(optval_ptr as *mut i32, err) };
                }
                return err as isize;
            }
            match (level, optname) {
                (SOL_SOCKET, SOCK_NONBLOCK) => {
                    UNIX_SOCKETS.lock().set_nonblocking(sock_id, val_u32 != 0);
                    0
                }
                (SOL_SOCKET, SO_REUSEADDR | SO_RCVBUF | SO_SNDBUF | SO_KEEPALIVE) => 0,
                _ => Errno::Inval as isize,
            }
        }
        _ => Errno::BadCap as isize,
    }
}

pub(super) fn write_unix_addr_out(
    addr_ptr: u64,
    len_ptr: u64,
    max_len: usize,
    path: &[u8],
    raw_sockaddr: bool,
) {
    if raw_sockaddr {
        let fam = (AF_UNIX as u16).to_le_bytes();
        let fam_copy = max_len.min(2);
        if path.is_empty() {
            if fam_copy > 0 && addr_ptr != 0 {
                unsafe {
                    core::ptr::copy_nonoverlapping(fam.as_ptr(), addr_ptr as *mut u8, fam_copy);
                }
            }
            unsafe { core::ptr::write_unaligned(len_ptr as *mut u32, 2u32) };
            return;
        }
        let is_abstract = path.first() == Some(&0);
        let total = if is_abstract {
            2 + path.len()
        } else {
            2 + path.len() + 1
        };
        if fam_copy > 0 && addr_ptr != 0 {
            let out = unsafe { core::slice::from_raw_parts_mut(addr_ptr as *mut u8, max_len) };
            out[0..fam_copy].copy_from_slice(&fam[..fam_copy]);
            if max_len > 2 {
                let copy_path = path.len().min(max_len - 2);
                out[2..2 + copy_path].copy_from_slice(&path[..copy_path]);
                if !is_abstract && 2 + copy_path < max_len {
                    out[2 + copy_path] = 0;
                }
            }
        }
        unsafe { core::ptr::write_unaligned(len_ptr as *mut u32, total as u32) };
    } else {
        let copy_len = path.len().min(max_len);
        if copy_len > 0 && addr_ptr != 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(path.as_ptr(), addr_ptr as *mut u8, copy_len);
            }
        }
        unsafe { core::ptr::write_unaligned(len_ptr as *mut u32, path.len() as u32) };
    }
}

pub(super) fn write_inet_addr_out(
    addr_ptr: u64,
    len_ptr: u64,
    max_len: usize,
    ip: [u8; 4],
    port: u16,
) {
    if max_len >= 16 {
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
        buf[2..4].copy_from_slice(&port.to_be_bytes());
        buf[4..8].copy_from_slice(&ip);
        unsafe {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), addr_ptr as *mut u8, 16);
            core::ptr::write_unaligned(len_ptr as *mut u32, 16u32);
        }
    } else if max_len >= 6 {
        let mut buf = [0u8; 6];
        buf[0..4].copy_from_slice(&ip);
        buf[4..6].copy_from_slice(&port.to_be_bytes());
        unsafe {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), addr_ptr as *mut u8, 6);
            core::ptr::write_unaligned(len_ptr as *mut u32, 6u32);
        }
    } else {
        unsafe { core::ptr::write_unaligned(len_ptr as *mut u32, 16u32) };
    }
}

pub(crate) fn handle_socket_getsockname(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    let peer = a1 != 0;
    if !valid_user_range(a3, 4, 4) {
        return Errno::Inval as isize;
    }
    let max_len = unsafe { core::ptr::read_unaligned(a3 as *const u32) } as usize;
    if max_len > 0 && !valid_user_range(a2, max_len as u64, MAX_UNIX_PATH_LEN as u64) {
        return Errno::Inval as isize;
    }
    let st = SYSCALL_STATE.lock();
    let Some(entry) = st.caps.get_any(cap_id) else {
        return Errno::BadCap as isize;
    };
    match entry.object {
        CapObject::UnixSocket { sock_id, .. } => {
            drop(st);
            let name_res = UNIX_SOCKETS.lock().getsockname(sock_id, peer);
            match name_res {
                Ok((path, raw_sa)) => {
                    write_unix_addr_out(a2, a3, max_len, &path, raw_sa);
                    0
                }
                Err(e) => e as isize,
            }
        }
        CapObject::Socket { .. } => {
            let Some(sock_idx) = st.find_socket_slot(cap_id) else {
                return Errno::BadCap as isize;
            };
            let addr_opt = if peer {
                st.sockets.peer_addr(sock_idx)
            } else {
                st.sockets.local_addr(sock_idx)
            };
            let Some((ip, port)) = addr_opt else {
                return Errno::BadCap as isize;
            };
            write_inet_addr_out(a2, a3, max_len, ip, port);
            0
        }
        _ => Errno::BadCap as isize,
    }
}
