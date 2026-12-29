//! Capability channels and timeline fence syscalls.

extern crate alloc;

use alloc::vec;
use crate::cap::{CHANNEL_MAX_CAPS, CHANNEL_MAX_MSG_BYTES, CapObject};
use crate::state::{CHANNELS, SCHEDULER, SYSCALL_STATE, valid_user_range};
use runtime_abi::syscall::{CapId, CapRights, Errno};

use super::cap_stdio::register_cap_for_pid;
use super::current_pid_and_tid;
use super::epoll_reg::notify_epoll_channel_ready;

pub(crate) fn handle_channel_create(a0: u64) -> isize {
    // Optional a0 = &mut u32 out_peer_cap; returns self CapId.
    if a0 != 0 && !valid_user_range(a0, 4, 4) {
        return Errno::Inval as isize;
    }
    let ch_res = CHANNELS.lock().create_channel();
    let channel_id = match ch_res {
        Ok(id) => id,
        Err(e) => return e.to_errno() as isize,
    };
    let (pid, _) = current_pid_and_tid();
    let rights = CapRights(CapRights::READ.0 | CapRights::WRITE.0 | CapRights::TRANSFER.0);
    let obj = CapObject::Channel { channel_id };
    let (cap_a, cap_b_opt) = {
        let mut st = SYSCALL_STATE.lock();
        let Some(cap_a) = st.caps.insert(obj, rights) else {
            let mut chs = CHANNELS.lock();
            let _ = chs.close(channel_id);
            let _ = chs.close(channel_id);
            return Errno::NoMem as isize;
        };
        let cap_b_opt = if a0 != 0 {
            let Some(cap_b) = st.caps.insert(obj, rights) else {
                let _ = st.caps.remove(cap_a);
                let mut chs = CHANNELS.lock();
                let _ = chs.close(channel_id);
                let _ = chs.close(channel_id);
                return Errno::NoMem as isize;
            };
            unsafe { core::ptr::write_unaligned(a0 as *mut u32, cap_b.0) };
            Some(cap_b)
        } else {
            None
        };
        (cap_a, cap_b_opt)
    };
    register_cap_for_pid(pid, cap_a, obj, rights, 0);
    if let Some(cap_b) = cap_b_opt {
        register_cap_for_pid(pid, cap_b, obj, rights, 0);
    }
    cap_a.0 as isize
}

pub(crate) fn handle_channel_send(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> isize {
    // a0 = chan_cap, a1 = msg_ptr, a2 = msg_len, a3 = caps_ptr (optional), a4 = caps_count
    if (a2 > 0 && !valid_user_range(a1, a2, CHANNEL_MAX_MSG_BYTES as u64))
        || a2 > CHANNEL_MAX_MSG_BYTES as u64
        || a4 > CHANNEL_MAX_CAPS as u64
        || (a4 > 0 && !valid_user_range(a3, a4 * 4, (CHANNEL_MAX_CAPS * 4) as u64))
    {
        return Errno::Inval as isize;
    }
    let channel_id = {
        let st = SYSCALL_STATE.lock();
        match st.caps.get(CapId(a0 as u32), CapRights::WRITE) {
            Some(e) => match e.object {
                CapObject::Channel { channel_id } => channel_id,
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        }
    };
    let msg = if a2 > 0 {
        unsafe { core::slice::from_raw_parts(a1 as *const u8, a2 as usize) }
    } else {
        &[]
    };
    let mut cap_buf = [CapId(0); CHANNEL_MAX_CAPS];
    let cap_count = a4 as usize;
    for (i, slot) in cap_buf.iter_mut().enumerate().take(cap_count) {
        let raw_id = unsafe { core::ptr::read_unaligned((a3 as *const u32).add(i)) };
        *slot = CapId(raw_id);
    }
    let send_res = CHANNELS
        .lock()
        .send(channel_id, msg, &cap_buf[..cap_count]);
    match send_res {
        Ok(()) => {
            let _ = SCHEDULER.lock().wake_ipc_waiters(channel_id, 1);
            notify_epoll_channel_ready(channel_id);
            msg.len() as isize
        }
        Err(e) => e.to_errno() as isize,
    }
}

pub(crate) fn handle_channel_recv(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    // a0 = chan_cap, a1 = out_msg_ptr, a2 = out_msg_cap, a3 = out_caps_ptr, a4 = out_caps_cap, a5 = out_caps_count_ptr
    if (a2 > 0 && !valid_user_range(a1, a2, CHANNEL_MAX_MSG_BYTES as u64))
        || (a4 > 0 && !valid_user_range(a3, a4 * 4, (CHANNEL_MAX_CAPS * 4) as u64))
        || (a5 != 0 && !valid_user_range(a5, 4, 4))
    {
        return Errno::Inval as isize;
    }
    let channel_id = {
        let st = SYSCALL_STATE.lock();
        match st.caps.get(CapId(a0 as u32), CapRights::READ) {
            Some(e) => match e.object {
                CapObject::Channel { channel_id } => channel_id,
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        }
    };
    let max_msg = (a2 as usize).min(CHANNEL_MAX_MSG_BYTES);
    let max_caps = (a4 as usize).min(CHANNEL_MAX_CAPS);
    let mut msg_buf = vec![0u8; max_msg];
    let mut cap_buf = [CapId(0); CHANNEL_MAX_CAPS];
    let recv_res = CHANNELS
        .lock()
        .recv(channel_id, &mut msg_buf[..max_msg], &mut cap_buf[..max_caps]);
    match recv_res {
        Ok((mlen, clen)) => {
            if mlen > 0 {
                unsafe {
                    core::ptr::copy_nonoverlapping(msg_buf.as_ptr(), a1 as *mut u8, mlen);
                }
            }
            for (i, cap) in cap_buf.iter().enumerate().take(clen) {
                unsafe {
                    core::ptr::write_unaligned((a3 as *mut u32).add(i), cap.0);
                }
            }
            if a5 != 0 {
                unsafe { core::ptr::write_unaligned(a5 as *mut u32, clen as u32) };
            }
            notify_epoll_channel_ready(channel_id);
            mlen as isize
        }
        Err(e) => e.to_errno() as isize,
    }
}

pub(crate) fn handle_fence_create(a0: u64) -> isize {
    let mut st = SYSCALL_STATE.lock();
    match st.caps.insert(
        CapObject::Fence { value: a0 },
        CapRights(CapRights::READ.0 | CapRights::WRITE.0),
    ) {
        Some(cid) => cid.0 as isize,
        None => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_fence_signal(a0: u64, a1: u64) -> isize {
    let mut st = SYSCALL_STATE.lock();
    match st.caps.get_mut(CapId(a0 as u32), CapRights::WRITE) {
        Some(e) => match e.object {
            CapObject::Fence { ref mut value } => {
                if a1 > *value {
                    *value = a1;
                }
                0
            }
            _ => Errno::BadCap as isize,
        },
        None => Errno::BadCap as isize,
    }
}

pub(crate) fn handle_fence_wait(a0: u64, a1: u64) -> isize {
    let st = SYSCALL_STATE.lock();
    match st.caps.get(CapId(a0 as u32), CapRights::READ) {
        Some(e) => match e.object {
            CapObject::Fence { value } => {
                if value >= a1 {
                    value as isize
                } else {
                    Errno::Again as isize
                }
            }
            _ => Errno::BadCap as isize,
        },
        None => Errno::BadCap as isize,
    }
}
