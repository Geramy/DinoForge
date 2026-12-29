//! Advisory `flock()` and PTY `FsIoctl` handlers.

use super::{LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN, deliver_pty_signal};
use crate::cap::{CapObject, MAX_CAP_PATH_LEN};
use crate::state::{SYSCALL_STATE, current_caller_pid, current_caller_pid_registered, valid_user_range};
use crate::sync::SpinLock;
use crate::syscall::ipc::{current_pid_and_tid, notify_epoll_pty_ready};
use crate::syscall::pty::{
    FIONREAD, PTY_TABLE, PtyIoctlReply, PtyIoctlReq, TCFLSH, TCGETS, TCSETS, TCSETSF, TCSETSW,
    TIOCGPGRP, TIOCGPTLCK, TIOCGPTN, TIOCGSID, TIOCGWINSZ, TIOCNOTTY, TIOCOUTQ, TIOCSCTTY,
    TIOCSIG, TIOCSPGRP, TIOCSPTLCK, TIOCSWINSZ, Termios, Winsize,
};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use kernel_hal::Arch;
use runtime_abi::syscall::{CapId, Errno};

/// Tracks advisory `flock()` locks per normalized DinoFS path: `(pid, cap_raw, is_exclusive)`.
static FLOCK_TABLE: SpinLock<BTreeMap<String, Vec<(u32, u32, bool)>>> =
    SpinLock::new(BTreeMap::new());

pub(crate) fn release_flocks_for_cap(pid: u32, cap_id: CapId) {
    let mut tbl = FLOCK_TABLE.lock();
    tbl.retain(|_, owners| {
        owners.retain(|&(p, c, _)| !(p == pid && c == cap_id.0));
        !owners.is_empty()
    });
}

/// Advisory `flock()` over an open `CapObject::File` capability (`LOCK_SH`, `LOCK_EX`, `LOCK_NB`, `LOCK_UN`).
pub fn flock_fd(cap_id: CapId, op: u32) -> isize {
    if (op & !(LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN)) != 0 {
        return Errno::Inval as isize;
    }
    let (pid, _) = current_pid_and_tid();
    let caller_pid = current_caller_pid_registered();
    let base_op = op & !LOCK_NB;
    if base_op != LOCK_SH && base_op != LOCK_EX && base_op != LOCK_UN {
        return Errno::Inval as isize;
    }
    let path_str = {
        let st = SYSCALL_STATE.lock();
        if st.is_revoked_for(caller_pid) {
            return Errno::Perm as isize;
        }
        let Some(entry) = st.caps.get_any(cap_id) else {
            return Errno::BadCap as isize;
        };
        let s = match entry.object {
            CapObject::File { name, name_len, .. } => {
                match core::str::from_utf8(&name[..(name_len as usize).min(MAX_CAP_PATH_LEN)]) {
                    Ok(s) => String::from(s),
                    Err(_) => return Errno::Inval as isize,
                }
            }
            _ => return Errno::BadCap as isize,
        };
        let want_write_perm = base_op == LOCK_EX;
        if !st.sandbox_for(caller_pid).allows_path(&s, false)
            && !(want_write_perm && st.sandbox_for(caller_pid).allows_path(&s, true))
        {
            return Errno::Perm as isize;
        }
        s
    };
    let mut tbl = FLOCK_TABLE.lock();
    if base_op == LOCK_UN {
        if let Some(owners) = tbl.get_mut(&path_str) {
            owners.retain(|&(p, c, _)| !(p == pid && c == cap_id.0));
            if owners.is_empty() {
                tbl.remove(&path_str);
            }
        }
        return 0;
    }
    let want_ex = base_op == LOCK_EX;
    let owners = tbl.entry(path_str).or_default();
    let conflict = owners
        .iter()
        .any(|&(p, c, is_ex)| !(p == pid && c == cap_id.0) && (want_ex || is_ex));
    if conflict {
        return Errno::Again as isize;
    }
    if let Some(existing) = owners
        .iter_mut()
        .find(|&&mut (p, c, _)| p == pid && c == cap_id.0)
    {
        existing.2 = want_ex;
    } else {
        owners.push((pid, cap_id.0, want_ex));
    }
    0
}

/// `SyscallNr::FsFlock` (`a0 = cap_id`, `a1 = op`) -> `0 / -errno`.
pub(crate) fn handle_fs_flock(a0: u64, a1: u64) -> isize {
    flock_fd(CapId(a0 as u32), a1 as u32)
}

/// `SyscallNr::FsIoctl` (`132`): `(cap_id, request, arg, 0, 0, 0) -> 0 / value / -errno`.
pub(crate) fn handle_fs_ioctl<A: Arch>(a0: u64, a1: u64, a2: u64) -> isize {
    let cap_id = CapId(a0 as u32);
    let req = a1 as u32;
    let arg = a2;

    let (pty_id, is_master) = {
        let st = SYSCALL_STATE.lock();
        let Some(entry) = st.caps.get_any(cap_id) else {
            return Errno::BadCap as isize;
        };
        match entry.object {
            CapObject::PtyMaster { pty_id } => (pty_id, true),
            CapObject::PtySlave { pty_id } => (pty_id, false),
            _ => return Errno::Inval as isize,
        }
    };

    let pty_req = match req {
        TCGETS => {
            if !valid_user_range(arg, core::mem::size_of::<Termios>() as u64, 128) {
                return Errno::Fault as isize;
            }
            PtyIoctlReq::GetTermios
        }
        TCSETS | TCSETSW | TCSETSF => {
            if !valid_user_range(arg, core::mem::size_of::<Termios>() as u64, 128) {
                return Errno::Fault as isize;
            }
            let termios = unsafe { core::ptr::read_unaligned(arg as *const Termios) };
            PtyIoctlReq::SetTermios {
                termios,
                flush_input: req == TCSETSF,
            }
        }
        TCFLSH => PtyIoctlReq::Flush { queue: arg as u32 },
        TIOCGWINSZ => {
            if !valid_user_range(arg, core::mem::size_of::<Winsize>() as u64, 32) {
                return Errno::Fault as isize;
            }
            PtyIoctlReq::GetWinsize
        }
        TIOCSWINSZ => {
            if !valid_user_range(arg, core::mem::size_of::<Winsize>() as u64, 32) {
                return Errno::Fault as isize;
            }
            let ws = unsafe { core::ptr::read_unaligned(arg as *const Winsize) };
            PtyIoctlReq::SetWinsize(ws)
        }
        TIOCGPTN => {
            if !valid_user_range(arg, 4, 8) {
                return Errno::Fault as isize;
            }
            PtyIoctlReq::GetPtsIndex
        }
        TIOCSPTLCK => {
            if !valid_user_range(arg, 4, 8) {
                return Errno::Fault as isize;
            }
            let lock_val = unsafe { core::ptr::read_unaligned(arg as *const i32) };
            PtyIoctlReq::SetPtsLock(lock_val != 0)
        }
        TIOCGPTLCK => {
            if !valid_user_range(arg, 4, 8) {
                return Errno::Fault as isize;
            }
            PtyIoctlReq::GetPtsLock
        }
        TIOCGPGRP => {
            if !valid_user_range(arg, 4, 8) {
                return Errno::Fault as isize;
            }
            PtyIoctlReq::GetPgrp
        }
        TIOCSPGRP => {
            if !valid_user_range(arg, 4, 8) {
                return Errno::Fault as isize;
            }
            let pgid = unsafe { core::ptr::read_unaligned(arg as *const u32) };
            PtyIoctlReq::SetPgrp(pgid)
        }
        TIOCGSID => {
            if !valid_user_range(arg, 4, 8) {
                return Errno::Fault as isize;
            }
            PtyIoctlReq::GetSid
        }
        TIOCSCTTY => {
            let caller_pid = current_caller_pid::<A>().max(current_pid_and_tid().0);
            PtyIoctlReq::SetCtty { caller_pid }
        }
        TIOCNOTTY => PtyIoctlReq::Notty,
        FIONREAD => {
            if !valid_user_range(arg, 4, 8) {
                return Errno::Fault as isize;
            }
            PtyIoctlReq::FionRead
        }
        TIOCOUTQ => {
            if !valid_user_range(arg, 4, 8) {
                return Errno::Fault as isize;
            }
            PtyIoctlReq::OutQueueLen
        }
        TIOCSIG => PtyIoctlReq::SendSig(arg as u32),
        _ => return Errno::Inval as isize,
    };

    let res = PTY_TABLE.lock().ioctl(pty_id, is_master, pty_req);
    if matches!(req, TCSETS | TCSETSW | TCSETSF | TCFLSH) {
        notify_epoll_pty_ready(pty_id);
    }
    match res {
        Ok(PtyIoctlReply::Ack) => 0,
        Ok(PtyIoctlReply::Termios(t)) => {
            unsafe { core::ptr::write_unaligned(arg as *mut Termios, t) };
            0
        }
        Ok(PtyIoctlReply::Winsize(w)) => {
            unsafe { core::ptr::write_unaligned(arg as *mut Winsize, w) };
            0
        }
        Ok(PtyIoctlReply::IntVal(v)) => {
            unsafe { core::ptr::write_unaligned(arg as *mut u32, v) };
            0
        }
        Ok(PtyIoctlReply::Signal(sig_ev)) => {
            deliver_pty_signal::<A>(sig_ev);
            0
        }
        Err(e) => e as isize,
    }
}
