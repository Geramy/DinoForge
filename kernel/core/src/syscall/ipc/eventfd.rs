//! Kernel `eventfd` table and syscalls.

use super::cap_stdio::register_cap_for_pid;
use super::epoll_reg::notify_epoll_eventfd_ready;
use super::{DEFAULT_MAX_EVENTFDS, current_pid_and_tid, decode_gen_id, encode_gen_id, next_gen};
use crate::cap::CapObject;
use crate::state::SYSCALL_STATE;
use crate::sync::SpinLock;
use alloc::vec::Vec;
use runtime_abi::syscall::{CapRights, EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, EPOLLERR, EPOLLIN, EPOLLOUT, Errno};

pub(super) struct EventFdSlot {
    in_use: bool,
    gen_id: u16,
    refcount: u16,
    counter: u64,
    semaphore: bool,
    nonblocking: bool,
}

impl EventFdSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            gen_id: 1,
            refcount: 0,
            counter: 0,
            semaphore: false,
            nonblocking: false,
        }
    }
}

pub(super) struct EventFdTable {
    pub(super) slots: Vec<EventFdSlot>,
    pub(super) max_slots: usize,
}

impl EventFdTable {
    pub(super) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            max_slots: DEFAULT_MAX_EVENTFDS,
        }
    }

    pub(super) fn sync_cap(&mut self) {
        self.max_slots = crate::sysconfig_rt::current_ipc_limits().1;
    }

    fn ensure_slots(&mut self) {
        self.sync_cap();
        let cap = self.max_slots;
        let scan = self.slots.len().min(cap);
        if self.slots[..scan].iter().any(|s| !s.in_use) {
            return;
        }
        if self.slots.len() < cap {
            let next_len = (self.slots.len() + 32).min(cap);
            self.slots.resize_with(next_len, EventFdSlot::empty);
        }
    }

    fn create(&mut self, initval: u64, flags: u32) -> Result<u32, Errno> {
        self.ensure_slots();
        let cap = self.max_slots;
        for (idx, s) in self.slots.iter_mut().take(cap).enumerate() {
            if !s.in_use {
                s.in_use = true;
                s.refcount = 1;
                s.counter = initval;
                s.semaphore = (flags & EFD_SEMAPHORE) != 0;
                s.nonblocking = (flags & EFD_NONBLOCK) != 0;
                return Ok(encode_gen_id(idx, s.gen_id));
            }
        }
        Err(Errno::NoMem)
    }

    pub(super) fn retain(&mut self, efd_id: u32) {
        let (idx, gen_id) = decode_gen_id(efd_id);
        if let Some(s) = self.slots.get_mut(idx)
            && s.in_use
            && s.gen_id == gen_id
        {
            s.refcount = s.refcount.saturating_add(1);
        }
    }

    fn close(&mut self, efd_id: u32) {
        let (idx, gen_id) = decode_gen_id(efd_id);
        if let Some(s) = self.slots.get_mut(idx)
            && s.in_use
            && s.gen_id == gen_id
        {
            if s.refcount > 1 {
                s.refcount -= 1;
            } else {
                s.in_use = false;
                s.refcount = 0;
                s.counter = 0;
                s.semaphore = false;
                s.nonblocking = false;
                s.gen_id = next_gen(s.gen_id);
            }
        }
    }

    fn read(&mut self, efd_id: u32, nonblock_override: bool) -> Result<u64, Errno> {
        let (idx, gen_id) = decode_gen_id(efd_id);
        let s = self.slots.get_mut(idx).ok_or(Errno::BadCap)?;
        if !s.in_use || s.gen_id != gen_id {
            return Err(Errno::BadCap);
        }
        if s.counter == 0 {
            let _nb = nonblock_override || s.nonblocking;
            return Err(Errno::Again);
        }
        let val = if s.semaphore {
            s.counter -= 1;
            1
        } else {
            let v = s.counter;
            s.counter = 0;
            v
        };
        Ok(val)
    }

    fn write(&mut self, efd_id: u32, add_val: u64, _nonblock_override: bool) -> Result<(), Errno> {
        if add_val == u64::MAX {
            return Err(Errno::Inval);
        }
        let (idx, gen_id) = decode_gen_id(efd_id);
        let s = self.slots.get_mut(idx).ok_or(Errno::BadCap)?;
        if !s.in_use || s.gen_id != gen_id {
            return Err(Errno::BadCap);
        }
        if add_val == 0 {
            return Ok(());
        }
        if s.counter > (u64::MAX - 1) - add_val {
            return Err(Errno::Again);
        }
        s.counter += add_val;
        Ok(())
    }

    fn set_nonblocking(&mut self, efd_id: u32, nb: bool) {
        let (idx, gen_id) = decode_gen_id(efd_id);
        if let Some(s) = self.slots.get_mut(idx)
            && s.in_use
            && s.gen_id == gen_id
        {
            s.nonblocking = nb;
        }
    }

    pub(super) fn poll_events(&self, efd_id: u32) -> u32 {
        let (idx, gen_id) = decode_gen_id(efd_id);
        let Some(s) = self.slots.get(idx) else {
            return EPOLLERR;
        };
        if !s.in_use || s.gen_id != gen_id {
            return EPOLLERR;
        }
        let mut ev = 0u32;
        if s.counter > 0 {
            ev |= EPOLLIN;
        }
        if s.counter < u64::MAX - 1 {
            ev |= EPOLLOUT;
        }
        ev
    }
}

pub(super) static EVENTFDS: SpinLock<EventFdTable> = SpinLock::new(EventFdTable::new());

pub(crate) fn handle_eventfd(a0: u64, a1: u64) -> isize {
    let initval = a0;
    let flags = a1 as u32;
    let allowed = EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC;
    if (flags & !allowed) != 0 {
        return Errno::Inval as isize;
    }
    let create_res = EVENTFDS.lock().create(initval, flags);
    let efd_id = match create_res {
        Ok(id) => id,
        Err(e) => return e as isize,
    };
    let (pid, _) = current_pid_and_tid();
    let fd_flags = if (flags & EFD_CLOEXEC) != 0 {
        EFD_CLOEXEC
    } else {
        0
    };
    let rights = CapRights(CapRights::READ.0 | CapRights::WRITE.0 | CapRights::TRANSFER.0);
    let obj = CapObject::EventFd { efd_id };
    let cid = {
        let mut st = SYSCALL_STATE.lock();
        let Some(cid) = st.caps.insert_with_flags(obj, rights, fd_flags) else {
            EVENTFDS.lock().close(efd_id);
            return Errno::NoMem as isize;
        };
        cid
    };
    register_cap_for_pid(pid, cid, obj, rights, fd_flags);
    cid.0 as isize
}

pub(crate) fn read_eventfd(efd_id: u32, nonblock_override: bool) -> Result<u64, Errno> {
    let val = EVENTFDS.lock().read(efd_id, nonblock_override)?;
    notify_epoll_eventfd_ready(efd_id);
    Ok(val)
}

pub(crate) fn write_eventfd(efd_id: u32, val: u64, nonblock_override: bool) -> Result<(), Errno> {
    EVENTFDS.lock().write(efd_id, val, nonblock_override)?;
    notify_epoll_eventfd_ready(efd_id);
    Ok(())
}

pub(crate) fn close_eventfd(efd_id: u32) {
    EVENTFDS.lock().close(efd_id);
    notify_epoll_eventfd_ready(efd_id);
}

pub(crate) fn set_eventfd_nonblocking(efd_id: u32, nb: bool) {
    EVENTFDS.lock().set_nonblocking(efd_id, nb);
}
