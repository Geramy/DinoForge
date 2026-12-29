//! `epoll` registry and cross-object readiness notifications.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::net_runtime::try_poll_net_socket;
use crate::state::{CHANNELS, PIPES, SCHEDULER};
use crate::sync::SpinLock;
use crate::syscall::pty::PTY_TABLE;
use runtime_abi::syscall::{
    CapId, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLOUT, EPOLLRDHUP,
    EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EpollEvent, Errno,
};

use super::eventfd::EVENTFDS;
use super::unix_table::UNIX_SOCKETS;
use super::{DEFAULT_MAX_EPOLLS, decode_gen_id, encode_gen_id, next_gen};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EpollTargetKind {
    Pipe { pipe_id: u32, is_write: bool },
    EventFd { efd_id: u32 },
    UnixSocket { sock_id: u32 },
    NetSocket { sock_idx: usize },
    Channel { channel_id: u32 },
    Pty { pty_id: u32, is_master: bool },
}

#[derive(Clone, Copy)]
pub(super) struct EpollWatch {
    pub(super) target_cap: CapId,
    pub(super) kind: EpollTargetKind,
    pub(super) events_mask: u32,
    pub(super) user_data: u64,
    pub(super) edge_triggered: bool,
    pub(super) oneshot: bool,
    pub(super) armed: bool,
    pub(super) last_ready: u32,
}

pub(super) struct EpollInstance {
    pub(super) in_use: bool,
    pub(super) gen_id: u16,
    pub(super) refcount: u16,
    pub(super) watches: BTreeMap<u32, EpollWatch>,
}

impl EpollInstance {
    const fn empty() -> Self {
        Self {
            in_use: false,
            gen_id: 1,
            refcount: 0,
            watches: BTreeMap::new(),
        }
    }
}

pub(super) struct EpollRegistry {
    pub(super) slots: Vec<EpollInstance>,
    pub(super) max_slots: usize,
}

impl EpollRegistry {
    pub(super) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            max_slots: DEFAULT_MAX_EPOLLS,
        }
    }

    pub(super) fn sync_cap(&mut self) {
        self.max_slots = crate::sysconfig_rt::current_ipc_limits().2;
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
            self.slots.resize_with(next_len, EpollInstance::empty);
        }
    }

    pub(super) fn create(&mut self) -> Result<u32, Errno> {
        self.ensure_slots();
        let cap = self.max_slots;
        for (idx, inst) in self.slots.iter_mut().take(cap).enumerate() {
            if !inst.in_use {
                inst.in_use = true;
                inst.refcount = 1;
                inst.watches.clear();
                return Ok(encode_gen_id(idx, inst.gen_id));
            }
        }
        Err(Errno::NoMem)
    }

    #[allow(dead_code)]
    pub(super) fn retain(&mut self, ep_id: u32) {
        let (idx, gen_id) = decode_gen_id(ep_id);
        if let Some(inst) = self.slots.get_mut(idx)
            && inst.in_use
            && inst.gen_id == gen_id
        {
            inst.refcount = inst.refcount.saturating_add(1);
        }
    }

    pub(super) fn close(&mut self, ep_id: u32) {
        let (idx, gen_id) = decode_gen_id(ep_id);
        if let Some(inst) = self.slots.get_mut(idx)
            && inst.in_use
            && inst.gen_id == gen_id
        {
            if inst.refcount > 1 {
                inst.refcount -= 1;
            } else {
                inst.in_use = false;
                inst.refcount = 0;
                inst.watches.clear();
                inst.gen_id = next_gen(inst.gen_id);
            }
        }
    }

    fn get_idx(&self, ep_id: u32) -> Result<usize, Errno> {
        let (idx, gen_id) = decode_gen_id(ep_id);
        let inst = self.slots.get(idx).ok_or(Errno::BadCap)?;
        if !inst.in_use || inst.gen_id != gen_id {
            return Err(Errno::BadCap);
        }
        Ok(idx)
    }

    pub(super) fn ctl(
        &mut self,
        ep_id: u32,
        op: u32,
        target_cap: CapId,
        kind_opt: Option<EpollTargetKind>,
        ev: Option<EpollEvent>,
    ) -> Result<(), Errno> {
        let idx = self.get_idx(ep_id)?;
        let inst = &mut self.slots[idx];
        match op {
            EPOLL_CTL_ADD => {
                if inst.watches.contains_key(&target_cap.0) {
                    return Err(Errno::Busy);
                }
                let kind = kind_opt.ok_or(Errno::Inval)?;
                let event = ev.ok_or(Errno::Inval)?;
                inst.watches.insert(
                    target_cap.0,
                    EpollWatch {
                        target_cap,
                        kind,
                        events_mask: event.events | EPOLLERR | EPOLLHUP,
                        user_data: event.data,
                        edge_triggered: (event.events & EPOLLET) != 0,
                        oneshot: (event.events & EPOLLONESHOT) != 0,
                        armed: true,
                        last_ready: 0,
                    },
                );
                Ok(())
            }
            EPOLL_CTL_MOD => {
                let event = ev.ok_or(Errno::Inval)?;
                let Some(w) = inst.watches.get_mut(&target_cap.0) else {
                    return Err(Errno::NoEnt);
                };
                w.events_mask = event.events | EPOLLERR | EPOLLHUP;
                w.user_data = event.data;
                w.edge_triggered = (event.events & EPOLLET) != 0;
                w.oneshot = (event.events & EPOLLONESHOT) != 0;
                w.armed = true;
                w.last_ready = 0;
                Ok(())
            }
            EPOLL_CTL_DEL => {
                if inst.watches.remove(&target_cap.0).is_some() {
                    Ok(())
                } else {
                    Err(Errno::NoEnt)
                }
            }
            _ => Err(Errno::Inval),
        }
    }

    pub(super) fn snapshot_watches(&self, ep_id: u32) -> Result<(Vec<EpollWatch>, bool), Errno> {
        let idx = self.get_idx(ep_id)?;
        let mut out = Vec::with_capacity(self.slots[idx].watches.len());
        let mut has_net = false;
        for w in self.slots[idx].watches.values() {
            if matches!(w.kind, EpollTargetKind::NetSocket { .. }) {
                has_net = true;
            }
            out.push(*w);
        }
        Ok((out, has_net))
    }

    pub(super) fn commit_ready(
        &mut self,
        ep_id: u32,
        observed: &[(u32, u32)],
        max_events: usize,
    ) -> Vec<EpollEvent> {
        let Ok(idx) = self.get_idx(ep_id) else {
            return Vec::new();
        };
        let inst = &mut self.slots[idx];
        let mut out = Vec::new();
        for &(cap_raw, live_ev) in observed {
            let Some(w) = inst.watches.get_mut(&cap_raw) else {
                continue;
            };
            let masked = live_ev & w.events_mask;
            let trigger = if !w.armed {
                0
            } else if w.edge_triggered {
                let rising = masked & !w.last_ready;
                w.last_ready = masked;
                if rising != 0 { masked } else { 0 }
            } else {
                w.last_ready = masked;
                masked
            };
            if trigger != 0 && out.len() < max_events {
                if w.oneshot {
                    w.armed = false;
                }
                out.push(EpollEvent {
                    events: trigger,
                    _pad: 0,
                    data: w.user_data,
                });
            }
        }
        out
    }
}

pub(super) static EPOLL_REGISTRY: SpinLock<EpollRegistry> = SpinLock::new(EpollRegistry::new());
pub(super) static EPOLL_WAKE_SEQ: AtomicU64 = AtomicU64::new(0);
static PENDING_NET_EPOLL_WAKE: AtomicBool = AtomicBool::new(false);

fn wake_matching_epolls(rearm_mask: u32, pred: impl Fn(&EpollWatch) -> bool) {
    let _ = wake_matching_epolls_inner(rearm_mask, false, pred);
}

/// IRQ-safe, zero-heap `epoll` wakeup helper (`try_lock` when `try_only == true`).
fn wake_matching_epolls_inner(
    rearm_mask: u32,
    try_only: bool,
    pred: impl Fn(&EpollWatch) -> bool,
) -> bool {
    EPOLL_WAKE_SEQ.fetch_add(1, Ordering::Release);
    const BATCH_CAP: usize = 64;
    let mut cursor = 0usize;
    loop {
        let mut ep_ids = [0u32; BATCH_CAP];
        let mut count = 0usize;
        let mut done = true;
        {
            let mut reg = if try_only {
                let Some(g) = EPOLL_REGISTRY.try_lock() else {
                    return false;
                };
                g
            } else {
                EPOLL_REGISTRY.lock()
            };
            let total = reg.slots.len();
            for idx in cursor..total {
                let inst = &mut reg.slots[idx];
                if !inst.in_use {
                    continue;
                }
                let mut matched = false;
                for w in inst.watches.values_mut() {
                    if pred(w) {
                        w.last_ready &= !rearm_mask;
                        matched = true;
                    }
                }
                if matched {
                    ep_ids[count] = encode_gen_id(idx, inst.gen_id);
                    count += 1;
                    if count == BATCH_CAP {
                        cursor = idx + 1;
                        done = cursor >= total;
                        break;
                    }
                }
            }
        }
        if count > 0 {
            let mut sched = if try_only {
                let Some(g) = SCHEDULER.try_lock() else {
                    return false;
                };
                g
            } else {
                SCHEDULER.lock()
            };
            for &ep_id in &ep_ids[..count] {
                let _ = sched.wake_epoll(ep_id);
            }
            EPOLL_WAKE_SEQ.fetch_add(1, Ordering::Release);
        }
        if done {
            break;
        }
    }
    true
}

pub(crate) fn notify_epoll_pipe_ready(pipe_id: u32) {
    wake_matching_epolls(EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLERR, |w| {
        matches!(w.kind, EpollTargetKind::Pipe { pipe_id: p, .. } if p == pipe_id)
    });
}

pub(crate) fn notify_epoll_eventfd_ready(efd_id: u32) {
    wake_matching_epolls(EPOLLIN | EPOLLOUT | EPOLLERR, |w| {
        matches!(w.kind, EpollTargetKind::EventFd { efd_id: e } if e == efd_id)
    });
}

pub(crate) fn notify_epoll_unix_ready(sock_id: u32) {
    wake_matching_epolls(EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLRDHUP | EPOLLERR, |w| {
        matches!(w.kind, EpollTargetKind::UnixSocket { sock_id: s } if s == sock_id)
    });
}

pub(crate) fn notify_epoll_channel_ready(channel_id: u32) {
    wake_matching_epolls(EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLERR, |w| {
        matches!(w.kind, EpollTargetKind::Channel { channel_id: c } if c == channel_id)
    });
}

/// IRQ-safe network readiness notification (`try_lock` + fixed stack buffer, zero heap allocs).
pub(crate) fn notify_epoll_net_ready_irq() -> bool {
    let ok = wake_matching_epolls_inner(EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLERR, true, |w| {
        matches!(w.kind, EpollTargetKind::NetSocket { .. })
    });
    PENDING_NET_EPOLL_WAKE.store(!ok, Ordering::Release);
    ok
}

pub(crate) fn notify_epoll_net_ready() {
    let _ = notify_epoll_net_ready_irq();
}

pub(crate) fn notify_epoll_pty_ready(pty_id: u32) {
    wake_matching_epolls(EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLERR, |w| {
        matches!(w.kind, EpollTargetKind::Pty { pty_id: p, .. } if p == pty_id)
    });
}

pub(crate) fn close_epoll(ep_id: u32) {
    EPOLL_WAKE_SEQ.fetch_add(1, Ordering::Release);
    EPOLL_REGISTRY.lock().close(ep_id);
    let _ = SCHEDULER.lock().wake_epoll(ep_id);
    EPOLL_WAKE_SEQ.fetch_add(1, Ordering::Release);
}

pub(super) fn poll_target_kind(kind: EpollTargetKind) -> u32 {
    match kind {
        EpollTargetKind::Pipe { pipe_id, is_write } => PIPES.lock().poll_events(pipe_id, is_write),
        EpollTargetKind::EventFd { efd_id } => EVENTFDS.lock().poll_events(efd_id),
        EpollTargetKind::UnixSocket { sock_id } => UNIX_SOCKETS.lock().poll_events(sock_id),
        EpollTargetKind::NetSocket { sock_idx } => try_poll_net_socket(sock_idx),
        EpollTargetKind::Channel { channel_id } => CHANNELS.lock().poll_events(channel_id),
        EpollTargetKind::Pty { pty_id, is_master } => PTY_TABLE.lock().poll_events(pty_id, is_master),
    }
}
