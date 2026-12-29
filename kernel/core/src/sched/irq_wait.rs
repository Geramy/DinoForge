use super::topology::MAX_CORES;
use super::types::{TaskState, Tid};
use super::{RT_URGENT_PRIORITY_THRESHOLD, Scheduler};
use kernel_hal::{HalError, TaskContext};

impl<C: TaskContext> Scheduler<C> {
    pub(super) fn wake_expired_sleepers(&mut self, now_ns: u64) -> bool {
        let mut any_resched = false;
        let mut targeted_mask = 0u64;
        let total = self.allocated_task_len();
        for idx in 0..total {
            let (expired, is_futex_timeout) = match self.task_at(idx).state {
                TaskState::BlockedSleep { wake_ns } => (wake_ns <= now_ns, false),
                TaskState::BlockedEpoll(_) => {
                    (self.task_at(idx).epoll_deadline_ns.is_some_and(|dl| dl <= now_ns), false)
                }
                TaskState::BlockedFutex { .. } => {
                    (self.task_at(idx).futex_deadline_ns.is_some_and(|dl| dl <= now_ns), true)
                }
                _ => (false, false),
            };
            if expired {
                let rr = self.alloc_rr_seq();
                self.place_woken_eevdf(idx);
                let (is_rt_ui, switching) = {
                    let t = self.task_at_mut(idx);
                    t.state = TaskState::Ready;
                    t.epoll_deadline_ns = None;
                    t.futex_deadline_ns = None;
                    if is_futex_timeout {
                        t.futex_timed_out = true;
                    }
                    t.quantum_ticks = t.base_quantum_ticks;
                    t.rr_order = rr;
                    if t.switching_away {
                        t.woken_while_switching = true;
                    }
                    (
                        t.is_realtime_or_ui || t.priority >= RT_URGENT_PRIORITY_THRESHOLD,
                        t.switching_away,
                    )
                };
                if !switching && self.route_woken_task(idx, is_rt_ui, &mut targeted_mask) {
                    any_resched = true;
                }
            }
        }
        any_resched
    }
    /// Urgent RT / Audio / UI hardware-IRQ wakeup: wakes tasks blocked on `irq_vector` and
    /// cancels any active grace window on eligible CPUs for immediate hard preemption.
    pub fn wake_irq_urgent(&mut self, irq_vector: u32) -> usize {
        let mut woken = 0usize;
        let mut batch_pos = [0usize; MAX_CORES];
        let total = self.allocated_task_len();
        loop {
            let mut oldest: Option<usize> = None;
            for idx in 0..total {
                if self.task_at(idx).state == (TaskState::BlockedIrq { irq_vector }) {
                    oldest = match oldest {
                        None => Some(idx),
                        Some(o) if self.task_at(idx).wait_order < self.task_at(o).wait_order => {
                            Some(idx)
                        }
                        other => other,
                    };
                }
            }
            let Some(idx) = oldest else {
                break;
            };
            let rr = self.alloc_rr_seq();
            let vruntime_sched = self.vruntime_scheduling;
            let min_v = if vruntime_sched {
                self.min_ready_vruntime()
            } else {
                self.task_at(idx).vruntime_ns
            };
            let switching = {
                let t = self.task_at_mut(idx);
                t.state = TaskState::Ready;
                t.epoll_deadline_ns = None;
                t.quantum_ticks = t.base_quantum_ticks;
                t.rr_order = rr;
                t.is_realtime_or_ui = true;
                if vruntime_sched {
                    t.vruntime_ns = min_v;
                }
                if t.switching_away {
                    t.irq_front_boost = true;
                    t.woken_while_switching = true;
                }
                t.switching_away
            };
            if !switching {
                self.dispatch_card_irq_to_target(idx, true, &mut batch_pos);
            }
            woken += 1;
        }
        woken
    }

    /// Blocks `tid` waiting for network packet arrival (or incoming connection) on TCP/UDP `port`.
    pub fn block_on_net_port(&mut self, tid: Tid, port: u16) -> Result<(), HalError> {
        self.block_tid_with_state(tid, TaskState::BlockedNetPort { port })
    }

    /// Hardware-IRQ / NIC RX wakeup: transitions ALL tasks waiting on `port` to
    /// `TaskState::Ready` in FIFO wait order and sets `need_resched = true` on every eligible CPU.
    pub fn wake_net_port(&mut self, port: u16) -> usize {
        let cap = self.allocated_task_len();
        self.wake_matching_irq(|s| *s == TaskState::BlockedNetPort { port }, cap)
    }

    /// Blocks `tid` waiting for hardware interrupt delivery on `irq_vector` (MSI / MSI-X / SPI).
    pub fn block_on_irq(&mut self, tid: Tid, irq_vector: u32) -> Result<(), HalError> {
        self.block_tid_with_state(tid, TaskState::BlockedIrq { irq_vector })
    }

    /// Hardware-IRQ wakeup: transitions ALL tasks waiting on `irq_vector` to `TaskState::Ready`
    /// in FIFO wait order and sets `need_resched = true` on every eligible CPU.
    pub fn wake_irq(&mut self, irq_vector: u32) -> usize {
        let cap = self.allocated_task_len();
        self.wake_matching_irq(|s| *s == TaskState::BlockedIrq { irq_vector }, cap)
    }

    /// Blocks `tid` waiting for epoll readiness on `ep_fd` (`EpollWait`, M2b hook),
    /// optionally waking on `on_timer_tick*` once `now_ns >= deadline_ns`.
    pub fn block_on_epoll_until(
        &mut self,
        tid: Tid,
        ep_fd: u32,
        deadline_ns: Option<u64>,
    ) -> Result<(), HalError> {
        self.block_tid_with_state(tid, TaskState::BlockedEpoll(ep_fd))?;
        if let Some(idx) = self.find_by_tid(tid) {
            self.task_at_mut(idx).epoll_deadline_ns = deadline_ns;
        }
        Ok(())
    }

    /// Blocks `tid` waiting indefinitely for epoll readiness on `ep_fd` (`EpollWait`, M2b hook).
    pub fn block_on_epoll(&mut self, tid: Tid, ep_fd: u32) -> Result<(), HalError> {
        self.block_on_epoll_until(tid, ep_fd, None)
    }

    /// Wakes all tasks blocked on `BlockedEpoll(ep_fd)` in FIFO order.
    pub fn wake_epoll(&mut self, ep_fd: u32) -> usize {
        let cap = self.allocated_task_len();
        self.wake_matching(|s| *s == TaskState::BlockedEpoll(ep_fd), cap)
    }

    /// Atomically blocks `tid` on `BlockedEpoll(ep_fd)` (with optional `deadline_ns`) and
    /// prepares the outgoing `SwitchPlan` under a single `SCHEDULER` lock acquisition
    /// (zero drop-lock window where `switching_away=true` or `current_per_cpu=None`).
    pub fn commit_epoll_block(
        &mut self,
        cpu_id: u16,
        tid: Tid,
        ep_fd: u32,
        deadline_ns: Option<u64>,
        cur_tls: u64,
    ) -> Option<super::SwitchPlan> {
        if !self.is_preemptive_mode() || (cpu_id as usize) >= MAX_CORES {
            return None;
        }
        if self.block_on_epoll_until(tid, ep_fd, deadline_ns).is_err() {
            return None;
        }
        if let Some(idx) = self.find_by_tid(tid)
            && let Some(tcb) = self.task_mut(idx)
        {
            tcb.user_tls = cur_tls;
        }
        let plan = self.prepare_context_switch(cpu_id, Some(tid));
        if plan.is_none() {
            self.restore_current_running_tid(cpu_id, tid);
            return None;
        }
        plan
    }

    /// Blocks `tid` waiting for NIC RX activity on `iface_idx` (`BlockedNetRx`, M2b hook).
    pub fn block_on_net_rx(&mut self, tid: Tid, iface_idx: usize) -> Result<(), HalError> {
        self.block_tid_with_state(tid, TaskState::BlockedNetRx(iface_idx))
    }

    /// Arms a preemptive `BlockedNetRx(iface_idx)` block on `tid` while marking
    /// `switching_away = true` (when `arch_ctx_ptr != 0`) so peer CPUs cannot pick `tid`
    /// during an unlocked readiness re-check before `prepare_context_switch` or
    /// `restore_current_running_tid` runs.
    pub fn arm_net_rx_block(
        &mut self,
        _cpu_id: u16,
        tid: Tid,
        iface_idx: usize,
        cur_tls: u64,
    ) -> bool {
        if !self.is_preemptive_mode() {
            return false;
        }
        if self.block_on_net_rx(tid, iface_idx).is_err() {
            return false;
        }
        if let Some(idx) = self.find_by_tid(tid)
            && let Some(tcb) = self.task_mut(idx)
        {
            tcb.user_tls = cur_tls;
            if tcb.arch_ctx_ptr != 0 {
                tcb.switching_away = true;
            }
        }
        true
    }

    /// Atomically blocks `tid` on `BlockedNetRx(iface_idx)` and prepares the outgoing
    /// `SwitchPlan` under a single `SCHEDULER` lock acquisition (zero drop-lock window).
    pub fn commit_net_rx_block(
        &mut self,
        cpu_id: u16,
        tid: Tid,
        iface_idx: usize,
        cur_tls: u64,
    ) -> Option<super::SwitchPlan> {
        if !self.arm_net_rx_block(cpu_id, tid, iface_idx, cur_tls) {
            return None;
        }
        let plan = self.prepare_context_switch(cpu_id, Some(tid));
        if plan.is_none() {
            self.restore_current_running_tid(cpu_id, tid);
        }
        plan
    }

    /// Wakes all tasks blocked on `BlockedNetRx(iface_idx)` in FIFO order.
    pub fn wake_net_rx(&mut self, iface_idx: usize) -> usize {
        let cap = self.allocated_task_len();
        self.wake_matching_irq(|s| *s == TaskState::BlockedNetRx(iface_idx), cap)
    }

    /// Blocks `tid` waiting for NIC TX completion on `iface_idx` (`BlockedNetTx`, M2b hook).
    pub fn block_on_net_tx(&mut self, tid: Tid, iface_idx: usize) -> Result<(), HalError> {
        self.block_tid_with_state(tid, TaskState::BlockedNetTx(iface_idx))
    }

    /// Wakes all tasks blocked on `BlockedNetTx(iface_idx)` in FIFO order.
    pub fn wake_net_tx(&mut self, iface_idx: usize) -> usize {
        let cap = self.allocated_task_len();
        self.wake_matching_irq(|s| *s == TaskState::BlockedNetTx(iface_idx), cap)
    }

    /// Returns `true` if any task is currently blocked waiting on `epoll` or network RX/port readiness.
    pub fn has_net_or_epoll_waiters(&self) -> bool {
        let total = self.allocated_task_len();
        (0..total).any(|i| {
            matches!(
                self.task_at(i).state,
                TaskState::BlockedEpoll(_)
                    | TaskState::BlockedNetRx(_)
                    | TaskState::BlockedNetPort { .. }
            )
        })
    }

    /// Returns the soonest sub-10ms wakeup deadline across grace windows, timed sleeps, epoll/futex waits,
    /// and mid-`RUN_TO_PARITY` slice-end preemption targets on `cpu_id`.
    pub fn next_subtick_deadline_ns(&self, cpu_id: u16, now_ns: u64) -> Option<u64> {
        let mut soonest = self
            .active_grace_deadline_ns(cpu_id)
            .filter(|&dl| dl > now_ns && dl - now_ns < 10_000_000);
        let total = self.allocated_task_len();
        for idx in 0..total {
            let dl_opt = match self.task_at(idx).state {
                TaskState::BlockedSleep { wake_ns } => Some(wake_ns),
                TaskState::BlockedEpoll(_) => self.task_at(idx).epoll_deadline_ns,
                TaskState::BlockedFutex { .. } => self.task_at(idx).futex_deadline_ns,
                _ => None,
            };
            if let Some(dl) = dl_opt
                && dl > now_ns
                && dl - now_ns < 10_000_000
                && self.is_task_eligible_on_cpu(idx, cpu_id)
            {
                soonest = Some(soonest.map_or(dl, |p| p.min(dl)));
            }
        }
        let cpu = cpu_id as usize;
        if cpu < self.topology.num_cores()
            && let Some(cur_idx) = self.current_per_cpu[cpu]
            && self.vruntime_scheduling
        {
            let cur = self.task_at(cur_idx);
            let parity_floor =
                if cur.parity_floor_ns > 0 { cur.parity_floor_ns } else { self.base_slice_ns };
            if cur.state == TaskState::Running
                && cur.sync_spawn_depth == 0
                && !cur.grace_active
                && cur.slice_run_ns < parity_floor
            {
                let rem = parity_floor - cur.slice_run_ns;
                if rem < 10_000_000
                    && (0..total).any(|i| {
                        let c = self.task_at(i);
                        c.state == TaskState::Ready
                            && !c.switching_away
                            && self.is_task_eligible_on_cpu(i, cpu_id)
                            && (c.priority > cur.priority
                                || (c.priority == cur.priority && c.vdeadline_ns < cur.vdeadline_ns))
                    })
                {
                    let dl = now_ns.saturating_add(rem);
                    soonest = Some(soonest.map_or(dl, |p| p.min(dl)));
                }
            }
        }
        soonest
    }
}
