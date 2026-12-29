use super::Scheduler;
use super::topology::MAX_CORES;
use super::types::{TaskControlBlock, TaskState, Tid};
use kernel_hal::{HalError, TaskContext};

impl<C: TaskContext> Scheduler<C> {
    pub(super) fn block_tid_with_state(&mut self, tid: Tid, new_state: TaskState) -> Result<(), HalError> {
        let total = self.allocated_task_len();
        let idx = (0..total)
            .find(|&i| {
                let t = self.task_at(i);
                t.tid == tid && !matches!(t.state, TaskState::Free | TaskState::Exited(_))
            })
            .ok_or(HalError::Unsupported)?;
        if self.task_at(idx).sync_spawn_depth > 0 {
            return Err(HalError::Unsupported);
        }
        self.record_sleep_lag(idx);
        let mut cleared_cpu: Option<u16> = None;
        if let Some(cpu) = self.task_at_mut(idx).running_on_cpu.take() {
            if self.current_per_cpu[cpu as usize] == Some(idx) {
                self.current_per_cpu[cpu as usize] = None;
                self.need_resched[cpu as usize] = true;
                cleared_cpu = Some(cpu);
            }
        }
        let seq = self.alloc_wait_seq();
        let t = self.task_at_mut(idx);
        t.state = new_state;
        t.epoll_deadline_ns = None;
        t.futex_deadline_ns = None;
        t.futex_timed_out = false;
        t.wait_order = seq;
        if let Some(cpu) = cleared_cpu {
            self.refresh_cpu_summary(cpu);
        }
        Ok(())
    }

    pub(super) fn wake_matching<F>(&mut self, mut pred: F, max_wake: usize) -> usize
    where
        F: FnMut(&TaskState) -> bool,
    {
        self.wake_matching_tcb(|t| pred(&t.state), max_wake)
    }

    pub(super) fn wake_matching_tcb<F>(&mut self, mut pred: F, max_wake: usize) -> usize
    where
        F: FnMut(&TaskControlBlock<C>) -> bool,
    {
        let mut woken = 0usize;
        let mut targeted_mask = 0u64;
        let total = self.allocated_task_len();
        while woken < max_wake {
            let mut oldest: Option<usize> = None;
            for idx in 0..total {
                if pred(self.task_at(idx)) {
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
            self.place_woken_eevdf(idx);
            let (is_urgent, switching) = {
                let t = self.task_at_mut(idx);
                t.state = TaskState::Ready;
                t.epoll_deadline_ns = None;
                t.futex_key = 0;
                t.futex_deadline_ns = None;
                t.futex_timed_out = false;
                t.quantum_ticks = t.base_quantum_ticks;
                t.rr_order = rr;
                if t.switching_away {
                    t.woken_while_switching = true;
                }
                (
                    t.is_realtime_or_ui || t.priority >= super::RT_URGENT_PRIORITY_THRESHOLD,
                    t.switching_away,
                )
            };
            if !switching {
                let _ = self.route_woken_task(idx, is_urgent, &mut targeted_mask);
            }
            woken += 1;
        }
        woken
    }

    pub(super) fn wake_matching_irq<F>(&mut self, mut pred: F, max_wake: usize) -> usize
    where
        F: FnMut(&TaskState) -> bool,
    {
        let mut woken = 0usize;
        let mut batch_pos = [0usize; MAX_CORES];
        let total = self.allocated_task_len();
        while woken < max_wake {
            let mut oldest: Option<usize> = None;
            for idx in 0..total {
                if pred(&self.task_at(idx).state) {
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
            self.place_woken_eevdf(idx);
            let switching = {
                let t = self.task_at_mut(idx);
                t.state = TaskState::Ready;
                t.epoll_deadline_ns = None;
                t.futex_deadline_ns = None;
                t.futex_timed_out = false;
                t.quantum_ticks = t.base_quantum_ticks;
                t.rr_order = rr;
                if t.switching_away {
                    t.irq_front_boost = true;
                    t.woken_while_switching = true;
                }
                t.switching_away
            };
            if !switching {
                self.dispatch_card_irq_to_target(idx, false, &mut batch_pos);
            }
            woken += 1;
        }
        woken
    }

    /// Real Futex Wait with optional key and monotonic nanosecond deadline: atomically compares
    /// `current_val == expected_val` and blocks `tid` in `TaskState::BlockedFutex { addr }`
    /// with `futex_key = futex_key` and `futex_deadline_ns = deadline_ns` when equal.
    pub fn futex_wait_timeout_keyed(
        &mut self,
        tid: Tid,
        addr: u64,
        futex_key: u64,
        current_val: u32,
        expected_val: u32,
        deadline_ns: Option<u64>,
    ) -> Result<bool, HalError> {
        let total = self.allocated_task_len();
        let idx = (0..total)
            .find(|&i| {
                let t = self.task_at(i);
                t.tid == tid && !matches!(t.state, TaskState::Free | TaskState::Exited(_))
            })
            .ok_or(HalError::Unsupported)?;

        if current_val != expected_val {
            return Ok(false);
        }
        if self.task_at(idx).sync_spawn_depth > 0 {
            return Err(HalError::Unsupported);
        }

        self.record_sleep_lag(idx);
        if let Some(cpu) = self.task_at_mut(idx).running_on_cpu.take() {
            if self.current_per_cpu[cpu as usize] == Some(idx) {
                self.current_per_cpu[cpu as usize] = None;
                self.need_resched[cpu as usize] = true;
            }
        }
        let seq = self.alloc_wait_seq();
        let t = self.task_at_mut(idx);
        t.state = TaskState::BlockedFutex { addr };
        t.epoll_deadline_ns = None;
        t.futex_key = futex_key;
        t.futex_deadline_ns = deadline_ns;
        t.futex_timed_out = false;
        t.wait_order = seq;
        Ok(true)
    }

    /// Real Futex Wait with optional nanosecond deadline (`futex_key = 0`).
    pub fn futex_wait_timeout(
        &mut self,
        tid: Tid,
        addr: u64,
        current_val: u32,
        expected_val: u32,
        deadline_ns: Option<u64>,
    ) -> Result<bool, HalError> {
        self.futex_wait_timeout_keyed(tid, addr, 0, current_val, expected_val, deadline_ns)
    }

    /// Real Futex Wait: atomically compares `current_val == expected_val` and blocks `tid` in
    /// `TaskState::BlockedFutex { addr }` when equal.
    pub fn futex_wait(
        &mut self,
        tid: Tid,
        addr: u64,
        current_val: u32,
        expected_val: u32,
    ) -> Result<bool, HalError> {
        self.futex_wait_timeout_keyed(tid, addr, 0, current_val, expected_val, None)
    }

    /// Consumes and returns whether `tid`'s last `futex_wait_timeout` expired via timer interrupt.
    pub fn take_futex_timed_out(&mut self, tid: Tid) -> bool {
        if let Some(idx) = self.find_by_tid(tid) {
            core::mem::take(&mut self.task_at_mut(idx).futex_timed_out)
        } else {
            false
        }
    }

    /// Real Futex Wake scoped by `futex_key` (when non-zero; `0` matches any key at `addr`):
    /// wakes up to `max_wake` tasks waiting on `addr` in strict FIFO order,
    /// transitioning them to `TaskState::Ready`. Returns the exact count woken.
    pub fn futex_wake_keyed(&mut self, addr: u64, futex_key: u64, max_wake: usize) -> usize {
        self.wake_matching_tcb(
            |t| {
                t.state == TaskState::BlockedFutex { addr }
                    && (futex_key == 0 || t.futex_key == futex_key)
            },
            max_wake,
        )
    }

    /// Real Futex Wake: wakes up to `max_wake` tasks waiting on `addr` in strict FIFO order,
    /// transitioning them to `TaskState::Ready`. Returns the exact count woken.
    pub fn futex_wake(&mut self, addr: u64, max_wake: usize) -> usize {
        self.futex_wake_keyed(addr, 0, max_wake)
    }

    /// Blocks `tid` waiting for IPC activity on `channel_id`.
    pub fn block_on_ipc(&mut self, tid: Tid, channel_id: u32) -> Result<(), HalError> {
        self.block_tid_with_state(tid, TaskState::BlockedIpc { channel_id })
    }

    /// Atomically blocks `tid` on `BlockedIpc { channel_id }` and prepares the outgoing
    /// `SwitchPlan` under a single `SCHEDULER` lock acquisition (zero drop-lock window).
    pub fn commit_ipc_block(
        &mut self,
        cpu_id: u16,
        tid: Tid,
        channel_id: u32,
        cur_tls: u64,
    ) -> Option<super::SwitchPlan> {
        if !self.is_preemptive_mode() {
            return None;
        }
        if self.block_on_ipc(tid, channel_id).is_err() {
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
        }
        plan
    }

    /// Explicitly restores `tid` as the running task on `cpu_id` when a blocking
    /// attempt aborts before a context switch occurs (without calling `pick_next`).
    pub fn restore_current_running_tid(&mut self, cpu_id: u16, tid: Tid) {
        let cpu = cpu_id as usize;
        if cpu >= MAX_CORES {
            return;
        }
        let Some(idx) = self.find_by_tid(tid) else {
            return;
        };
        if let Some(other_idx) = self.current_per_cpu[cpu]
            && other_idx != idx
            && self.task_at(other_idx).state == TaskState::Running
            && self.task_at(other_idx).running_on_cpu == Some(cpu_id)
        {
            let other = self.task_at_mut(other_idx);
            other.state = TaskState::Ready;
            other.running_on_cpu = None;
        }
        let t = self.task_at_mut(idx);
        t.state = TaskState::Running;
        t.running_on_cpu = Some(cpu_id);
        t.switching_away = false;
        t.woken_while_switching = false;
        t.epoll_deadline_ns = None;
        t.futex_key = 0;
        t.futex_deadline_ns = None;
        t.futex_timed_out = false;
        for rq in &mut self.local_rq {
            rq.remove(idx);
        }
        self.current_per_cpu[cpu] = Some(idx);
        self.need_resched[cpu] = false;
        self.pending_clear_switch[cpu] = None;
        self.refresh_cpu_summary(cpu_id);
    }

    /// Wakes up to `max_wake` tasks blocked on `channel_id` in FIFO order.
    pub fn wake_ipc_waiters(&mut self, channel_id: u32, max_wake: usize) -> usize {
        self.wake_matching(|s| *s == TaskState::BlockedIpc { channel_id }, max_wake)
    }

    /// Blocks `waiter_tid` until `target_tid` exits (`ThreadJoin`).
    pub fn block_on_thread_join(&mut self, waiter_tid: Tid, target_tid: u32) -> Result<(), HalError> {
        self.block_tid_with_state(waiter_tid, TaskState::BlockedThreadJoin { target_tid })
    }

    /// Wakes all waiters blocked on `target_tid` (`ThreadJoin`).
    pub fn wake_thread_join(&mut self, target_tid: u32) -> usize {
        let cap = self.allocated_task_len();
        self.wake_matching(|s| *s == TaskState::BlockedThreadJoin { target_tid }, cap)
    }

    /// Blocks `waiter_tid` until `target_pid` (or any child if `target_pid == 0`) exits (`TaskWait`).
    pub fn block_on_task_wait(&mut self, waiter_tid: Tid, target_pid: u32) -> Result<(), HalError> {
        self.block_tid_with_state(waiter_tid, TaskState::BlockedTaskWait { target_pid })
    }

    /// Wakes all waiters blocked on `exited_pid` or `target_pid == 0` (`TaskWait`).
    pub fn wake_task_wait(&mut self, exited_pid: u32) -> usize {
        let cap = self.allocated_task_len();
        self.wake_matching(
            |s| {
                matches!(
                    *s,
                    TaskState::BlockedTaskWait { target_pid }
                        if target_pid == exited_pid || target_pid == 0
                )
            },
            cap,
        )
    }
}
