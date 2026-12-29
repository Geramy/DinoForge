use super::Scheduler;
use super::topology::MAX_CORES;
use super::types::{SwitchPlan, TaskState, Tid};
use alloc::sync::Arc;
use kernel_hal::TaskContext;

impl<C: TaskContext> Scheduler<C> {
    /// Prepares a preemptive or blocking context switch on `cpu_id`.
    ///
    /// - `from_tid`: optional blocked/exiting task that just left `current_per_cpu[cpu_id]`.
    ///   When `Some`, marks that task `switching_away = true` until the destination completes
    ///   `finish_context_switch(cpu_id)` so no other CPU can race on its kernel stack.
    /// - Returns `Some(SwitchPlan)` if a switch target (or idle target if `from_tid` left)
    ///   is needed, or `None` if the current task should keep running.
    pub fn prepare_context_switch(
        &mut self,
        cpu_id: u16,
        from_tid: Option<Tid>,
    ) -> Option<SwitchPlan> {
        let cpu = cpu_id as usize;
        if cpu >= MAX_CORES {
            return None;
        }
        let prev_idx = match from_tid {
            Some(tid) => self.find_by_tid(tid),
            None => self.current_per_cpu[cpu],
        };
        if from_tid.is_none() && prev_idx.is_none() {
            return None;
        }
        if let Some(p) = prev_idx
            && (self.task_at(p).arch_ctx_ptr == 0 || self.task_at(p).sync_spawn_depth > 0)
        {
            if !matches!(self.task_at(p).state, TaskState::Free | TaskState::Exited(_))
                && (self.current_per_cpu[cpu] != Some(p)
                    || self.task_at(p).state != TaskState::Running)
            {
                let tid = self.task_at(p).tid;
                self.restore_current_running_tid(cpu_id, tid);
            }
            return None;
        }
        let next_idx = self.pick_next(cpu_id);

        if prev_idx == next_idx && prev_idx.is_some() {
            if let Some(p) = prev_idx
                && !matches!(self.task_at(p).state, TaskState::Free | TaskState::Exited(_))
                && (self.current_per_cpu[cpu] != Some(p)
                    || self.task_at(p).state != TaskState::Running)
            {
                let tid = self.task_at(p).tid;
                self.restore_current_running_tid(cpu_id, tid);
            }
            return None;
        }
        if prev_idx.is_none() && next_idx.is_none() {
            return None;
        }
        if from_tid.is_none()
            && next_idx.is_none()
            && let Some(p) = prev_idx
            && self.task_at(p).state == TaskState::Ready
            && !self.task_at(p).switching_away
            && self.is_task_eligible_on_cpu(p, cpu_id)
        {
            let t = self.task_at_mut(p);
            t.state = TaskState::Running;
            t.running_on_cpu = Some(cpu_id);
            t.quantum_ticks = t.base_quantum_ticks;
            self.current_per_cpu[cpu] = Some(p);
            return None;
        }

        let old_ctx_ptr = prev_idx.map(|i| self.task_at(i).arch_ctx_ptr).unwrap_or(0);
        let old_simd_dirty = prev_idx.is_some_and(|i| self.task_at(i).simd_dirty);
        if prev_idx.is_some() && old_ctx_ptr == 0 {
            self.rollback_aborted_pick(cpu_id, true, prev_idx, next_idx);
            return None;
        }
        if let Some(n) = next_idx
            && self.task_at(n).arch_ctx_ptr == 0
        {
            self.rollback_aborted_pick(cpu_id, true, prev_idx, next_idx);
            return None;
        }
        if let Some(p) = prev_idx {
            let pt = self.task_at_mut(p);
            let keep_woken =
                from_tid.is_some() && pt.state == TaskState::Ready && pt.woken_while_switching;
            pt.switching_away = true;
            if !keep_woken {
                pt.woken_while_switching = false;
            }
            pt.running_on_cpu = None;
            self.pending_clear_switch[cpu] = Some(p);
        }

        if let Some(n) = next_idx {
            let new_ctx_ptr = self.task_at(n).arch_ctx_ptr;
            let t = self.task_at(n);
            Some(SwitchPlan {
                prev_idx,
                next_idx: Some(n),
                old_ctx_ptr,
                new_ctx_ptr,
                new_mm: t.mm.as_ref().map(Arc::clone),
                new_user_tls: t.user_tls,
                new_is_user_task: t.is_user_task,
                new_pid: t.pid.0,
                old_simd_dirty,
                new_simd_dirty: t.simd_dirty,
                lazy_simd_switch: false,
            })
        } else {
            // No runnable task on `cpu_id`: caller switches from `old_ctx_ptr` to CPU idle ctx.
            Some(SwitchPlan {
                prev_idx,
                next_idx: None,
                old_ctx_ptr,
                new_ctx_ptr: 0,
                new_mm: None,
                new_user_tls: 0,
                new_is_user_task: false,
                new_pid: 0,
                old_simd_dirty,
                new_simd_dirty: false,
                lazy_simd_switch: false,
            })
        }
    }

    /// Picks a runnable task for an idle secondary CPU (`current_per_cpu[cpu_id]` is `None`),
    /// returning a `SwitchPlan` whose caller supplies its per-CPU idle context as `fallback_old_ctx`.
    pub fn prepare_idle_switch(&mut self, cpu_id: u16) -> Option<SwitchPlan> {
        let cpu = cpu_id as usize;
        if cpu >= MAX_CORES || self.current_per_cpu[cpu].is_some() {
            return None;
        }
        let n = self.pick_next(cpu_id)?;
        let new_ctx_ptr = self.task_at(n).arch_ctx_ptr;
        if new_ctx_ptr == 0 || self.task_at(n).switching_away {
            self.rollback_aborted_pick(cpu_id, false, None, Some(n));
            return None;
        }
        let t = self.task_at(n);
        Some(SwitchPlan {
            prev_idx: None,
            next_idx: Some(n),
            old_ctx_ptr: 0,
            new_ctx_ptr,
            new_mm: t.mm.as_ref().map(Arc::clone),
            new_user_tls: t.user_tls,
            new_is_user_task: t.is_user_task,
            new_pid: t.pid.0,
            old_simd_dirty: false,
            new_simd_dirty: t.simd_dirty,
            lazy_simd_switch: false,
        })
    }

    /// Clears the `switching_away` guard after `A::switch_context` completes on `cpu_id`.
    /// - If the outgoing task already exited, re-runs `wake_thread_join` / `wake_task_wait`.
    /// - If another CPU woke the outgoing task (`TaskState::Ready`) while `switching_away == true`,
    ///   routes it now so it is never stranded unscheduled.
    ///
    /// Returns `true` ONLY if this completion newly routed a deferred wakeup or exit waiter
    /// onto another CPU (`!= cpu_id`), preventing idle APs from re-broadcasting stale flags.
    pub fn finish_context_switch(&mut self, cpu_id: u16) -> bool {
        let cpu = cpu_id as usize;
        if cpu >= MAX_CORES {
            return false;
        }
        let mut wake_other = false;
        if let Some(prev_idx) = self.pending_clear_switch[cpu].take()
            && prev_idx < self.allocated_task_len()
        {
            let woken_deferred = {
                let t = self.task_at_mut(prev_idx);
                t.switching_away = false;
                core::mem::take(&mut t.woken_while_switching)
            };
            match self.task_at(prev_idx).state {
                TaskState::Exited(_) => {
                    let woken = if self.task_at(prev_idx).is_thread {
                        let tid = self.task_at(prev_idx).tid.0;
                        self.wake_thread_join(tid)
                    } else {
                        let pid = self.task_at(prev_idx).pid.0;
                        self.wake_task_wait(pid)
                    };
                    if woken > 0 {
                        wake_other = (0..self.topology.num_cores())
                            .any(|c| c != cpu && self.need_resched[c]);
                    }
                }
                TaskState::Ready if woken_deferred => {
                    let is_urgent = {
                        let t = self.task_at(prev_idx);
                        t.is_realtime_or_ui
                            || t.priority >= super::RT_URGENT_PRIORITY_THRESHOLD
                            || t.irq_front_boost
                    };
                    let mut targeted = 0u64;
                    let routed = self.route_woken_task(prev_idx, is_urgent, &mut targeted);
                    if routed {
                        wake_other = (targeted & !(1u64 << cpu)) != 0;
                    }
                    if !routed
                        && cpu < self.topology.num_cores()
                        && self.current_per_cpu[cpu].is_none()
                        && self.is_task_eligible_on_cpu(prev_idx, cpu_id)
                    {
                        self.need_resched[cpu] = true;
                    }
                }
                _ => {}
            }
        }
        wake_other
    }

    fn rollback_aborted_pick(
        &mut self,
        cpu_id: u16,
        restore_prev_running: bool,
        prev_idx: Option<usize>,
        next_idx: Option<usize>,
    ) {
        let cpu = cpu_id as usize;
        if let Some(n) = next_idx {
            if self.task_at(n).state == TaskState::Running
                && self.task_at(n).running_on_cpu == Some(cpu_id)
            {
                let nt = self.task_at_mut(n);
                nt.state = TaskState::Ready;
                nt.running_on_cpu = None;
            }
            if self.current_per_cpu[cpu] == Some(n) {
                self.current_per_cpu[cpu] = None;
            }
        }
        if restore_prev_running
            && let Some(p) = prev_idx
            && !matches!(self.task_at(p).state, TaskState::Free | TaskState::Exited(_))
        {
            let pt = self.task_at_mut(p);
            pt.state = TaskState::Running;
            pt.running_on_cpu = Some(cpu_id);
            pt.switching_away = false;
            self.current_per_cpu[cpu] = Some(p);
        }
        self.pending_clear_switch[cpu] = None;
        self.refresh_cpu_summary(cpu_id);
    }
}
