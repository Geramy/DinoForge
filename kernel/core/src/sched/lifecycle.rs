use super::topology::{CoreLease, MAX_CORES};
use super::types::{Pid, SwitchPlan, TaskControlBlock, TaskState, Tid};
use super::Scheduler;
use kernel_hal::TaskContext;
use runtime_abi::sched::{
    PREEMPT_CTL_SPIN_WAIT, PREEMPT_REQ_NONE, PreemptControlPage, YIELD_SAFE_POINT_EXIT_CRITICAL,
};

impl<C: TaskContext> Scheduler<C> {
    /// Cooperative `SyscallNr::YieldSafePoint` (`127`) transition on `cpu_id`.
    ///
    /// Charges exact elapsed ns (including any grace window ns) to `vruntime_ns`, clears
    /// `PREEMPT_REQUESTED` / grace deadlines cleanly without accruing abuse strikes, and
    /// prepares a minimal-frame `SwitchPlan` that skips full SIMD bank save/restore when
    /// `simd_dirty == false` and `hw_simd_dirty == false`.
    pub fn yield_safe_point_on(
        &mut self,
        cpu_id: u16,
        now_ns: u64,
        flags: u64,
        safe_point_pc: u64,
        hw_simd_dirty: bool,
    ) -> Option<SwitchPlan> {
        self.vruntime_scheduling = true;
        let cpu = cpu_id as usize;
        if cpu >= MAX_CORES {
            return None;
        }
        if now_ns > self.last_clock_ns {
            self.last_clock_ns = now_ns;
        }
        let cur_idx = self.current_per_cpu[cpu]?;
        if self.task_at(cur_idx).state != TaskState::Running
            || self.task_at(cur_idx).sync_spawn_depth > 0
        {
            return None;
        }

        self.account_running_vruntime(cur_idx, now_ns);
        let old_simd_dirty = {
            let t = self.task_at_mut(cur_idx);
            if safe_point_pc != 0 {
                t.user_pc_sample = safe_point_pc;
            }
            t.grace_active = false;
            t.irq_ceiling_active = false;
            t.grace_start_ns = 0;
            t.grace_deadline_ns = 0;
            t.grace_extensions_used = 0;
            let ctl = t.preempt_ctl_mut();
            ctl.grace_deadline_ns = 0;
            unsafe {
                PreemptControlPage::atomic_store_preempt_requested(ctl, PREEMPT_REQ_NONE);
            }
            if (flags & YIELD_SAFE_POINT_EXIT_CRITICAL) != 0 {
                unsafe {
                    PreemptControlPage::atomic_store_in_critical_section(ctl, 0);
                }
            }
            ctl.yield_seq_hint = ctl.yield_seq_hint.wrapping_add(1);
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            t.coop_yield_count = t.coop_yield_count.saturating_add(1);
            let dirty = t.simd_dirty || hw_simd_dirty;
            if !dirty {
                t.lazy_simd_skipped_saves = t.lazy_simd_skipped_saves.saturating_add(1);
            }
            t.simd_dirty = dirty;
            dirty
        };

        let rr = self.alloc_rr_seq();
        let tid = self.task_at(cur_idx).tid;
        let (is_spin_wait, rem_slice) = {
            let t = self.task_at(cur_idx);
            let sw = t.spin_wait_active || (t.preempt_ctl_ref().flags & PREEMPT_CTL_SPIN_WAIT) != 0;
            let rem = t.slice_ns.saturating_sub(t.slice_run_ns).clamp(super::EEVDF_RT_SLICE_NS, self.base_slice_ns);
            (sw, rem)
        };
        {
            let t = self.task_at_mut(cur_idx);
            t.state = TaskState::Ready;
            t.running_on_cpu = None;
            t.slice_run_ns = 0;
            t.quantum_ticks = t.base_quantum_ticks;
            t.rr_order = rr;
        }
        self.refresh_vdeadline(cur_idx);
        self.current_per_cpu[cpu] = None;
        if is_spin_wait {
            self.donate_gap_ns[cpu] = rem_slice;
        }
        self.need_resched[cpu] = true;
        self.refresh_cpu_summary(cpu_id);

        let Some(mut plan) = self.prepare_context_switch(cpu_id, Some(tid)) else {
            self.restore_current_running_tid(cpu_id, tid);
            return None;
        };
        plan.old_simd_dirty = old_simd_dirty;
        plan.lazy_simd_switch = true;
        Some(plan)
    }

    /// Voluntarily yields the currently running task on CPU 0.
    pub fn yield_current(&mut self) {
        self.yield_current_on(0);
    }

    /// Voluntarily yields the currently running task on `cpu_id`.
    pub fn yield_current_on(&mut self, cpu_id: u16) {
        let cpu = cpu_id as usize;
        if cpu >= MAX_CORES {
            return;
        }
        if let Some(idx) = self.current_per_cpu[cpu] {
            if self.task_at(idx).sync_spawn_depth > 0 {
                return;
            }
            self.record_sleep_lag(idx);
            self.current_per_cpu[cpu] = None;
            if self.task_at(idx).state == TaskState::Running {
                let rr = self.alloc_rr_seq();
                let t = self.task_at_mut(idx);
                t.state = TaskState::Ready;
                t.running_on_cpu = None;
                t.slice_run_ns = 0;
                t.quantum_ticks = t.base_quantum_ticks;
                t.rr_order = rr;
            }
            self.refresh_vdeadline(idx);
            self.need_resched[cpu] = true;
            self.refresh_cpu_summary(cpu_id);
        }
    }

    /// Terminates the currently running task on CPU 0 with exit status `code`.
    pub fn exit_current(&mut self, code: isize) {
        self.exit_current_on(0, code);
    }

    /// Terminates the currently running task on `cpu_id` with exit status `code`,
    /// releasing any held exclusive `CoreLease`.
    pub fn exit_current_on(&mut self, cpu_id: u16, code: isize) {
        let cpu = cpu_id as usize;
        if cpu >= MAX_CORES {
            return;
        }
        if let Some(idx) = self.current_per_cpu[cpu].take() {
            if let Some(pinned) = self.task_at_mut(idx).pinned_core.take() {
                let pid_u = self.task_at(idx).pid.0 as usize;
                self.topology.release_lease(CoreLease {
                    core_id: pinned as usize,
                    task_id: pid_u,
                    nohz_full: true,
                });
            }
            let t = self.task_at_mut(idx);
            t.state = TaskState::Exited(code);
            t.running_on_cpu = None;
            self.need_resched[cpu] = true;
            self.refresh_cpu_summary(cpu_id);
        }
    }

    /// Blocks the currently running task on CPU 0 until `wake_ns`.
    pub fn sleep_until(&mut self, wake_ns: u64) {
        self.sleep_until_on(0, wake_ns);
    }

    /// Blocks the currently running task on `cpu_id` until `wake_ns`.
    pub fn sleep_until_on(&mut self, cpu_id: u16, wake_ns: u64) {
        let cpu = cpu_id as usize;
        if cpu >= MAX_CORES {
            return;
        }
        if let Some(idx) = self.current_per_cpu[cpu] {
            if self.task_at(idx).sync_spawn_depth > 0 {
                return;
            }
            self.record_sleep_lag(idx);
            self.current_per_cpu[cpu] = None;
            let t = self.task_at_mut(idx);
            t.state = TaskState::BlockedSleep { wake_ns };
            t.running_on_cpu = None;
            self.need_resched[cpu] = true;
            self.refresh_cpu_summary(cpu_id);
        }
    }

    /// Checks whether `pid` has exited; if so, reaps its TCB slot back to `Free` and returns
    /// its exit code.
    pub fn wait_pid(&mut self, pid: Pid) -> Option<isize> {
        let total = self.allocated_task_len();
        let has_main = (0..total).any(|i| {
            let t = self.task_at(i);
            t.state != TaskState::Free && t.pid == pid && !t.is_thread
        });
        let idx = if has_main {
            (0..total).find(|&i| {
                let t = self.task_at(i);
                t.pid == pid
                    && !t.is_thread
                    && !t.switching_away
                    && t.running_on_cpu.is_none()
                    && matches!(t.state, TaskState::Exited(_))
            })?
        } else {
            (0..total).find(|&i| {
                let t = self.task_at(i);
                t.pid == pid
                    && !t.switching_away
                    && t.running_on_cpu.is_none()
                    && matches!(t.state, TaskState::Exited(_))
            })?
        };
        if let TaskState::Exited(code) = self.task_at(idx).state {
            let t = self.task_at_mut(idx);
            t.release_owned_resources();
            *t = TaskControlBlock::free();
            Some(code)
        } else {
            None
        }
    }

    /// Checks whether `tid` has exited; if so, reaps its TCB slot back to `Free` and returns
    /// its exit value.
    pub fn wait_tid(&mut self, tid: Tid) -> Option<isize> {
        let total = self.allocated_task_len();
        let idx = (0..total).find(|&i| {
            let t = self.task_at(i);
            t.tid == tid
                && !t.switching_away
                && t.running_on_cpu.is_none()
                && matches!(t.state, TaskState::Exited(_))
        })?;
        if let TaskState::Exited(code) = self.task_at(idx).state {
            let t = self.task_at_mut(idx);
            t.release_owned_resources();
            *t = TaskControlBlock::free();
            Some(code)
        } else {
            None
        }
    }

    /// Marks a single thread `tid` as `Exited(code)` while preserving `running_on_cpu`
    /// if it is currently executing on a peer CPU, flagging `need_resched` on that core.
    pub fn exit_tid(&mut self, tid: Tid, code: isize) -> bool {
        let Some(idx) = self.find_by_tid(tid) else {
            return false;
        };
        if let Some(pinned) = self.task_at_mut(idx).pinned_core.take() {
            let pid_u = self.task_at(idx).pid.0 as usize;
            self.topology.release_lease(CoreLease {
                core_id: pinned as usize,
                task_id: pid_u,
                nohz_full: true,
            });
        }
        if let Some(cpu) = self.task_at(idx).running_on_cpu
            && (cpu as usize) < MAX_CORES
        {
            self.need_resched[cpu as usize] = true;
        }
        self.task_at_mut(idx).state = TaskState::Exited(code);
        let _ = self.wake_thread_join(tid.0);
        true
    }

    /// Marks all active threads belonging to `pid` as `Exited(code)` (for `KillSignal` / `exit_group`).
    /// Keeps `running_on_cpu` and `current_per_cpu[cpu]` intact for threads still executing on
    /// peer CPUs so they switch off safely before `reap_threads_for_pid` frees kernel stacks.
    /// Returns `true` if at least one task with `pid` existed.
    pub fn exit_pid(&mut self, pid: Pid, code: isize) -> bool {
        let mut found = false;
        let total = self.allocated_task_len();
        for idx in 0..total {
            if self.task_at(idx).state != TaskState::Free && self.task_at(idx).pid == pid {
                found = true;
                if let Some(pinned) = self.task_at_mut(idx).pinned_core.take() {
                    self.topology.release_lease(CoreLease {
                        core_id: pinned as usize,
                        task_id: pid.0 as usize,
                        nohz_full: true,
                    });
                }
                if let Some(cpu) = self.task_at(idx).running_on_cpu
                    && (cpu as usize) < MAX_CORES
                {
                    self.need_resched[cpu as usize] = true;
                }
                self.task_at_mut(idx).state = TaskState::Exited(code);
            }
        }
        if found {
            let _ = self.wake_task_wait(pid.0);
        }
        found
    }

    /// Returns `true` if any task owned by `pid` is currently executing on a CPU other than `self_cpu`.
    pub fn has_running_pid_on_other_cpu(&self, pid: Pid, self_cpu: u16) -> bool {
        let total = self.allocated_task_len();
        (0..total).any(|i| {
            let t = self.task_at(i);
            t.state != TaskState::Free
                && t.pid == pid
                && t.running_on_cpu.is_some_and(|c| c != self_cpu)
        })
    }

    /// Reaps all `is_thread` TCB slots owned by `pid`, returning `true` if any thread is still
    /// actively running or mid-context-switch on a CPU and needs another pass before page-table
    /// reclamation.
    pub fn reap_threads_for_pid(
        &mut self,
        pid: Pid,
        reaped_tids: &mut alloc::vec::Vec<u32>,
    ) -> bool {
        let mut pending = false;
        let total = self.allocated_task_len();
        for idx in 0..total {
            if self.task_at(idx).state == TaskState::Free
                || !self.task_at(idx).is_thread
                || self.task_at(idx).pid != pid
            {
                continue;
            }
            if self.task_at(idx).switching_away || self.task_at(idx).running_on_cpu.is_some() {
                if !matches!(self.task_at(idx).state, TaskState::Exited(_)) {
                    self.task_at_mut(idx).state = TaskState::Exited(-1);
                }
                pending = true;
                continue;
            }
            if let Some(pinned) = self.task_at_mut(idx).pinned_core.take() {
                self.topology.release_lease(CoreLease {
                    core_id: pinned as usize,
                    task_id: pid.0 as usize,
                    nohz_full: true,
                });
            }
            reaped_tids.push(self.task_at(idx).tid.0);
            let t = self.task_at_mut(idx);
            t.release_owned_resources();
            *t = TaskControlBlock::free();
        }
        pending
    }
}
