use super::topology::CoreRole;
use super::types::{SwitchPlan, TaskState, Tid};
use super::{
    EEVDF_RT_SLICE_NS, MAX_CORES, RT_URGENT_PRIORITY_THRESHOLD, Scheduler,
};
use crate::elf_audit::StaticWorkloadProfile;
use kernel_hal::TaskContext;
use runtime_abi::sched::{PREEMPT_USER_URGENT_LOCK, PreemptControlPage};

impl<C: TaskContext> Scheduler<C> {
    #[inline]
    pub(super) const fn eevdf_weight(priority: u8) -> u64 {
        1024u64 + (priority as u64) * 8
    }

    #[inline]
    pub(super) fn weighted_slice(delta_ns: u64, priority: u8) -> u64 {
        ((delta_ns as u128).saturating_mul(1024) / (Self::eevdf_weight(priority) as u128)) as u64
    }

    /// Computes EEVDF requested time-slice duration in nanoseconds for `idx`:
    /// - `750 us` for urgent RT / UI / Audio / Card-IRQ tasks
    /// - `12 ms` (`batch_slice_ns`) for CPU-bound / SIMD / background batch bursts
    /// - `3 ms` (`base_slice_ns`) for normal interactive tasks
    #[inline]
    pub(super) fn task_slice_ns(&self, idx: usize) -> u64 {
        let t = self.task_at(idx);
        if t.is_realtime_or_ui
            || t.priority >= RT_URGENT_PRIORITY_THRESHOLD
            || t.irq_front_boost
            || t.sched_profile
                .is_some_and(|p| p.profile == StaticWorkloadProfile::LatencyUi)
        {
            return EEVDF_RT_SLICE_NS;
        }
        let is_batch = t.sched_profile.is_some_and(|p| {
            matches!(
                p.profile,
                StaticWorkloadProfile::SimdDense | StaticWorkloadProfile::BackgroundStream
            )
        }) || (!t.is_realtime_or_ui && t.forced_preempt_count > t.coop_yield_count);
        if is_batch {
            self.batch_slice_ns.max(self.base_slice_ns)
        } else {
            self.base_slice_ns
        }
    }

    /// Refreshes `slice_ns` and virtual deadline `vdeadline_ns = vruntime_ns + weighted(slice_ns)`.
    #[inline]
    pub(super) fn refresh_vdeadline(&mut self, idx: usize) {
        let slice_ns = self.task_slice_ns(idx);
        let t = self.task_at_mut(idx);
        let w = Self::weighted_slice(slice_ns, t.priority).max(1);
        t.slice_ns = slice_ns;
        t.vdeadline_ns = t.vruntime_ns.saturating_add(w);
    }

    /// Mean `vruntime_ns` across active (`Ready` / `Running`) tasks for `DELAY_DEQUEUE` placement.
    pub(super) fn active_vruntime_mean(&self) -> u64 {
        let mut sum: u128 = 0;
        let mut cnt: u128 = 0;
        let total = self.allocated_task_len();
        for idx in 0..total {
            let t = self.task_at(idx);
            if matches!(t.state, TaskState::Ready | TaskState::Running) {
                sum = sum.saturating_add(t.vruntime_ns as u128);
                cnt += 1;
            }
        }
        if cnt == 0 {
            0
        } else {
            (sum / cnt) as u64
        }
    }

    /// Records clamped EEVDF lag (`vlag_ns` in `[-weighted_slice, +weighted_slice]`) when blocking
    /// (`DELAY_DEQUEUE`), preserving negative lag across micro-sleeps so rapid futex/poll
    /// ping-pongers cannot reset `vruntime` below running compute tasks.
    pub(super) fn record_sleep_lag(&mut self, idx: usize) {
        let avg_vr = self.active_vruntime_mean();
        let slice_ns = self.task_slice_ns(idx);
        let t = self.task_at_mut(idx);
        let max_lag = Self::weighted_slice(slice_ns, t.priority).max(1) as i128;
        let raw_lag = (avg_vr as i128) - (t.vruntime_ns as i128);
        t.vlag_ns = raw_lag.clamp(-max_lag, max_lag) as i64;
        t.slice_run_ns = 0;
    }

    /// Applies EEVDF `DELAY_DEQUEUE` placement and recomputes `vdeadline_ns` on wakeup.
    pub(super) fn place_woken_eevdf(&mut self, idx: usize) {
        let slice_ns = self.task_slice_ns(idx);
        let max_lag = Self::weighted_slice(slice_ns, self.task_at(idx).priority).max(1);
        if self.vruntime_scheduling {
            let avg_vr = self.active_vruntime_mean();
            let t = self.task_at_mut(idx);
            let vlag = t.vlag_ns;
            if vlag < 0 {
                let target = avg_vr.saturating_add((-vlag) as u64);
                t.vruntime_ns = t.vruntime_ns.max(target);
            } else {
                let floor_vr = avg_vr.saturating_sub(max_lag);
                let placed = if t.vruntime_ns < floor_vr {
                    floor_vr
                } else {
                    t.vruntime_ns.min(avg_vr)
                };
                t.vruntime_ns = placed;
            }
        }
        let t = self.task_at_mut(idx);
        t.slice_ns = slice_ns;
        t.slice_run_ns = 0;
        t.vdeadline_ns = t.vruntime_ns.saturating_add(max_lag);
        t.vlag_ns = 0;
    }

    /// Returns `true` if `woken_idx` may preempt `cur_idx` on wake under EEVDF `RUN_TO_PARITY`:
    /// - Strictly higher priority always preempts.
    /// - Equal-priority urgent RT/UI/Audio/Card-IRQ tasks preempt immediately on earlier deadline
    ///   (or against non-RT tasks), preserving `<= 15 us` IRQ latency.
    /// - Equal-priority normal wakeups must NOT preempt `cur_idx` before it completes `base_slice_ns`
    ///   (`3 ms`) unless its quantum expired or `run_to_parity` is disabled.
    pub(super) fn can_wakeup_preempt(&self, woken_idx: usize, cur_idx: usize) -> bool {
        let w = self.task_at(woken_idx);
        let c = self.task_at(cur_idx);
        if w.priority > c.priority {
            return true;
        }
        if w.priority < c.priority {
            return false;
        }
        let w_urgent =
            w.is_realtime_or_ui || w.priority >= RT_URGENT_PRIORITY_THRESHOLD || w.irq_front_boost;
        if w_urgent {
            return w.priority > c.priority
                || !c.is_realtime_or_ui
                || w.vdeadline_ns <= c.vdeadline_ns;
        }
        if c.quantum_ticks == 0 {
            return true;
        }
        let parity_floor = if c.parity_floor_ns > 0 {
            c.parity_floor_ns
        } else {
            self.base_slice_ns
        };
        if self.run_to_parity && c.slice_run_ns < parity_floor {
            return false;
        }
        w.vdeadline_ns < c.vdeadline_ns
            || (self.vruntime_scheduling && w.vruntime_ns < c.vruntime_ns)
    }

    /// Routes a single woken task to **at most 1** eligible CPU (idle core first, else the single
    /// most-deferrable / latest-deadline preemptible core), avoiding multi-CPU thundering-herd
    /// `need_resched` storms. `targeted_mask` spreads multi-task wakes across distinct CPUs.
    pub(super) fn route_woken_task(
        &mut self,
        woken_idx: usize,
        is_urgent: bool,
        targeted_mask: &mut u64,
    ) -> bool {
        let num_cores = self.topology.num_cores().min(MAX_CORES);
        let warm_cpu = self.task_at(woken_idx).last_cpu;
        let w_urgent = is_urgent
            || self.task_at(woken_idx).is_realtime_or_ui
            || self.task_at(woken_idx).priority >= RT_URGENT_PRIORITY_THRESHOLD;

        // Pass 1: Prefer a single eligible idle CPU (spread across untargeted cores, warm cache).
        let mut best_idle: Option<(usize, u8)> = None;
        for cpu in 0..num_cores {
            if !self.is_task_eligible_on_cpu(woken_idx, cpu as u16)
                || self.current_per_cpu[cpu].is_some()
            {
                continue;
            }
            let untargeted = ((*targeted_mask >> cpu) & 1) == 0;
            let warm = warm_cpu == Some(cpu as u16);
            let idle_resched = !self.need_resched[cpu];
            let rank = ((untargeted as u8) << 2) | ((warm as u8) << 1) | (idle_resched as u8);
            if best_idle.is_none_or(|(_, br)| rank > br) {
                best_idle = Some((cpu, rank));
            }
        }
        if let Some((cpu, _)) = best_idle {
            self.need_resched[cpu] = true;
            *targeted_mask |= 1u64 << cpu;
            return true;
        }

        // Pass 2: Pick at most 1 eligible busy CPU whose running task is most-deferrable.
        let mut best_busy: Option<(usize, usize, u8, u8, u64, bool)> = None;
        for cpu in 0..num_cores {
            if !self.is_task_eligible_on_cpu(woken_idx, cpu as u16) {
                continue;
            }
            let Some(cur_idx) = self.current_per_cpu[cpu] else {
                continue;
            };
            if self.task_at(cur_idx).state != TaskState::Running
                || self.task_at(cur_idx).sync_spawn_depth > 0
                || !self.can_wakeup_preempt(woken_idx, cur_idx)
            {
                continue;
            }
            let untargeted = ((*targeted_mask >> cpu) & 1) as u8 ^ 1;
            let cur_prio = self.task_at(cur_idx).priority;
            let cur_vdl = self.task_at(cur_idx).vdeadline_ns;
            let warm = warm_cpu == Some(cpu as u16);
            let better = match best_busy {
                None => true,
                Some((_, _, bu, bp, bdl, bwarm)) => {
                    if untargeted != bu {
                        untargeted > bu
                    } else if cur_prio != bp {
                        cur_prio < bp
                    } else if cur_vdl != bdl {
                        cur_vdl > bdl
                    } else {
                        warm && !bwarm
                    }
                }
            };
            if better {
                best_busy = Some((cpu, cur_idx, untargeted, cur_prio, cur_vdl, warm));
            }
        }

        if let Some((cpu, cur_idx, _, _, _, _)) = best_busy {
            if w_urgent {
                self.cancel_grace_for_urgent_wakeup(cpu, cur_idx);
            } else {
                self.need_resched[cpu] = true;
            }
            *targeted_mask |= 1u64 << cpu;
            return true;
        }
        false
    }

    /// Counts online, non-leased CPUs other than `cpu_id` that are currently idle and can
    /// accept a sleeper upon wakeup.
    pub(super) fn other_idle_core_count(&self, cpu_id: u16) -> usize {
        let num_cores = self.topology.num_cores().min(MAX_CORES);
        let mut idle = 0usize;
        for cpu in 0..num_cores {
            if cpu == cpu_id as usize {
                continue;
            }
            if matches!(
                self.topology.role(cpu),
                CoreRole::SharedUser | CoreRole::KernelHousekeeping
            ) && self.current_per_cpu[cpu].is_none()
            {
                idle += 1;
            }
        }
        idle
    }

    /// Computes upcoming sleep slack `(T_slack, is_urgent)` across eligible `BlockedSleep`,
    /// timed `BlockedFutex`, and timed `BlockedEpoll` waiters when `T_slack < batch_slice_ns`.
    pub(super) fn soonest_sleep_slack_info(
        &self,
        cpu_id: u16,
        now_ns: u64,
    ) -> Option<(u64, bool)> {
        let mut soonest: Option<(u64, bool)> = None;
        let total = self.allocated_task_len();
        for idx in 0..total {
            let t = self.task_at(idx);
            let dl_opt = match t.state {
                TaskState::BlockedSleep { wake_ns } => Some(wake_ns),
                TaskState::BlockedFutex { .. } => t.futex_deadline_ns,
                TaskState::BlockedEpoll(_) => t.epoll_deadline_ns,
                _ => None,
            };
            if let Some(dl) = dl_opt
                && dl > now_ns
                && self.is_task_eligible_on_cpu(idx, cpu_id)
            {
                let slack = dl - now_ns;
                if slack < self.batch_slice_ns {
                    let urgent = t.is_realtime_or_ui || t.priority >= RT_URGENT_PRIORITY_THRESHOLD;
                    soonest = Some(match soonest {
                        None => (slack, urgent),
                        Some((ps, pu)) => {
                            if slack < ps {
                                (slack, urgent)
                            } else if slack == ps {
                                (ps, pu || urgent)
                            } else {
                                (ps, pu)
                            }
                        }
                    });
                }
            }
        }
        soonest
    }

    /// Computes upcoming sleep slack `T_slack = soonest_wake_ns - now_ns` across eligible
    /// `BlockedSleep`, timed `BlockedFutex`, and timed `BlockedEpoll` waiters when `< batch_slice_ns`.
    pub fn soonest_sleep_slack_ns(&self, cpu_id: u16, now_ns: u64) -> Option<u64> {
        self.soonest_sleep_slack_info(cpu_id, now_ns).map(|(s, _)| s)
    }

    /// Returns `true` if `idx` fits cleanly into an active sleep gap or donated spin-wait gap
    /// (either a short/non-burst task whose slice `<= gap_ns` and `< batch_slice_ns`, or when
    /// `allow_lock_holder` is true, an active lock-holder / urgent-lock thread).
    #[inline]
    pub(super) fn is_lock_holder_or_short(
        &self,
        idx: usize,
        gap_ns: u64,
        allow_lock_holder: bool,
    ) -> bool {
        let t = self.task_at(idx);
        if allow_lock_holder {
            let in_crit =
                unsafe { PreemptControlPage::atomic_load_in_critical_section(t.preempt_ctl_ref()) }
                    != 0;
            if in_crit || (t.preempt_ctl_ref().user_flags & PREEMPT_USER_URGENT_LOCK) != 0 {
                return true;
            }
        }
        let slice = self.task_slice_ns(idx);
        slice <= gap_ns && slice < self.batch_slice_ns.max(self.base_slice_ns)
    }

    /// Marks or clears `spin_wait_active` on `tid` (used by `elf_audit` / spin-loop hints).
    pub fn set_spin_waiting(&mut self, tid: Tid, active: bool) -> bool {
        let Some(idx) = self.find_by_tid(tid) else {
            return false;
        };
        self.task_at_mut(idx).spin_wait_active = active;
        true
    }

    /// Donates the currently running spin-waiting task's remaining slice on `cpu_id` to a ready
    /// short-slice / non-burst / lock-holder task fitting inside the donated window.
    pub fn donate_spin_wait_slice(
        &mut self,
        cpu_id: u16,
        now_ns: u64,
        safe_point_pc: u64,
    ) -> Option<SwitchPlan> {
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
        let rem_slice = {
            let t = self.task_at(cur_idx);
            t.slice_ns
                .saturating_sub(t.slice_run_ns)
                .clamp(EEVDF_RT_SLICE_NS, self.base_slice_ns)
        };
        let rr = self.alloc_rr_seq();
        let tid = self.task_at(cur_idx).tid;
        {
            let t = self.task_at_mut(cur_idx);
            if safe_point_pc != 0 {
                t.user_pc_sample = safe_point_pc;
            }
            t.state = TaskState::Ready;
            t.running_on_cpu = None;
            t.slice_run_ns = 0;
            t.quantum_ticks = t.base_quantum_ticks;
            t.rr_order = rr;
        }
        self.refresh_vdeadline(cur_idx);
        self.current_per_cpu[cpu] = None;
        self.donate_gap_ns[cpu] = rem_slice;
        self.need_resched[cpu] = true;
        self.refresh_cpu_summary(cpu_id);
        let plan = self.prepare_context_switch(cpu_id, Some(tid));
        if plan.is_none() {
            self.restore_current_running_tid(cpu_id, tid);
        }
        plan
    }
}
