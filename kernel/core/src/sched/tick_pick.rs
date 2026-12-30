use super::topology::CoreRole;
use super::types::TaskState;
use super::{RT_URGENT_PRIORITY_THRESHOLD, Scheduler};
use core::sync::atomic::{Ordering, fence};
use kernel_hal::TaskContext;
use runtime_abi::sched::{PREEMPT_REQ_NONE, PreemptControlPage};

impl<C: TaskContext> Scheduler<C> {
    /// Per-CPU timer tick handler for SMP: wakes expired sleepers, accounts exact `vruntime_ns`,
    /// decrements ONLY `cpu_id`'s running quantum, and evaluates cooperative grace windows.
    pub fn on_timer_tick_on(&mut self, cpu_id: u16, now_ns: u64) -> bool {
        self.service_sched_irq_on(cpu_id, now_ns, true)
    }

    /// Per-CPU reschedule IPI handler (`SGI_RESCHED` / `VECTOR_RESCHED_IPI`): evaluates
    /// urgent RT/UI/IRQ wakeups and pending `need_resched` without decrementing `quantum_ticks`.
    pub fn on_resched_ipi_on(&mut self, cpu_id: u16, now_ns: u64) -> bool {
        self.service_sched_irq_on(cpu_id, now_ns, false)
    }

    fn service_sched_irq_on(&mut self, cpu_id: u16, now_ns: u64, tick_elapsed: bool) -> bool {
        if now_ns > self.last_clock_ns {
            self.last_clock_ns = now_ns;
        }
        let _ = self.wake_expired_sleepers(now_ns);
        let cpu = cpu_id as usize;
        if cpu >= self.topology.num_cores() {
            return false;
        }
        if let Some(cur_idx) = self.current_per_cpu[cpu]
            && self.task_at(cur_idx).state == TaskState::Running
        {
            if self.task_at(cur_idx).sync_spawn_depth > 0 {
                self.need_resched[cpu] = false;
                return false;
            }
            self.account_running_vruntime(cur_idx, now_ns);
            if tick_elapsed && self.task_at(cur_idx).quantum_ticks > 0 {
                self.task_at_mut(cur_idx).quantum_ticks -= 1;
            }
            self.evaluate_preempt_grace(cpu, cur_idx, now_ns);
            if !self.need_resched[cpu] {
                let total = self.allocated_task_len();
                let urgent_ready = (0..total).any(|i| {
                    let c = self.task_at(i);
                    c.state == TaskState::Ready
                        && !c.switching_away
                        && self.is_task_eligible_on_cpu(i, cpu_id)
                        && (c.is_realtime_or_ui
                            || c.priority >= RT_URGENT_PRIORITY_THRESHOLD
                            || c.irq_front_boost)
                        && self.can_wakeup_preempt(i, cur_idx)
                });
                if urgent_ready {
                    self.need_resched[cpu] = true;
                }
            }
            if !self.need_resched[cpu] && self.vruntime_scheduling {
                let cur = self.task_at(cur_idx);
                let parity_floor = if cur.parity_floor_ns > 0 { cur.parity_floor_ns } else { self.base_slice_ns };
                let effective_slice = if parity_floor < self.base_slice_ns {
                    cur.slice_ns.min(parity_floor)
                } else {
                    cur.slice_ns.max(self.base_slice_ns)
                };
                let past_slice = cur.slice_run_ns >= effective_slice
                    && (!self.run_to_parity || cur.slice_run_ns >= parity_floor);
                if cur.quantum_ticks > 0 && !cur.grace_active && past_slice {
                    let avg_vr = self.active_vruntime_mean();
                    let cur_prio = cur.priority;
                    let cur_vdl = cur.vdeadline_ns;
                    let total = self.allocated_task_len();
                    let should = (0..total).any(|i| {
                        let c = self.task_at(i);
                        c.state == TaskState::Ready
                            && !c.switching_away
                            && self.is_task_eligible_on_cpu(i, cpu_id)
                            && (c.priority > cur_prio
                                || (c.priority == cur_prio
                                    && c.vruntime_ns <= avg_vr
                                    && c.vdeadline_ns < cur_vdl))
                    });
                    if should {
                        self.need_resched[cpu] = true;
                    }
                }
            }
        }
        if !self.need_resched[cpu]
            && self.current_per_cpu[cpu]
                .is_some_and(|idx| matches!(self.task_at(idx).state, TaskState::Exited(_)))
        {
            self.need_resched[cpu] = true;
        }
        if !self.need_resched[cpu] && self.current_per_cpu[cpu].is_none() {
            let total = self.allocated_task_len();
            for idx in 0..total {
                if self.task_at(idx).state == TaskState::Ready
                    && !self.task_at(idx).switching_away
                    && self.is_task_eligible_on_cpu(idx, cpu_id)
                {
                    self.need_resched[cpu] = true;
                    break;
                }
            }
        }
        self.refresh_cpu_summary(cpu_id);
        if tick_elapsed {
            self.publish_sched_load_to_dvfs();
        }
        self.need_resched[cpu]
    }

    /// Periodic timer tick handler: wakes expired `BlockedSleep` tasks, accounts `vruntime_ns`,
    /// decrements running tasks' time-slice quanta, and evaluates cooperative grace windows.
    /// Returns `true` if any CPU requires rescheduling.
    pub fn on_timer_tick(&mut self, now_ns: u64) -> bool {
        if now_ns > self.last_clock_ns {
            self.last_clock_ns = now_ns;
        }
        let mut any_resched = self.wake_expired_sleepers(now_ns);

        // Account quantum ticks and grace windows for currently running tasks on every online CPU.
        for cpu in 0..self.topology.num_cores() {
            if let Some(cur_idx) = self.current_per_cpu[cpu] {
                if self.task_at(cur_idx).state == TaskState::Running {
                    self.account_running_vruntime(cur_idx, now_ns);
                    if self.task_at(cur_idx).quantum_ticks > 0 {
                        self.task_at_mut(cur_idx).quantum_ticks -= 1;
                    }
                    self.evaluate_preempt_grace(cpu, cur_idx, now_ns);
                    if self.need_resched[cpu] {
                        any_resched = true;
                    }
                }
            }
            if self.need_resched[cpu] {
                any_resched = true;
            }
            self.refresh_cpu_summary(cpu as u16);
        }
        self.publish_sched_load_to_dvfs();

        any_resched
    }

    fn publish_sched_load_to_dvfs(&self) {
        let (mut total, mut busy) = (0usize, 0usize);
        for c in 0..self.topology.num_cores() {
            if self.topology.role(c) != CoreRole::Offline {
                total += 1;
                if self.current_per_cpu[c].is_some_and(|i| self.task_at(i).state == TaskState::Running) {
                    busy += 1;
                }
            }
        }
        let eff = total.max(1);
        let (mut runnable, mut urgent) = (0usize, false);
        for i in 0..self.allocated_task_len() {
            let t = self.task_at(i);
            if matches!(t.state, TaskState::Ready | TaskState::Running) {
                runnable += 1;
                urgent |= t.is_realtime_or_ui || t.priority >= RT_URGENT_PRIORITY_THRESHOLD || t.irq_front_boost;
            }
        }
        kernel_driver_kit::power_crtp::record_sched_load(
            ((busy * 100) / eff) as u8,
            runnable.min(u16::MAX as usize) as u16,
            urgent,
            eff.saturating_sub(busy) as u16,
            eff as u16,
        );
    }

    /// Selects and activates the next runnable task slot index for `cpu_id`, enforcing
    /// strict priority, CFS `vruntime_ns` fairness (or FIFO RR when `vruntime_scheduling == false`),
    /// CPU affinity, cooperative grace windows, and exclusive P-core lease isolation.
    pub fn pick_next(&mut self, cpu_id: u16) -> Option<usize> {
        let cpu = cpu_id as usize;
        if cpu >= self.topology.num_cores() || self.topology.role(cpu) == CoreRole::Offline {
            return None;
        }

        let prev_idx = self.current_per_cpu[cpu];
        let total = self.allocated_task_len();

        // If the currently running task on this CPU is no longer eligible, or its quantum
        // expired without an active grace window / resched was requested, demote it back to Ready.
        if let Some(cur_idx) = prev_idx {
            if self.task_at(cur_idx).state == TaskState::Running {
                if self.task_at(cur_idx).sync_spawn_depth > 0 {
                    self.need_resched[cpu] = false;
                    self.refresh_cpu_summary(cpu_id);
                    return Some(cur_idx);
                }
                let eligible = self.is_task_eligible_on_cpu(cur_idx, cpu_id);
                let quantum_expired =
                    self.task_at(cur_idx).quantum_ticks == 0 && !self.task_at(cur_idx).grace_active;
                let cur_prio = self.task_at(cur_idx).priority;
                let has_higher_prio_ready = (0..total).any(|i| {
                    self.task_at(i).state == TaskState::Ready
                        && !self.task_at(i).switching_away
                        && self.task_at(i).priority > cur_prio
                        && self.is_task_eligible_on_cpu(i, cpu_id)
                });
                let urgent_rt_ui_ready = has_higher_prio_ready
                    || (self.task_at(cur_idx).grace_active
                        && self.has_urgent_rt_or_ui_ready(cpu, cur_prio));

                if !eligible || quantum_expired || self.need_resched[cpu] || urgent_rt_ui_ready {
                    let now_ns = self.last_clock_ns;
                    self.account_running_vruntime(cur_idx, now_ns);
                    let forged_in_grace = {
                        let c = self.task_at(cur_idx);
                        c.grace_active
                            && ((unsafe {
                                PreemptControlPage::atomic_load_in_critical_section(
                                    c.preempt_ctl_ref(),
                                )
                            } != 0
                                && !Self::is_pc_in_verified_critical_section(c, c.user_pc_sample)
                                && c.sched_profile.is_some())
                                || (c.grace_deadline_ns != 0 && now_ns >= c.grace_deadline_ns))
                    };
                    if forged_in_grace {
                        self.revoke_grace_strike(cpu, cur_idx);
                    }
                    let rr = self.alloc_rr_seq();
                    let cur = self.task_at_mut(cur_idx);
                    cur.state = TaskState::Ready;
                    cur.running_on_cpu = None;
                    cur.slice_run_ns = 0;
                    if quantum_expired || cur.quantum_ticks == 0 {
                        cur.quantum_ticks = cur.base_quantum_ticks;
                    }
                    cur.rr_order = rr;
                    cur.grace_active = false;
                    cur.irq_ceiling_active = false;
                    cur.grace_start_ns = 0;
                    cur.grace_deadline_ns = 0;
                    cur.grace_extensions_used = 0;
                    cur.preempt_ctl_mut().grace_deadline_ns = 0;
                    fence(Ordering::Release);
                    self.refresh_vdeadline(cur_idx);
                    self.current_per_cpu[cpu] = None;
                } else {
                    // Keep running the same task until quantum/grace expires or preempted.
                    self.need_resched[cpu] = false;
                    self.refresh_cpu_summary(cpu_id);
                    return Some(cur_idx);
                }
            } else {
                if self.task_at(cur_idx).running_on_cpu == Some(cpu_id) {
                    self.task_at_mut(cur_idx).running_on_cpu = None;
                }
                self.current_per_cpu[cpu] = None;
            }
        }

        // Check head of this CPU's local runqueue first (e.g. `push_front(T_irq)` from card-IRQ wakeup).
        let mut local_boost_choice: Option<usize> = None;
        while let Some(head_idx) = self.local_rq[cpu].head() {
            if self.task_at(head_idx).state != TaskState::Ready
                || self.task_at(head_idx).switching_away
                || !self.is_task_eligible_on_cpu(head_idx, cpu_id)
            {
                let _ = self.local_rq[cpu].pop_front();
                continue;
            }
            let head_prio = self.task_at(head_idx).priority;
            let head_boost = self.task_at(head_idx).irq_front_boost;
            let higher_rt_global = (0..total).any(|i| {
                self.task_at(i).state == TaskState::Ready
                    && !self.task_at(i).switching_away
                    && self.task_at(i).priority > head_prio
                    && (self.task_at(i).is_realtime_or_ui
                        || self.task_at(i).priority >= RT_URGENT_PRIORITY_THRESHOLD
                        || !head_boost)
                    && self.is_task_eligible_on_cpu(i, cpu_id)
            });
            if !higher_rt_global {
                let _ = self.local_rq[cpu].pop_front();
                local_boost_choice = Some(head_idx);
            }
            break;
        }

        // Find highest-priority eligible Ready task; break equal-priority ties by `vruntime_ns`
        // (when `vruntime_scheduling` is active) then `rr_order` (FIFO).
        let use_vruntime = self.vruntime_scheduling;
        let avg_vr = if use_vruntime {
            self.active_vruntime_mean()
        } else {
            0
        };
        let clock_now = self.last_clock_ns;
        let donated_gap = self.donate_gap_ns[cpu];
        self.donate_gap_ns[cpu] = 0;
        let sleep_slack_info = if self.other_idle_core_count(cpu_id) == 0 {
            self.soonest_sleep_slack_info(cpu_id, clock_now)
        } else {
            None
        };
        let gap_opt = match (donated_gap > 0, sleep_slack_info) {
            (true, Some((s, _))) => Some(donated_gap.min(s)),
            (true, None) => Some(donated_gap),
            (false, Some((s, _))) => Some(s),
            (false, None) => None,
        };
        let best = if local_boost_choice.is_some() {
            local_boost_choice
        } else {
            let mut chosen_idx: Option<usize> = None;
            for idx in 0..total {
                if self.task_at(idx).state != TaskState::Ready
                    || self.task_at(idx).switching_away
                    || !self.is_task_eligible_on_cpu(idx, cpu_id)
                {
                    continue;
                }
                chosen_idx = match chosen_idx {
                    None => Some(idx),
                    Some(b) => {
                        let (cand, curr_best) = (self.task_at(idx), self.task_at(b));
                        let better = if cand.priority != curr_best.priority {
                            cand.priority > curr_best.priority
                        } else if !use_vruntime {
                            cand.rr_order < curr_best.rr_order
                        } else if let Some(gap_ns) = gap_opt
                            && self.is_lock_holder_or_short(idx, gap_ns, donated_gap > 0)
                                != self.is_lock_holder_or_short(b, gap_ns, donated_gap > 0)
                        {
                            self.is_lock_holder_or_short(idx, gap_ns, donated_gap > 0)
                        } else if (cand.vruntime_ns <= avg_vr) != (curr_best.vruntime_ns <= avg_vr) {
                            cand.vruntime_ns <= avg_vr
                        } else if cand.vdeadline_ns != curr_best.vdeadline_ns {
                            cand.vdeadline_ns < curr_best.vdeadline_ns
                        } else if cand.vruntime_ns != curr_best.vruntime_ns {
                            cand.vruntime_ns < curr_best.vruntime_ns
                        } else {
                            cand.rr_order < curr_best.rr_order
                        };
                        if better { Some(idx) } else { Some(b) }
                    }
                };
            }
            chosen_idx
        };

        self.need_resched[cpu] = false;
        if let Some(chosen) = best {
            self.local_rq[cpu].remove(chosen);
            let slice_ns = self.task_slice_ns(chosen);
            let parity_floor = match sleep_slack_info {
                Some((slack_ns, true)) if slice_ns > slack_ns => {
                    self.base_slice_ns.min(slack_ns).max(1)
                }
                _ => self.base_slice_ns,
            };
            let t = self.task_at_mut(chosen);
            t.state = TaskState::Running;
            t.running_on_cpu = Some(cpu_id);
            t.last_cpu = Some(cpu_id);
            t.irq_front_boost = false;
            t.irq_ceiling_active = false;
            t.last_accounted_ns = clock_now;
            t.slice_ns = slice_ns;
            t.slice_run_ns = 0;
            t.parity_floor_ns = parity_floor;
            t.vdeadline_ns = t
                .vruntime_ns
                .saturating_add(Self::weighted_slice(slice_ns, t.priority).max(1));
            t.grace_active = false;
            t.grace_deadline_ns = 0;
            let ctl = t.preempt_ctl_mut();
            ctl.cpu_id = cpu_id as u32;
            ctl.preempt_seq = ctl.preempt_seq.wrapping_add(1);
            ctl.grace_deadline_ns = 0;
            unsafe {
                PreemptControlPage::atomic_store_preempt_requested(ctl, PREEMPT_REQ_NONE);
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            if t.quantum_ticks == 0 {
                t.quantum_ticks = t.base_quantum_ticks;
            }
            self.current_per_cpu[cpu] = Some(chosen);
            if prev_idx != Some(chosen) {
                self.total_switches += 1;
            }
            self.refresh_cpu_summary(cpu_id);
            Some(chosen)
        } else {
            self.current_per_cpu[cpu] = None;
            self.refresh_cpu_summary(cpu_id);
            None
        }
    }
}
