use super::topology::{CpuSchedSummary, MAX_CORES};
use super::types::{TaskState, Tid};
use super::{
    DEFAULT_TICK_NS, IRQ_HARD_LATENCY_CEILING_NS, RT_URGENT_PRIORITY_THRESHOLD, Scheduler,
};
use crate::elf_audit::StaticWorkloadProfile;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::platform::CoreClass;
use kernel_hal::{Arch, TaskContext};
use runtime_abi::sched::{
    PREEMPT_CTL_ENABLED, PREEMPT_REQ_HIGHER_PRIO, PREEMPT_REQ_YIELD, PreemptControlPage,
};

impl<C: TaskContext> Scheduler<C> {
    /// Sets the hardware [`CoreClass`] (`Performance`, `Efficiency`, or `Symmetric`) for `cpu_id`.
    pub fn set_core_class(&mut self, cpu_id: u16, class: CoreClass) {
        let cpu = cpu_id as usize;
        if cpu < MAX_CORES {
            self.cpu_summaries[cpu]
                .core_class
                .store(class as u8, Ordering::Release);
        }
    }

    /// Populates all online core classes via `A::core_class(CpuId(cpu))`.
    pub fn set_core_classes_from_arch<A: Arch>(&mut self) {
        for cpu in 0..self.topology.num_cores() {
            let class = A::core_class(kernel_hal::CpuId(cpu as u32));
            self.cpu_summaries[cpu]
                .core_class
                .store(class as u8, Ordering::Release);
        }
    }

    /// Updates hardware PMU LLC-miss stall state for `cpu_id`.
    pub fn update_cpu_pmu_stall(&mut self, cpu_id: u16, stalled: bool) {
        let cpu = cpu_id as usize;
        if cpu < MAX_CORES {
            self.cpu_summaries[cpu]
                .pmu_llc_stall
                .store(stalled as u32, Ordering::Release);
        }
    }

    /// Samples `A::read_pmu_llc_stall()` on `cpu_id`, falling back gracefully (`false`) if
    /// vPMU/PMU is unavailable. Returns `Some(stalled)` when hardware PMU telemetry is active.
    pub fn sample_cpu_pmu<A: Arch>(&mut self, cpu_id: u16) -> Option<bool> {
        let sample = A::read_pmu_llc_stall()?;
        self.update_cpu_pmu_stall(cpu_id, sample.llc_stalled);
        Some(sample.llc_stalled)
    }

    /// Returns a read-only reference to `cpu_id`'s cache-line aligned atomic scheduling summary.
    pub fn cpu_summary(&self, cpu_id: u16) -> Option<&CpuSchedSummary> {
        self.cpu_summaries.get(cpu_id as usize)
    }

    /// Returns the number of task indices currently queued in `cpu_id`'s local runqueue.
    pub fn local_runqueue_len(&self, cpu_id: u16) -> usize {
        self.local_rq
            .get(cpu_id as usize)
            .map_or(0, |rq| rq.len())
    }

    pub fn local_runqueue_head_tid(&self, cpu_id: u16) -> Option<Tid> {
        let cpu = cpu_id as usize;
        let idx = self.local_rq.get(cpu)?.head()?;
        Some(self.task_at(idx).tid)
    }

    /// Recomputes `cpu_summaries[cpu]` from live TCB + grace + SIMD + local runqueue state.
    pub fn refresh_cpu_summary(&mut self, cpu_id: u16) {
        let cpu = cpu_id as usize;
        if cpu >= MAX_CORES {
            return;
        }
        let local_cnt = self.local_rq[cpu].len() as u32;
        let summary = &self.cpu_summaries[cpu];
        summary
            .local_runnable_count
            .store(local_cnt, Ordering::Release);

        let Some(cur_idx) = self.current_per_cpu[cpu] else {
            summary.is_idle.store(1, Ordering::Release);
            summary.remaining_quantum_ns.store(0, Ordering::Release);
            summary.est_safepoint_ns.store(0, Ordering::Release);
            summary.in_critical_section.store(0, Ordering::Release);
            summary.simd_burst_active.store(0, Ordering::Release);
            return;
        };
        let tcb = self.task_at(cur_idx);
        if tcb.state != TaskState::Running {
            summary.is_idle.store(1, Ordering::Release);
            summary.remaining_quantum_ns.store(0, Ordering::Release);
            summary.est_safepoint_ns.store(0, Ordering::Release);
            summary.in_critical_section.store(0, Ordering::Release);
            summary.simd_burst_active.store(0, Ordering::Release);
            return;
        }

        summary.is_idle.store(0, Ordering::Release);
        let rem_ns = (tcb.quantum_ticks as u64).saturating_mul(DEFAULT_TICK_NS);
        summary
            .remaining_quantum_ns
            .store(rem_ns, Ordering::Release);

        let in_crit =
            unsafe { PreemptControlPage::atomic_load_in_critical_section(tcb.preempt_ctl_ref()) }
                != 0
                || Self::is_pc_in_verified_critical_section(tcb, tcb.user_pc_sample);
        summary
            .in_critical_section
            .store(in_crit as u32, Ordering::Release);

        let simd_burst = tcb.simd_dirty
            || tcb
                .sched_profile
                .is_some_and(|p| p.profile == StaticWorkloadProfile::SimdDense);
        summary
            .simd_burst_active
            .store(simd_burst as u8, Ordering::Release);

        let est_sp = if tcb.grace_active {
            tcb.grace_deadline_ns.saturating_sub(self.last_clock_ns)
        } else if let Some(ref prof) = tcb.sched_profile {
            if prof.grace_hint_ns > 0 {
                (prof.grace_hint_ns as u64).min(rem_ns.max(prof.grace_hint_ns as u64))
            } else {
                rem_ns
            }
        } else {
            rem_ns
        };
        summary.est_safepoint_ns.store(est_sp, Ordering::Release);
    }

    /// Directly updates runtime/safepoint estimates on `cpu_id`'s summary (e.g. sub-tick
    /// accounting or deterministic profiling telemetry).
    pub fn set_cpu_summary_estimates(
        &mut self,
        cpu_id: u16,
        remaining_quantum_ns: u64,
        est_safepoint_ns: u64,
    ) {
        let cpu = cpu_id as usize;
        if cpu < MAX_CORES {
            self.cpu_summaries[cpu]
                .remaining_quantum_ns
                .store(remaining_quantum_ns, Ordering::Release);
            self.cpu_summaries[cpu]
                .est_safepoint_ns
                .store(est_safepoint_ns, Ordering::Release);
        }
    }

    #[inline]
    fn desired_core_class_for_task(&self, task_idx: usize) -> CoreClass {
        let t = self.task_at(task_idx);
        if let Some(ref prof) = t.sched_profile {
            match prof.profile {
                StaticWorkloadProfile::SimdDense | StaticWorkloadProfile::LatencyUi => {
                    return CoreClass::Performance;
                }
                StaticWorkloadProfile::BackgroundStream => {
                    return CoreClass::Efficiency;
                }
                StaticWorkloadProfile::IoBound => {
                    if t.is_realtime_or_ui || t.priority >= RT_URGENT_PRIORITY_THRESHOLD {
                        return CoreClass::Performance;
                    }
                    return CoreClass::Symmetric;
                }
            }
        }
        if t.is_realtime_or_ui || t.priority >= RT_URGENT_PRIORITY_THRESHOLD {
            CoreClass::Performance
        } else {
            CoreClass::Symmetric
        }
    }

    /// Selects the optimal target CPU (`C_best`) for `task_idx` in `O(N_cores)`:
    /// 1. Prefers an idle warm-cache core matching the workload's desired [`CoreClass`]
    ///    (`SimdDense`/`LatencyUi` -> P-core, `BackgroundStream` -> E-core).
    /// 2. When all eligible cores are busy, computes `argmin(release_score)` over [`CpuSchedSummary`]
    ///    to pick the soonest-to-release core (shortest safe-point/quantum or active PMU LLC stall),
    ///    avoiding cores mid-SIMD-burst or mid-critical-section unless forced.
    pub fn select_soonest_release_core(&self, task_idx: usize) -> Option<u16> {
        let desired_class = self.desired_core_class_for_task(task_idx);
        let warm_cpu = self.task_at(task_idx).last_cpu;
        let num_cores = self.topology.num_cores().min(MAX_CORES);

        let mut best: Option<(u16, u8, u64)> = None; // (cpu, tier, score)
        for cpu in 0..num_cores {
            let cpu_u16 = cpu as u16;
            if !self.is_task_eligible_on_cpu(task_idx, cpu_u16) {
                continue;
            }
            let sum = &self.cpu_summaries[cpu];
            let c_class = CoreClass::from_u8(sum.core_class.load(Ordering::Acquire));
            let is_idle = sum.is_idle.load(Ordering::Acquire) != 0;
            let is_warm = warm_cpu == Some(cpu_u16);

            let (tier, score) = if is_idle {
                let mut s = match desired_class {
                    CoreClass::Performance => {
                        if c_class == CoreClass::Performance {
                            100u64
                        } else if c_class == CoreClass::Symmetric {
                            150u64
                        } else {
                            500u64
                        }
                    }
                    CoreClass::Efficiency => {
                        if c_class == CoreClass::Efficiency {
                            100u64
                        } else if c_class == CoreClass::Symmetric {
                            150u64
                        } else {
                            500u64
                        }
                    }
                    CoreClass::Symmetric => 100u64,
                };
                if is_warm {
                    s = s.saturating_sub(25);
                }
                s = s.saturating_add((sum.local_runnable_count.load(Ordering::Acquire) as u64) * 500);
                (0u8, s)
            } else {
                let rem_q = sum.remaining_quantum_ns.load(Ordering::Acquire);
                let est_sp = sum.est_safepoint_ns.load(Ordering::Acquire);
                let mut s = if est_sp > 0 { rem_q.min(est_sp) } else { rem_q };

                // PMU LLC-miss stall discount: preempting a memory-stalled core loses minimal IPC.
                if sum.pmu_llc_stall.load(Ordering::Acquire) != 0 {
                    s /= 4;
                }

                // Avoid cores mid-SIMD-burst or mid-critical-section unless forced.
                if sum.simd_burst_active.load(Ordering::Acquire) != 0 {
                    s = s.saturating_add(50_000_000);
                }
                if sum.in_critical_section.load(Ordering::Acquire) != 0 {
                    s = s.saturating_add(25_000_000);
                }

                // P/E-core steering penalty on class mismatch.
                match desired_class {
                    CoreClass::Performance if c_class == CoreClass::Efficiency => {
                        s = s.saturating_add(10_000_000);
                    }
                    CoreClass::Efficiency if c_class == CoreClass::Performance => {
                        s = s.saturating_add(10_000_000);
                    }
                    _ => {}
                }

                s = s.saturating_add(
                    (sum.local_runnable_count.load(Ordering::Acquire) as u64) * 500_000,
                );
                if is_warm {
                    s = s.saturating_sub(100_000);
                }
                (1u8, s)
            };

            best = match best {
                None => Some((cpu_u16, tier, score)),
                Some((b_cpu, b_tier, b_score)) => {
                    if tier < b_tier || (tier == b_tier && score < b_score) {
                        Some((cpu_u16, tier, score))
                    } else {
                        Some((b_cpu, b_tier, b_score))
                    }
                }
            };
        }

        best.map(|(cpu, _, _)| cpu)
    }

    pub(super) fn dispatch_card_irq_to_target(
        &mut self,
        task_idx: usize,
        urgent: bool,
        batch_pos: &mut [usize; MAX_CORES],
    ) {
        let Some(c_best) = self.select_soonest_release_core(task_idx) else {
            return;
        };
        let cpu = c_best as usize;
        self.task_at_mut(task_idx).irq_front_boost = true;
        let pos = batch_pos[cpu];
        self.local_rq[cpu].insert_at(pos, task_idx);
        batch_pos[cpu] = batch_pos[cpu].saturating_add(1);

        if let Some(cur_idx) = self.current_per_cpu[cpu] {
            let cur_prio = self.task_at(cur_idx).priority;
            let irq_prio = self.task_at(task_idx).priority;
            let cur_ctl = (self.task_at(cur_idx).preempt_ctl_ref().flags & PREEMPT_CTL_ENABLED) != 0;

            if urgent
                || self.task_at(task_idx).is_realtime_or_ui
                || !cur_ctl
                || cur_prio < irq_prio
            {
                if urgent || self.task_at(task_idx).is_realtime_or_ui {
                    self.cancel_grace_for_urgent_wakeup(cpu, cur_idx);
                } else {
                    let ctl = self.task_at_mut(cur_idx).preempt_ctl_mut();
                    let prev_req = unsafe { PreemptControlPage::atomic_load_preempt_requested(ctl) };
                    unsafe {
                        PreemptControlPage::atomic_store_preempt_requested(
                            ctl,
                            prev_req | PREEMPT_REQ_YIELD | PREEMPT_REQ_HIGHER_PRIO,
                        );
                    }
                    ctl.preempt_seq = ctl.preempt_seq.wrapping_add(1);
                    fence(Ordering::Release);
                    self.need_resched[cpu] = true;
                }
            } else {
                // Cooperative target on busy core: set PREEMPT_REQUESTED and arm tight <= 15 us ceiling.
                let now_ns = self.last_clock_ns;
                let irq_ns = self.irq_hard_ceiling_ns.min(IRQ_HARD_LATENCY_CEILING_NS);
                let ceiling_dl = now_ns.saturating_add(irq_ns);
                let cur = self.task_at_mut(cur_idx);
                cur.grace_active = true;
                cur.irq_ceiling_active = true;
                cur.grace_start_ns = now_ns;
                let dl = if cur.grace_deadline_ns != 0 {
                    cur.grace_deadline_ns.min(ceiling_dl)
                } else {
                    ceiling_dl
                };
                cur.grace_deadline_ns = dl;
                let ctl = cur.preempt_ctl_mut();
                unsafe {
                    PreemptControlPage::atomic_store_preempt_requested(
                        ctl,
                        PREEMPT_REQ_YIELD | PREEMPT_REQ_HIGHER_PRIO,
                    );
                }
                ctl.preempt_seq = ctl.preempt_seq.wrapping_add(1);
                ctl.grace_deadline_ns = dl;
                fence(Ordering::Release);
                self.need_resched[cpu] = false;
            }
        } else {
            self.need_resched[cpu] = true;
        }
        self.refresh_cpu_summary(c_best);
    }

    /// Advances the scheduler's monotonic clock floor when an external IRQ arrives mid-tick.
    #[inline]
    pub fn advance_clock_ns(&mut self, now_ns: u64) {
        if now_ns > self.last_clock_ns {
            self.last_clock_ns = now_ns;
        }
    }

    /// Returns `(self_needs_resched, peer_needs_resched, self_subtick_delta_ns)` after an
    /// external/card IRQ wakes tasks on `self_cpu`.
    pub fn irq_wakeup_actions(&self, self_cpu: u16, now_ns: u64) -> (bool, bool, Option<u64>) {
        if !self.is_preemptive_mode() {
            return (false, false, None);
        }
        let num_cores = self.topology.num_cores().min(MAX_CORES);
        let sc = self_cpu as usize;
        let self_resched = sc < num_cores && self.need_resched[sc];
        let peer_resched = (0..num_cores).any(|c| {
            c != sc
                && (self.need_resched[c]
                    || self.current_per_cpu[c]
                        .is_some_and(|i| self.task_at(i).grace_active && self.task_at(i).irq_ceiling_active))
        });
        let self_subtick = self
            .next_subtick_deadline_ns(self_cpu, now_ns)
            .map(|dl| dl.saturating_sub(now_ns).max(1));
        (self_resched, peer_resched, self_subtick)
    }
}
