use super::types::{TaskControlBlock, TaskState, Tid};
use super::{
    IRQ_HARD_LATENCY_CEILING_NS, PREEMPT_ABUSE_STRIKE_THRESHOLD, PREEMPT_GRACE_EXTENSION_NS,
    PREEMPT_GRACE_HARD_CEILING_NS, PREEMPT_MAX_GRACE_EXTENSIONS, RT_URGENT_PRIORITY_THRESHOLD,
    Scheduler,
};
use crate::elf_audit::{StaticSchedProfile, StaticWorkloadProfile};
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{Arch, TaskContext};
use runtime_abi::sched::{
    PREEMPT_CTL_ENABLED, PREEMPT_CTL_HAS_SCHED_SECTION, PREEMPT_CTL_SPIN_WAIT,
    PREEMPT_CTL_THROTTLED, PREEMPT_REQ_GRACE_EXPIRED, PREEMPT_REQ_HIGHER_PRIO,
    PREEMPT_REQ_TIMESLICE_EXPIRED, PREEMPT_REQ_YIELD, PreemptControlPage, SCHED_HINT_SPIN_WAIT,
    SchedWorkloadClass,
};

impl<C: TaskContext> Scheduler<C> {
    pub(super) fn min_ready_vruntime(&self) -> u64 {
        let mut min_v: Option<u64> = None;
        for t in self.tasks.iter().chain(self.extra_tasks.iter()) {
            if matches!(t.state, TaskState::Ready | TaskState::Running) {
                min_v = Some(match min_v {
                    None => t.vruntime_ns,
                    Some(m) => m.min(t.vruntime_ns),
                });
            }
        }
        min_v.unwrap_or(0)
    }

    #[inline]
    const fn priority_weight(priority: u8) -> u64 {
        1024u64 + (priority as u64) * 8
    }

    pub(super) fn account_running_vruntime(&mut self, idx: usize, now_ns: u64) {
        let tcb = self.task_at_mut(idx);
        if now_ns <= tcb.last_accounted_ns {
            if tcb.last_accounted_ns == 0 {
                tcb.last_accounted_ns = now_ns;
            }
            return;
        }
        let delta_ns = now_ns - tcb.last_accounted_ns;
        tcb.last_accounted_ns = now_ns;
        tcb.total_runtime_ns = tcb.total_runtime_ns.saturating_add(delta_ns);
        tcb.slice_run_ns = tcb.slice_run_ns.saturating_add(delta_ns);
        if tcb.grace_active {
            tcb.grace_charged_ns = tcb.grace_charged_ns.saturating_add(delta_ns);
        }
        let weight = Self::priority_weight(tcb.priority);
        let weighted = ((delta_ns as u128).saturating_mul(1024) / (weight as u128)) as u64;
        tcb.vruntime_ns = tcb.vruntime_ns.saturating_add(weighted.max(1));
    }

    #[inline]
    pub(super) fn is_pc_in_verified_critical_section(tcb: &TaskControlBlock<C>, pc: u64) -> bool {
        if pc == 0 {
            return false;
        }
        tcb.sched_profile
            .as_ref()
            .is_some_and(|prof| prof.critical_ranges().iter().any(|r| r.contains_pc(pc)))
    }

    pub(super) fn has_urgent_rt_or_ui_ready(&self, cpu: usize, cur_priority: u8) -> bool {
        let cpu_u16 = cpu as u16;
        let total = self.allocated_task_len();
        for idx in 0..total {
            let t = self.task_at(idx);
            if t.state == TaskState::Ready
                && !t.switching_away
                && (t.is_realtime_or_ui || t.priority >= RT_URGENT_PRIORITY_THRESHOLD)
                && t.priority >= cur_priority
                && self.is_task_eligible_on_cpu(idx, cpu_u16)
            {
                return true;
            }
        }
        false
    }

    pub(super) fn cancel_grace_for_urgent_wakeup(&mut self, cpu: usize, cur_idx: usize) {
        let cur = self.task_at_mut(cur_idx);
        let enabled = (cur.preempt_ctl_ref().flags & PREEMPT_CTL_ENABLED) != 0;
        if cur.grace_active || enabled {
            cur.grace_active = false;
            cur.grace_deadline_ns = 0;
            let ctl = cur.preempt_ctl_mut();
            ctl.grace_deadline_ns = 0;
            let prev_req = unsafe { PreemptControlPage::atomic_load_preempt_requested(ctl) };
            unsafe {
                PreemptControlPage::atomic_store_preempt_requested(
                    ctl,
                    prev_req | PREEMPT_REQ_YIELD | PREEMPT_REQ_HIGHER_PRIO,
                );
            }
            ctl.preempt_seq = ctl.preempt_seq.wrapping_add(1);
            fence(Ordering::Release);
            cur.forced_preempt_count = cur.forced_preempt_count.saturating_add(1);
        }
        self.need_resched[cpu] = true;
    }

    pub(super) fn revoke_grace_strike(&mut self, cpu: usize, cur_idx: usize) {
        let tcb = self.task_at_mut(cur_idx);
        let ctl = tcb.preempt_ctl_mut();
        ctl.abuse_strikes = ctl.abuse_strikes.saturating_add(1);
        if ctl.abuse_strikes >= PREEMPT_ABUSE_STRIKE_THRESHOLD {
            ctl.flags |= PREEMPT_CTL_THROTTLED;
        }
        ctl.grace_deadline_ns = 0;
        unsafe {
            PreemptControlPage::atomic_store_preempt_requested(
                ctl,
                PREEMPT_REQ_YIELD | PREEMPT_REQ_TIMESLICE_EXPIRED | PREEMPT_REQ_GRACE_EXPIRED,
            );
        }
        fence(Ordering::Release);
        tcb.grace_active = false;
        tcb.irq_ceiling_active = false;
        tcb.grace_deadline_ns = 0;
        tcb.forced_preempt_count = tcb.forced_preempt_count.saturating_add(1);
        self.need_resched[cpu] = true;
    }

    pub(super) fn evaluate_preempt_grace(&mut self, cpu: usize, cur_idx: usize, now_ns: u64) {
        let cur_prio = self.task_at(cur_idx).priority;
        let urgent_ready = self.has_urgent_rt_or_ui_ready(cpu, cur_prio);
        let grace_ns = self.grace_window_ns.min(PREEMPT_GRACE_HARD_CEILING_NS);
        let hard_ns = self.hard_ceiling_ns.min(PREEMPT_GRACE_HARD_CEILING_NS);
        let irq_ns = self.irq_hard_ceiling_ns.min(IRQ_HARD_LATENCY_CEILING_NS);
        let tcb = self.task_at_mut(cur_idx);
        let ctl_enabled = (tcb.preempt_ctl_ref().flags & PREEMPT_CTL_ENABLED) != 0;

        if !ctl_enabled {
            if tcb.quantum_ticks == 0 {
                self.need_resched[cpu] = true;
            }
            return;
        }

        if urgent_ready && (tcb.quantum_ticks == 0 || tcb.grace_active) {
            self.cancel_grace_for_urgent_wakeup(cpu, cur_idx);
            return;
        }

        if !tcb.grace_active {
            if tcb.quantum_ticks > 0 {
                return;
            }
            let (grace_eligible, req) = {
                let ctl = tcb.preempt_ctl_ref();
                (
                    ctl.abuse_strikes < PREEMPT_ABUSE_STRIKE_THRESHOLD
                        && (ctl.flags & PREEMPT_CTL_THROTTLED) == 0,
                    PREEMPT_REQ_YIELD | PREEMPT_REQ_TIMESLICE_EXPIRED,
                )
            };
            let ctl = tcb.preempt_ctl_mut();
            unsafe { PreemptControlPage::atomic_store_preempt_requested(ctl, req) };
            ctl.preempt_seq = ctl.preempt_seq.wrapping_add(1);

            if grace_eligible {
                let dl = now_ns.saturating_add(grace_ns);
                ctl.grace_deadline_ns = dl;
                fence(Ordering::Release);
                tcb.grace_active = true;
                tcb.grace_start_ns = now_ns;
                tcb.grace_deadline_ns = dl;
                tcb.grace_extensions_used = 0;
                self.need_resched[cpu] = false;
            } else {
                ctl.grace_deadline_ns = 0;
                fence(Ordering::Release);
                tcb.forced_preempt_count = tcb.forced_preempt_count.saturating_add(1);
                self.need_resched[cpu] = true;
            }
            return;
        }

        let user_claims_crit =
            unsafe { PreemptControlPage::atomic_load_in_critical_section(tcb.preempt_ctl_ref()) }
                != 0;
        let pc_verified_crit = Self::is_pc_in_verified_critical_section(tcb, tcb.user_pc_sample);

        if user_claims_crit && !pc_verified_crit && tcb.sched_profile.is_some() {
            self.revoke_grace_strike(cpu, cur_idx);
            return;
        }

        let hard_ceiling = if tcb.irq_ceiling_active {
            tcb.grace_start_ns.saturating_add(irq_ns)
        } else {
            tcb.grace_start_ns.saturating_add(hard_ns)
        };
        if now_ns >= hard_ceiling {
            self.revoke_grace_strike(cpu, cur_idx);
            return;
        }

        if now_ns >= tcb.grace_deadline_ns {
            let can_extend = !tcb.irq_ceiling_active
                && pc_verified_crit
                && tcb.grace_extensions_used < PREEMPT_MAX_GRACE_EXTENSIONS
                && tcb.grace_deadline_ns < hard_ceiling;
            if can_extend {
                let next_dl = tcb.grace_deadline_ns
                    .saturating_add(PREEMPT_GRACE_EXTENSION_NS).min(hard_ceiling);
                if next_dl > now_ns {
                    tcb.grace_deadline_ns = next_dl;
                    tcb.grace_extensions_used = tcb.grace_extensions_used.saturating_add(1);
                    tcb.preempt_ctl_mut().grace_deadline_ns = next_dl;
                    fence(Ordering::Release);
                    self.need_resched[cpu] = false;
                    return;
                }
            }
            self.revoke_grace_strike(cpu, cur_idx);
        }
    }

    /// Enables cooperative `PreemptControlPage` tracking & CFS `vruntime` fairness for `tid`.
    pub fn enable_preempt_control(&mut self, tid: Tid, has_sched_section: bool) -> bool {
        self.vruntime_scheduling = true;
        let min_v = self.min_ready_vruntime();
        let clock_now = self.last_clock_ns;
        let Some(idx) = self.find_by_tid(tid) else { return false };
        let tcb = self.task_at_mut(idx);
        let ctl = tcb.preempt_ctl_mut();
        ctl.flags |= PREEMPT_CTL_ENABLED;
        if has_sched_section {
            ctl.flags |= PREEMPT_CTL_HAS_SCHED_SECTION;
        }
        fence(Ordering::Release);
        if tcb.vruntime_ns == 0 && tcb.total_runtime_ns == 0 {
            tcb.vruntime_ns = min_v;
        }
        if tcb.last_accounted_ns == 0 {
            tcb.last_accounted_ns = clock_now;
        }
        true
    }

    /// Binds a `.dinoforge.sched` / ELF64 [`StaticSchedProfile`] to `tid`.
    pub fn bind_sched_profile(&mut self, tid: Tid, profile: StaticSchedProfile) -> bool {
        let Some(idx) = self.find_by_tid(tid) else { return false };
        let is_rt_ui = profile.profile == StaticWorkloadProfile::LatencyUi
            || profile.declared_workload_class == Some(SchedWorkloadClass::LatencyCritical);
        let has_sec = profile.sched_section_valid;
        let has_spin =
            profile.has_spin_wait_loops || (profile.sched_flags & SCHED_HINT_SPIN_WAIT) != 0;
        let (ctl_mut_res, ctl_enable_res) = {
            let tcb = self.task_at_mut(idx);
            tcb.sched_profile = Some(profile);
            tcb.is_realtime_or_ui |= is_rt_ui;
            tcb.spin_wait_active |= has_spin;
            (has_spin, has_sec)
        };
        let ok = self.enable_preempt_control(tid, ctl_enable_res);
        if ok && ctl_mut_res && let Some(idx2) = self.find_by_tid(tid) {
            self.task_at_mut(idx2).preempt_ctl_mut().flags |= PREEMPT_CTL_SPIN_WAIT;
            fence(Ordering::Release);
        }
        ok
    }

    /// Marks `tid` as an RT/Audio/UI task whose wakeup immediately overrides active grace windows.
    pub fn set_realtime_or_ui(&mut self, tid: Tid, is_rt_ui: bool) -> bool {
        let Some(idx) = self.find_by_tid(tid) else { return false };
        self.task_at_mut(idx).is_realtime_or_ui = is_rt_ui;
        true
    }

    /// Updates the sampled userspace PC for `tid` (used to validate critical-section grace claims).
    pub fn set_user_pc(&mut self, tid: Tid, pc: u64) -> bool {
        let Some(idx) = self.find_by_tid(tid) else { return false };
        self.task_at_mut(idx).user_pc_sample = pc;
        true
    }

    /// Marks `tid`'s FPU/NEON/AVX register bank as dirty (e.g., on `#NM` / `EC=0x07` lazy SIMD trap).
    pub fn mark_simd_dirty(&mut self, tid: Tid) -> bool {
        let Some(idx) = self.find_by_tid(tid) else {
            return false;
        };
        self.task_at_mut(idx).simd_dirty = true;
        true
    }

    /// Marks both TCB and `A::Context` SIMD state dirty for `tid`.
    pub fn mark_simd_dirty_arch<A: Arch>(&mut self, tid: Tid) -> bool {
        let Some(idx) = self.find_by_tid(tid) else { return false };
        let tcb = self.task_at_mut(idx);
        tcb.simd_dirty = true;
        let ptr = tcb.arch_ctx_ptr;
        if ptr != 0 {
            unsafe { (*(ptr as *mut A::Context)).set_simd_dirty(true) };
        }
        true
    }

    pub fn set_mapped_preempt_va(&mut self, tid: Tid, va: u64) -> bool {
        let Some(idx) = self.find_by_tid(tid) else {
            return false;
        };
        self.task_at_mut(idx).mapped_preempt_va = va;
        true
    }

    pub fn preempt_control_page(&self, tid: Tid) -> Option<&PreemptControlPage> {
        let idx = self.find_by_tid(tid)?;
        Some(self.task_at(idx).preempt_ctl_ref())
    }

    pub fn preempt_control_page_mut(&mut self, tid: Tid) -> Option<&mut PreemptControlPage> {
        let idx = self.find_by_tid(tid)?;
        Some(self.task_at_mut(idx).preempt_ctl_mut())
    }

    /// Binds a real mapped shared `PreemptControlPage` backing (`kva`/`user_va`/`pa`) to `tid`.
    pub fn bind_preempt_ctl_page(
        &mut self,
        tid: Tid,
        user_va: u64,
        kva: u64,
        pa: Option<u64>,
        host_free: Option<(usize, fn(u64, usize))>,
        user_flags: u32,
    ) -> bool {
        let Some(idx) = self.find_by_tid(tid) else {
            return false;
        };
        if kva == 0 || user_va == 0 {
            return false;
        }
        let tcb = self.task_at_mut(idx);
        let mut init_page = *tcb.preempt_ctl_ref();
        init_page.flags |= PREEMPT_CTL_ENABLED;
        if user_flags != 0 {
            init_page.user_flags = user_flags;
        }
        unsafe { core::ptr::write(kva as *mut PreemptControlPage, init_page) };
        fence(Ordering::Release);
        tcb.release_preempt_ctl_host_only();
        tcb.mapped_preempt_va = user_va;
        tcb.preempt_ctl_kva = kva;
        tcb.preempt_ctl_pa = pa;
        tcb.preempt_ctl_host_free = host_free;
        true
    }

    /// Returns the active sub-tick grace deadline for `cpu_id`, if currently inside a grace window.
    pub fn active_grace_deadline_ns(&self, cpu_id: u16) -> Option<u64> {
        let cpu = cpu_id as usize;
        if cpu >= self.topology.num_cores() {
            return None;
        }
        let cur_idx = self.current_per_cpu[cpu]?;
        let tcb = self.task_at(cur_idx);
        if tcb.state == TaskState::Running && tcb.grace_active && tcb.grace_deadline_ns != 0 {
            Some(tcb.grace_deadline_ns)
        } else {
            None
        }
    }

    /// Evaluates grace-window expiration / critical-section extension / abuse detection on `cpu_id`
    /// at monotonic timestamp `now_ns` with current sampled user PC `current_pc`.
    /// Returns `true` if `cpu_id` now requires hard preemption (`need_resched`).
    pub fn check_preempt_grace(&mut self, cpu_id: u16, now_ns: u64, current_pc: u64) -> bool {
        let cpu = cpu_id as usize;
        if cpu >= self.topology.num_cores() {
            return false;
        }
        if now_ns > self.last_clock_ns {
            self.last_clock_ns = now_ns;
        }
        if let Some(cur_idx) = self.current_per_cpu[cpu]
            && self.task_at(cur_idx).state == TaskState::Running
        {
            if current_pc != 0 {
                self.task_at_mut(cur_idx).user_pc_sample = current_pc;
            }
            self.account_running_vruntime(cur_idx, now_ns);
            if self.task_at(cur_idx).sync_spawn_depth == 0 {
                self.evaluate_preempt_grace(cpu, cur_idx, now_ns);
            }
        }
        self.refresh_cpu_summary(cpu_id);
        self.need_resched[cpu]
    }
}
