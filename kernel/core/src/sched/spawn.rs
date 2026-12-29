use super::topology::{CoreLease, CoreRole};
use super::types::{Pid, TaskState, Tid};
use super::{RT_URGENT_PRIORITY_THRESHOLD, Scheduler};
use crate::sync::SpinLock;
use alloc::boxed::Box;
use alloc::sync::Arc;
use kernel_hal::{Arch, HalError, TaskContext};
use runtime_abi::sched::{PREEMPT_CTL_ENABLED, PreemptControlPage};

impl<C: TaskContext> Scheduler<C> {
    /// Spawns a new runnable task into the scheduler table.
    pub fn spawn_task(
        &mut self,
        priority: u8,
        quantum_ticks: u32,
        cpu_affinity_mask: u64,
        context: C,
    ) -> Result<Pid, HalError> {
        if cpu_affinity_mask == 0 {
            return Err(HalError::Unsupported);
        }
        self.sync_from_sysconfig();
        let slot_idx = self.alloc_free_slot().ok_or(HalError::Exhausted)?;

        let pid = Pid(self.next_pid);
        self.next_pid = self.next_pid.wrapping_add(1).max(1);
        let tid = Tid(self.next_tid);
        self.next_tid = self.next_tid.wrapping_add(1).max(1);

        let quantum = quantum_ticks.max(1);
        let rr_order = self.alloc_rr_seq();
        let initial_vruntime = if self.vruntime_scheduling {
            self.min_ready_vruntime()
        } else {
            0
        };
        let clock_now = self.last_clock_ns;
        let base_slice_ns = self.base_slice_ns;
        let slot = self.task_at_mut(slot_idx);
        slot.release_owned_resources();
        slot.pid = pid;
        slot.tid = tid;
        slot.state = TaskState::Ready;
        slot.priority = priority;
        slot.quantum_ticks = quantum;
        slot.base_quantum_ticks = quantum;
        slot.cpu_affinity_mask = cpu_affinity_mask;
        slot.pinned_core = None;
        slot.running_on_cpu = None;
        slot.user_tls = 0;
        slot.mm = None;
        slot.fault_handler = None;
        slot.is_user_task = false;
        slot.is_thread = false;
        slot.user_entry_va = 0;
        slot.user_stack_top = 0;
        slot.user_arg = 0;
        slot.sync_spawn_depth = 0;
        slot.switching_away = false;
        slot.woken_while_switching = false;
        slot.context = context;
        slot.epoll_deadline_ns = None;
        slot.futex_deadline_ns = None;
        slot.futex_timed_out = false;
        slot.rr_order = rr_order;
        slot.wait_order = 0;
        slot.preempt_ctl = PreemptControlPage::new_v1();
        slot.mapped_preempt_va = 0;
        slot.preempt_ctl_kva = 0;
        slot.preempt_ctl_pa = None;
        slot.preempt_ctl_host_free = None;
        slot.sched_profile = None;
        slot.user_pc_sample = 0;
        slot.vruntime_ns = initial_vruntime;
        slot.slice_run_ns = 0;
        slot.parity_floor_ns = base_slice_ns;
        slot.vlag_ns = 0;
        slot.total_runtime_ns = 0;
        slot.grace_charged_ns = 0;
        slot.last_accounted_ns = clock_now;
        slot.grace_active = false;
        slot.grace_start_ns = 0;
        slot.grace_deadline_ns = 0;
        slot.grace_extensions_used = 0;
        slot.simd_dirty = false;
        slot.is_realtime_or_ui = priority >= RT_URGENT_PRIORITY_THRESHOLD;
        slot.spin_wait_active = false;
        slot.coop_yield_count = 0;
        slot.forced_preempt_count = 0;
        slot.lazy_simd_skipped_saves = 0;
        slot.last_cpu = None;
        slot.irq_front_boost = false;
        slot.irq_ceiling_active = false;
        self.refresh_vdeadline(slot_idx);

        // Flag preemption on eligible CPUs currently running a strictly lower-priority task
        // (or route to 1 idle/preemptible CPU otherwise).
        let mut preempted_lower = false;
        for cpu in 0..self.topology.num_cores() {
            if !self.is_task_eligible_on_cpu(slot_idx, cpu as u16) {
                continue;
            }
            if let Some(cur_idx) = self.current_per_cpu[cpu]
                && self.task_at(cur_idx).priority < priority
            {
                self.need_resched[cpu] = true;
                preempted_lower = true;
            }
        }
        if !preempted_lower {
            let mut targeted = 0u64;
            let _ = self.route_woken_task(slot_idx, priority >= RT_URGENT_PRIORITY_THRESHOLD, &mut targeted);
        }

        Ok(pid)
    }

    /// Allocates and binds a heap `A::Context` (optionally with a dedicated kernel stack) to an
    /// existing task slot (e.g. boot `init` task 0).
    pub fn attach_arch_ctx<A: Arch>(&mut self, idx: usize, entry: Option<fn(usize) -> !>, arg: usize) -> bool {
        let Some(slot) = self.task_mut(idx) else {
            return false;
        };
        fn drop_ctx<A: Arch>(ptr: usize) {
            unsafe { drop(Box::from_raw(ptr as *mut A::Context)) };
        }
        const KSTACK_SIZE: usize = 65536;
        fn drop_kstack(ptr: usize) {
            unsafe { drop(alloc::vec::Vec::from_raw_parts(ptr as *mut u8, KSTACK_SIZE, KSTACK_SIZE)) };
        }
        if slot.arch_ctx_ptr == 0 {
            let ctx = if let Some(entry_fn) = entry {
                if slot.kstack_ptr == 0 {
                    let mut ks = alloc::vec![0u8; KSTACK_SIZE];
                    let ptr = ks.as_mut_ptr();
                    core::mem::forget(ks);
                    let top = ((ptr as u64) + KSTACK_SIZE as u64) & !15;
                    slot.kstack_ptr = ptr as usize;
                    slot.kstack_top = top;
                    slot.kstack_drop_fn = Some(drop_kstack);
                }
                Box::new(A::Context::new_kernel_thread(entry_fn, arg, slot.kstack_top))
            } else {
                Box::new(A::Context::empty())
            };
            slot.arch_ctx_ptr = Box::into_raw(ctx) as usize;
            slot.arch_ctx_drop_fn = Some(drop_ctx::<A>);
        }
        true
    }

    /// Spawns a runnable user process root task or sibling thread with shared `Arc<SpinLock<ProcessMm>>`,
    /// dedicated kernel stack, and heap-allocated `A::Context`.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_user_task<A: Arch>(
        &mut self,
        explicit_pid: Option<Pid>,
        is_thread: bool,
        priority: u8,
        quantum_ticks: u32,
        cpu_affinity_mask: u64,
        mm: Option<Arc<SpinLock<crate::state::ProcessMm>>>,
        user_entry_va: u64,
        user_stack_top: u64,
        user_tls: u64,
        user_arg: u64,
        trampoline: fn(usize) -> !,
    ) -> Result<(Pid, Tid), HalError> {
        if cpu_affinity_mask == 0 {
            return Err(HalError::Unsupported);
        }
        self.sync_from_sysconfig();
        let slot_idx = self.alloc_free_slot().ok_or(HalError::Exhausted)?;

        let pid = match explicit_pid {
            Some(p) => {
                if p.0 >= self.next_pid {
                    self.next_pid = p.0.wrapping_add(1).max(1);
                }
                p
            }
            None => {
                let p = Pid(self.next_pid);
                self.next_pid = self.next_pid.wrapping_add(1).max(1);
                p
            }
        };
        let tid = Tid(self.next_tid);
        self.next_tid = self.next_tid.wrapping_add(1).max(1);

        let quantum = quantum_ticks.max(1);
        let rr_order = self.alloc_rr_seq();
        let initial_vruntime = if self.vruntime_scheduling {
            self.min_ready_vruntime()
        } else {
            0
        };
        let clock_now = self.last_clock_ns;
        let base_slice_ns = self.base_slice_ns;
        let slot = self.task_at_mut(slot_idx);
        slot.release_owned_resources();
        slot.pid = pid;
        slot.tid = tid;
        slot.state = TaskState::Ready;
        slot.priority = priority;
        slot.quantum_ticks = quantum;
        slot.base_quantum_ticks = quantum;
        slot.cpu_affinity_mask = cpu_affinity_mask;
        slot.pinned_core = None;
        slot.running_on_cpu = None;
        slot.user_tls = user_tls;
        slot.mm = mm;
        slot.fault_handler = None;
        slot.is_user_task = true;
        slot.is_thread = is_thread;
        slot.user_entry_va = user_entry_va;
        slot.user_stack_top = user_stack_top;
        slot.user_arg = user_arg;
        slot.sync_spawn_depth = 0;
        slot.switching_away = false;
        slot.woken_while_switching = false;
        slot.context = C::empty();
        slot.epoll_deadline_ns = None;
        slot.futex_deadline_ns = None;
        slot.futex_timed_out = false;
        slot.rr_order = rr_order;
        slot.wait_order = 0;
        slot.preempt_ctl = PreemptControlPage::new_v1();
        slot.preempt_ctl.flags = PREEMPT_CTL_ENABLED;
        slot.mapped_preempt_va = 0;
        slot.preempt_ctl_kva = 0;
        slot.preempt_ctl_pa = None;
        slot.preempt_ctl_host_free = None;
        slot.sched_profile = None;
        slot.user_pc_sample = user_entry_va;
        slot.vruntime_ns = initial_vruntime;
        slot.slice_run_ns = 0;
        slot.parity_floor_ns = base_slice_ns;
        slot.vlag_ns = 0;
        slot.total_runtime_ns = 0;
        slot.grace_charged_ns = 0;
        slot.last_accounted_ns = clock_now;
        slot.grace_active = false;
        slot.grace_start_ns = 0;
        slot.grace_deadline_ns = 0;
        slot.grace_extensions_used = 0;
        slot.simd_dirty = false;
        slot.is_realtime_or_ui = priority >= RT_URGENT_PRIORITY_THRESHOLD;
        slot.spin_wait_active = false;
        slot.coop_yield_count = 0;
        slot.forced_preempt_count = 0;
        slot.lazy_simd_skipped_saves = 0;
        slot.last_cpu = None;
        slot.irq_front_boost = false;
        slot.irq_ceiling_active = false;
        self.refresh_vdeadline(slot_idx);

        let _ = self.attach_arch_ctx::<A>(slot_idx, Some(trampoline), slot_idx);
        let mut targeted = 0u64;
        let _ = self.route_woken_task(slot_idx, priority >= RT_URGENT_PRIORITY_THRESHOLD, &mut targeted);

        Ok((pid, tid))
    }

    /// Acquires an exclusive `CoreLease` for `pid` so no unleased task can run on that core.
    pub fn pin_task_exclusive(
        &mut self,
        pid: Pid,
        preferred_core: Option<usize>,
    ) -> Result<CoreLease, &'static str> {
        let idx = self.find_by_pid(pid).ok_or("task not found")?;

        if self.task_at(idx).pinned_core.is_some() {
            return Err("task already holds an exclusive core lease");
        }

        let lease = self
            .topology
            .acquire_exclusive_lease(pid.0 as usize, preferred_core)?;
        self.task_at_mut(idx).pinned_core = Some(lease.core_id as u16);
        self.task_at_mut(idx).cpu_affinity_mask = 1u64 << lease.core_id;

        // If another task was running on the newly leased core, force it off on next pick.
        if let Some(other_idx) = self.current_per_cpu[lease.core_id] {
            if other_idx != idx && self.task_at(other_idx).state == TaskState::Running {
                let rr = self.alloc_rr_seq();
                let other = self.task_at_mut(other_idx);
                other.state = TaskState::Ready;
                other.running_on_cpu = None;
                other.quantum_ticks = other.base_quantum_ticks;
                other.rr_order = rr;
                self.current_per_cpu[lease.core_id] = None;
            }
        }
        self.need_resched[lease.core_id] = true;
        Ok(lease)
    }

    /// Releases an exclusive `CoreLease` held by `pid` and restores shared affinity.
    pub fn unpin_task(&mut self, pid: Pid, restored_affinity_mask: u64) {
        if let Some(idx) = self.find_by_pid(pid) {
            if let Some(core_id) = self.task_at_mut(idx).pinned_core.take() {
                let lease = CoreLease {
                    core_id: core_id as usize,
                    task_id: pid.0 as usize,
                    nohz_full: true,
                };
                self.topology.release_lease(lease);
                self.task_at_mut(idx).cpu_affinity_mask = restored_affinity_mask.max(1);
                self.need_resched[core_id as usize] = true;
            }
        }
    }

    pub(super) fn is_task_eligible_on_cpu(&self, task_idx: usize, cpu_id: u16) -> bool {
        let cpu = cpu_id as usize;
        if cpu >= self.topology.num_cores() {
            return false;
        }
        let task = self.task_at(task_idx);
        if task.switching_away || task.sync_spawn_depth > 0 {
            return false;
        }
        match self.topology.role(cpu) {
            CoreRole::Offline => false,
            CoreRole::ExclusivePinned { task_id, .. } => {
                // Strict lease isolation: ONLY the leased task may execute on this core.
                task.pid.0 as usize == task_id
                    && (task.pinned_core.is_none() || task.pinned_core == Some(cpu_id))
            }
            CoreRole::SharedUser | CoreRole::KernelHousekeeping => {
                // Pinned tasks only run on their leased core.
                if let Some(pinned) = task.pinned_core {
                    return pinned == cpu_id;
                }
                (task.cpu_affinity_mask & (1u64 << cpu)) != 0
            }
        }
    }
}
