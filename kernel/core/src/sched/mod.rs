mod eevdf;
mod grace;
mod irq_wait;
mod lifecycle;
mod self_test;
mod spawn;
mod steering;
mod switch;
mod tick_pick;
mod topology;
mod types;
mod wait_queues;

pub use self_test::{SchedSelfTestReport, run_scheduler_self_test};
pub use topology::{CoreLease, CoreRole, CoreTopology, CpuSchedSummary, MAX_CORES};
pub use types::{
    DEFAULT_QUANTUM_TICKS, KernelSchedCtx, OpaquePageTable, Pid, SwitchPlan, TaskControlBlock,
    TaskState, Tid,
};

use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use kernel_hal::TaskContext;
use topology::{LocalRunqueue, MAX_LOCAL_RUNQUEUE};

pub const MAX_TASKS: usize = 256;
pub const DEFAULT_TICK_NS: u64 = 10_000_000;

/// Default cooperative preemption grace window (`25 us`).
pub const PREEMPT_GRACE_DEFAULT_NS: u64 = 25_000;
/// Single extension granted when PC is verified inside a `.dinoforge.sched` critical section (`+15 us`).
pub const PREEMPT_GRACE_EXTENSION_NS: u64 = 15_000;
/// Hard ceiling (`50 us`) beyond which an uncooperative thread is unconditionally preempted.
pub const PREEMPT_GRACE_HARD_CEILING_NS: u64 = 50_000;
/// Tight hard latency ceiling (`15 us`) for card-IRQ wakeups targeting a busy cooperative core.
pub const IRQ_HARD_LATENCY_CEILING_NS: u64 = 15_000;
/// Maximum number of grace extensions permitted per quantum expiry.
pub const PREEMPT_MAX_GRACE_EXTENSIONS: u8 = 1;
/// Abuse strikes after which a thread loses grace-window eligibility (`PREEMPT_CTL_THROTTLED`).
pub const PREEMPT_ABUSE_STRIKE_THRESHOLD: u32 = 3;
/// Priority threshold at or above which tasks are treated as RT/Audio/UI for immediate hard preemption.
pub const RT_URGENT_PRIORITY_THRESHOLD: u8 = 200;
/// EEVDF non-deferrable slice (`750 us`) for RT / Audio / UI / Card-IRQ threads.
pub const EEVDF_RT_SLICE_NS: u64 = 750_000;
/// EEVDF default interactive slice (`3 ms`) and `RUN_TO_PARITY` minimum floor.
pub const EEVDF_BASE_SLICE_NS: u64 = 3_000_000;
/// EEVDF batch/compute burst slice (`12 ms`).
pub const EEVDF_BATCH_SLICE_NS: u64 = 12_000_000;

/// Preemptive EEVDF + Priority Scheduler with exclusive `CoreLease` isolation,
/// cooperative safe-point grace windows, lazy SIMD tracking, and real kernel wait queues.
pub struct Scheduler<C: TaskContext> {
    pub(super) tasks: [TaskControlBlock<C>; MAX_TASKS],
    pub(super) extra_tasks: Vec<TaskControlBlock<C>>,
    pub(super) task_limit: usize,
    pub(super) default_quantum_ticks: u32,
    pub(super) grace_window_ns: u64,
    pub(super) hard_ceiling_ns: u64,
    pub(super) irq_hard_ceiling_ns: u64,
    pub(super) base_slice_ns: u64,
    pub(super) batch_slice_ns: u64,
    pub(super) run_to_parity: bool,
    pub(super) donate_gap_ns: [u64; MAX_CORES],
    pub(super) runqueue_depth_limit: usize,
    pub(super) synced_epoch: u64,
    pub(super) current_per_cpu: [Option<usize>; MAX_CORES],
    pub(super) need_resched: [bool; MAX_CORES],
    pub(super) pending_clear_switch: [Option<usize>; MAX_CORES],
    pub(super) cpu_summaries: [CpuSchedSummary; MAX_CORES],
    pub(super) local_rq: [LocalRunqueue; MAX_CORES],
    pub(super) preemptive_mode: bool,
    pub(super) vruntime_scheduling: bool,
    pub(super) last_clock_ns: u64,
    pub(super) topology: CoreTopology,
    pub(super) next_pid: u32,
    pub(super) next_tid: u32,
    pub(super) rr_seq: u64,
    pub(super) wait_seq: u64,
    pub(super) total_switches: u64,
}

impl Scheduler<KernelSchedCtx> {
    pub const fn new_const(topology: CoreTopology) -> Self {
        Self {
            tasks: [const { TaskControlBlock::free_const() }; MAX_TASKS],
            extra_tasks: Vec::new(),
            task_limit: MAX_TASKS,
            default_quantum_ticks: DEFAULT_QUANTUM_TICKS,
            grace_window_ns: PREEMPT_GRACE_DEFAULT_NS,
            hard_ceiling_ns: PREEMPT_GRACE_HARD_CEILING_NS,
            irq_hard_ceiling_ns: IRQ_HARD_LATENCY_CEILING_NS,
            base_slice_ns: EEVDF_BASE_SLICE_NS,
            batch_slice_ns: EEVDF_BATCH_SLICE_NS,
            run_to_parity: true,
            donate_gap_ns: [0; MAX_CORES],
            runqueue_depth_limit: MAX_LOCAL_RUNQUEUE,
            synced_epoch: 0,
            current_per_cpu: [None; MAX_CORES],
            need_resched: [false; MAX_CORES],
            pending_clear_switch: [None; MAX_CORES],
            cpu_summaries: [const { CpuSchedSummary::new_const() }; MAX_CORES],
            local_rq: [const { LocalRunqueue::empty() }; MAX_CORES],
            preemptive_mode: false,
            vruntime_scheduling: false,
            last_clock_ns: 0,
            topology,
            next_pid: 1,
            next_tid: 1,
            rr_seq: 1,
            wait_seq: 1,
            total_switches: 0,
        }
    }
}

impl<C: TaskContext> Scheduler<C> {
    pub fn new(topology: CoreTopology) -> Self {
        Self {
            tasks: core::array::from_fn(|_| TaskControlBlock::free()),
            extra_tasks: Vec::new(),
            task_limit: MAX_TASKS,
            default_quantum_ticks: DEFAULT_QUANTUM_TICKS,
            grace_window_ns: PREEMPT_GRACE_DEFAULT_NS,
            hard_ceiling_ns: PREEMPT_GRACE_HARD_CEILING_NS,
            irq_hard_ceiling_ns: IRQ_HARD_LATENCY_CEILING_NS,
            base_slice_ns: EEVDF_BASE_SLICE_NS,
            batch_slice_ns: EEVDF_BATCH_SLICE_NS,
            run_to_parity: true,
            donate_gap_ns: [0; MAX_CORES],
            runqueue_depth_limit: MAX_LOCAL_RUNQUEUE,
            synced_epoch: 0,
            current_per_cpu: [None; MAX_CORES],
            need_resched: [false; MAX_CORES],
            pending_clear_switch: [None; MAX_CORES],
            cpu_summaries: core::array::from_fn(|_| CpuSchedSummary::new_const()),
            local_rq: core::array::from_fn(|_| LocalRunqueue::empty()),
            preemptive_mode: false,
            vruntime_scheduling: false,
            last_clock_ns: 0,
            topology,
            next_pid: 1,
            next_tid: 1,
            rr_seq: 1,
            wait_seq: 1,
            total_switches: 0,
        }
    }

    #[inline] pub fn allocated_task_len(&self) -> usize { MAX_TASKS + self.extra_tasks.len() }
    #[inline] pub fn task_capacity(&self) -> usize { self.task_limit }
    #[inline] pub fn default_quantum_ticks(&self) -> u32 { self.default_quantum_ticks }
    #[inline] pub fn grace_window_ns(&self) -> u64 { self.grace_window_ns }
    #[inline] pub fn hard_ceiling_ns(&self) -> u64 { self.hard_ceiling_ns }
    #[inline] pub fn irq_hard_ceiling_ns(&self) -> u64 { self.irq_hard_ceiling_ns }
    #[inline] pub fn runqueue_depth_limit(&self) -> usize { self.runqueue_depth_limit }

    #[inline]
    pub(super) fn task_at(&self, idx: usize) -> &TaskControlBlock<C> {
        if idx < MAX_TASKS {
            &self.tasks[idx]
        } else {
            &self.extra_tasks[idx - MAX_TASKS]
        }
    }

    #[inline]
    pub(super) fn task_at_mut(&mut self, idx: usize) -> &mut TaskControlBlock<C> {
        if idx < MAX_TASKS {
            &mut self.tasks[idx]
        } else {
            &mut self.extra_tasks[idx - MAX_TASKS]
        }
    }

    /// Updates live scheduler capacity, quantum, runqueue depth, and cooperative grace knobs,
    /// strictly enforcing hard safety ceilings (`grace <= 50 us`, `irq_ceiling <= 15 us`).
    pub fn apply_sysconfig_knobs(
        &mut self,
        max_tasks: usize,
        timeslice_us: u32,
        grace_window_ns: u64,
        runqueue_depth_limit: usize,
        epoch: u64,
    ) {
        self.task_limit = max_tasks.clamp(32, 65_536);
        self.default_quantum_ticks = (timeslice_us / 10_000).clamp(1, 20);
        self.hard_ceiling_ns = PREEMPT_GRACE_HARD_CEILING_NS;
        self.irq_hard_ceiling_ns = IRQ_HARD_LATENCY_CEILING_NS;
        self.grace_window_ns = grace_window_ns
            .clamp(1_000, PREEMPT_GRACE_HARD_CEILING_NS)
            .min(self.hard_ceiling_ns);
        self.runqueue_depth_limit = runqueue_depth_limit.clamp(16, 16_384);
        for rq in &mut self.local_rq {
            rq.set_cap(self.runqueue_depth_limit);
        }
        self.synced_epoch = epoch;
    }

    /// Configures grace and IRQ ceiling bounds directly, clamped to hard `<= 50 us` & `<= 15 us`.
    pub fn set_grace_limits(&mut self, grace_ns: u64, hard_ns: u64, irq_ns: u64) {
        self.hard_ceiling_ns = hard_ns.clamp(1_000, PREEMPT_GRACE_HARD_CEILING_NS);
        self.irq_hard_ceiling_ns = irq_ns.clamp(1_000, IRQ_HARD_LATENCY_CEILING_NS);
        self.grace_window_ns = grace_ns.clamp(1_000, self.hard_ceiling_ns);
    }

    /// Configures EEVDF slice durations (`us`) and `RUN_TO_PARITY` enforcement.
    pub fn set_eevdf_knobs(&mut self, base_slice_us: u32, batch_slice_us: u32, run_to_parity: bool) {
        self.base_slice_ns = (base_slice_us as u64).saturating_mul(1_000).clamp(500_000, 10_000_000);
        self.batch_slice_ns = (batch_slice_us as u64).saturating_mul(1_000).clamp(self.base_slice_ns, 50_000_000);
        self.run_to_parity = run_to_parity;
    }

    #[inline] pub fn base_slice_ns(&self) -> u64 { self.base_slice_ns }
    #[inline] pub fn batch_slice_ns(&self) -> u64 { self.batch_slice_ns }
    #[inline] pub fn run_to_parity(&self) -> bool { self.run_to_parity }

    /// Pulls updated scheduler knobs from `sysconfig_rt` if a verified `SysConfigBlob` is active.
    pub fn sync_from_sysconfig(&mut self) {
        if !crate::sysconfig_rt::live_slabs_active() {
            return;
        }
        let ep = crate::sysconfig_rt::active_epoch();
        if self.synced_epoch == ep {
            return;
        }
        let hooks = crate::sysconfig_rt::live_hooks();
        let max_tasks = hooks.max_tasks.load(Ordering::Acquire) as usize;
        let max_threads = hooks.max_threads.load(Ordering::Acquire) as usize;
        let task_cap = max_threads.max(max_tasks);
        let timeslice_us = hooks.timeslice_us.load(Ordering::Acquire);
        let grace_ns = hooks.grace_window_ns.load(Ordering::Acquire);
        let rq_depth = hooks.runqueue_depth_limit.load(Ordering::Acquire) as usize;
        let base_us = hooks.base_slice_us.load(Ordering::Acquire);
        let batch_us = hooks.batch_slice_us.load(Ordering::Acquire);
        let rtp = hooks.run_to_parity.load(Ordering::Acquire);
        self.apply_sysconfig_knobs(task_cap, timeslice_us, grace_ns, rq_depth, ep);
        self.set_eevdf_knobs(base_us, batch_us, rtp);
    }

    pub(super) fn alloc_free_slot(&mut self) -> Option<usize> {
        let scan = self.allocated_task_len().min(self.task_limit);
        for idx in 0..scan {
            if self.task_at(idx).state == TaskState::Free {
                return Some(idx);
            }
        }
        let cur_total = self.allocated_task_len();
        if cur_total < self.task_limit {
            let add = (self.task_limit - cur_total).min(32);
            let new_idx = cur_total;
            self.extra_tasks
                .resize_with(self.extra_tasks.len() + add, TaskControlBlock::free);
            return Some(new_idx);
        }
        None
    }

    pub fn set_preemptive_mode(&mut self, enabled: bool) { self.preemptive_mode = enabled; }
    pub fn is_preemptive_mode(&self) -> bool { self.preemptive_mode }
    pub fn set_vruntime_scheduling(&mut self, enabled: bool) { self.vruntime_scheduling = enabled; }
    pub fn is_vruntime_scheduling(&self) -> bool { self.vruntime_scheduling }

    /// Resets the scheduler in place with a fresh platform `CoreTopology` without allocating a
    /// temporary `Scheduler` on the kernel stack.
    pub fn reset_with_topology(&mut self, topology: CoreTopology) {
        for slot in self.tasks.iter_mut() {
            slot.release_owned_resources();
            *slot = TaskControlBlock::free();
        }
        for slot in self.extra_tasks.iter_mut() {
            slot.release_owned_resources();
        }
        self.extra_tasks.clear();
        self.task_limit = MAX_TASKS;
        self.default_quantum_ticks = DEFAULT_QUANTUM_TICKS;
        self.grace_window_ns = PREEMPT_GRACE_DEFAULT_NS;
        self.hard_ceiling_ns = PREEMPT_GRACE_HARD_CEILING_NS;
        self.irq_hard_ceiling_ns = IRQ_HARD_LATENCY_CEILING_NS;
        self.base_slice_ns = EEVDF_BASE_SLICE_NS;
        self.batch_slice_ns = EEVDF_BATCH_SLICE_NS;
        self.run_to_parity = true;
        self.donate_gap_ns = [0; MAX_CORES];
        self.runqueue_depth_limit = MAX_LOCAL_RUNQUEUE;
        self.synced_epoch = 0;
        self.current_per_cpu = [None; MAX_CORES];
        self.need_resched = [false; MAX_CORES];
        self.pending_clear_switch = [None; MAX_CORES];
        for s in &self.cpu_summaries {
            s.reset();
        }
        for rq in &mut self.local_rq {
            rq.clear();
            rq.set_cap(MAX_LOCAL_RUNQUEUE);
        }
        self.preemptive_mode = false;
        self.vruntime_scheduling = false;
        self.last_clock_ns = 0;
        self.topology = topology;
        self.next_pid = 1;
        self.next_tid = 1;
        self.rr_seq = 1;
        self.wait_seq = 1;
        self.total_switches = 0;
    }

    pub(super) fn alloc_rr_seq(&mut self) -> u64 {
        let s = self.rr_seq;
        self.rr_seq = self.rr_seq.wrapping_add(1);
        s
    }

    pub(super) fn alloc_wait_seq(&mut self) -> u64 {
        let s = self.wait_seq;
        self.wait_seq = self.wait_seq.wrapping_add(1);
        s
    }

    pub fn current_tid(&self, cpu_id: u16) -> Option<Tid> {
        let idx = self.current_task(cpu_id)?;
        Some(self.task_at(idx).tid)
    }

    pub fn task(&self, idx: usize) -> Option<&TaskControlBlock<C>> {
        if idx < MAX_TASKS {
            self.tasks.get(idx)
        } else {
            self.extra_tasks.get(idx - MAX_TASKS)
        }
    }

    pub fn task_mut(&mut self, idx: usize) -> Option<&mut TaskControlBlock<C>> {
        if idx < MAX_TASKS {
            self.tasks.get_mut(idx)
        } else {
            self.extra_tasks.get_mut(idx - MAX_TASKS)
        }
    }

    pub fn find_by_pid(&self, pid: Pid) -> Option<usize> {
        let total = self.allocated_task_len();
        (0..total).find(|&i| {
            let t = self.task_at(i);
            t.state != TaskState::Free && t.pid == pid
        })
    }

    pub fn find_by_tid(&self, tid: Tid) -> Option<usize> {
        let total = self.allocated_task_len();
        (0..total).find(|&i| {
            let t = self.task_at(i);
            t.state != TaskState::Free && t.tid == tid
        })
    }

    pub fn current_task(&self, cpu_id: u16) -> Option<usize> {
        self.current_per_cpu.get(cpu_id as usize).copied().flatten()
    }

    pub fn need_resched(&self, cpu_id: u16) -> bool {
        self.need_resched.get(cpu_id as usize).copied().unwrap_or(false)
    }

    pub fn topology(&self) -> &CoreTopology {
        &self.topology
    }

    pub fn topology_mut(&mut self) -> &mut CoreTopology {
        &mut self.topology
    }

    pub fn active_task_count(&self) -> usize {
        self.tasks
            .iter()
            .chain(self.extra_tasks.iter())
            .filter(|t| t.state != TaskState::Free)
            .count()
    }

    pub fn total_switches(&self) -> u64 {
        self.total_switches
    }
}
