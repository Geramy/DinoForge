use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::{Arch, HalError, PlatformInfo, TaskContext};

pub const MAX_CORES: usize = 64;
pub const MAX_TASKS: usize = 64;
pub const DEFAULT_QUANTUM_TICKS: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreRole {
    Offline,
    /// Dedicated to kernel IRQs, I/O queues, background maintenance, and Loom dispatch.
    KernelHousekeeping,
    /// General shared user scheduling pool.
    SharedUser,
    /// Exclusively pinned to a single program via `CoreLease` (tickless / NOHZ_FULL, zero sharing).
    ExclusivePinned { task_id: usize, nohz_full: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreLease {
    pub core_id: usize,
    pub task_id: usize,
    pub nohz_full: bool,
}

pub struct CoreTopology {
    num_cores: usize,
    allow_exclusive_pinning: bool,
    roles: [CoreRole; MAX_CORES],
}

impl CoreTopology {
    pub fn from_platform<I: PlatformInfo>() -> Self {
        Self::new_for_cores(
            I::NUM_CORES,
            I::KERNEL_CORES_MASK,
            I::USER_CORES_MASK,
            I::ALLOW_EXCLUSIVE_PINNING,
        )
    }

    pub const fn new_for_cores(
        num_cores: usize,
        kernel_cores_mask: u64,
        user_cores_mask: u64,
        allow_exclusive_pinning: bool,
    ) -> Self {
        let num_cores = if num_cores > MAX_CORES {
            MAX_CORES
        } else {
            num_cores
        };
        let mut roles = [CoreRole::Offline; MAX_CORES];
        let mut c = 0usize;
        while c < num_cores {
            let bit = 1u64 << c;
            if (kernel_cores_mask & bit) != 0 {
                roles[c] = CoreRole::KernelHousekeeping;
            } else if (user_cores_mask & bit) != 0 || user_cores_mask == 0 {
                roles[c] = CoreRole::SharedUser;
            } else {
                roles[c] = CoreRole::KernelHousekeeping;
            }
            c += 1;
        }
        Self {
            num_cores,
            allow_exclusive_pinning,
            roles,
        }
    }

    pub fn num_cores(&self) -> usize {
        self.num_cores
    }

    pub fn role(&self, core_id: usize) -> CoreRole {
        if core_id < self.num_cores {
            self.roles[core_id]
        } else {
            CoreRole::Offline
        }
    }

    /// Acquires an exclusive `CoreLease` on a user core. Housekeeping cores cannot be leased.
    pub fn acquire_exclusive_lease(
        &mut self,
        task_id: usize,
        preferred_core: Option<usize>,
    ) -> Result<CoreLease, &'static str> {
        if !self.allow_exclusive_pinning {
            return Err("exclusive core pinning disabled by machine.toml");
        }
        if let Some(c) = preferred_core {
            if c >= self.num_cores {
                return Err("core index out of range");
            }
            if self.roles[c] != CoreRole::SharedUser {
                return Err("requested core is not an available SharedUser core");
            }
            self.roles[c] = CoreRole::ExclusivePinned {
                task_id,
                nohz_full: true,
            };
            return Ok(CoreLease {
                core_id: c,
                task_id,
                nohz_full: true,
            });
        }
        for c in 0..self.num_cores {
            if self.roles[c] == CoreRole::SharedUser {
                self.roles[c] = CoreRole::ExclusivePinned {
                    task_id,
                    nohz_full: true,
                };
                return Ok(CoreLease {
                    core_id: c,
                    task_id,
                    nohz_full: true,
                });
            }
        }
        Err("no free SharedUser core available for exclusive lease")
    }

    pub fn release_lease(&mut self, lease: CoreLease) {
        if lease.core_id < self.num_cores
            && self.roles[lease.core_id]
                == (CoreRole::ExclusivePinned {
                    task_id: lease.task_id,
                    nohz_full: lease.nohz_full,
                })
        {
            self.roles[lease.core_id] = CoreRole::SharedUser;
        }
    }

    pub fn count_by_role(&self) -> (usize, usize, usize) {
        let mut kern = 0;
        let mut shared = 0;
        let mut pinned = 0;
        for c in 0..self.num_cores {
            match self.roles[c] {
                CoreRole::KernelHousekeeping => kern += 1,
                CoreRole::SharedUser => shared += 1,
                CoreRole::ExclusivePinned { .. } => pinned += 1,
                CoreRole::Offline => {}
            }
        }
        (kern, shared, pinned)
    }
}

/// Process identifier.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(pub u32);

/// Thread identifier.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tid(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Free,
    Ready,
    Running,
    BlockedFutex { addr: u64 },
    BlockedSleep { wake_ns: u64 },
    BlockedIpc { channel_id: u32 },
    BlockedNetPort { port: u16 },
    BlockedIrq { irq_vector: u32 },
    Exited(isize),
}

/// Architecture-neutral scheduler context descriptor stored in the global kernel `SCHEDULER`
/// with zero `#[cfg(target_arch)]` inside `kernel/core`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelSchedCtx {
    pub entry_va: u64,
    pub stack_top: u64,
    pub arg: usize,
}

impl KernelSchedCtx {
    pub const fn empty_const() -> Self {
        Self {
            entry_va: 0,
            stack_top: 0,
            arg: 0,
        }
    }
}

impl TaskContext for KernelSchedCtx {
    fn empty() -> Self {
        Self::empty_const()
    }

    fn new_kernel_thread(entry: fn(usize) -> !, arg: usize, stack_top: u64) -> Self {
        Self {
            entry_va: entry as usize as u64,
            stack_top,
            arg,
        }
    }
}

/// Per-task scheduling & execution state.
pub struct TaskControlBlock<C: TaskContext> {
    pub pid: Pid,
    pub tid: Tid,
    pub state: TaskState,
    /// Scheduling priority (`0..=255`, where `255` is highest priority).
    pub priority: u8,
    /// Remaining ticks in the current time-slice quantum.
    pub quantum_ticks: u32,
    /// Base time-slice quantum restored on preemption / yield.
    pub base_quantum_ticks: u32,
    /// Bitmask of allowed CPU cores (`bit i` => core `i`).
    pub cpu_affinity_mask: u64,
    /// Exclusive leased core, if this task holds a `CoreLease`.
    pub pinned_core: Option<u16>,
    /// CPU currently executing this task when `state == TaskState::Running`.
    pub running_on_cpu: Option<u16>,
    /// Saved hardware user TLS base (`FS_BASE` / `TPIDR_EL0` / `tp`).
    pub user_tls: u64,
    /// Saved register / SIMD execution context.
    pub context: C,
    /// Monotonic enqueue sequence number for strict FIFO round-robin among equal priorities.
    rr_order: u64,
    /// Monotonic enqueue sequence number for strict FIFO futex/IPC wakeups.
    wait_order: u64,
}

impl<C: TaskContext> TaskControlBlock<C> {
    fn free() -> Self {
        Self {
            pid: Pid(0),
            tid: Tid(0),
            state: TaskState::Free,
            priority: 0,
            quantum_ticks: DEFAULT_QUANTUM_TICKS,
            base_quantum_ticks: DEFAULT_QUANTUM_TICKS,
            cpu_affinity_mask: 0,
            pinned_core: None,
            running_on_cpu: None,
            user_tls: 0,
            context: C::empty(),
            rr_order: 0,
            wait_order: 0,
        }
    }
}

impl TaskControlBlock<KernelSchedCtx> {
    pub const fn free_const() -> Self {
        Self {
            pid: Pid(0),
            tid: Tid(0),
            state: TaskState::Free,
            priority: 0,
            quantum_ticks: DEFAULT_QUANTUM_TICKS,
            base_quantum_ticks: DEFAULT_QUANTUM_TICKS,
            cpu_affinity_mask: 0,
            pinned_core: None,
            running_on_cpu: None,
            user_tls: 0,
            context: KernelSchedCtx::empty_const(),
            rr_order: 0,
            wait_order: 0,
        }
    }
}

/// Preemptive Priority + Round-Robin Multi-Task Scheduler with exclusive `CoreLease`
/// isolation, sleep timers, hardware IRQ / network port wakeups, and real kernel Futex/IPC
/// wait queues.
pub struct Scheduler<C: TaskContext> {
    tasks: [TaskControlBlock<C>; MAX_TASKS],
    current_per_cpu: [Option<usize>; MAX_CORES],
    need_resched: [bool; MAX_CORES],
    topology: CoreTopology,
    next_pid: u32,
    next_tid: u32,
    rr_seq: u64,
    wait_seq: u64,
    total_switches: u64,
}

impl Scheduler<KernelSchedCtx> {
    /// Const constructor for the global static kernel scheduler (zero stack copy / zero `#[cfg]`).
    pub const fn new_const(topology: CoreTopology) -> Self {
        Self {
            tasks: [const { TaskControlBlock::free_const() }; MAX_TASKS],
            current_per_cpu: [None; MAX_CORES],
            need_resched: [false; MAX_CORES],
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
            current_per_cpu: [None; MAX_CORES],
            need_resched: [false; MAX_CORES],
            topology,
            next_pid: 1,
            next_tid: 1,
            rr_seq: 1,
            wait_seq: 1,
            total_switches: 0,
        }
    }

    /// Resets the scheduler in place with a fresh platform `CoreTopology` without allocating a
    /// temporary `Scheduler` on the kernel stack.
    pub fn reset_with_topology(&mut self, topology: CoreTopology) {
        for slot in self.tasks.iter_mut() {
            *slot = TaskControlBlock::free();
        }
        self.current_per_cpu = [None; MAX_CORES];
        self.need_resched = [false; MAX_CORES];
        self.topology = topology;
        self.next_pid = 1;
        self.next_tid = 1;
        self.rr_seq = 1;
        self.wait_seq = 1;
        self.total_switches = 0;
    }

    fn alloc_rr_seq(&mut self) -> u64 {
        let s = self.rr_seq;
        self.rr_seq = self.rr_seq.wrapping_add(1);
        s
    }

    fn alloc_wait_seq(&mut self) -> u64 {
        let s = self.wait_seq;
        self.wait_seq = self.wait_seq.wrapping_add(1);
        s
    }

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
        let slot_idx = self
            .tasks
            .iter()
            .position(|t| t.state == TaskState::Free)
            .ok_or(HalError::Exhausted)?;

        let pid = Pid(self.next_pid);
        self.next_pid = self.next_pid.wrapping_add(1).max(1);
        let tid = Tid(self.next_tid);
        self.next_tid = self.next_tid.wrapping_add(1).max(1);

        let quantum = quantum_ticks.max(1);
        let rr_order = self.alloc_rr_seq();
        let slot = &mut self.tasks[slot_idx];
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
        slot.context = context;
        slot.rr_order = rr_order;
        slot.wait_order = 0;

        // Flag preemption on any CPU currently running a lower-priority task allowed by affinity.
        for cpu in 0..self.topology.num_cores() {
            if let Some(cur_idx) = self.current_per_cpu[cpu] {
                if self.tasks[cur_idx].state == TaskState::Running
                    && self.tasks[cur_idx].priority < priority
                    && self.is_task_eligible_on_cpu(slot_idx, cpu as u16)
                {
                    self.need_resched[cpu] = true;
                }
            }
        }

        Ok(pid)
    }

    /// Acquires an exclusive `CoreLease` for `pid` so no unleased task can run on that core.
    pub fn pin_task_exclusive(
        &mut self,
        pid: Pid,
        preferred_core: Option<usize>,
    ) -> Result<CoreLease, &'static str> {
        let idx = self
            .tasks
            .iter()
            .position(|t| t.state != TaskState::Free && t.pid == pid)
            .ok_or("task not found")?;

        if self.tasks[idx].pinned_core.is_some() {
            return Err("task already holds an exclusive core lease");
        }

        let lease = self
            .topology
            .acquire_exclusive_lease(pid.0 as usize, preferred_core)?;
        self.tasks[idx].pinned_core = Some(lease.core_id as u16);
        self.tasks[idx].cpu_affinity_mask = 1u64 << lease.core_id;

        // If another task was running on the newly leased core, force it off on next pick.
        if let Some(other_idx) = self.current_per_cpu[lease.core_id] {
            if other_idx != idx && self.tasks[other_idx].state == TaskState::Running {
                let rr = self.alloc_rr_seq();
                let other = &mut self.tasks[other_idx];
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
        if let Some(idx) = self
            .tasks
            .iter()
            .position(|t| t.state != TaskState::Free && t.pid == pid)
        {
            if let Some(core_id) = self.tasks[idx].pinned_core.take() {
                let lease = CoreLease {
                    core_id: core_id as usize,
                    task_id: pid.0 as usize,
                    nohz_full: true,
                };
                self.topology.release_lease(lease);
                self.tasks[idx].cpu_affinity_mask = restored_affinity_mask.max(1);
                self.need_resched[core_id as usize] = true;
            }
        }
    }

    fn is_task_eligible_on_cpu(&self, task_idx: usize, cpu_id: u16) -> bool {
        let cpu = cpu_id as usize;
        if cpu >= self.topology.num_cores() {
            return false;
        }
        let task = &self.tasks[task_idx];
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

    /// Periodic timer tick handler: wakes expired `BlockedSleep` tasks, decrements running
    /// tasks' time-slice quanta, and sets `need_resched` when a quantum expires or a higher
    /// priority sleeper wakes. Returns `true` if any CPU requires rescheduling.
    pub fn on_timer_tick(&mut self, now_ns: u64) -> bool {
        let mut any_resched = false;

        // 1. Wake any sleeping tasks whose deadline has elapsed.
        for idx in 0..MAX_TASKS {
            if let TaskState::BlockedSleep { wake_ns } = self.tasks[idx].state {
                if wake_ns <= now_ns {
                    let rr = self.alloc_rr_seq();
                    let prio = self.tasks[idx].priority;
                    self.tasks[idx].state = TaskState::Ready;
                    self.tasks[idx].quantum_ticks = self.tasks[idx].base_quantum_ticks;
                    self.tasks[idx].rr_order = rr;

                    for cpu in 0..self.topology.num_cores() {
                        if !self.is_task_eligible_on_cpu(idx, cpu as u16) {
                            continue;
                        }
                        match self.current_per_cpu[cpu] {
                            None => {
                                self.need_resched[cpu] = true;
                                any_resched = true;
                            }
                            Some(cur_idx)
                                if self.tasks[cur_idx].state == TaskState::Running
                                    && self.tasks[cur_idx].priority < prio =>
                            {
                                self.need_resched[cpu] = true;
                                any_resched = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        // 2. Account quantum ticks for currently running tasks on every online CPU.
        for cpu in 0..self.topology.num_cores() {
            if let Some(cur_idx) = self.current_per_cpu[cpu] {
                if self.tasks[cur_idx].state == TaskState::Running {
                    if self.tasks[cur_idx].quantum_ticks > 0 {
                        self.tasks[cur_idx].quantum_ticks -= 1;
                    }
                    if self.tasks[cur_idx].quantum_ticks == 0 {
                        self.need_resched[cpu] = true;
                        any_resched = true;
                    }
                }
            }
            if self.need_resched[cpu] {
                any_resched = true;
            }
        }

        any_resched
    }

    /// Selects and activates the next runnable task slot index for `cpu_id`, enforcing
    /// strict priority, FIFO round-robin within equal priority, CPU affinity, and
    /// exclusive P-core lease isolation.
    pub fn pick_next(&mut self, cpu_id: u16) -> Option<usize> {
        let cpu = cpu_id as usize;
        if cpu >= self.topology.num_cores() || self.topology.role(cpu) == CoreRole::Offline {
            return None;
        }

        let prev_idx = self.current_per_cpu[cpu];

        // If the currently running task on this CPU is no longer eligible, or its quantum
        // expired / resched was requested, demote it back to Ready with a fresh RR sequence
        // so equal-priority peers rotate fairly.
        if let Some(cur_idx) = prev_idx {
            if self.tasks[cur_idx].state == TaskState::Running {
                let eligible = self.is_task_eligible_on_cpu(cur_idx, cpu_id);
                let quantum_expired = self.tasks[cur_idx].quantum_ticks == 0;
                let has_higher_prio_ready = (0..MAX_TASKS).any(|i| {
                    self.tasks[i].state == TaskState::Ready
                        && self.tasks[i].priority > self.tasks[cur_idx].priority
                        && self.is_task_eligible_on_cpu(i, cpu_id)
                });

                if !eligible || quantum_expired || self.need_resched[cpu] || has_higher_prio_ready {
                    let rr = self.alloc_rr_seq();
                    let cur = &mut self.tasks[cur_idx];
                    cur.state = TaskState::Ready;
                    cur.running_on_cpu = None;
                    cur.quantum_ticks = cur.base_quantum_ticks;
                    cur.rr_order = rr;
                    self.current_per_cpu[cpu] = None;
                } else {
                    // Keep running the same task until quantum expires or preempted.
                    self.need_resched[cpu] = false;
                    return Some(cur_idx);
                }
            } else {
                self.current_per_cpu[cpu] = None;
            }
        }

        // Find highest-priority eligible Ready task; break ties by smallest `rr_order` (FIFO).
        let mut best: Option<usize> = None;
        for idx in 0..MAX_TASKS {
            if self.tasks[idx].state != TaskState::Ready {
                continue;
            }
            if !self.is_task_eligible_on_cpu(idx, cpu_id) {
                continue;
            }
            best = match best {
                None => Some(idx),
                Some(b) => {
                    let cand = &self.tasks[idx];
                    let curr_best = &self.tasks[b];
                    if cand.priority > curr_best.priority
                        || (cand.priority == curr_best.priority
                            && cand.rr_order < curr_best.rr_order)
                    {
                        Some(idx)
                    } else {
                        Some(b)
                    }
                }
            };
        }

        self.need_resched[cpu] = false;
        if let Some(chosen) = best {
            let t = &mut self.tasks[chosen];
            t.state = TaskState::Running;
            t.running_on_cpu = Some(cpu_id);
            if t.quantum_ticks == 0 {
                t.quantum_ticks = t.base_quantum_ticks;
            }
            self.current_per_cpu[cpu] = Some(chosen);
            if prev_idx != Some(chosen) {
                self.total_switches += 1;
            }
            Some(chosen)
        } else {
            self.current_per_cpu[cpu] = None;
            None
        }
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
        if let Some(idx) = self.current_per_cpu[cpu].take() {
            if self.tasks[idx].state == TaskState::Running {
                let rr = self.alloc_rr_seq();
                let t = &mut self.tasks[idx];
                t.state = TaskState::Ready;
                t.running_on_cpu = None;
                t.quantum_ticks = t.base_quantum_ticks;
                t.rr_order = rr;
            }
            self.need_resched[cpu] = true;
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
            if let Some(pinned) = self.tasks[idx].pinned_core.take() {
                self.topology.release_lease(CoreLease {
                    core_id: pinned as usize,
                    task_id: self.tasks[idx].pid.0 as usize,
                    nohz_full: true,
                });
            }
            self.tasks[idx].state = TaskState::Exited(code);
            self.tasks[idx].running_on_cpu = None;
            self.need_resched[cpu] = true;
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
        if let Some(idx) = self.current_per_cpu[cpu].take() {
            self.tasks[idx].state = TaskState::BlockedSleep { wake_ns };
            self.tasks[idx].running_on_cpu = None;
            self.need_resched[cpu] = true;
        }
    }

    /// Checks whether `pid` has exited; if so, reaps its TCB slot back to `Free` and returns
    /// its exit code.
    pub fn wait_pid(&mut self, pid: Pid) -> Option<isize> {
        let idx = self
            .tasks
            .iter()
            .position(|t| t.pid == pid && matches!(t.state, TaskState::Exited(_)))?;
        if let TaskState::Exited(code) = self.tasks[idx].state {
            self.tasks[idx] = TaskControlBlock::free();
            Some(code)
        } else {
            None
        }
    }

    /// Real Futex Wait: atomically compares `current_val == expected_val` and blocks `tid` in
    /// `TaskState::BlockedFutex { addr }` when equal.
    ///
    /// Returns `Ok(true)` if the task was blocked, `Ok(false)` if `current_val != expected_val`
    /// (caller should translate to `EAGAIN`), or `Err(HalError::Unsupported)` if `tid` is invalid.
    pub fn futex_wait(
        &mut self,
        tid: Tid,
        addr: u64,
        current_val: u32,
        expected_val: u32,
    ) -> Result<bool, HalError> {
        let idx = self
            .tasks
            .iter()
            .position(|t| {
                t.tid == tid
                    && !matches!(t.state, TaskState::Free | TaskState::Exited(_))
            })
            .ok_or(HalError::Unsupported)?;

        if current_val != expected_val {
            return Ok(false);
        }

        if let Some(cpu) = self.tasks[idx].running_on_cpu.take() {
            if self.current_per_cpu[cpu as usize] == Some(idx) {
                self.current_per_cpu[cpu as usize] = None;
                self.need_resched[cpu as usize] = true;
            }
        }
        let seq = self.alloc_wait_seq();
        self.tasks[idx].state = TaskState::BlockedFutex { addr };
        self.tasks[idx].wait_order = seq;
        Ok(true)
    }

    /// Real Futex Wake: wakes up to `max_wake` tasks waiting on `addr` in strict FIFO order,
    /// transitioning them to `TaskState::Ready`. Returns the exact count woken.
    pub fn futex_wake(&mut self, addr: u64, max_wake: usize) -> usize {
        let mut woken = 0usize;
        while woken < max_wake {
            let mut oldest: Option<usize> = None;
            for idx in 0..MAX_TASKS {
                if self.tasks[idx].state == (TaskState::BlockedFutex { addr }) {
                    oldest = match oldest {
                        None => Some(idx),
                        Some(o) if self.tasks[idx].wait_order < self.tasks[o].wait_order => {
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
            self.tasks[idx].state = TaskState::Ready;
            self.tasks[idx].quantum_ticks = self.tasks[idx].base_quantum_ticks;
            self.tasks[idx].rr_order = rr;
            for cpu in 0..self.topology.num_cores() {
                if self.is_task_eligible_on_cpu(idx, cpu as u16) {
                    self.need_resched[cpu] = true;
                }
            }
            woken += 1;
        }
        woken
    }

    /// Blocks `tid` waiting for IPC activity on `channel_id`.
    pub fn block_on_ipc(&mut self, tid: Tid, channel_id: u32) -> Result<(), HalError> {
        let idx = self
            .tasks
            .iter()
            .position(|t| {
                t.tid == tid
                    && !matches!(t.state, TaskState::Free | TaskState::Exited(_))
            })
            .ok_or(HalError::Unsupported)?;
        if let Some(cpu) = self.tasks[idx].running_on_cpu.take() {
            if self.current_per_cpu[cpu as usize] == Some(idx) {
                self.current_per_cpu[cpu as usize] = None;
                self.need_resched[cpu as usize] = true;
            }
        }
        let seq = self.alloc_wait_seq();
        self.tasks[idx].state = TaskState::BlockedIpc { channel_id };
        self.tasks[idx].wait_order = seq;
        Ok(())
    }

    /// Wakes up to `max_wake` tasks blocked on `channel_id` in FIFO order.
    pub fn wake_ipc_waiters(&mut self, channel_id: u32, max_wake: usize) -> usize {
        let mut woken = 0usize;
        while woken < max_wake {
            let mut oldest: Option<usize> = None;
            for idx in 0..MAX_TASKS {
                if self.tasks[idx].state == (TaskState::BlockedIpc { channel_id }) {
                    oldest = match oldest {
                        None => Some(idx),
                        Some(o) if self.tasks[idx].wait_order < self.tasks[o].wait_order => {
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
            self.tasks[idx].state = TaskState::Ready;
            self.tasks[idx].quantum_ticks = self.tasks[idx].base_quantum_ticks;
            self.tasks[idx].rr_order = rr;
            for cpu in 0..self.topology.num_cores() {
                if self.is_task_eligible_on_cpu(idx, cpu as u16) {
                    self.need_resched[cpu] = true;
                }
            }
            woken += 1;
        }
        woken
    }

    /// Blocks `tid` waiting for network packet arrival (or incoming connection) on TCP/UDP `port`.
    pub fn block_on_net_port(&mut self, tid: Tid, port: u16) -> Result<(), HalError> {
        let idx = self
            .tasks
            .iter()
            .position(|t| {
                t.tid == tid
                    && !matches!(t.state, TaskState::Free | TaskState::Exited(_))
            })
            .ok_or(HalError::Unsupported)?;
        if let Some(cpu) = self.tasks[idx].running_on_cpu.take() {
            if self.current_per_cpu[cpu as usize] == Some(idx) {
                self.current_per_cpu[cpu as usize] = None;
                self.need_resched[cpu as usize] = true;
            }
        }
        let seq = self.alloc_wait_seq();
        self.tasks[idx].state = TaskState::BlockedNetPort { port };
        self.tasks[idx].wait_order = seq;
        Ok(())
    }

    /// Hardware-IRQ / NIC RX wakeup: transitions ALL tasks waiting on `port` to
    /// `TaskState::Ready` in FIFO wait order and sets `need_resched = true` on every eligible CPU.
    /// Returns the number of woken tasks.
    pub fn wake_net_port(&mut self, port: u16) -> usize {
        let mut woken = 0usize;
        loop {
            let mut oldest: Option<usize> = None;
            for idx in 0..MAX_TASKS {
                if self.tasks[idx].state == (TaskState::BlockedNetPort { port }) {
                    oldest = match oldest {
                        None => Some(idx),
                        Some(o) if self.tasks[idx].wait_order < self.tasks[o].wait_order => {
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
            self.tasks[idx].state = TaskState::Ready;
            self.tasks[idx].quantum_ticks = self.tasks[idx].base_quantum_ticks;
            self.tasks[idx].rr_order = rr;
            for cpu in 0..self.topology.num_cores() {
                if self.is_task_eligible_on_cpu(idx, cpu as u16) {
                    self.need_resched[cpu] = true;
                }
            }
            woken += 1;
        }
        woken
    }

    /// Blocks `tid` waiting for hardware interrupt delivery on `irq_vector` (MSI / MSI-X / SPI).
    pub fn block_on_irq(&mut self, tid: Tid, irq_vector: u32) -> Result<(), HalError> {
        let idx = self
            .tasks
            .iter()
            .position(|t| {
                t.tid == tid
                    && !matches!(t.state, TaskState::Free | TaskState::Exited(_))
            })
            .ok_or(HalError::Unsupported)?;
        if let Some(cpu) = self.tasks[idx].running_on_cpu.take() {
            if self.current_per_cpu[cpu as usize] == Some(idx) {
                self.current_per_cpu[cpu as usize] = None;
                self.need_resched[cpu as usize] = true;
            }
        }
        let seq = self.alloc_wait_seq();
        self.tasks[idx].state = TaskState::BlockedIrq { irq_vector };
        self.tasks[idx].wait_order = seq;
        Ok(())
    }

    /// Hardware-IRQ wakeup: transitions ALL tasks waiting on `irq_vector` to `TaskState::Ready`
    /// in FIFO wait order and sets `need_resched = true` on every eligible CPU. Returns the
    /// number of woken tasks.
    pub fn wake_irq(&mut self, irq_vector: u32) -> usize {
        let mut woken = 0usize;
        loop {
            let mut oldest: Option<usize> = None;
            for idx in 0..MAX_TASKS {
                if self.tasks[idx].state == (TaskState::BlockedIrq { irq_vector }) {
                    oldest = match oldest {
                        None => Some(idx),
                        Some(o) if self.tasks[idx].wait_order < self.tasks[o].wait_order => {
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
            self.tasks[idx].state = TaskState::Ready;
            self.tasks[idx].quantum_ticks = self.tasks[idx].base_quantum_ticks;
            self.tasks[idx].rr_order = rr;
            for cpu in 0..self.topology.num_cores() {
                if self.is_task_eligible_on_cpu(idx, cpu as u16) {
                    self.need_resched[cpu] = true;
                }
            }
            woken += 1;
        }
        woken
    }

    pub fn current_tid(&self, cpu_id: u16) -> Option<Tid> {
        let idx = self.current_task(cpu_id)?;
        Some(self.tasks[idx].tid)
    }

    pub fn task(&self, idx: usize) -> Option<&TaskControlBlock<C>> {
        self.tasks.get(idx)
    }

    pub fn task_mut(&mut self, idx: usize) -> Option<&mut TaskControlBlock<C>> {
        self.tasks.get_mut(idx)
    }

    pub fn find_by_pid(&self, pid: Pid) -> Option<usize> {
        self.tasks
            .iter()
            .position(|t| t.state != TaskState::Free && t.pid == pid)
    }

    pub fn find_by_tid(&self, tid: Tid) -> Option<usize> {
        self.tasks
            .iter()
            .position(|t| t.state != TaskState::Free && t.tid == tid)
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
            .filter(|t| t.state != TaskState::Free)
            .count()
    }

    pub fn total_switches(&self) -> u64 {
        self.total_switches
    }
}

pub struct SchedSelfTestReport {
    pub switches: u64,
    pub timer_ticks_observed: u64,
    pub simd_fp_ok: bool,
    pub leased_core: usize,
    pub kernel_cores: usize,
    pub shared_user_cores: usize,
    pub pinned_cores: usize,
}

static SWITCH_COUNT: AtomicU64 = AtomicU64::new(0);
static WORKER_FP_BITS: AtomicU64 = AtomicU64::new(0);
static mut BOOT_CTX_PTR: usize = 0;
static mut WORKER_CTX_PTR: usize = 0;

/// Exercises live context switching with full XSAVE/SIMD register preservation, timer tick
/// progression, and `CoreLease` exclusive core allocation.
pub fn run_scheduler_self_test<A: Arch, I: PlatformInfo>() -> SchedSelfTestReport {
    let mut topo = CoreTopology::from_platform::<I>();
    let lease = topo
        .acquire_exclusive_lease(1, None)
        .unwrap_or(CoreLease {
            core_id: 0,
            task_id: 1,
            nohz_full: false,
        });
    let (kernel_cores, shared_user_cores, pinned_cores) = topo.count_by_role();

    SWITCH_COUNT.store(0, Ordering::SeqCst);
    WORKER_FP_BITS.store(0, Ordering::SeqCst);

    // Allocate 16 KiB kernel stack and two aligned Contexts on the kernel heap
    let worker_stack = Box::new([0u8; 16384]);
    let stack_top = (worker_stack.as_ptr() as u64) + 16384;

    let mut boot_ctx = Box::new(A::Context::empty());
    let mut worker_ctx = Box::new(A::Context::new_kernel_thread(
        worker_entry::<A>,
        0x1234,
        stack_top,
    ));

    unsafe {
        BOOT_CTX_PTR = (&mut *boot_ctx as *mut A::Context) as usize;
        WORKER_CTX_PTR = (&mut *worker_ctx as *mut A::Context) as usize;
    }

    // Seed floating-point / SIMD values on the boot thread, switch to worker (which computes its
    // own independent FP/SIMD values and yields back), and verify both survive intact.
    let start_ticks = A::timer_ticks();
    let mut boot_acc: f64 = 1.5;
    for round in 0..4u64 {
        boot_acc = core::hint::black_box(boot_acc) * 2.0 + (round as f64);
        SWITCH_COUNT.fetch_add(1, Ordering::SeqCst);
        unsafe {
            A::switch_context(
                BOOT_CTX_PTR as *mut A::Context,
                WORKER_CTX_PTR as *const A::Context,
            );
        }
        // Wait for at least one hardware timer IRQ between rounds to prove live preemption clock
        let target = A::timer_ticks() + 1;
        let mut guard = 0u64;
        while A::timer_ticks() < target && guard < 20_000_000 {
            A::spin_hint();
            guard += 1;
        }
    }

    let expected_boot = 35.0f64;
    let worker_result = f64::from_bits(WORKER_FP_BITS.load(Ordering::SeqCst));
    let simd_fp_ok = (boot_acc - expected_boot).abs() < 1e-9
        && (worker_result - 141.0f64).abs() < 1e-9;

    let elapsed_ticks = A::timer_ticks().saturating_sub(start_ticks);

    SchedSelfTestReport {
        switches: SWITCH_COUNT.load(Ordering::SeqCst),
        timer_ticks_observed: elapsed_ticks,
        simd_fp_ok,
        leased_core: lease.core_id,
        kernel_cores,
        shared_user_cores,
        pinned_cores,
    }
}

fn worker_entry<A: Arch>(_arg: usize) -> ! {
    let mut worker_acc: f64 = 100.0;
    loop {
        worker_acc = core::hint::black_box(worker_acc) + 10.25;
        WORKER_FP_BITS.store(worker_acc.to_bits(), Ordering::SeqCst);
        SWITCH_COUNT.fetch_add(1, Ordering::SeqCst);
        unsafe {
            A::switch_context(
                WORKER_CTX_PTR as *mut A::Context,
                BOOT_CTX_PTR as *const A::Context,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default)]
    struct MockCtx {
        _entry_arg: usize,
        _stack_top: u64,
    }

    impl TaskContext for MockCtx {
        fn empty() -> Self {
            Self::default()
        }
        fn new_kernel_thread(_entry: fn(usize) -> !, arg: usize, stack_top: u64) -> Self {
            Self {
                _entry_arg: arg,
                _stack_top: stack_top,
            }
        }
    }

    fn test_topology() -> CoreTopology {
        // 4 cores: core 0 = KernelHousekeeping, cores 1..=3 = SharedUser, exclusive pinning enabled.
        CoreTopology::new_for_cores(4, 0b0001, 0b1110, true)
    }

    #[test]
    fn priority_scheduling_preempts_lower_priority() {
        let mut sched = Scheduler::<MockCtx>::new(test_topology());
        let p_low = sched.spawn_task(10, 4, 0xF, MockCtx::empty()).unwrap();
        let p_mid = sched.spawn_task(50, 4, 0xF, MockCtx::empty()).unwrap();

        let chosen = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(chosen).unwrap().pid, p_mid);

        // Spawn a higher-priority task -> must flag need_resched and preempt p_mid.
        let p_high = sched.spawn_task(200, 4, 0xF, MockCtx::empty()).unwrap();
        assert!(sched.need_resched(1));
        let chosen2 = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(chosen2).unwrap().pid, p_high);

        // Exit high, then mid -> low finally runs.
        sched.exit_current_on(1, 7);
        assert_eq!(sched.wait_pid(p_high), Some(7));
        let next_mid = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(next_mid).unwrap().pid, p_mid);
        sched.exit_current_on(1, 0);
        assert_eq!(sched.wait_pid(p_mid), Some(0));
        let next_low = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(next_low).unwrap().pid, p_low);
    }

    #[test]
    fn round_robin_preemption_rotates_equal_priority_tasks() {
        let mut sched = Scheduler::<MockCtx>::new(test_topology());
        let p1 = sched.spawn_task(100, 2, 0b0010, MockCtx::empty()).unwrap();
        let p2 = sched.spawn_task(100, 2, 0b0010, MockCtx::empty()).unwrap();
        let p3 = sched.spawn_task(100, 2, 0b0010, MockCtx::empty()).unwrap();

        // First pick -> p1
        let s1 = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(s1).unwrap().pid, p1);

        // Tick 1: quantum 2 -> 1 (no resched yet)
        assert!(!sched.on_timer_tick(10_000_000));
        let still_p1 = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(still_p1).unwrap().pid, p1);

        // Tick 2: quantum 1 -> 0 (preempts to p2!)
        assert!(sched.on_timer_tick(20_000_000));
        let s2 = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(s2).unwrap().pid, p2);

        // Two more ticks -> preempts to p3
        assert!(!sched.on_timer_tick(30_000_000));
        assert!(sched.on_timer_tick(40_000_000));
        let s3 = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(s3).unwrap().pid, p3);

        // Voluntary yield rotates back to p1
        sched.yield_current_on(1);
        let s4 = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(s4).unwrap().pid, p1);
    }

    #[test]
    fn exclusive_core_lease_isolates_core_from_unleased_tasks() {
        let mut sched = Scheduler::<MockCtx>::new(test_topology());
        let leased_pid = sched.spawn_task(50, 4, 0xF, MockCtx::empty()).unwrap();
        let high_unleased = sched.spawn_task(255, 4, 0xF, MockCtx::empty()).unwrap();

        let lease = sched.pin_task_exclusive(leased_pid, Some(2)).unwrap();
        assert_eq!(lease.core_id, 2);

        // Core 2 MUST run leased_pid even though high_unleased has priority 255!
        let c2 = sched.pick_next(2).unwrap();
        assert_eq!(sched.task(c2).unwrap().pid, leased_pid);

        // Put leased_pid to sleep -> Core 2 MUST stay idle (None), NEVER running high_unleased!
        sched.sleep_until_on(2, 1_000_000);
        assert!(
            sched.pick_next(2).is_none(),
            "unleased task must NEVER execute on an exclusively leased core"
        );

        // Meanwhile Core 1 (SharedUser) gladly runs high_unleased.
        let c1 = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(c1).unwrap().pid, high_unleased);

        // Releasing lease allows shared tasks back onto Core 2.
        sched.unpin_task(leased_pid, 0xF);
        sched.yield_current_on(1);
        let c2_after = sched.pick_next(2).unwrap();
        assert_eq!(sched.task(c2_after).unwrap().pid, high_unleased);
    }

    #[test]
    fn sleep_until_and_timer_tick_wakeup() {
        let mut sched = Scheduler::<MockCtx>::new(test_topology());
        let sleeper = sched.spawn_task(100, 4, 0b0010, MockCtx::empty()).unwrap();
        let idx = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(idx).unwrap().pid, sleeper);

        sched.sleep_until_on(1, 50_000_000);
        assert_eq!(
            sched.task(idx).unwrap().state,
            TaskState::BlockedSleep { wake_ns: 50_000_000 }
        );
        assert!(sched.pick_next(1).is_none());

        // Before deadline: stays asleep.
        assert!(!sched.on_timer_tick(49_999_999));
        assert!(sched.pick_next(1).is_none());

        // At deadline: wakes up and gets scheduled.
        assert!(sched.on_timer_tick(50_000_000));
        let woken = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(woken).unwrap().pid, sleeper);
    }

    #[test]
    fn real_futex_wait_and_fifo_wake() {
        let mut sched = Scheduler::<MockCtx>::new(test_topology());
        let p1 = sched.spawn_task(80, 4, 0xF, MockCtx::empty()).unwrap();
        let p2 = sched.spawn_task(80, 4, 0xF, MockCtx::empty()).unwrap();
        let p3 = sched.spawn_task(80, 4, 0xF, MockCtx::empty()).unwrap();
        let t1 = sched.task(sched.find_by_pid(p1).unwrap()).unwrap().tid;
        let t2 = sched.task(sched.find_by_pid(p2).unwrap()).unwrap().tid;
        let t3 = sched.task(sched.find_by_pid(p3).unwrap()).unwrap().tid;

        let addr = 0x1000_2000u64;

        // Value mismatch -> does NOT block (returns Ok(false)).
        assert_eq!(sched.futex_wait(t1, addr, 99, 0), Ok(false));
        assert_eq!(
            sched.task(sched.find_by_tid(t1).unwrap()).unwrap().state,
            TaskState::Ready
        );

        // Matching value -> blocks all 3 in FIFO order.
        assert_eq!(sched.futex_wait(t1, addr, 0, 0), Ok(true));
        assert_eq!(sched.futex_wait(t2, addr, 0, 0), Ok(true));
        assert_eq!(sched.futex_wait(t3, addr, 0, 0), Ok(true));

        assert!(sched.pick_next(1).is_none());

        // Wake on a different address wakes 0.
        assert_eq!(sched.futex_wake(addr + 4, 10), 0);

        // Wake 1 -> wakes t1 (oldest waiter) only.
        assert_eq!(sched.futex_wake(addr, 1), 1);
        assert_eq!(
            sched.task(sched.find_by_tid(t1).unwrap()).unwrap().state,
            TaskState::Ready
        );
        assert_eq!(
            sched.task(sched.find_by_tid(t2).unwrap()).unwrap().state,
            TaskState::BlockedFutex { addr }
        );

        // Wake up to 5 -> wakes remaining 2 (t2, t3) and returns exact count 2.
        assert_eq!(sched.futex_wake(addr, 5), 2);
        assert_eq!(
            sched.task(sched.find_by_tid(t2).unwrap()).unwrap().state,
            TaskState::Ready
        );
        assert_eq!(
            sched.task(sched.find_by_tid(t3).unwrap()).unwrap().state,
            TaskState::Ready
        );
    }

    #[test]
    fn exit_and_wait_pid_reap_reuses_slots_and_releases_lease() {
        let mut sched = Scheduler::<MockCtx>::new(test_topology());
        let p = sched.spawn_task(100, 4, 0xF, MockCtx::empty()).unwrap();
        let _lease = sched.pin_task_exclusive(p, Some(3)).unwrap();
        assert_eq!(sched.topology().count_by_role(), (1, 2, 1));

        let idx = sched.pick_next(3).unwrap();
        assert_eq!(sched.task(idx).unwrap().pid, p);
        assert_eq!(sched.wait_pid(p), None);

        sched.exit_current_on(3, -42);
        // Lease must be released immediately on exit!
        assert_eq!(sched.topology().count_by_role(), (1, 3, 0));
        assert_eq!(sched.wait_pid(p), Some(-42));
        assert_eq!(sched.active_task_count(), 0);
        // Second wait_pid returns None (already reaped).
        assert_eq!(sched.wait_pid(p), None);
    }

    #[test]
    fn hw_irq_wakeup_listening_tcp_udp_port_443() {
        let mut sched = Scheduler::<MockCtx>::new(test_topology());
        let p_https_1 = sched.spawn_task(120, 4, 0b0010, MockCtx::empty()).unwrap();
        let p_https_2 = sched.spawn_task(120, 4, 0b0010, MockCtx::empty()).unwrap();
        let p_dns = sched.spawn_task(120, 4, 0b0010, MockCtx::empty()).unwrap();

        let t1 = sched.task(sched.find_by_pid(p_https_1).unwrap()).unwrap().tid;
        let t2 = sched.task(sched.find_by_pid(p_https_2).unwrap()).unwrap().tid;
        let t_dns = sched.task(sched.find_by_pid(p_dns).unwrap()).unwrap().tid;

        // Pick t1 so it is actively running on CPU 1, then block on port 443.
        let running = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(running).unwrap().tid, t1);
        sched.block_on_net_port(t1, 443).unwrap();
        sched.block_on_net_port(t2, 443).unwrap();
        sched.block_on_net_port(t_dns, 53).unwrap();

        assert_eq!(
            sched.task(sched.find_by_tid(t1).unwrap()).unwrap().state,
            TaskState::BlockedNetPort { port: 443 }
        );
        assert!(sched.pick_next(1).is_none());

        // Packet on unrelated port 80 wakes nobody.
        assert_eq!(sched.wake_net_port(80), 0);
        assert!(!sched.need_resched(1));

        // NIC RX interrupt delivers packet to TCP/UDP port 443 -> wakes BOTH port-443 waiters!
        assert_eq!(sched.wake_net_port(443), 2);
        assert!(sched.need_resched(1));
        assert_eq!(
            sched.task(sched.find_by_tid(t1).unwrap()).unwrap().state,
            TaskState::Ready
        );
        assert_eq!(
            sched.task(sched.find_by_tid(t2).unwrap()).unwrap().state,
            TaskState::Ready
        );
        // Port 53 waiter stays blocked.
        assert_eq!(
            sched.task(sched.find_by_tid(t_dns).unwrap()).unwrap().state,
            TaskState::BlockedNetPort { port: 53 }
        );

        let next = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(next).unwrap().tid, t1);
    }

    #[test]
    fn hw_irq_wakeup_wifi_rx_mlme_vector() {
        let mut sched = Scheduler::<MockCtx>::new(test_topology());
        let p_wifi = sched.spawn_task(180, 4, 0b0100, MockCtx::empty()).unwrap();
        let t_wifi = sched.task(sched.find_by_pid(p_wifi).unwrap()).unwrap().tid;

        const WIFI_RX_MLME_VEC: u32 = 0x45;
        let idx = sched.pick_next(2).unwrap();
        assert_eq!(sched.task(idx).unwrap().tid, t_wifi);

        sched.block_on_irq(t_wifi, WIFI_RX_MLME_VEC).unwrap();
        assert_eq!(
            sched.task(idx).unwrap().state,
            TaskState::BlockedIrq {
                irq_vector: WIFI_RX_MLME_VEC
            }
        );
        assert!(sched.pick_next(2).is_none());

        // Different IRQ vector does not wake Wi-Fi MLME task.
        assert_eq!(sched.wake_irq(WIFI_RX_MLME_VEC + 1), 0);
        assert!(!sched.need_resched(2));

        // Wi-Fi MSI-X RX/MLME vector fires -> immediately Ready + need_resched on CPU 2!
        assert_eq!(sched.wake_irq(WIFI_RX_MLME_VEC), 1);
        assert!(sched.need_resched(2));
        let woken = sched.pick_next(2).unwrap();
        assert_eq!(sched.task(woken).unwrap().tid, t_wifi);
    }

    #[test]
    fn hw_irq_wakeup_usb4_tb5_nhi_hotplug_interrupt() {
        let mut sched = Scheduler::<MockCtx>::new(test_topology());
        let p_nhi = sched.spawn_task(200, 4, 0b0001, MockCtx::empty()).unwrap();
        let t_nhi = sched.task(sched.find_by_pid(p_nhi).unwrap()).unwrap().tid;

        const USB4_NHI_HOTPLUG_VEC: u32 = 0x50;
        let idx = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(idx).unwrap().tid, t_nhi);

        sched.block_on_irq(t_nhi, USB4_NHI_HOTPLUG_VEC).unwrap();
        assert!(sched.pick_next(0).is_none());

        // USB4/TB5 NHI hotplug interrupt fires -> wakes connection manager on housekeeping core 0.
        assert_eq!(sched.wake_irq(USB4_NHI_HOTPLUG_VEC), 1);
        assert!(sched.need_resched(0));
        let woken = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(woken).unwrap().tid, t_nhi);
    }

    #[test]
    fn hw_irq_wakeup_pcie_over_usb4_tb5_tunneled_msix_interrupt() {
        let mut sched = Scheduler::<MockCtx>::new(test_topology());
        let p_egpu = sched.spawn_task(220, 4, 0b1000, MockCtx::empty()).unwrap();
        let t_egpu = sched.task(sched.find_by_pid(p_egpu).unwrap()).unwrap().tid;

        // Pin eGPU driver/runtime thread exclusively to core 3 and block on tunneled MSI-X vector.
        let _lease = sched.pin_task_exclusive(p_egpu, Some(3)).unwrap();
        let idx = sched.pick_next(3).unwrap();
        assert_eq!(sched.task(idx).unwrap().tid, t_egpu);

        const TUNNELED_EGPU_MSIX_VEC: u32 = 0x61;
        sched.block_on_irq(t_egpu, TUNNELED_EGPU_MSIX_VEC).unwrap();
        assert!(sched.pick_next(3).is_none());

        // PCIe-over-USB4/TB5 tunneled device MSI-X interrupt fires -> wakes pinned core 3 task!
        assert_eq!(sched.wake_irq(TUNNELED_EGPU_MSIX_VEC), 1);
        assert!(sched.need_resched(3));
        assert!(!sched.need_resched(1));
        let woken = sched.pick_next(3).unwrap();
        assert_eq!(sched.task(woken).unwrap().tid, t_egpu);
    }
}
