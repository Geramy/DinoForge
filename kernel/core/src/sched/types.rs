use crate::elf_audit::StaticSchedProfile;
use crate::sync::SpinLock;
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt;
use kernel_hal::{Arch, PageTable, TaskContext};
use runtime_abi::sched::PreemptControlPage;

pub const DEFAULT_QUANTUM_TICKS: u32 = 4;

/// Architecture-neutral boxed page-table handle (monomorphized per `A::PageTable`, zero `dyn`).
pub struct OpaquePageTable {
    ptr: usize,
    activate_fn: fn(usize),
    reclaim_and_drop_fn: fn(usize, usize) -> usize,
    drop_fn: fn(usize),
}

impl fmt::Debug for OpaquePageTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaquePageTable")
            .field("ptr", &self.ptr)
            .finish()
    }
}

impl OpaquePageTable {
    pub fn new<A: Arch>(pt: A::PageTable) -> Self {
        fn activate_impl<A: Arch>(ptr: usize) {
            let pt = unsafe { &*(ptr as *const A::PageTable) };
            pt.activate();
        }
        fn reclaim_and_drop_impl<A: Arch>(ptr: usize, alloc_ptr: usize) -> usize {
            let mut boxed = unsafe { Box::from_raw(ptr as *mut A::PageTable) };
            if alloc_ptr != 0 {
                let alloc = unsafe { &mut *(alloc_ptr as *mut crate::mm::frame::BitmapFrameAllocator) };
                boxed.reclaim_lower_half(alloc)
            } else {
                0
            }
        }
        fn drop_impl<A: Arch>(ptr: usize) {
            unsafe { drop(Box::from_raw(ptr as *mut A::PageTable)) };
        }
        Self {
            ptr: Box::into_raw(Box::new(pt)) as usize,
            activate_fn: activate_impl::<A>,
            reclaim_and_drop_fn: reclaim_and_drop_impl::<A>,
            drop_fn: drop_impl::<A>,
        }
    }

    #[inline]
    pub fn activate(&self) {
        if self.ptr != 0 {
            (self.activate_fn)(self.ptr);
        }
    }

    #[inline]
    pub fn ptr(&self) -> usize {
        self.ptr
    }

    pub fn reclaim_and_drop(mut self, alloc_ptr: usize) -> usize {
        let ptr = self.ptr;
        self.ptr = 0;
        if ptr != 0 {
            (self.reclaim_and_drop_fn)(ptr, alloc_ptr)
        } else {
            0
        }
    }
}

impl Drop for OpaquePageTable {
    fn drop(&mut self) {
        if self.ptr != 0 {
            let ptr = self.ptr;
            self.ptr = 0;
            (self.drop_fn)(ptr);
        }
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
    BlockedThreadJoin { target_tid: u32 },
    BlockedTaskWait { target_pid: u32 },
    BlockedEpoll(u32),
    BlockedNetRx(usize),
    BlockedNetTx(usize),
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
    /// Shared per-process memory management descriptor (`CR3`/`TTBR0_EL1`, VMAs, fault handler).
    pub mm: Option<Arc<SpinLock<crate::state::ProcessMm>>>,
    /// Optional per-thread `FaultHandlerRegister` override.
    pub fault_handler: Option<crate::state::FaultHandlerConfig>,
    /// True for async `TaskSpawnEx` / `ThreadCreate` userspace tasks scheduled via `SCHEDULER`.
    pub is_user_task: bool,
    /// True for `ThreadCreate` sibling threads (`false` for process root threads).
    pub is_thread: bool,
    pub user_entry_va: u64,
    pub user_stack_top: u64,
    pub user_arg: u64,
    /// Nesting depth of synchronous `TaskSpawn` running on this task's boot/thread context.
    pub sync_spawn_depth: u32,
    /// Heap-allocated `A::Context` pointer for real preemptive switching.
    pub arch_ctx_ptr: usize,
    pub arch_ctx_drop_fn: Option<fn(usize)>,
    /// Heap-allocated kernel stack buffer pointer + aligned top.
    pub kstack_ptr: usize,
    pub kstack_top: u64,
    pub kstack_drop_fn: Option<fn(usize)>,
    /// True while `switch_context` is saving this task's stack/registers on another CPU.
    pub switching_away: bool,
    /// True if another CPU woke this task (`Blocked* -> Ready`) while `switching_away == true`.
    pub woken_while_switching: bool,
    /// Saved register / SIMD execution context.
    pub context: C,
    /// Optional monotonic deadline (`ns`) for timed `BlockedEpoll` waits (`None` = infinite).
    pub epoll_deadline_ns: Option<u64>,
    /// Optional monotonic deadline (`ns`) for timed `BlockedFutex` waits (`None` = infinite).
    pub futex_key: u64,
    pub futex_deadline_ns: Option<u64>,
    /// True when a `BlockedFutex` wait was woken by timer expiry (`ETIMEDOUT`) rather than `futex_wake`.
    pub futex_timed_out: bool,
    /// Monotonic enqueue sequence number for strict FIFO round-robin among equal priorities.
    pub(super) rr_order: u64,
    /// Monotonic enqueue sequence number for strict FIFO futex/IPC wakeups.
    pub(super) wait_order: u64,
    /// Kernel-mapped shared per-thread cooperative preemption control page.
    pub preempt_ctl: PreemptControlPage,
    /// Optional userspace VA where a shared `PreemptControlPage` is mapped.
    pub mapped_preempt_va: u64,
    /// Kernel HHDM VA (or host test ptr) for the mapped `PreemptControlPage`; `0` uses `preempt_ctl`.
    pub preempt_ctl_kva: u64,
    /// Physical frame address backing the mapped `PreemptControlPage`, if allocated from PMM.
    pub preempt_ctl_pa: Option<u64>,
    /// Host-test fallback backing allocation `(cap_bytes, drop_fn)` freed without locking PMM.
    pub preempt_ctl_host_free: Option<(usize, fn(u64, usize))>,
    /// Static `.dinoforge.sched` + ELF64 scheduling profile bound at `exec`/spawn.
    pub sched_profile: Option<StaticSchedProfile>,
    /// Most recent sampled userspace instruction pointer (for critical-section verification).
    pub user_pc_sample: u64,
    /// Weighted CFS/EEVDF virtual runtime, virtual deadline, and requested slice state.
    pub vruntime_ns: u64,
    pub vdeadline_ns: u64,
    pub slice_ns: u64,
    pub slice_run_ns: u64,
    pub parity_floor_ns: u64,
    pub vlag_ns: i64,
    /// Total CPU execution time & grace-window ns charged back to `vruntime_ns`.
    pub total_runtime_ns: u64,
    pub grace_charged_ns: u64,
    pub last_accounted_ns: u64,
    /// Cooperative post-quantum grace window tracking.
    pub grace_active: bool,
    pub grace_start_ns: u64,
    pub grace_deadline_ns: u64,
    pub grace_extensions_used: u8,
    pub simd_dirty: bool,
    pub is_realtime_or_ui: bool,
    pub spin_wait_active: bool,
    pub coop_yield_count: u64,
    pub forced_preempt_count: u64,
    pub lazy_simd_skipped_saves: u64,
    pub last_cpu: Option<u16>,
    pub irq_front_boost: bool,
    pub irq_ceiling_active: bool,
}

impl<C: TaskContext> TaskControlBlock<C> {
    const fn with_ctx(context: C) -> Self {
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
            mm: None,
            fault_handler: None,
            is_user_task: false,
            is_thread: false,
            user_entry_va: 0,
            user_stack_top: 0,
            user_arg: 0,
            sync_spawn_depth: 0,
            arch_ctx_ptr: 0,
            arch_ctx_drop_fn: None,
            kstack_ptr: 0,
            kstack_top: 0,
            kstack_drop_fn: None,
            switching_away: false,
            woken_while_switching: false,
            context,
            epoll_deadline_ns: None,
            futex_key: 0,
            futex_deadline_ns: None,
            futex_timed_out: false,
            rr_order: 0,
            wait_order: 0,
            preempt_ctl: PreemptControlPage::new_v1(),
            mapped_preempt_va: 0,
            preempt_ctl_kva: 0,
            preempt_ctl_pa: None,
            preempt_ctl_host_free: None,
            sched_profile: None,
            user_pc_sample: 0,
            vruntime_ns: 0,
            vdeadline_ns: 3_000_000,
            slice_ns: 3_000_000,
            slice_run_ns: 0,
            parity_floor_ns: 0,
            vlag_ns: 0,
            total_runtime_ns: 0,
            grace_charged_ns: 0,
            last_accounted_ns: 0,
            grace_active: false,
            grace_start_ns: 0,
            grace_deadline_ns: 0,
            grace_extensions_used: 0,
            simd_dirty: false,
            is_realtime_or_ui: false,
            spin_wait_active: false,
            coop_yield_count: 0,
            forced_preempt_count: 0,
            lazy_simd_skipped_saves: 0,
            last_cpu: None,
            irq_front_boost: false,
            irq_ceiling_active: false,
        }
    }

    pub(super) fn free() -> Self {
        Self::with_ctx(C::empty())
    }

    #[inline]
    pub fn preempt_ctl_ref(&self) -> &PreemptControlPage {
        if self.preempt_ctl_kva != 0 {
            unsafe { &*(self.preempt_ctl_kva as *const PreemptControlPage) }
        } else {
            &self.preempt_ctl
        }
    }

    #[inline]
    pub fn preempt_ctl_mut(&mut self) -> &mut PreemptControlPage {
        if self.preempt_ctl_kva != 0 {
            unsafe { &mut *(self.preempt_ctl_kva as *mut PreemptControlPage) }
        } else {
            &mut self.preempt_ctl
        }
    }

    pub(super) fn release_preempt_ctl_host_only(&mut self) {
        if let Some((cap, drop_fn)) = self.preempt_ctl_host_free.take() {
            let kva = self.preempt_ctl_kva;
            self.preempt_ctl_kva = 0;
            if kva != 0 {
                drop_fn(kva, cap);
            }
        } else {
            self.preempt_ctl_kva = 0;
        }
        self.preempt_ctl_pa = None;
    }

    pub fn release_owned_resources(&mut self) {
        self.mm = None;
        self.fault_handler = None;
        self.sched_profile = None;
        self.release_preempt_ctl_host_only();
        self.mapped_preempt_va = 0;
        if let (ptr, Some(drop_fn)) = (self.arch_ctx_ptr, self.arch_ctx_drop_fn.take()) {
            self.arch_ctx_ptr = 0;
            if ptr != 0 {
                drop_fn(ptr);
            }
        }
        if let (ptr, Some(drop_fn)) = (self.kstack_ptr, self.kstack_drop_fn.take()) {
            self.kstack_ptr = 0;
            self.kstack_top = 0;
            if ptr != 0 {
                drop_fn(ptr);
            }
        }
    }
}

impl TaskControlBlock<KernelSchedCtx> {
    pub const fn free_const() -> Self {
        Self::with_ctx(KernelSchedCtx::empty_const())
    }
}

/// Snapshot describing a pending preemptive context switch prepared under `SCHEDULER.lock()`
/// and executed after dropping the lock.
pub struct SwitchPlan {
    pub prev_idx: Option<usize>,
    pub next_idx: Option<usize>,
    pub old_ctx_ptr: usize,
    pub new_ctx_ptr: usize,
    pub new_mm: Option<Arc<SpinLock<crate::state::ProcessMm>>>,
    pub new_user_tls: u64,
    pub new_is_user_task: bool,
    pub new_pid: u32,
    pub old_simd_dirty: bool,
    pub new_simd_dirty: bool,
    pub lazy_simd_switch: bool,
}
