use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use alloc::vec::Vec;
use kernel_hal::PlatformInfo;
use kernel_hal::platform::CoreClass;

pub const MAX_CORES: usize = 64;
pub(super) const MAX_LOCAL_RUNQUEUE: usize = 64;

/// Cache-line aligned (`#[repr(C, align(64))]`) per-CPU atomic scheduling summary scanned in
/// `O(N_cores)` during soonest-release card-IRQ core targeting and P/E-core steering.
#[repr(C, align(64))]
pub struct CpuSchedSummary {
    /// Estimated remaining time-slice quantum on this CPU in nanoseconds (`0` when idle).
    pub remaining_quantum_ns: AtomicU64,
    /// Estimated time until the next cooperative safe point or critical-section exit (ns).
    pub est_safepoint_ns: AtomicU64,
    /// Non-zero when the currently running task on this CPU is inside a critical section.
    pub in_critical_section: AtomicU32,
    /// Hardware PMU LLC-miss stall indicator (`0` = healthy, `1` = LLC-miss stalled).
    pub pmu_llc_stall: AtomicU32,
    /// Core microarchitecture class (`CoreClass as u8`: 0=Symmetric, 1=Performance, 2=Efficiency).
    pub core_class: AtomicU8,
    /// Non-zero when the currently running task is executing a SIMD burst (`SimdDense` / dirty SIMD).
    pub simd_burst_active: AtomicU8,
    /// Non-zero when this CPU currently has no running thread (`Idle`).
    pub is_idle: AtomicU8,
    pub _pad0: u8,
    /// Number of runnable tasks queued at this CPU's local runqueue.
    pub local_runnable_count: AtomicU32,
    /// Reserved tail padding completing an exact 64-byte cache line.
    pub _pad1: [u64; 4],
}

impl CpuSchedSummary {
    pub const fn new_const() -> Self {
        Self {
            remaining_quantum_ns: AtomicU64::new(0),
            est_safepoint_ns: AtomicU64::new(0),
            in_critical_section: AtomicU32::new(0),
            pmu_llc_stall: AtomicU32::new(0),
            core_class: AtomicU8::new(CoreClass::Symmetric as u8),
            simd_burst_active: AtomicU8::new(0),
            is_idle: AtomicU8::new(1),
            _pad0: 0,
            local_runnable_count: AtomicU32::new(0),
            _pad1: [0; 4],
        }
    }

    pub fn reset(&self) {
        self.remaining_quantum_ns.store(0, Ordering::Release);
        self.est_safepoint_ns.store(0, Ordering::Release);
        self.in_critical_section.store(0, Ordering::Release);
        self.pmu_llc_stall.store(0, Ordering::Release);
        self.core_class
            .store(CoreClass::Symmetric as u8, Ordering::Release);
        self.simd_burst_active.store(0, Ordering::Release);
        self.is_idle.store(1, Ordering::Release);
        self.local_runnable_count.store(0, Ordering::Release);
    }
}

pub(crate) struct LocalRunqueue {
    slots: Vec<u16>,
    cap: usize,
}

impl LocalRunqueue {
    pub(super) const fn empty() -> Self {
        Self {
            slots: Vec::new(),
            cap: MAX_LOCAL_RUNQUEUE,
        }
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.slots.len()
    }

    pub(super) fn set_cap(&mut self, cap: usize) {
        self.cap = cap.clamp(16, 16_384);
        if self.slots.len() > self.cap {
            self.slots.truncate(self.cap);
        }
    }

    pub(super) fn clear(&mut self) {
        self.slots.clear();
    }

    pub(super) fn remove(&mut self, task_idx: usize) {
        let key = task_idx as u16;
        self.slots.retain(|&s| s != key);
    }

    pub(super) fn insert_at(&mut self, pos: usize, task_idx: usize) {
        self.remove(task_idx);
        let max_cap = self.cap.max(1);
        if self.slots.len() >= max_cap {
            self.slots.pop();
        }
        let insert_idx = pos.min(self.slots.len());
        self.slots.insert(insert_idx, task_idx as u16);
    }

    pub(super) fn head(&self) -> Option<usize> {
        self.slots.first().map(|&v| v as usize)
    }

    pub(super) fn pop_front(&mut self) -> Option<usize> {
        if self.slots.is_empty() {
            None
        } else {
            Some(self.slots.remove(0) as usize)
        }
    }
}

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
