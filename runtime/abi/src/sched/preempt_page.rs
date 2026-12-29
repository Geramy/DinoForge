use core::mem::size_of;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Version of [`PreemptControlPage`].
pub const PREEMPT_CONTROL_VERSION: u32 = 1;

/// Exact byte size of [`PreemptControlPage`] (two 64-byte cache lines).
pub const PREEMPT_CONTROL_PAGE_SIZE: usize = 128;

/// Kernel-authoritative `PreemptControlPage::preempt_requested` bitmask values.
pub const PREEMPT_REQ_NONE: u32 = 0;
pub const PREEMPT_REQ_YIELD: u32 = 1 << 0;
pub const PREEMPT_REQ_TIMESLICE_EXPIRED: u32 = 1 << 1;
pub const PREEMPT_REQ_HIGHER_PRIO: u32 = 1 << 2;
pub const PREEMPT_REQ_AFFINITY_MIGRATE: u32 = 1 << 3;
pub const PREEMPT_REQ_GRACE_EXPIRED: u32 = 1 << 4;

/// Kernel-authoritative `PreemptControlPage::flags` bits.
pub const PREEMPT_CTL_ENABLED: u32 = 1 << 0;
pub const PREEMPT_CTL_HAS_SCHED_SECTION: u32 = 1 << 1;
pub const PREEMPT_CTL_THROTTLED: u32 = 1 << 2;
pub const PREEMPT_CTL_PINNED_LEASE: u32 = 1 << 3;
pub const PREEMPT_CTL_SPIN_WAIT: u32 = 1 << 4;

/// Userspace-hint `PreemptControlPage::user_flags` bits.
pub const PREEMPT_USER_COOP_RUNTIME: u32 = 1 << 0;
pub const PREEMPT_USER_URGENT_LOCK: u32 = 1 << 1;

/// Kernel-mapped shared per-thread control page for cooperative safe-point preemption.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreemptControlPage {
    pub preempt_requested: u32,
    pub cpu_id: u32,
    pub preempt_seq: u64,
    pub grace_deadline_ns: u64,
    pub abuse_strikes: u32,
    pub flags: u32,
    pub version: u32,
    pub struct_size: u32,
    pub _k_reserved: [u64; 3],

    pub in_critical_section: u32,
    pub user_flags: u32,
    pub crit_pc_hint: u64,
    pub yield_seq_hint: u64,
    pub _u_reserved: [u64; 5],
}

impl PreemptControlPage {
    pub const fn new_v1() -> Self {
        Self {
            preempt_requested: PREEMPT_REQ_NONE,
            cpu_id: 0,
            preempt_seq: 0,
            grace_deadline_ns: 0,
            abuse_strikes: 0,
            flags: 0,
            version: PREEMPT_CONTROL_VERSION,
            struct_size: size_of::<Self>() as u32,
            _k_reserved: [0; 3],
            in_critical_section: 0,
            user_flags: 0,
            crit_pc_hint: 0,
            yield_seq_hint: 0,
            _u_reserved: [0; 5],
        }
    }

    #[inline]
    pub const fn is_valid_v1(&self) -> bool {
        self.version == PREEMPT_CONTROL_VERSION && self.struct_size as usize == size_of::<Self>()
    }

    #[inline]
    pub unsafe fn atomic_load_preempt_requested(page: *const Self) -> u32 {
        let field = unsafe { core::ptr::addr_of!((*page).preempt_requested) } as *mut u32;
        unsafe { AtomicU32::from_ptr(field) }.load(Ordering::Acquire)
    }

    #[inline]
    pub unsafe fn atomic_store_preempt_requested(page: *mut Self, value: u32) {
        let field = unsafe { core::ptr::addr_of_mut!((*page).preempt_requested) };
        unsafe { AtomicU32::from_ptr(field) }.store(value, Ordering::Release);
    }

    #[inline]
    pub unsafe fn atomic_load_in_critical_section(page: *const Self) -> u32 {
        let field = unsafe { core::ptr::addr_of!((*page).in_critical_section) } as *mut u32;
        unsafe { AtomicU32::from_ptr(field) }.load(Ordering::Acquire)
    }

    #[inline]
    pub unsafe fn atomic_store_in_critical_section(page: *mut Self, depth: u32) {
        let field = unsafe { core::ptr::addr_of_mut!((*page).in_critical_section) };
        unsafe { AtomicU32::from_ptr(field) }.store(depth, Ordering::Release);
    }

    #[inline]
    pub unsafe fn atomic_load_preempt_seq(page: *const Self) -> u64 {
        let field = unsafe { core::ptr::addr_of!((*page).preempt_seq) } as *mut u64;
        unsafe { AtomicU64::from_ptr(field) }.load(Ordering::Acquire)
    }

    #[inline]
    pub unsafe fn atomic_load_grace_deadline_ns(page: *const Self) -> u64 {
        let field = unsafe { core::ptr::addr_of!((*page).grace_deadline_ns) } as *mut u64;
        unsafe { AtomicU64::from_ptr(field) }.load(Ordering::Acquire)
    }

    #[inline]
    pub unsafe fn atomic_load_cpu_id(page: *const Self) -> u32 {
        let field = unsafe { core::ptr::addr_of!((*page).cpu_id) } as *mut u32;
        unsafe { AtomicU32::from_ptr(field) }.load(Ordering::Relaxed)
    }

    #[inline]
    pub unsafe fn atomic_load_abuse_strikes(page: *const Self) -> u32 {
        let field = unsafe { core::ptr::addr_of!((*page).abuse_strikes) } as *mut u32;
        unsafe { AtomicU32::from_ptr(field) }.load(Ordering::Relaxed)
    }
}
