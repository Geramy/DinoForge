//! Cooperative preemption & compiler-assisted scheduling ABI (`.dinoforge.sched` + `PreemptControlPage`).
//!
//! Strictly `#![no_std]` and ISA-agnostic: shared identically across kernel, userspace runtime,
//! and C11/C++20 SDK (`dinoforge/abi.h`).

mod crc32c;
mod encode;
mod preempt_page;
mod section;
mod types;

pub use crc32c::{compute_sched_section_checksum, patch_sched_checksum, sched_crc32c};
pub use encode::encode_sched_section_into;
pub use preempt_page::{
    PREEMPT_CONTROL_PAGE_SIZE, PREEMPT_CONTROL_VERSION, PREEMPT_CTL_ENABLED,
    PREEMPT_CTL_HAS_SCHED_SECTION, PREEMPT_CTL_PINNED_LEASE, PREEMPT_CTL_SPIN_WAIT,
    PREEMPT_CTL_THROTTLED,
    PREEMPT_REQ_AFFINITY_MIGRATE, PREEMPT_REQ_GRACE_EXPIRED, PREEMPT_REQ_HIGHER_PRIO,
    PREEMPT_REQ_NONE, PREEMPT_REQ_TIMESLICE_EXPIRED, PREEMPT_REQ_YIELD,
    PREEMPT_USER_COOP_RUNTIME, PREEMPT_USER_URGENT_LOCK, PreemptControlPage,
};
pub use section::{SchedCriticalRangeIter, SchedSafePointIter, SchedSectionView};
pub use types::{
    DINOFORGE_SCHED_SECTION_NAME, SCHED_CRIT_ALLOCATOR, SCHED_CRIT_ATOMIC_SEQ,
    SCHED_CRIT_FLAGS_VALID_MASK, SCHED_CRIT_LOCKFREE, SCHED_CRIT_SPINLOCK,
    SCHED_CRITICAL_RANGE_SIZE, SCHED_FLAG_COOP_YIELD, SCHED_FLAG_CRITICAL_SECTIONS,
    SCHED_FLAG_HAS_SAFE_POINTS, SCHED_FLAG_NO_PREEMPT_DEFER, SCHED_FLAG_PIE_RELATIVE,
    SCHED_FLAGS_VALID_MASK, SCHED_HEADER_SIZE, SCHED_HINT_SPIN_WAIT, SCHED_SAFE_POINT_SIZE,
    SCHED_SECTION_MAGIC,
    SCHED_SECTION_MAGIC_BYTES, SCHED_SECTION_VERSION, SCHED_SP_CALL_RETURN,
    SCHED_SP_EPOCH_BOUNDARY, SCHED_SP_FLAGS_VALID_MASK, SCHED_SP_LOOP_BACKEDGE, SchedCriticalRange,
    SchedEncodeError, SchedParseError, SchedSafePoint, SchedSectionHeader, SchedWorkloadClass,
    YIELD_SAFE_POINT_ACK_PREEMPT, YIELD_SAFE_POINT_COOPERATIVE, YIELD_SAFE_POINT_EXIT_CRITICAL,
    YIELD_SAFE_POINT_VALID_FLAGS,
};
