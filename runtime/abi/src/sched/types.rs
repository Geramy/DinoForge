/// ELF64 section name carrying compiler/linker scheduling metadata (`SHT_PROGBITS`, `SHF_ALLOC`).
pub const DINOFORGE_SCHED_SECTION_NAME: &str = ".dinoforge.sched";

/// ASCII `"DFSC"` magic bytes for `.dinoforge.sched` v1 headers.
pub const SCHED_SECTION_MAGIC_BYTES: [u8; 4] = *b"DFSC";

/// Little-endian `"DFSC"` magic (`0x4353_4644`).
pub const SCHED_SECTION_MAGIC: u32 = u32::from_le_bytes(SCHED_SECTION_MAGIC_BYTES);

/// Frozen `.dinoforge.sched` format version 1.
pub const SCHED_SECTION_VERSION: u16 = 1;

/// Fixed byte size of [`SchedSectionHeader`].
pub const SCHED_HEADER_SIZE: usize = 64;

/// Fixed byte size of [`SchedCriticalRange`].
pub const SCHED_CRITICAL_RANGE_SIZE: usize = 24;

/// Fixed byte size of [`SchedSafePoint`].
pub const SCHED_SAFE_POINT_SIZE: usize = 16;

/// Section flags (`SchedSectionHeader::flags`).
pub const SCHED_FLAG_COOP_YIELD: u32 = 1 << 0;
pub const SCHED_FLAG_CRITICAL_SECTIONS: u32 = 1 << 1;
pub const SCHED_FLAG_PIE_RELATIVE: u32 = 1 << 2;
pub const SCHED_FLAG_HAS_SAFE_POINTS: u32 = 1 << 3;
pub const SCHED_FLAG_NO_PREEMPT_DEFER: u32 = 1 << 4;
pub const SCHED_HINT_SPIN_WAIT: u32 = 1 << 5;
pub const SCHED_FLAGS_VALID_MASK: u32 = SCHED_FLAG_COOP_YIELD
    | SCHED_FLAG_CRITICAL_SECTIONS
    | SCHED_FLAG_PIE_RELATIVE
    | SCHED_FLAG_HAS_SAFE_POINTS
    | SCHED_FLAG_NO_PREEMPT_DEFER
    | SCHED_HINT_SPIN_WAIT;

/// Critical-section flags (`SchedCriticalRange::flags`).
pub const SCHED_CRIT_SPINLOCK: u32 = 1 << 0;
pub const SCHED_CRIT_ALLOCATOR: u32 = 1 << 1;
pub const SCHED_CRIT_LOCKFREE: u32 = 1 << 2;
pub const SCHED_CRIT_ATOMIC_SEQ: u32 = 1 << 3;
pub const SCHED_CRIT_FLAGS_VALID_MASK: u32 =
    SCHED_CRIT_SPINLOCK | SCHED_CRIT_ALLOCATOR | SCHED_CRIT_LOCKFREE | SCHED_CRIT_ATOMIC_SEQ;

/// Safe-point flags (`SchedSafePoint::flags`).
pub const SCHED_SP_LOOP_BACKEDGE: u32 = 1 << 0;
pub const SCHED_SP_CALL_RETURN: u32 = 1 << 1;
pub const SCHED_SP_EPOCH_BOUNDARY: u32 = 1 << 2;
pub const SCHED_SP_FLAGS_VALID_MASK: u32 =
    SCHED_SP_LOOP_BACKEDGE | SCHED_SP_CALL_RETURN | SCHED_SP_EPOCH_BOUNDARY;

/// Flags for `SyscallNr::YieldSafePoint` (`a0`).
pub const YIELD_SAFE_POINT_COOPERATIVE: u64 = 0;
pub const YIELD_SAFE_POINT_EXIT_CRITICAL: u64 = 1 << 0;
pub const YIELD_SAFE_POINT_ACK_PREEMPT: u64 = 1 << 1;
pub const YIELD_SAFE_POINT_VALID_FLAGS: u64 =
    YIELD_SAFE_POINT_EXIT_CRITICAL | YIELD_SAFE_POINT_ACK_PREEMPT;

/// Static workload classification embedded in `.dinoforge.sched`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedWorkloadClass {
    Unspecified = 0,
    Interactive = 1,
    LatencyCritical = 2,
    ThroughputCompute = 3,
    IoBound = 4,
    IdleBackground = 5,
}

impl SchedWorkloadClass {
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Unspecified),
            1 => Some(Self::Interactive),
            2 => Some(Self::LatencyCritical),
            3 => Some(Self::ThroughputCompute),
            4 => Some(Self::IoBound),
            5 => Some(Self::IdleBackground),
            _ => None,
        }
    }
}

/// Frozen 64-byte header at offset `0` of the `.dinoforge.sched` ELF64 section (`DFSC` v1).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedSectionHeader {
    pub magic: u32,
    pub version: u16,
    pub header_size: u16,
    pub flags: u32,
    pub workload_class: u32,
    pub crit_range_offset: u32,
    pub crit_range_count: u32,
    pub safe_point_offset: u32,
    pub safe_point_count: u32,
    pub section_size: u32,
    pub checksum: u32,
    pub base_vaddr: u64,
    pub grace_hint_ns: u32,
    pub _reserved0: u32,
    pub _reserved1: u64,
}

impl SchedSectionHeader {
    pub const fn empty() -> Self {
        Self {
            magic: SCHED_SECTION_MAGIC,
            version: SCHED_SECTION_VERSION,
            header_size: SCHED_HEADER_SIZE as u16,
            flags: 0,
            workload_class: SchedWorkloadClass::Unspecified as u32,
            crit_range_offset: 0,
            crit_range_count: 0,
            safe_point_offset: 0,
            safe_point_count: 0,
            section_size: SCHED_HEADER_SIZE as u32,
            checksum: 0,
            base_vaddr: 0,
            grace_hint_ns: 0,
            _reserved0: 0,
            _reserved1: 0,
        }
    }
}

/// Half-open `[start_pc, end_pc)` critical-section range in `.dinoforge.sched`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedCriticalRange {
    pub start_pc: u64,
    pub end_pc: u64,
    pub flags: u32,
    pub max_cycles_hint: u32,
}

impl SchedCriticalRange {
    pub const fn new(start_pc: u64, end_pc: u64, flags: u32, max_cycles_hint: u32) -> Self {
        Self {
            start_pc,
            end_pc,
            flags,
            max_cycles_hint,
        }
    }

    #[inline]
    pub const fn contains_pc(&self, pc: u64) -> bool {
        pc >= self.start_pc && pc < self.end_pc
    }
}

/// Optimal cooperative yield safe-point entry in `.dinoforge.sched`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedSafePoint {
    pub pc: u64,
    pub cost_hint: u32,
    pub flags: u32,
}

impl SchedSafePoint {
    pub const fn new(pc: u64, cost_hint: u32, flags: u32) -> Self {
        Self {
            pc,
            cost_hint,
            flags,
        }
    }
}

/// Validation failure returned by [`super::SchedSectionView::parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedParseError {
    TooSmall,
    BadMagic,
    UnsupportedVersion,
    InvalidHeaderSize,
    InvalidSectionSize,
    InvalidReservedFields,
    InvalidFlags,
    InvalidWorkloadClass,
    ChecksumMismatch,
    UnalignedTable,
    TableOutOfBounds,
    OverlappingTables,
    InvalidCriticalRange,
    UnsortedOrOverlappingCriticalRange,
    InvalidSafePoint,
    UnsortedOrDuplicateSafePoint,
    SafePointInsideCriticalSection,
}

/// Failure returned by [`super::encode_sched_section_into`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedEncodeError {
    BufferTooSmall,
    TooManyEntries,
    InvalidInput(SchedParseError),
}
