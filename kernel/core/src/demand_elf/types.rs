use kernel_hal::{MemoryType, PageFlags, PhysAddr};
use runtime_abi::syscall::{PROT_R, PROT_W, PROT_X};

use crate::mm::zram::ZPoolHandle;

/// Architectural base page size used for demand-paged VMAs (4 KiB).
pub const DEMAND_PAGE_SIZE: u64 = 4096;

/// Maximum number of demand-paged VMAs tracked per process address space.
pub const MAX_DEMAND_VMAS: usize = 65536;

/// Default PIE load bias for main `ET_DYN` executables.
pub const DEFAULT_PIE_LOAD_BIAS: u64 = 0x0040_0000;

/// Default PIE load base for dynamic linker (`PT_INTERP`, e.g. `/lib/ld-dino.so`).
pub const DEFAULT_INTERP_LOAD_BASE: u64 = 0x0000_7000_0000_0000;

/// Handle referencing a compressed 4 KiB page inside a ZRAM [`ZPool`](crate::mm::zram::ZPool)
/// (or zero-page elision).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZHandle {
    /// All-zero 4 KiB page elided with 0 bytes of `ZPool` RAM.
    Zero,
    /// Compressed chunk packed inside [`ZPool`](crate::mm::zram::ZPool).
    Pool(ZPoolHandle),
}

/// Authenticated swap extent descriptor for incompressible (`> 3584` B) or swap-evicted pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapExtent {
    pub slot_id: u64,
    pub len: u32,
    pub epoch: u32,
    pub tag: [u8; 16],
}

/// Per-page physical/evicted backing state tracked in [`super::DemandAddressSpace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageBacking {
    Resident,
    CleanFileBacked,
    Compressed(ZHandle),
    EncryptedSwap(SwapExtent),
}

/// Outcome of evicting a cold anonymous/writable page via [`super::evict_cold_anon_page`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictAnonOutcome {
    ZeroElided,
    Compressed { compressed_bytes: usize },
    EncryptedSwapBypass,
}

/// Source used to satisfy a user fault in [`super::resolve_user_fault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultSource {
    DemandFirstTouch,
    CleanFileRefault,
    ZramZero,
    ZramCompressed,
    EncryptedSwap,
}

/// Result returned by [`super::resolve_user_fault`] after mapping the recovered frame into `pt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultInOutcome {
    pub page_va: u64,
    pub phys_addr: PhysAddr,
    pub page_flags: PageFlags,
    pub source: FaultSource,
}

/// Telemetry counters for demand paging, clean file eviction, and ZRAM compression/fault-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PagingEvictionStats {
    pub clean_file_evictions: u64,
    pub zero_evictions: u64,
    pub compressed_evictions: u64,
    pub swap_evictions: u64,
    pub file_refault_ins: u64,
    pub zero_fault_ins: u64,
    pub compressed_fault_ins: u64,
    pub swap_fault_ins: u64,
    pub first_touch_faults: u64,
    pub tlb_shootdowns: u64,
}

/// Virtual Memory Area backed by a file range (ELF `PT_LOAD` segment or `VmoMapFile`) or
/// anonymous demand-zero memory (`MmapAnon`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DemandVma {
    pub start_va: u64,
    pub end_va: u64,
    pub seg_va_base: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub flags: u32,
    pub file_id: u32,
    pub is_shared_ro: bool,
    pub was_writable: bool,
}

impl DemandVma {
    /// Constructs a page-aligned file-backed VMA (e.g., for `VmoMapFile` or aligned segments).
    pub const fn new_aligned(
        start_va: u64,
        end_va: u64,
        file_offset: u64,
        file_size: u64,
        mem_size: u64,
        flags: u32,
        file_id: u32,
    ) -> Self {
        Self {
            start_va,
            end_va,
            seg_va_base: start_va,
            file_offset,
            file_size,
            mem_size,
            flags,
            file_id,
            is_shared_ro: (flags & PROT_W) == 0 && file_id != 0,
            was_writable: (flags & PROT_W) != 0,
        }
    }

    /// Constructs a page-aligned anonymous demand-zero VMA (`MmapAnon`).
    pub const fn new_anon(start_va: u64, end_va: u64, flags: u32) -> Self {
        Self {
            start_va,
            end_va,
            seg_va_base: start_va,
            file_offset: 0,
            file_size: 0,
            mem_size: end_va.saturating_sub(start_va),
            flags,
            file_id: 0,
            is_shared_ro: false,
            was_writable: (flags & PROT_W) != 0,
        }
    }

    #[inline]
    pub const fn contains(&self, va: u64) -> bool {
        va >= self.start_va && va < self.end_va
    }

    #[inline]
    pub const fn violates_wx(&self) -> bool {
        (self.flags & PROT_W) != 0 && (self.flags & PROT_X) != 0
    }

    #[inline]
    pub const fn to_page_flags(&self) -> PageFlags {
        PageFlags {
            readable: (self.flags & PROT_R) != 0 || (self.flags & (PROT_W | PROT_X)) != 0,
            writable: (self.flags & PROT_W) != 0,
            executable: (self.flags & PROT_X) != 0,
            user: self.flags != 0,
            global: false,
            mem_type: MemoryType::NormalWriteBack,
        }
    }

    #[inline]
    pub const fn is_anon_coalesceable(&self, next: &Self) -> bool {
        self.file_id == 0
            && next.file_id == 0
            && !self.is_shared_ro
            && !next.is_shared_ro
            && self.was_writable == next.was_writable
            && self.flags == next.flags
            && self.end_va == next.start_va
            && self.seg_va_base == self.start_va
            && next.seg_va_base == next.start_va
            && self.mem_size == self.end_va - self.start_va
            && next.mem_size == next.end_va - next.start_va
    }
}

pub(super) fn slice_vma(
    orig: &DemandVma,
    sub_start: u64,
    sub_end: u64,
    new_flags: u32,
    is_shared_ro: bool,
) -> DemandVma {
    let seg_file_start = orig.seg_va_base;
    let seg_file_end = orig.seg_va_base.saturating_add(orig.file_size);
    let seg_mem_end = orig.seg_va_base.saturating_add(orig.mem_size);

    let was_writable = orig.was_writable || (orig.flags & PROT_W) != 0;

    if sub_end <= seg_file_start || sub_start >= seg_mem_end {
        return DemandVma {
            start_va: sub_start,
            end_va: sub_end,
            seg_va_base: sub_start,
            file_offset: 0,
            file_size: 0,
            mem_size: 0,
            flags: new_flags,
            file_id: orig.file_id,
            is_shared_ro,
            was_writable,
        };
    }

    let new_seg_base = sub_start.max(seg_file_start);
    let new_file_off = orig
        .file_offset
        .saturating_add(new_seg_base.saturating_sub(seg_file_start));
    let copy_end = sub_end.min(seg_file_end);
    let new_file_size = copy_end.saturating_sub(new_seg_base);
    let mem_end = sub_end.min(seg_mem_end);
    let new_mem_size = mem_end.saturating_sub(new_seg_base);

    DemandVma {
        start_va: sub_start,
        end_va: sub_end,
        seg_va_base: new_seg_base,
        file_offset: new_file_off,
        file_size: new_file_size,
        mem_size: new_mem_size,
        flags: new_flags,
        file_id: orig.file_id,
        is_shared_ro,
        was_writable,
    }
}
