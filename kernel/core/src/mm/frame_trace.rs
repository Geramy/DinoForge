use core::panic::Location;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::SpinLock;

const TRACE_SLOTS: usize = 131_072;
const MAX_CALLER_FILES: usize = 255;
const MAX_ANOMALY_LOG: usize = 8;

#[derive(Clone, Copy)]
struct TraceSlot {
    pfn_plus1: u32,
    file_and_line: u32,
    seq: u64,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<TraceSlot>() == 16);

impl TraceSlot {
    const fn empty() -> Self {
        Self {
            pfn_plus1: 0,
            file_and_line: 0,
            seq: 0,
        }
    }

    #[inline]
    fn pack(pfn: u32, file_idx: u8, line: u32, seq: u64) -> Self {
        Self {
            pfn_plus1: pfn.wrapping_add(1),
            file_and_line: ((file_idx as u32) << 24) | (line & 0x00FF_FFFF),
            seq,
        }
    }

    #[inline]
    fn matches_pfn(self, pfn: u32) -> bool {
        self.pfn_plus1 != 0 && self.pfn_plus1 == pfn.wrapping_add(1)
    }

    #[inline]
    fn file_idx(self) -> usize {
        (self.file_and_line >> 24) as usize
    }

    #[inline]
    fn line(self) -> u32 {
        self.file_and_line & 0x00FF_FFFF
    }
}

/// Detailed caller provenance captured when `BitmapFrameAllocator` detects a double-free or invalid-free.
#[derive(Clone, Copy)]
pub struct FrameAnomalyDetail {
    pub kind: u8,
    pub pa: u64,
    pub alloc_file: &'static str,
    pub alloc_line: u32,
    pub first_free_file: &'static str,
    pub first_free_line: u32,
    pub second_free_file: &'static str,
    pub second_free_line: u32,
    pub double_frees: u64,
    pub bad_frees: u64,
}

impl FrameAnomalyDetail {
    const fn empty() -> Self {
        Self {
            kind: 0,
            pa: 0,
            alloc_file: "",
            alloc_line: 0,
            first_free_file: "",
            first_free_line: 0,
            second_free_file: "",
            second_free_line: 0,
            double_frees: 0,
            bad_frees: 0,
        }
    }
}

struct TraceTables {
    allocs: [TraceSlot; TRACE_SLOTS],
    frees: [TraceSlot; TRACE_SLOTS],
    files: [&'static str; MAX_CALLER_FILES + 1],
    file_count: usize,
    anomalies: [FrameAnomalyDetail; MAX_ANOMALY_LOG],
    head: usize,
    tail: usize,
    count: usize,
}

impl TraceTables {
    const fn new() -> Self {
        Self {
            allocs: [TraceSlot::empty(); TRACE_SLOTS],
            frees: [TraceSlot::empty(); TRACE_SLOTS],
            files: ["?"; MAX_CALLER_FILES + 1],
            file_count: 1,
            anomalies: [FrameAnomalyDetail::empty(); MAX_ANOMALY_LOG],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn intern_file(&mut self, path: &'static str) -> u8 {
        let ptr = path.as_ptr() as usize;
        let len = path.len();
        for i in 1..self.file_count {
            let f = self.files[i];
            if (f.as_ptr() as usize == ptr && f.len() == len) || f == path {
                return i as u8;
            }
        }
        if self.file_count <= MAX_CALLER_FILES {
            let idx = self.file_count;
            self.files[idx] = path;
            self.file_count += 1;
            idx as u8
        } else {
            0
        }
    }

    #[inline]
    fn file_str(&self, idx: usize) -> &'static str {
        self.files.get(idx).copied().unwrap_or("?")
    }
}

static TRACE: SpinLock<TraceTables> = SpinLock::new(TraceTables::new());
static TRACE_SEQ: AtomicU64 = AtomicU64::new(1);
static DOUBLE_FREE_COUNT: AtomicU64 = AtomicU64::new(0);
static BAD_FREE_COUNT: AtomicU64 = AtomicU64::new(0);
static FAULT_PROBE_VA: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
static MADVISE_CALLS: AtomicU64 = AtomicU64::new(0);
static MADVISE_PAGES_FREED: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn record_madvise_stat(pages_freed: u64) {
    MADVISE_CALLS.fetch_add(1, Ordering::Relaxed);
    if pages_freed > 0 {
        MADVISE_PAGES_FREED.fetch_add(pages_freed, Ordering::Relaxed);
    }
}

#[inline]
pub fn madvise_stats() -> (u64, u64) {
    (
        MADVISE_CALLS.load(Ordering::Relaxed),
        MADVISE_PAGES_FREED.load(Ordering::Relaxed),
    )
}

#[inline]
pub fn set_fault_probe_va(cpu: usize, va: u64) {
    if cpu < FAULT_PROBE_VA.len() {
        FAULT_PROBE_VA[cpu].store(va, Ordering::Release);
    }
}

#[inline]
pub fn take_fault_probe_va(cpu: usize) -> u64 {
    if cpu < FAULT_PROBE_VA.len() {
        FAULT_PROBE_VA[cpu].swap(0, Ordering::AcqRel)
    } else {
        0
    }
}

#[inline]
pub(super) fn record_alloc(pa: u64, caller: &'static Location<'static>) {
    let pfn = (pa >> 12) as u32;
    if pfn == 0 {
        return;
    }
    let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    if let Some(mut tbl) = TRACE.try_lock() {
        let fidx = tbl.intern_file(caller.file());
        let a_idx = (pfn as usize) % TRACE_SLOTS;
        tbl.allocs[a_idx] = TraceSlot::pack(pfn, fidx, caller.line(), seq);
    }
}

#[inline]
pub(super) fn record_clean_free(pa: u64, caller: &'static Location<'static>) {
    let pfn = (pa >> 12) as u32;
    if pfn == 0 {
        return;
    }
    let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    if let Some(mut tbl) = TRACE.try_lock() {
        let fidx = tbl.intern_file(caller.file());
        let f_idx = (pfn as usize) % TRACE_SLOTS;
        tbl.frees[f_idx] = TraceSlot::pack(pfn, fidx, caller.line(), seq);
    }
}

/// Returns `((alloc_file, alloc_line, alloc_seq), (free_file, free_line, free_seq))` for `pa`.
pub fn query_pfn_trace(pa: u64) -> ((&'static str, u32, u64), (&'static str, u32, u64)) {
    let pfn = (pa >> 12) as u32;
    if pfn == 0 {
        return (("?", 0, 0), ("?", 0, 0));
    }
    let Some(tbl) = TRACE.try_lock() else {
        return (("?", 0, 0), ("?", 0, 0));
    };
    let idx = (pfn as usize) % TRACE_SLOTS;
    let a = tbl.allocs[idx];
    let a_out = if a.matches_pfn(pfn) {
        (tbl.file_str(a.file_idx()), a.line(), a.seq)
    } else {
        ("?", 0, 0)
    };
    let f = tbl.frees[idx];
    let f_out = if f.matches_pfn(pfn) {
        (tbl.file_str(f.file_idx()), f.line(), f.seq)
    } else {
        ("?", 0, 0)
    };
    (a_out, f_out)
}

pub(super) fn record_anomaly(kind: u8, pa: u64, caller: &'static Location<'static>) {
    let (dbl, bad) = if kind == 1 {
        let d = DOUBLE_FREE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        (d, BAD_FREE_COUNT.load(Ordering::Relaxed))
    } else {
        let b = BAD_FREE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        (DOUBLE_FREE_COUNT.load(Ordering::Relaxed), b)
    };
    let pfn = (pa >> 12) as u32;
    if let Some(mut tbl) = TRACE.try_lock() {
        if tbl.count < MAX_ANOMALY_LOG {
            let slot_idx = (pfn as usize) % TRACE_SLOTS;
            let a_slot = tbl.allocs[slot_idx];
            let (af, al) = if a_slot.matches_pfn(pfn) {
                (tbl.file_str(a_slot.file_idx()), a_slot.line())
            } else {
                ("?", 0)
            };
            let f_slot = tbl.frees[slot_idx];
            let (ff, fl) = if f_slot.matches_pfn(pfn)
                && (!a_slot.matches_pfn(pfn) || f_slot.seq >= a_slot.seq)
            {
                (tbl.file_str(f_slot.file_idx()), f_slot.line())
            } else {
                ("?", 0)
            };
            let idx = tbl.tail;
            tbl.anomalies[idx] = FrameAnomalyDetail {
                kind,
                pa,
                alloc_file: af,
                alloc_line: al,
                first_free_file: ff,
                first_free_line: fl,
                second_free_file: caller.file(),
                second_free_line: caller.line(),
                double_frees: dbl,
                bad_frees: bad,
            };
            tbl.tail = (idx + 1) % MAX_ANOMALY_LOG;
            tbl.count += 1;
        }
    }
}

pub fn take_frame_anomaly_detail() -> Option<FrameAnomalyDetail> {
    let mut tbl = TRACE.try_lock()?;
    if tbl.count == 0 {
        return None;
    }
    let idx = tbl.head;
    let out = tbl.anomalies[idx];
    tbl.head = (idx + 1) % MAX_ANOMALY_LOG;
    tbl.count -= 1;
    Some(out)
}
