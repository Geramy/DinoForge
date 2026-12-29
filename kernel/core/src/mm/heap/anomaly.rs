use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

pub(super) const LIVE_MAGIC: u64 = 0xD1F0_A110_CA7E_55AA;
pub(super) const FREED_MAGIC: u64 = 0xDEAD_F2EE_DEAD_F2EE;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeapAnomalyKind {
    DoubleFree = 1,
    CorruptHeader = 2,
    OutOfArena = 3,
    FreeListOverlapOrCycle = 4,
}

impl HeapAnomalyKind {
    #[inline]
    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::DoubleFree,
            2 => Self::CorruptHeader,
            3 => Self::OutOfArena,
            _ => Self::FreeListOverlapOrCycle,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeapAnomaly {
    pub kind: HeapAnomalyKind,
    pub bad_ptr: usize,
    pub magic: u64,
    pub size: usize,
    pub total_anomalies: u64,
}

static HEAP_ANOMALY_COUNT: AtomicU64 = AtomicU64::new(0);
static HEAP_ANOMALY_PENDING: AtomicBool = AtomicBool::new(false);
static HEAP_ANOMALY_KIND: AtomicU8 = AtomicU8::new(0);
static HEAP_ANOMALY_PTR: AtomicUsize = AtomicUsize::new(0);
static HEAP_ANOMALY_MAGIC: AtomicU64 = AtomicU64::new(0);
static HEAP_ANOMALY_SIZE: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub(super) const fn header_canary(block_start: usize, block_size: usize) -> u64 {
    (block_start as u64).rotate_left(17)
        ^ (block_size as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ LIVE_MAGIC
}

pub(super) fn record_heap_anomaly(
    kind: HeapAnomalyKind,
    bad_ptr: usize,
    magic: u64,
    size: usize,
) {
    HEAP_ANOMALY_COUNT.fetch_add(1, Ordering::Relaxed);
    if !HEAP_ANOMALY_PENDING.load(Ordering::Acquire) {
        HEAP_ANOMALY_KIND.store(kind as u8, Ordering::Relaxed);
        HEAP_ANOMALY_PTR.store(bad_ptr, Ordering::Relaxed);
        HEAP_ANOMALY_MAGIC.store(magic, Ordering::Relaxed);
        HEAP_ANOMALY_SIZE.store(size, Ordering::Relaxed);
        HEAP_ANOMALY_PENDING.store(true, Ordering::Release);
    }
}

pub fn heap_anomaly_count() -> u64 {
    HEAP_ANOMALY_COUNT.load(Ordering::Relaxed)
}

pub fn take_heap_anomaly() -> Option<HeapAnomaly> {
    if !HEAP_ANOMALY_PENDING.load(Ordering::Acquire) {
        return None;
    }
    let kind = HeapAnomalyKind::from_u8(HEAP_ANOMALY_KIND.load(Ordering::Relaxed));
    let bad_ptr = HEAP_ANOMALY_PTR.load(Ordering::Relaxed);
    let magic = HEAP_ANOMALY_MAGIC.load(Ordering::Relaxed);
    let size = HEAP_ANOMALY_SIZE.load(Ordering::Relaxed);
    let total_anomalies = HEAP_ANOMALY_COUNT.load(Ordering::Relaxed);
    HEAP_ANOMALY_PENDING.store(false, Ordering::Release);
    Some(HeapAnomaly {
        kind,
        bad_ptr,
        magic,
        size,
        total_anomalies,
    })
}
