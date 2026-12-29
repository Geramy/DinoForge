use core::panic::Location;

use super::frame_trace;
use crate::sync::SpinLock;
use kernel_hal::{FrameAllocator, PhysAddr};
use runtime_abi::{MemoryKind, MemoryRegion};

pub use super::frame_trace::{
    madvise_stats, query_pfn_trace, record_madvise_stat, set_fault_probe_va, take_fault_probe_va,
    take_frame_anomaly_detail,
};

struct BitmapFrameAllocatorInner {
    bitmap: &'static mut [u8],
    page_size: usize,
    total_frames: usize,
    usable_frames: usize,
    free_frames: usize,
    next_hint: usize,
}

impl BitmapFrameAllocatorInner {
    #[inline]
    fn is_used(&self, frame: usize) -> bool {
        (self.bitmap[frame / 8] & (1 << (frame % 8))) != 0
    }

    #[inline]
    fn mark_used(&mut self, frame: usize) {
        if frame < self.total_frames && !self.is_used(frame) {
            self.bitmap[frame / 8] |= 1 << (frame % 8);
            self.free_frames = self.free_frames.saturating_sub(1);
        }
    }

    #[inline]
    fn mark_free(&mut self, frame: usize) {
        if frame < self.total_frames && self.is_used(frame) {
            self.bitmap[frame / 8] &= !(1 << (frame % 8));
            self.free_frames += 1;
        }
    }

    fn alloc_frame(&mut self, caller: &'static Location<'static>) -> Option<PhysAddr> {
        if self.free_frames == 0 || self.total_frames <= 1 {
            return None;
        }
        let start = self.next_hint.clamp(1, self.total_frames - 1);
        for f in (start..self.total_frames).chain(1..start) {
            if !self.is_used(f) {
                self.mark_used(f);
                self.next_hint = if f + 1 < self.total_frames { f + 1 } else { 1 };
                let pa = (f * self.page_size) as u64;
                frame_trace::record_alloc(pa, caller);
                return Some(PhysAddr::new(pa));
            }
        }
        None
    }

    fn alloc_contiguous(
        &mut self,
        count: usize,
        caller: &'static Location<'static>,
    ) -> Option<PhysAddr> {
        if count == 0 || self.free_frames < count {
            return None;
        }
        if count == 1 {
            return self.alloc_frame(caller);
        }
        let mut run_start = 1usize;
        let mut run_len = 0usize;
        for f in 1..self.total_frames {
            if !self.is_used(f) {
                if run_len == 0 {
                    run_start = f;
                }
                run_len += 1;
                if run_len == count {
                    for k in run_start..(run_start + count) {
                        self.mark_used(k);
                        frame_trace::record_alloc((k * self.page_size) as u64, caller);
                    }
                    self.next_hint = if run_start + count < self.total_frames {
                        run_start + count
                    } else {
                        1
                    };
                    return Some(PhysAddr::new((run_start * self.page_size) as u64));
                }
            } else {
                run_len = 0;
            }
        }
        None
    }

    fn dealloc_frame(&mut self, frame: PhysAddr, caller: &'static Location<'static>) {
        let raw = frame.as_u64() as usize;
        if raw == 0 || (raw % self.page_size) != 0 {
            frame_trace::record_anomaly(2, frame.as_u64(), caller);
            return;
        }
        let idx = raw / self.page_size;
        if idx >= self.total_frames {
            frame_trace::record_anomaly(2, frame.as_u64(), caller);
            return;
        }
        if !self.is_used(idx) {
            frame_trace::record_anomaly(1, frame.as_u64(), caller);
            return;
        }
        frame_trace::record_clean_free(frame.as_u64(), caller);
        self.mark_free(idx);
        if idx < self.next_hint {
            self.next_hint = idx;
        }
    }
}

/// Physical frame allocator parameterized by `page_size` (4 KiB on x86_64/riscv64, 16 KiB on
/// Apple Silicon). Stores its bitmap directly in usable RAM via HHDM, guarded by a strict leaf
/// `SpinLock` so concurrent SMP allocations/frees never double-allocate or corrupt bitmap state.
pub struct BitmapFrameAllocator {
    inner: SpinLock<BitmapFrameAllocatorInner>,
}

/// Shared-reference adapter implementing [`FrameAllocator`] over [`BitmapFrameAllocator`] without
/// fabricating mutable aliasing (`&mut *(alloc_ptr)`).
#[derive(Clone, Copy)]
pub struct LockedFrameAllocator<'a>(pub &'a BitmapFrameAllocator);

impl FrameAllocator for LockedFrameAllocator<'_> {
    #[track_caller]
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        self.0.alloc_frame_locked()
    }

    #[track_caller]
    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        self.0.alloc_contiguous_locked(count)
    }

    #[track_caller]
    fn dealloc_frame(&mut self, frame: PhysAddr) {
        self.0.dealloc_frame_locked(frame);
    }
}

impl BitmapFrameAllocator {
    /// # Safety
    /// Must be called once during early boot with valid HHDM-mapped `regions`.
    pub unsafe fn init(
        regions: &[MemoryRegion],
        hhdm_offset: u64,
        page_size: usize,
    ) -> Option<Self> {
        let mut max_usable_end: u64 = 0;
        for r in regions {
            if r.kind == MemoryKind::Usable {
                let end = r.base.saturating_add(r.len);
                if end > max_usable_end {
                    max_usable_end = end;
                }
            }
        }
        if max_usable_end == 0 {
            return None;
        }

        let total_frames = (max_usable_end as usize) / page_size;
        let bitmap_bytes = total_frames.div_ceil(8);
        let bitmap_frames = bitmap_bytes.div_ceil(page_size);
        let bitmap_alloc_len = (bitmap_frames * page_size) as u64;

        // Place bitmap in the first Usable region large enough (skipping frame 0)
        let mut bitmap_phys: Option<u64> = None;
        for r in regions {
            if r.kind != MemoryKind::Usable {
                continue;
            }
            let start = r.base.max(page_size as u64);
            let aligned = (start + (page_size as u64 - 1)) & !(page_size as u64 - 1);
            let end = r.base.saturating_add(r.len);
            if end >= aligned.saturating_add(bitmap_alloc_len) {
                bitmap_phys = Some(aligned);
                break;
            }
        }
        let bitmap_phys = bitmap_phys?;
        let bitmap_virt = (hhdm_offset + bitmap_phys) as *mut u8;
        let bitmap = unsafe { core::slice::from_raw_parts_mut(bitmap_virt, bitmap_bytes) };

        // Start with all frames marked allocated (1), then free usable ranges
        bitmap.fill(0xFF);

        let mut inner = BitmapFrameAllocatorInner {
            bitmap,
            page_size,
            total_frames,
            usable_frames: 0,
            free_frames: 0,
            next_hint: 1,
        };

        for r in regions {
            if r.kind != MemoryKind::Usable {
                continue;
            }
            let start = (r.base + (page_size as u64 - 1)) & !(page_size as u64 - 1);
            let end = (r.base.saturating_add(r.len)) & !(page_size as u64 - 1);
            if end <= start {
                continue;
            }
            let first_f = (start as usize) / page_size;
            let last_f = ((end as usize) / page_size).min(total_frames);
            for f in first_f..last_f {
                if f > 0 {
                    inner.mark_free(f);
                }
            }
        }

        // Reserve the frames holding the bitmap itself
        let bm_first = (bitmap_phys as usize) / page_size;
        for f in bm_first..(bm_first + bitmap_frames) {
            inner.mark_used(f);
        }
        inner.usable_frames = inner.free_frames;

        Some(Self {
            inner: SpinLock::new(inner),
        })
    }

    pub fn page_size(&self) -> usize {
        self.inner.lock().page_size
    }

    pub fn total_frames(&self) -> usize {
        self.inner.lock().total_frames
    }

    pub fn usable_frames(&self) -> usize {
        self.inner.lock().usable_frames
    }

    pub fn free_frames(&self) -> usize {
        self.inner.lock().free_frames
    }

    /// Returns `true` if `pa`'s frame is currently marked allocated in the bitmap.
    pub fn is_frame_allocated(&self, pa: PhysAddr) -> bool {
        let inner = self.inner.lock();
        let idx = (pa.as_u64() as usize) / inner.page_size.max(1);
        idx > 0 && idx < inner.total_frames && inner.is_used(idx)
    }

    /// Returns a [`LockedFrameAllocator`] view backed by this allocator's internal `SpinLock`.
    #[inline]
    pub fn as_locked(&self) -> LockedFrameAllocator<'_> {
        LockedFrameAllocator(self)
    }

    /// Allocates one physical frame under the internal leaf `SpinLock`.
    #[track_caller]
    pub fn alloc_frame_locked(&self) -> Option<PhysAddr> {
        self.inner.lock().alloc_frame(Location::caller())
    }

    /// Allocates `count` contiguous physical frames under the internal leaf `SpinLock`.
    #[track_caller]
    pub fn alloc_contiguous_locked(&self, count: usize) -> Option<PhysAddr> {
        self.inner.lock().alloc_contiguous(count, Location::caller())
    }

    /// Deallocates one physical frame under the internal leaf `SpinLock`.
    #[track_caller]
    pub fn dealloc_frame_locked(&self, frame: PhysAddr) {
        self.inner.lock().dealloc_frame(frame, Location::caller());
    }

    /// Allocates `count` physical frames (not necessarily contiguous) under the leaf `SpinLock`
    /// and appends them to `out`. Rolls back atomically on failure.
    #[track_caller]
    pub fn alloc_scatter_gather_locked(
        &self,
        count: usize,
        out: &mut alloc::vec::Vec<PhysAddr>,
    ) -> bool {
        if count == 0 {
            return true;
        }
        let caller = Location::caller();
        let mut inner = self.inner.lock();
        if inner.free_frames < count {
            return false;
        }
        let start_len = out.len();
        if out.try_reserve(count).is_err() {
            return false;
        }
        for _ in 0..count {
            let Some(pa) = inner.alloc_frame(caller) else {
                for &p in &out[start_len..] {
                    inner.dealloc_frame(p, caller);
                }
                out.truncate(start_len);
                return false;
            };
            out.push(pa);
        }
        true
    }

    /// Frees every physical frame in `frames` back to the bitmap allocator under one lock hold.
    #[track_caller]
    pub fn dealloc_frames_locked(&self, frames: &[PhysAddr]) {
        let caller = Location::caller();
        let mut inner = self.inner.lock();
        for &pa in frames {
            if pa.as_u64() != 0 {
                inner.dealloc_frame(pa, caller);
            }
        }
    }

    /// Allocates `count` physical frames (not necessarily contiguous) and appends them to `out`.
    /// On failure, rolls back all frames allocated during this call so zero frames are leaked.
    #[track_caller]
    pub fn alloc_scatter_gather(
        &mut self,
        count: usize,
        out: &mut alloc::vec::Vec<PhysAddr>,
    ) -> bool {
        self.alloc_scatter_gather_locked(count, out)
    }

    /// Frees every physical frame in `frames` back to the bitmap allocator.
    #[track_caller]
    pub fn dealloc_frames(&mut self, frames: &[PhysAddr]) {
        self.dealloc_frames_locked(frames);
    }
}

impl FrameAllocator for BitmapFrameAllocator {
    #[track_caller]
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        self.alloc_frame_locked()
    }

    #[track_caller]
    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        self.alloc_contiguous_locked(count)
    }

    #[track_caller]
    fn dealloc_frame(&mut self, frame: PhysAddr) {
        self.dealloc_frame_locked(frame);
    }
}
