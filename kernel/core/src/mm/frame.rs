use kernel_hal::{FrameAllocator, PhysAddr};
use runtime_abi::{MemoryKind, MemoryRegion};

/// Physical frame allocator parameterized by `page_size` (4 KiB on x86_64/riscv64, 16 KiB on
/// Apple Silicon). Stores its bitmap directly in usable RAM via HHDM.
pub struct BitmapFrameAllocator {
    bitmap: &'static mut [u8],
    page_size: usize,
    total_frames: usize,
    free_frames: usize,
    next_hint: usize,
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

        let mut alloc = Self {
            bitmap,
            page_size,
            total_frames,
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
                    alloc.mark_free(f);
                }
            }
        }

        // Reserve the frames holding the bitmap itself
        let bm_first = (bitmap_phys as usize) / page_size;
        for f in bm_first..(bm_first + bitmap_frames) {
            alloc.mark_used(f);
        }

        Some(alloc)
    }

    pub fn page_size(&self) -> usize {
        self.page_size
    }

    pub fn total_frames(&self) -> usize {
        self.total_frames
    }

    pub fn free_frames(&self) -> usize {
        self.free_frames
    }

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
}

impl FrameAllocator for BitmapFrameAllocator {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        let start = self.next_hint.min(self.total_frames);
        for f in (start..self.total_frames).chain(1..start) {
            if !self.is_used(f) {
                self.mark_used(f);
                self.next_hint = f + 1;
                return Some(PhysAddr::new((f * self.page_size) as u64));
            }
        }
        None
    }

    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if count == 0 {
            return None;
        }
        if count == 1 {
            return self.alloc_frame();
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
                    }
                    self.next_hint = run_start + count;
                    return Some(PhysAddr::new((run_start * self.page_size) as u64));
                }
            } else {
                run_len = 0;
            }
        }
        None
    }

    fn dealloc_frame(&mut self, frame: PhysAddr) {
        let idx = (frame.as_u64() as usize) / self.page_size;
        if idx > 0 && idx < self.total_frames {
            self.mark_free(idx);
            if idx < self.next_hint {
                self.next_hint = idx;
            }
        }
    }
}
