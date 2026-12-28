use crate::sync::SpinLock;
use core::alloc::{GlobalAlloc, Layout};
use core::ptr;

const NODE_ALIGN: usize = core::mem::align_of::<FreeNode>();
const MIN_NODE_SIZE: usize = core::mem::size_of::<FreeNode>();
const HEADER_SIZE: usize = core::mem::size_of::<AllocHeader>();

#[repr(C)]
struct FreeNode {
    size: usize,
    next: *mut FreeNode,
}

#[repr(C)]
struct AllocHeader {
    block_start: usize,
    block_size: usize,
}

/// Snapshot of kernel heap utilization and free-list fragmentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeapStats {
    pub total_bytes: usize,
    pub used_bytes: usize,
    pub free_bytes: usize,
    pub free_blocks: usize,
    pub alloc_count: usize,
    pub dealloc_count: usize,
}

#[inline]
const fn align_up(addr: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    match addr.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

#[inline]
const fn align_down(addr: usize, align: usize) -> usize {
    addr & !(align - 1)
}

/// Address-sorted free-list heap allocator with bidirectional adjacent block coalescing
/// and multi-arena dynamic `grow()` support.
pub struct FreeListHeap {
    head: *mut FreeNode,
    total_bytes: usize,
    used_bytes: usize,
    alloc_count: usize,
    dealloc_count: usize,
}

unsafe impl Send for FreeListHeap {}

impl FreeListHeap {
    pub const fn empty() -> Self {
        Self {
            head: ptr::null_mut(),
            total_bytes: 0,
            used_bytes: 0,
            alloc_count: 0,
            dealloc_count: 0,
        }
    }

    /// Initializes the heap with an initial contiguous arena `[start, start + size)`.
    ///
    /// # Safety
    /// `[start, start + size)` must be mapped, writable, unused memory that remains valid for
    /// the lifetime of the heap.
    pub unsafe fn init(&mut self, start: usize, size: usize) {
        self.head = ptr::null_mut();
        self.total_bytes = 0;
        self.used_bytes = 0;
        self.alloc_count = 0;
        self.dealloc_count = 0;
        unsafe { self.grow(start, size) };
    }

    /// Dynamically expands the heap by adding a new arena `[base, base + size)`.
    /// Adjacent arenas are automatically coalesced in the address-sorted free list.
    ///
    /// # Safety
    /// `[base, base + size)` must be mapped, writable, unused memory disjoint from all
    /// currently managed heap regions.
    pub unsafe fn grow(&mut self, base: usize, size: usize) {
        let Some(aligned_start) = align_up(base, NODE_ALIGN) else {
            return;
        };
        let Some(raw_end) = base.checked_add(size) else {
            return;
        };
        let aligned_end = align_down(raw_end, NODE_ALIGN);
        if aligned_end <= aligned_start {
            return;
        }
        let usable = aligned_end - aligned_start;
        if usable < MIN_NODE_SIZE {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(usable);
        unsafe {
            self.insert_and_coalesce(aligned_start, usable);
        }
    }

    /// Inserts `[addr, addr + size)` into the address-sorted free list and coalesces with
    /// both predecessor and successor free blocks when directly adjacent.
    ///
    /// # Safety
    /// `[addr, addr + size)` must be `NODE_ALIGN`-aligned, `size >= MIN_NODE_SIZE`, and
    /// disjoint from all nodes currently in the free list.
    unsafe fn insert_and_coalesce(&mut self, addr: usize, mut size: usize) {
        let mut prev: *mut FreeNode = ptr::null_mut();
        let mut curr: *mut FreeNode = self.head;

        while !curr.is_null() && (curr as usize) < addr {
            prev = curr;
            curr = unsafe { (*curr).next };
        }

        // Merge with successor block if immediately adjacent.
        if !curr.is_null() && addr.checked_add(size) == Some(curr as usize) {
            size += unsafe { (*curr).size };
            curr = unsafe { (*curr).next };
        }

        // Merge with predecessor block if immediately adjacent.
        if !prev.is_null() {
            let prev_addr = prev as usize;
            let prev_size = unsafe { (*prev).size };
            if prev_addr.checked_add(prev_size) == Some(addr) {
                unsafe {
                    (*prev).size = prev_size + size;
                    (*prev).next = curr;
                }
                return;
            }
        }

        // Otherwise materialize a new FreeNode at `addr` and link `prev -> new_node -> curr`.
        let new_node = addr as *mut FreeNode;
        unsafe {
            new_node.write(FreeNode { size, next: curr });
            if prev.is_null() {
                self.head = new_node;
            } else {
                (*prev).next = new_node;
            }
        }
    }

    pub fn alloc(&mut self, layout: Layout) -> *mut u8 {
        let req_size = layout.size().max(1);
        // Tiered alignment: keep small objects (<256B, e.g. list/tree nodes) tightly packed at 16B,
        // and align bulk/SIMD/DMA buffers (>=256B) to 64B (AVX-512 / cache-line boundary).
        let vec_align = if req_size >= 256 { 64 } else { 16 };
        let req_align = layout
            .align()
            .max(vec_align)
            .max(core::mem::align_of::<AllocHeader>())
            .max(NODE_ALIGN);

        let mut prev: *mut FreeNode = ptr::null_mut();
        let mut curr: *mut FreeNode = self.head;

        while !curr.is_null() {
            let block_start = curr as usize;
            let block_size = unsafe { (*curr).size };
            let block_end = block_start + block_size;
            let next_node = unsafe { (*curr).next };

            let Some(min_payload) = block_start.checked_add(HEADER_SIZE) else {
                return ptr::null_mut();
            };
            let Some(alloc_start) = align_up(min_payload, req_align) else {
                return ptr::null_mut();
            };
            let Some(alloc_end) = alloc_start.checked_add(req_size) else {
                return ptr::null_mut();
            };

            if alloc_end <= block_end {
                let header_start = alloc_start - HEADER_SIZE;
                let prefix_len = header_start - block_start;

                let suffix_start = align_up(alloc_end, NODE_ALIGN).unwrap_or(block_end);
                let suffix_len = block_end.saturating_sub(suffix_start);

                // Build replacement free-list chain in strict ascending address order:
                // optional prefix -> optional suffix -> next_node.
                let mut replacement: *mut FreeNode = next_node;

                let actual_end = if suffix_len >= MIN_NODE_SIZE {
                    let s_node = suffix_start as *mut FreeNode;
                    unsafe {
                        s_node.write(FreeNode {
                            size: suffix_len,
                            next: replacement,
                        });
                    }
                    replacement = s_node;
                    suffix_start
                } else {
                    block_end
                };

                let actual_start = if prefix_len >= MIN_NODE_SIZE {
                    let p_node = block_start as *mut FreeNode;
                    unsafe {
                        p_node.write(FreeNode {
                            size: prefix_len,
                            next: replacement,
                        });
                    }
                    replacement = p_node;
                    header_start
                } else {
                    block_start
                };

                if prev.is_null() {
                    self.head = replacement;
                } else {
                    unsafe { (*prev).next = replacement };
                }

                let consumed = actual_end - actual_start;
                let hdr_ptr = header_start as *mut AllocHeader;
                unsafe {
                    hdr_ptr.write(AllocHeader {
                        block_start: actual_start,
                        block_size: consumed,
                    });
                }

                self.used_bytes += consumed;
                self.alloc_count += 1;
                return alloc_start as *mut u8;
            }

            prev = curr;
            curr = next_node;
        }

        ptr::null_mut()
    }

    /// # Safety
    /// `ptr` must have been returned by a prior `alloc` call on this heap and not yet freed.
    pub unsafe fn dealloc(&mut self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let addr = ptr as usize;
        if addr < HEADER_SIZE {
            return;
        }
        let hdr_ptr = (addr - HEADER_SIZE) as *const AllocHeader;
        let hdr = unsafe { hdr_ptr.read() };
        if hdr.block_size < MIN_NODE_SIZE || hdr.block_start % NODE_ALIGN != 0 {
            return;
        }

        self.used_bytes = self.used_bytes.saturating_sub(hdr.block_size);
        self.dealloc_count += 1;
        unsafe {
            self.insert_and_coalesce(hdr.block_start, hdr.block_size);
        }
    }

    pub fn stats(&self) -> HeapStats {
        let mut free_blocks = 0usize;
        let mut free_bytes = 0usize;
        let mut curr = self.head;
        while !curr.is_null() {
            free_blocks += 1;
            free_bytes += unsafe { (*curr).size };
            curr = unsafe { (*curr).next };
        }
        HeapStats {
            total_bytes: self.total_bytes,
            used_bytes: self.used_bytes,
            free_bytes,
            free_blocks,
            alloc_count: self.alloc_count,
            dealloc_count: self.dealloc_count,
        }
    }
}

pub struct KernelHeap {
    inner: SpinLock<FreeListHeap>,
}

impl KernelHeap {
    pub const fn new() -> Self {
        Self {
            inner: SpinLock::new(FreeListHeap::empty()),
        }
    }

    /// # Safety
    /// `[start, start + size)` must be mapped, writable, unused memory.
    pub unsafe fn init(&self, start: usize, size: usize) {
        unsafe { self.inner.lock().init(start, size) };
    }

    /// Dynamically adds a new memory arena `[base, base + size)` to the kernel heap.
    ///
    /// # Safety
    /// `[base, base + size)` must be mapped, writable, unused memory disjoint from existing arenas.
    pub unsafe fn grow(&self, base: usize, size: usize) {
        unsafe { self.inner.lock().grow(base, size) };
    }

    /// Legacy tuple stats `(used_bytes, total_bytes)` kept for backward compatibility.
    pub fn stats(&self) -> (usize, usize) {
        let g = self.inner.lock();
        (g.used_bytes, g.total_bytes)
    }

    /// Full fragmentation and utilization telemetry.
    pub fn heap_stats(&self) -> HeapStats {
        self.inner.lock().stats()
    }
}

unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.inner.lock().alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { self.inner.lock().dealloc(ptr, layout) }
    }
}

#[cfg_attr(all(not(test), target_os = "none"), global_allocator)]
pub static KERNEL_HEAP: KernelHeap = KernelHeap::new();

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[repr(align(4096))]
    struct AlignedArena<const N: usize>([u8; N]);

    #[test]
    fn coalescing_reclaims_100_percent_after_heavy_churn() {
        let mut arena = AlignedArena([0u8; 256 * 1024]);
        let mut heap = FreeListHeap::empty();
        let base = arena.0.as_mut_ptr() as usize;
        unsafe { heap.init(base, arena.0.len()) };

        let initial = heap.stats();
        assert_eq!(initial.total_bytes, 256 * 1024);
        assert_eq!(initial.free_bytes, 256 * 1024);
        assert_eq!(initial.used_bytes, 0);
        assert_eq!(initial.free_blocks, 1);

        // Deterministic PRNG churn with mixed sizes (odd, small, SIMD 64B, page-sized) and alignments.
        let mut rng: u64 = 0xD1A0_F046_E051_2345;
        let mut live: Vec<(*mut u8, Layout)> = Vec::new();
        let sizes = [1usize, 7, 13, 24, 37, 64, 128, 255, 256, 513, 1024, 4096];
        let aligns = [1usize, 2, 4, 8, 16, 32, 64, 128];

        for round in 0..800usize {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let do_alloc = live.len() < 40 && (live.is_empty() || (rng & 1) == 0 || round < 200);
            if do_alloc {
                let sz = sizes[((rng >> 8) as usize) % sizes.len()];
                let al = aligns[((rng >> 16) as usize) % aligns.len()];
                let layout = Layout::from_size_align(sz, al).unwrap();
                let ptr = heap.alloc(layout);
                assert!(!ptr.is_null(), "allocation failed at round {}", round);
                assert_eq!((ptr as usize) % al, 0);
                if sz >= 256 {
                    assert_eq!((ptr as usize) % 64, 0, "bulk allocation must be 64B aligned");
                }
                // Stamp bytes to ensure no overlap between live allocations.
                unsafe { ptr::write_bytes(ptr, (round & 0xFF) as u8, sz) };
                live.push((ptr, layout));
            } else {
                let idx = ((rng >> 24) as usize) % live.len();
                let (ptr, layout) = live.swap_remove(idx);
                unsafe { heap.dealloc(ptr, layout) };
            }
            let s = heap.stats();
            assert_eq!(
                s.used_bytes + s.free_bytes,
                s.total_bytes,
                "byte conservation invariant broken"
            );
        }

        // Free remaining live objects in shuffled order (middle-first to exercise 3-way merges).
        while !live.is_empty() {
            let idx = live.len() / 2;
            let (ptr, layout) = live.remove(idx);
            unsafe { heap.dealloc(ptr, layout) };
        }

        let final_stats = heap.stats();
        assert_eq!(final_stats.used_bytes, 0);
        assert_eq!(final_stats.free_bytes, initial.total_bytes);
        assert_eq!(
            final_stats.free_blocks, 1,
            "all freed blocks must coalesce into a single contiguous block"
        );
        assert_eq!(final_stats.alloc_count, final_stats.dealloc_count);
        assert!(final_stats.alloc_count >= 200);

        // Prove a single huge allocation spanning almost the entire arena succeeds after churn.
        let huge_layout = Layout::from_size_align(250 * 1024, 64).unwrap();
        let huge = heap.alloc(huge_layout);
        assert!(!huge.is_null(), "post-churn contiguous allocation must succeed");
        unsafe { heap.dealloc(huge, huge_layout) };
        assert_eq!(heap.stats().free_blocks, 1);
    }

    #[test]
    fn grow_expands_dynamically_with_non_contiguous_and_contiguous_arenas() {
        let mut backing = AlignedArena([0u8; 64 * 1024]);
        let mut arena2 = AlignedArena([0u8; 32 * 1024]);
        let mut heap = FreeListHeap::empty();

        // Start with first 32 KiB of `backing`.
        let base1 = backing.0.as_mut_ptr() as usize;
        unsafe { heap.init(base1, 32 * 1024) };
        assert_eq!(heap.stats().total_bytes, 32 * 1024);

        // Exhaust almost all of arena 1.
        let l1 = Layout::from_size_align(30 * 1024, 64).unwrap();
        let p1 = heap.alloc(l1);
        assert!(!p1.is_null());
        assert!(heap.alloc(l1).is_null(), "should be OOM before grow()");

        // Grow with immediately contiguous upper 32 KiB of `backing`.
        unsafe { heap.grow(base1 + 32 * 1024, 32 * 1024) };
        assert_eq!(heap.stats().total_bytes, 64 * 1024);
        let p2 = heap.alloc(l1);
        assert!(!p2.is_null(), "allocation should succeed after contiguous grow()");

        // Grow with a separate non-contiguous 32 KiB arena.
        let base2 = arena2.0.as_mut_ptr() as usize;
        unsafe { heap.grow(base2, 32 * 1024) };
        assert_eq!(heap.stats().total_bytes, 96 * 1024);
        let p3 = heap.alloc(l1);
        assert!(!p3.is_null(), "allocation should succeed after non-contiguous grow()");

        // Free all allocations: contiguous halves of `backing` must coalesce into 1 block!
        unsafe {
            heap.dealloc(p1, l1);
            heap.dealloc(p2, l1);
            heap.dealloc(p3, l1);
        }
        let s = heap.stats();
        assert_eq!(s.used_bytes, 0);
        assert_eq!(s.free_bytes, 96 * 1024);
        // Either 2 blocks (if `backing` and `arena2` are separate) or 1 (if stack-adjacent).
        assert!(s.free_blocks <= 2);

        // A 60 KiB allocation must now succeed across the coalesced 64 KiB `backing` arena!
        let l60 = Layout::from_size_align(60 * 1024, 64).unwrap();
        let p60 = heap.alloc(l60);
        assert!(!p60.is_null(), "coalesced contiguous grow arena must serve 60 KiB block");
        unsafe { heap.dealloc(p60, l60) };
    }
}
