use core::alloc::{GlobalAlloc, Layout};
use core::ptr;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use kernel_core::mm::heap::{
    FreeListHeap, HeapAnomalyKind, KernelHeap, clear_heap_irq_hooks, heap_anomaly_count,
    set_heap_irq_hooks, take_heap_anomaly,
};
use kernel_core::sync::SpinLock;

static GLOBAL_HEAP_TEST_LOCK: SpinLock<()> = SpinLock::new(());
static IRQ_DISABLE_CALLS: AtomicUsize = AtomicUsize::new(0);
static IRQ_RESTORE_CALLS: AtomicUsize = AtomicUsize::new(0);
static IRQ_LAST_RESTORED: AtomicU64 = AtomicU64::new(0);
static IRQ_DEPTH: AtomicUsize = AtomicUsize::new(0);

fn mock_irq_disable() -> u64 {
    let depth = IRQ_DEPTH.fetch_add(1, Ordering::SeqCst);
    assert_eq!(depth, 0, "nested IRQ hook without restore");
    IRQ_DISABLE_CALLS.fetch_add(1, Ordering::SeqCst);
    0xDEAD_BEEF_CAFE_0001
}

fn mock_irq_restore(state: u64) {
    IRQ_LAST_RESTORED.store(state, Ordering::SeqCst);
    IRQ_RESTORE_CALLS.fetch_add(1, Ordering::SeqCst);
    let prev = IRQ_DEPTH.fetch_sub(1, Ordering::SeqCst);
    assert_eq!(prev, 1, "unbalanced IRQ restore");
}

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

    let mut rng: u64 = 0xD1A0_F046_E051_2345;
    let mut live: Vec<(*mut u8, Layout)> = Vec::new();
    let sizes = [1usize, 7, 13, 24, 37, 64, 128, 255, 256, 513, 1024, 4096];
    let aligns = [1usize, 2, 4, 8, 16, 32, 64, 128];

    for round in 0..800usize {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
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

    let base1 = backing.0.as_mut_ptr() as usize;
    unsafe { heap.init(base1, 32 * 1024) };
    assert_eq!(heap.stats().total_bytes, 32 * 1024);

    let l1 = Layout::from_size_align(30 * 1024, 64).unwrap();
    let p1 = heap.alloc(l1);
    assert!(!p1.is_null());
    assert!(heap.alloc(l1).is_null(), "should be OOM before grow()");

    unsafe { heap.grow(base1 + 32 * 1024, 32 * 1024) };
    assert_eq!(heap.stats().total_bytes, 64 * 1024);
    let p2 = heap.alloc(l1);
    assert!(!p2.is_null(), "allocation should succeed after contiguous grow()");

    let base2 = arena2.0.as_mut_ptr() as usize;
    unsafe { heap.grow(base2, 32 * 1024) };
    assert_eq!(heap.stats().total_bytes, 96 * 1024);
    let p3 = heap.alloc(l1);
    assert!(!p3.is_null(), "allocation should succeed after non-contiguous grow()");

    unsafe {
        heap.dealloc(p1, l1);
        heap.dealloc(p2, l1);
        heap.dealloc(p3, l1);
    }
    let s = heap.stats();
    assert_eq!(s.used_bytes, 0);
    assert_eq!(s.free_bytes, 96 * 1024);
    assert!(s.free_blocks <= 2);

    let l60 = Layout::from_size_align(60 * 1024, 64).unwrap();
    let p60 = heap.alloc(l60);
    assert!(!p60.is_null(), "coalesced contiguous grow arena must serve 60 KiB block");
    unsafe { heap.dealloc(p60, l60) };
}

#[test]
fn double_free_is_rejected_without_corrupting_freelist() {
    let _g = GLOBAL_HEAP_TEST_LOCK.lock();
    while take_heap_anomaly().is_some() {}

    let mut arena = AlignedArena([0u8; 64 * 1024]);
    let mut heap = FreeListHeap::empty();
    let base = arena.0.as_mut_ptr() as usize;
    unsafe { heap.init(base, arena.0.len()) };

    let l = Layout::from_size_align(128, 16).unwrap();
    let p1 = heap.alloc(l);
    let p2 = heap.alloc(l);
    let p3 = heap.alloc(l);
    assert!(!p1.is_null() && !p2.is_null() && !p3.is_null());

    // Case 1: free p1, then free p2 (coalesces into p1 so p2's header preserves FREED_MAGIC).
    unsafe { heap.dealloc(p1, l) };
    unsafe { heap.dealloc(p2, l) };
    let before = heap.stats();
    let cnt_before = heap_anomaly_count();

    // Double-free p2: must be rejected cleanly with FREED_MAGIC -> DoubleFree.
    unsafe { heap.dealloc(p2, l) };
    let after = heap.stats();
    assert_eq!(after, before);
    assert!(heap_anomaly_count() > cnt_before);
    let anom = take_heap_anomaly().expect("double-free must record anomaly");
    assert_eq!(anom.kind, HeapAnomalyKind::DoubleFree);
    assert_eq!(anom.bad_ptr, p2 as usize);

    // Case 2: double-free p1 (whose header slot may hold a FreeNode) must also be rejected.
    let before_p1 = heap.stats();
    unsafe { heap.dealloc(p1, l) };
    assert_eq!(heap.stats(), before_p1);
    assert!(take_heap_anomaly().is_some());

    // Cleanly free p3 and confirm full arena coalesces back to 1 block.
    unsafe { heap.dealloc(p3, l) };
    let end = heap.stats();
    assert_eq!(end.used_bytes, 0);
    assert_eq!(end.free_bytes, 64 * 1024);
    assert_eq!(end.free_blocks, 1);
}

#[test]
fn corrupt_header_and_out_of_arena_deallocs_are_rejected() {
    let _g = GLOBAL_HEAP_TEST_LOCK.lock();
    while take_heap_anomaly().is_some() {}

    let mut arena = AlignedArena([0u8; 64 * 1024]);
    let mut outside = AlignedArena([0u8; 4096]);
    let mut heap = FreeListHeap::empty();
    let base = arena.0.as_mut_ptr() as usize;
    unsafe { heap.init(base, arena.0.len()) };

    let l = Layout::from_size_align(256, 16).unwrap();
    let p = heap.alloc(l);
    assert!(!p.is_null());
    let stats_live = heap.stats();

    // Corrupt magic word right before `p` (header is 32B immediately before `p`).
    let magic_ptr = unsafe { (p as *mut u64).sub(4) };
    let saved_magic = unsafe { magic_ptr.read() };
    unsafe { magic_ptr.write(0xBAD0_BAD0_BAD0_BAD0) };

    unsafe { heap.dealloc(p, l) };
    assert_eq!(heap.stats(), stats_live);
    let anom = take_heap_anomaly().expect("corrupt header must record anomaly");
    assert_eq!(anom.kind, HeapAnomalyKind::CorruptHeader);
    assert_eq!(anom.bad_ptr, p as usize);

    // Out-of-arena and unaligned pointers must also be ignored safely.
    let out_ptr = unsafe { outside.0.as_mut_ptr().add(128) };
    unsafe { heap.dealloc(out_ptr, l) };
    let anom_out = take_heap_anomaly().expect("out-of-arena pointer must record anomaly");
    assert_eq!(anom_out.kind, HeapAnomalyKind::OutOfArena);

    let unaligned = ((p as usize) + 8) as *mut u8;
    unsafe { heap.dealloc(unaligned, l) };
    assert!(take_heap_anomaly().is_some());

    // Restore original magic and verify legitimate free still succeeds.
    unsafe { magic_ptr.write(saved_magic) };
    unsafe { heap.dealloc(p, l) };
    let final_stats = heap.stats();
    assert_eq!(final_stats.used_bytes, 0);
    assert_eq!(final_stats.free_blocks, 1);
}

#[test]
fn overlapping_insert_and_grow_prevent_freelist_cycles() {
    let _g = GLOBAL_HEAP_TEST_LOCK.lock();
    while take_heap_anomaly().is_some() {}

    let mut arena = AlignedArena([0u8; 64 * 1024]);
    let mut heap = FreeListHeap::empty();
    let base = arena.0.as_mut_ptr() as usize;
    unsafe { heap.init(base, arena.0.len()) };

    // Overlapping grow must be rejected cleanly without corrupting total_bytes or free list.
    unsafe { heap.grow(base + 4096, 8192) };
    assert_eq!(heap.stats().total_bytes, 64 * 1024);
    assert_eq!(
        take_heap_anomaly().map(|a| a.kind),
        Some(HeapAnomalyKind::FreeListOverlapOrCycle)
    );

    // Allocate two blocks and free them so we have two free nodes separated by an allocated block.
    let l = Layout::from_size_align(4096, 64).unwrap();
    let p1 = heap.alloc(l);
    let p2 = heap.alloc(l);
    let p3 = heap.alloc(l);
    assert!(!p1.is_null() && !p2.is_null() && !p3.is_null());
    unsafe { heap.dealloc(p1, l) };

    // Attempt raw inserts that duplicate/overlap the head free block or successor tail free block.
    assert!(!unsafe { heap.test_insert_free_range(base, 64) });
    assert_eq!(
        take_heap_anomaly().map(|a| a.kind),
        Some(HeapAnomalyKind::FreeListOverlapOrCycle)
    );
    assert!(!unsafe { heap.test_insert_free_range(base + 128, 128) });
    assert!(take_heap_anomaly().is_some());
    assert!(!unsafe { heap.test_insert_free_range(base + 60 * 1024, 8192) });
    assert!(take_heap_anomaly().is_some());

    unsafe {
        heap.dealloc(p2, l);
        heap.dealloc(p3, l);
    }
    let s = heap.stats();
    assert_eq!(s.used_bytes, 0);
    assert_eq!(s.free_bytes, 64 * 1024);
    assert_eq!(s.free_blocks, 1);
}

#[test]
fn kernel_heap_invokes_irq_save_and_restore_hooks() {
    let _g = GLOBAL_HEAP_TEST_LOCK.lock();
    IRQ_DISABLE_CALLS.store(0, Ordering::SeqCst);
    IRQ_RESTORE_CALLS.store(0, Ordering::SeqCst);
    IRQ_LAST_RESTORED.store(0, Ordering::SeqCst);
    IRQ_DEPTH.store(0, Ordering::SeqCst);

    let mut arena = AlignedArena([0u8; 32 * 1024]);
    let mut extra = AlignedArena([0u8; 16 * 1024]);
    let kheap = KernelHeap::new();

    set_heap_irq_hooks(mock_irq_disable, mock_irq_restore);
    unsafe {
        kheap.init(arena.0.as_mut_ptr() as usize, arena.0.len());
        kheap.grow(extra.0.as_mut_ptr() as usize, extra.0.len());
        let l = Layout::from_size_align(256, 16).unwrap();
        let p = kheap.alloc(l);
        assert!(!p.is_null());
        let (_, total) = kheap.stats();
        assert_eq!(total, 48 * 1024);
        assert_eq!(kheap.heap_stats().total_bytes, 48 * 1024);
        kheap.dealloc(p, l);
    }
    clear_heap_irq_hooks();

    assert_eq!(IRQ_DISABLE_CALLS.load(Ordering::SeqCst), 6);
    assert_eq!(IRQ_RESTORE_CALLS.load(Ordering::SeqCst), 6);
    assert_eq!(IRQ_LAST_RESTORED.load(Ordering::SeqCst), 0xDEAD_BEEF_CAFE_0001);
    assert_eq!(IRQ_DEPTH.load(Ordering::SeqCst), 0);
}

#[test]
fn o1_tlsf_scales_under_heavy_fragmentation_and_full_coalesce() {
    let mut backing = vec![0u8; 16 * 1024 * 1024 + 4096];
    let raw = backing.as_mut_ptr() as usize;
    let aligned = (raw + 4095) & !4095;
    let mut heap = FreeListHeap::empty();
    unsafe { heap.init(aligned, 16 * 1024 * 1024) };

    let l_small = Layout::from_size_align(64, 16).unwrap();
    let l_med = Layout::from_size_align(320, 16).unwrap();
    let mut pinned: Vec<(*mut u8, Layout)> = Vec::with_capacity(20_000);
    let mut to_free: Vec<(*mut u8, Layout)> = Vec::with_capacity(20_000);

    // Build 20,000 disjoint free holes interleaved with 20,000 live allocations (+ 1 tail block).
    for i in 0..40_000usize {
        let p = heap.alloc(l_small);
        assert!(!p.is_null(), "alloc failed at {}", i);
        if (i & 1) == 0 {
            to_free.push((p, l_small));
        } else {
            pinned.push((p, l_small));
        }
    }
    for (p, l) in to_free {
        unsafe { heap.dealloc(p, l) };
    }
    let mid = heap.stats();
    assert_eq!(mid.free_blocks, 20_001);
    assert_eq!(mid.used_bytes + mid.free_bytes, mid.total_bytes);

    // Perform 40,000 more alloc/dealloc cycles across the 20,000 fragmented free holes.
    let mut churn: Vec<(*mut u8, Layout)> = Vec::with_capacity(40_000);
    for i in 0..40_000usize {
        let l = if (i & 7) == 0 { l_med } else { l_small };
        let p = heap.alloc(l);
        assert!(!p.is_null(), "churn alloc failed at {}", i);
        churn.push((p, l));
    }
    for (p, l) in churn.into_iter().rev() {
        unsafe { heap.dealloc(p, l) };
    }
    for (p, l) in pinned.into_iter().rev() {
        unsafe { heap.dealloc(p, l) };
    }

    let end = heap.stats();
    assert_eq!(end.used_bytes, 0);
    assert_eq!(end.free_bytes, end.total_bytes);
    assert_eq!(end.free_blocks, 1);
    assert_eq!(end.alloc_count, 80_000);
    assert_eq!(end.dealloc_count, 80_000);
}

#[test]
fn tlsf_adjacent_predecessor_and_bridge_grow_coalesces_cleanly() {
    let mut backing = AlignedArena([0u8; 96 * 1024]);
    let base = backing.0.as_mut_ptr() as usize;
    let mut heap = FreeListHeap::empty();
    // Init middle slice [32K..64K), grow tail [64K..96K), then grow head [0..32K).
    unsafe { heap.init(base + 32 * 1024, 32 * 1024) };
    unsafe { heap.grow(base + 64 * 1024, 32 * 1024) };
    unsafe { heap.grow(base, 32 * 1024) };
    let s = heap.stats();
    assert_eq!(s.total_bytes, 96 * 1024);
    assert_eq!(s.free_bytes, 96 * 1024);
    assert_eq!(s.free_blocks, 1);

    let l_big = Layout::from_size_align(90 * 1024, 64).unwrap();
    let p = heap.alloc(l_big);
    assert!(!p.is_null());
    unsafe { heap.dealloc(p, l_big) };
    assert_eq!(heap.stats().free_blocks, 1);
}

#[test]
fn tlsf_100k_checksum_fuzz_never_overlaps_or_corrupts_live_allocations() {
    let mut backing = vec![0u8; 8 * 1024 * 1024 + 4096];
    let raw = backing.as_mut_ptr() as usize;
    let aligned = (raw + 4095) & !4095;
    let mut heap = FreeListHeap::empty();
    unsafe { heap.init(aligned, 8 * 1024 * 1024) };

    let mut live: Vec<(*mut u8, Layout, u8)> = Vec::with_capacity(2048);
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let sizes = [1usize, 8, 16, 31, 48, 64, 127, 255, 256, 512, 1024, 4096, 16384];
    let aligns = [1usize, 8, 16, 32, 64, 128, 4096];

    for step in 0..100_000usize {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let do_alloc = live.len() < 1500 && (live.is_empty() || (rng & 1) == 0);
        if do_alloc {
            let sz = sizes[((rng >> 8) as usize) % sizes.len()];
            let al = aligns[((rng >> 16) as usize) % aligns.len()];
            let layout = Layout::from_size_align(sz, al).unwrap();
            let p = heap.alloc(layout);
            if !p.is_null() {
                assert_eq!((p as usize) % al, 0);
                let tag = ((step ^ (p as usize >> 4)) & 0xFF) as u8;
                unsafe { ptr::write_bytes(p, tag, sz) };
                live.push((p, layout, tag));
            }
        } else {
            let idx = ((rng >> 24) as usize) % live.len();
            let (p, layout, tag) = live.swap_remove(idx);
            let slice = unsafe { core::slice::from_raw_parts(p, layout.size()) };
            assert!(
                slice.iter().all(|&b| b == tag),
                "TLSF live block corrupted at step {} ptr={:#x} len={}",
                step,
                p as usize,
                layout.size()
            );
            unsafe { heap.dealloc(p, layout) };
        }
    }
    for (p, layout, tag) in live {
        let slice = unsafe { core::slice::from_raw_parts(p, layout.size()) };
        assert!(slice.iter().all(|&b| b == tag));
        unsafe { heap.dealloc(p, layout) };
    }
    let end = heap.stats();
    assert_eq!(end.used_bytes, 0);
    assert_eq!(end.free_bytes, end.total_bytes);
    assert_eq!(end.free_blocks, 1);
}
