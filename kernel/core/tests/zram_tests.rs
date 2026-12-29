//! Comprehensive integration tests for `kernel_core::mm::zram` (`dinoforgeos-ae0.1`):
//! - Bounded `<= 4 KiB` scratch stack per CPU (`Lz4Scratch`, `PerCpuZramScratch`)
//! - Zero-page fast detection (0 bytes of `ZPool` RAM)
//! - Incompressible-page bypass (`> 3584` bytes bypass `ZPool`)
//! - Bit-exact LZ4 round-trip across text, code, heap, zero, incompressible, and RLE edge pages
//! - `>= 2.5x` compression ratio on typical ELF and heap data
//! - Zero memory leaks across 10,000+ alloc/free cycles in `ZPool` and `ZramSwapCache`
//! - Static `HalArchZramSimd<Arch>` + `FrameSlabBackend<BitmapFrameAllocator>` + `LockedZram`

extern crate alloc;

use alloc::vec::Vec;
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::mm::zram::{
    AllocSlabBackend, CompressOutcome, FrameSlabBackend, HalArchZramSimd, LockedZram, Lz4Scratch,
    PerCpuZramScratch, PortableZramSimd, SlabBackend, StoreOutcome, ZRAM_MAX_COMPRESSED_BYTES,
    ZRAM_MAX_SCRATCH_BYTES, ZRAM_NUM_SIZE_CLASSES, ZRAM_PAGE_SIZE, ZPool, ZPoolHandle, ZramError,
    ZramSimdBackend, ZramSwapCache, compress_page, decompress_page,
};
use kernel_hal::{
    Arch, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable, PhysAddr,
    SyscallHandler, TaskContext, TimerInfo, VirtAddr, VmRegions,
};
use runtime_abi::{MemoryKind, MemoryRegion};

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn make_text_page(seed: u64) -> [u8; ZRAM_PAGE_SIZE] {
    let mut page = [0u8; ZRAM_PAGE_SIZE];
    let lines = [
        b"[kernel::mm::zram] page compression cycle ok; slab_class=12 zero_elide=true\n".as_slice(),
        b"[kernel::sched] task_wake pid=42 core=3 latency_ns=840 state=Runnable\n".as_slice(),
        b"[kernel::vfs] open /etc/dinoforge/machine.toml flags=O_RDONLY mode=0644\n".as_slice(),
        b"[kernel::ipc] epoll_wait ready=4 timeout_ms=10 ring_head=128 tail=132\n".as_slice(),
    ];
    let mut pos = 0usize;
    let mut idx = (seed as usize) % lines.len();
    while pos < ZRAM_PAGE_SIZE {
        let line = lines[idx % lines.len()];
        let take = (ZRAM_PAGE_SIZE - pos).min(line.len());
        page[pos..pos + take].copy_from_slice(&line[..take]);
        pos += take;
        idx += 1;
    }
    page
}

fn make_elf_code_page(seed: u64) -> [u8; ZRAM_PAGE_SIZE] {
    let mut page = [0u8; ZRAM_PAGE_SIZE];
    // Realistic instruction-stream blocks: function prologues, calls, stack ops, NOP sleds.
    let templates: [&[u8]; 4] = [
        &[
            0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x89, 0x7D, 0xF8, 0x48, 0x89,
            0x75, 0xF0, 0x48, 0x8B, 0x45, 0xF8, 0x48, 0x85, 0xC0, 0x74, 0x0C, 0x48, 0x83, 0xC0,
            0x08, 0x48, 0x83, 0xC4, 0x20, 0x5D, 0xC3, 0x90,
        ],
        &[
            0xFD, 0x7B, 0xBE, 0xA9, 0xFD, 0x03, 0x00, 0x91, 0xF3, 0x0B, 0x00, 0xF9, 0xE0, 0x07,
            0x00, 0xF9, 0xE1, 0x0B, 0x00, 0xF9, 0xE0, 0x07, 0x40, 0xF9, 0x00, 0x04, 0x00, 0x91,
            0xF3, 0x0B, 0x40, 0xF9, 0xFD, 0x7B, 0xC2, 0xA8, 0xC0, 0x03, 0x5F, 0xD6,
        ],
        &[
            0x48, 0x8B, 0x07, 0x48, 0x85, 0xC0, 0x74, 0x10, 0x48, 0x8B, 0x48, 0x08, 0x48, 0x01,
            0xC8, 0x48, 0x89, 0x07, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90,
        ],
        &[
            0x48, 0x31, 0xC0, 0x48, 0x89, 0xC7, 0x48, 0x89, 0xC6, 0x48, 0x89, 0xC2, 0x0F, 0x05,
            0x48, 0x85, 0xC0, 0x78, 0x04, 0xC3, 0x90, 0x90, 0x90, 0x90,
        ],
    ];
    let mut pos = 0usize;
    let mut k = seed as usize;
    while pos < ZRAM_PAGE_SIZE {
        let tpl = templates[k % templates.len()];
        let take = (ZRAM_PAGE_SIZE - pos).min(tpl.len());
        page[pos..pos + take].copy_from_slice(&tpl[..take]);
        pos += take;
        // Inject realistic small varying call/branch immediate deltas every few functions.
        if pos >= 8 && (k % 3) == 0 {
            page[pos - 4] = (k & 0x3F) as u8;
        }
        k += 1;
    }
    page
}

fn make_heap_page(seed: u64) -> [u8; ZRAM_PAGE_SIZE] {
    // Realistic kernel/user heap slab page of 64-byte VMA/object structs:
    // HHDM/user pointers (shared upper prefix), flags, zero padding, and small tags.
    let mut page = [0u8; ZRAM_PAGE_SIZE];
    let mut rng = seed ^ 0xA5A5_5A5A_1234_5678;
    for slot in 0..(ZRAM_PAGE_SIZE / 64) {
        let base = slot * 64;
        let va_start = 0x0000_7FFF_0000_0000u64 + ((slot as u64) * 0x1000);
        let va_end = va_start + 0x1000;
        let next_ptr = 0xFFFF_8880_0100_0000u64 + ((slot as u64 + 1) * 64);
        let flags = 0x0000_0003u64 | ((slot as u64 & 1) << 2);
        let id = (splitmix64(&mut rng) & 0xFF) as u64;
        page[base..base + 8].copy_from_slice(&va_start.to_le_bytes());
        page[base + 8..base + 16].copy_from_slice(&va_end.to_le_bytes());
        page[base + 16..base + 24].copy_from_slice(&next_ptr.to_le_bytes());
        page[base + 24..base + 32].copy_from_slice(&flags.to_le_bytes());
        page[base + 32..base + 40].copy_from_slice(&id.to_le_bytes());
        // Bytes 40..64 remain zero-padded struct tail / inline small label.
        page[base + 40..base + 48].copy_from_slice(b"vma_anon");
    }
    page
}

fn make_incompressible_page(seed: u64) -> [u8; ZRAM_PAGE_SIZE] {
    let mut page = [0u8; ZRAM_PAGE_SIZE];
    let mut state = seed ^ 0xDEAD_BEEF_CAFE_BABE;
    for chunk in page.chunks_exact_mut(8) {
        let v = splitmix64(&mut state);
        chunk.copy_from_slice(&v.to_le_bytes());
    }
    page
}

struct CountingSlabBackend {
    inner: AllocSlabBackend,
    alloc_calls: usize,
    free_calls: usize,
    live_slab_pages: usize,
    peak_slab_pages: usize,
}

impl CountingSlabBackend {
    const fn new() -> Self {
        Self {
            inner: AllocSlabBackend,
            alloc_calls: 0,
            free_calls: 0,
            live_slab_pages: 0,
            peak_slab_pages: 0,
        }
    }
}

impl SlabBackend for CountingSlabBackend {
    fn alloc_slab(&mut self, pages: usize) -> Option<*mut u8> {
        let ptr = self.inner.alloc_slab(pages)?;
        self.alloc_calls += 1;
        self.live_slab_pages += pages;
        if self.live_slab_pages > self.peak_slab_pages {
            self.peak_slab_pages = self.live_slab_pages;
        }
        Some(ptr)
    }

    unsafe fn free_slab(&mut self, ptr: *mut u8, pages: usize) {
        self.free_calls += 1;
        self.live_slab_pages = self.live_slab_pages.saturating_sub(pages);
        unsafe { self.inner.free_slab(ptr, pages) };
    }
}

struct TestCtx;
impl TaskContext for TestCtx {
    fn empty() -> Self {
        Self
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
        Self
    }
}

struct TestPt;
impl PageTable for TestPt {
    const LEVELS: usize = 4;
    fn map(
        &mut self,
        _va: VirtAddr,
        _pa: PhysAddr,
        _flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        Ok(())
    }
    fn unmap(&mut self, _va: VirtAddr) -> Result<PhysAddr, HalError> {
        Err(HalError::NotMapped)
    }
    fn translate(&self, _va: VirtAddr) -> Option<PhysAddr> {
        None
    }
    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self)
    }
    fn activate(&self) {}
    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
}

struct TestArch;
impl Arch for TestArch {
    const NAME: &'static str = "test-hal-arch";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;
    type PageTable = TestPt;
    type Context = TestCtx;

    fn early_init() {}
    fn vm_regions() -> VmRegions {
        VmRegions {
            hhdm_base: 0,
            vmalloc_base: 0,
            mmio_base: 0,
            kernel_base: Self::KERNEL_BASE,
        }
    }
    fn active_page_table() -> Self::PageTable {
        TestPt
    }
    fn clear_lower_half(_pt: &mut Self::PageTable) {}
    fn init_traps_and_timer(_tick_hz: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "test",
            timer_name: "test",
            tick_hz: 100,
            ticks_per_ms: 1,
        }
    }
    fn init_syscalls(_handler: SyscallHandler) {}
    unsafe fn enter_userspace(_entry_va: u64, _user_sp: u64) -> isize {
        0
    }
    fn exit_userspace(_exit_code: isize) -> ! {
        loop {}
    }
    fn timer_ticks() -> u64 {
        0
    }
    fn allocate_msi(_target: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(_old: *mut Self::Context, _new: *const Self::Context) {}
    fn cpu_id() -> CpuId {
        CpuId(0)
    }
    fn disable_irqs() {}
    fn enable_irqs() {}
    fn halt_once() {}
    fn halt_loop() -> ! {
        loop {}
    }
    fn spin_hint() {}
}

#[repr(align(4096))]
struct AlignedArena<const N: usize>([u8; N]);

#[test]
fn bounded_scratch_and_size_class_invariants() {
    assert!(core::mem::size_of::<Lz4Scratch>() <= ZRAM_MAX_SCRATCH_BYTES);
    assert_eq!(core::mem::size_of::<Lz4Scratch>(), 2048);

    let per_cpu = PerCpuZramScratch::<4>::new();
    for cpu in 0..8 {
        let _guard = per_cpu.lock_cpu(cpu);
    }

    assert_eq!(ZPool::<AllocSlabBackend>::class_for_size(0), None);
    assert_eq!(
        ZPool::<AllocSlabBackend>::class_for_size(ZRAM_MAX_COMPRESSED_BYTES + 1),
        None
    );

    for len in 1..=ZRAM_MAX_COMPRESSED_BYTES {
        let cls = ZPool::<AllocSlabBackend>::class_for_size(len).expect("valid class");
        assert!(cls < ZRAM_NUM_SIZE_CLASSES);
        let slot_size = ZPool::<AllocSlabBackend>::class_slot_size(cls);
        let slab_pages = ZPool::<AllocSlabBackend>::class_slab_pages(cls);
        let slots_per_slab = ZPool::<AllocSlabBackend>::class_slots_per_slab(cls);
        assert!(slot_size >= len);
        assert!((1..=2).contains(&slab_pages));
        assert!(slots_per_slab >= 1 && slots_per_slab <= 64);
        assert!(slot_size * slots_per_slab <= slab_pages * ZRAM_PAGE_SIZE);
    }
}

#[test]
fn zero_page_detection_consumes_zero_zpool_ram() {
    let zero_page = [0u8; ZRAM_PAGE_SIZE];
    assert!(PortableZramSimd::is_zero_page(&zero_page));

    let mut scratch = Lz4Scratch::new();
    let mut dst = [0xFFu8; ZRAM_MAX_COMPRESSED_BYTES];
    assert_eq!(
        compress_page::<PortableZramSimd>(&zero_page, &mut dst, &mut scratch),
        CompressOutcome::Zero
    );

    // A single non-zero byte anywhere in the 4 KiB page must defeat zero-page elision.
    for probe in [0usize, 1, 63, 64, 511, 2048, 4094, 4095] {
        let mut non_zero = [0u8; ZRAM_PAGE_SIZE];
        non_zero[probe] = 0x01;
        assert!(!PortableZramSimd::is_zero_page(&non_zero));
        match compress_page::<PortableZramSimd>(&non_zero, &mut dst, &mut scratch) {
            CompressOutcome::Compressed(n) => assert!(n > 0 && n <= ZRAM_MAX_COMPRESSED_BYTES),
            other => panic!("expected Compressed for probe {}, got {:?}", probe, other),
        }
    }

    let mut cache = ZramSwapCache::<PortableZramSimd, _>::with_backend(CountingSlabBackend::new());
    for slot in 0..64 {
        assert_eq!(
            cache.store_page(slot, &zero_page).unwrap(),
            StoreOutcome::Zero
        );
    }
    let stats = cache.stats();
    assert_eq!(stats.zero_pages, 64);
    assert_eq!(stats.compressed_pages, 0);
    assert_eq!(stats.bypass_pages, 0);
    assert_eq!(stats.zpool_used_bytes, 0);
    assert_eq!(stats.zpool_allocated_bytes, 0);
    assert_eq!(cache.backend().live_slab_pages, 0);

    let mut out = [0xAAu8; ZRAM_PAGE_SIZE];
    assert!(cache.read_page(17, &mut out).unwrap());
    assert_eq!(out, zero_page);
}

#[test]
fn incompressible_page_bypasses_zpool_and_roundtrips() {
    let random_page = make_incompressible_page(42);
    let mut scratch = Lz4Scratch::new();
    let mut dst = [0u8; ZRAM_MAX_COMPRESSED_BYTES];
    assert_eq!(
        compress_page::<PortableZramSimd>(&random_page, &mut dst, &mut scratch),
        CompressOutcome::Incompressible
    );

    let mut cache = ZramSwapCache::<PortableZramSimd, _>::with_backend(CountingSlabBackend::new());
    let outcome = cache.store_page(0, &random_page).unwrap();
    assert_eq!(outcome, StoreOutcome::BypassedUncompressed);

    // Must consume 0 bytes inside ZPool itself.
    let zs = cache.zpool_stats();
    assert_eq!(zs.live_objects, 0);
    assert_eq!(zs.used_bytes, 0);
    assert_eq!(zs.allocated_slab_bytes, 0);
    assert_eq!(zs.live_slabs, 0);

    let st = cache.stats();
    assert_eq!(st.bypass_pages, 1);
    assert_eq!(st.bypass_bytes, ZRAM_PAGE_SIZE);

    let mut read_back = [0u8; ZRAM_PAGE_SIZE];
    assert!(cache.read_page(0, &mut read_back).unwrap());
    assert_eq!(read_back, random_page);

    assert!(cache.free_page(0).unwrap());
    assert_eq!(cache.backend().live_slab_pages, 0);
    assert_eq!(cache.stats().bypass_pages, 0);
}

#[test]
fn bit_exact_roundtrip_across_all_page_classes_and_rle_edges() {
    let mut pages: Vec<[u8; ZRAM_PAGE_SIZE]> = Vec::new();
    pages.push([0u8; ZRAM_PAGE_SIZE]); // Zero
    pages.push(make_text_page(1)); // Text
    pages.push(make_elf_code_page(2)); // Code
    pages.push(make_heap_page(3)); // Heap
    pages.push(make_incompressible_page(4)); // Incompressible
    pages.push([0xAAu8; ZRAM_PAGE_SIZE]); // Offset-1 RLE

    // Periodic patterns exercising copy_match offsets 2, 3, 4, 5, 7, 13.
    for period in [2usize, 3, 4, 5, 7, 13] {
        let mut p = [0u8; ZRAM_PAGE_SIZE];
        for (i, byte) in p.iter_mut().enumerate() {
            *byte = ((i % period) as u8).wrapping_mul(29).wrapping_add(7);
        }
        pages.push(p);
    }

    // Trailing-byte mutation inside LAST_LITERALS (4091..4096).
    let mut tail_diff = [0x55u8; ZRAM_PAGE_SIZE];
    tail_diff[4091] = 0x01;
    tail_diff[4095] = 0xFE;
    pages.push(tail_diff);

    // Zero page with single byte at index 0.
    let mut head_one = [0u8; ZRAM_PAGE_SIZE];
    head_one[0] = 0x7E;
    pages.push(head_one);

    let mut cache = ZramSwapCache::<PortableZramSimd, _>::with_backend(CountingSlabBackend::new());
    for (slot, page) in pages.iter().enumerate() {
        cache.store_page(slot, page).unwrap();
    }

    for (slot, expected) in pages.iter().enumerate() {
        let mut got = [0xCDu8; ZRAM_PAGE_SIZE];
        assert!(cache.read_page(slot, &mut got).unwrap());
        assert_eq!(&got, expected, "bit-exact mismatch on slot {}", slot);
    }

    for slot in 0..pages.len() {
        assert!(cache.free_page(slot).unwrap());
    }
    assert_eq!(cache.backend().live_slab_pages, 0);
    assert_eq!(cache.zpool_stats().live_objects, 0);
}

#[test]
fn compression_ratio_at_least_2_5x_on_typical_elf_and_heap_data() {
    let mut cache = ZramSwapCache::new();
    let mut slot = 0usize;

    // 16 ELF code pages + 16 heap VMA/object pages + 8 structured text/rodata pages.
    for i in 0..16u64 {
        let elf_page = make_elf_code_page(i);
        let res = cache.store_page(slot, &elf_page).unwrap();
        match res {
            StoreOutcome::Compressed {
                compressed_bytes, ..
            } => {
                assert!(
                    compressed_bytes <= ZRAM_PAGE_SIZE * 2 / 5,
                    "ELF page {} compressed only to {} bytes (<2.5x)",
                    i,
                    compressed_bytes
                );
            }
            other => panic!("expected ELF page to compress, got {:?}", other),
        }
        slot += 1;

        let heap_page = make_heap_page(i);
        let res = cache.store_page(slot, &heap_page).unwrap();
        match res {
            StoreOutcome::Compressed {
                compressed_bytes, ..
            } => {
                assert!(
                    compressed_bytes <= ZRAM_PAGE_SIZE * 2 / 5,
                    "heap page {} compressed only to {} bytes (<2.5x)",
                    i,
                    compressed_bytes
                );
            }
            other => panic!("expected heap page to compress, got {:?}", other),
        }
        slot += 1;
    }

    for i in 0..8u64 {
        let text_page = make_text_page(i);
        cache.store_page(slot, &text_page).unwrap();
        slot += 1;
    }

    let st = cache.stats();
    let ratio_milli = cache.compression_ratio_milli();
    assert!(
        ratio_milli >= 2500,
        "expected >= 2.50x (2500 milli) overall compression ratio on ELF/heap/text, got {} (stats={:?})",
        ratio_milli,
        st
    );

    // Verify full round-trip on all stored pages.
    let mut out = [0u8; ZRAM_PAGE_SIZE];
    for s in 0..16 {
        assert!(cache.read_page(s * 2, &mut out).unwrap());
        assert_eq!(out, make_elf_code_page(s as u64));
        assert!(cache.read_page(s * 2 + 1, &mut out).unwrap());
        assert_eq!(out, make_heap_page(s as u64));
    }
}

#[test]
fn zpool_zero_leaks_across_10000_alloc_free_cycles() {
    let mut pool = ZPool::with_backend(CountingSlabBackend::new());
    let mut live: Vec<(ZPoolHandle, Vec<u8>)> = Vec::new();
    let mut rng = 0xD140_F046_E050_9999u64;
    let mut read_buf = [0u8; ZRAM_MAX_COMPRESSED_BYTES];

    for step in 0..12_000usize {
        let do_alloc = live.len() < 300 && (live.is_empty() || (splitmix64(&mut rng) & 1) == 0);
        if do_alloc {
            let len = ((splitmix64(&mut rng) as usize) % ZRAM_MAX_COMPRESSED_BYTES) + 1;
            let mut payload = Vec::with_capacity(len);
            let tag = (step & 0xFF) as u8;
            for j in 0..len {
                payload.push(tag.wrapping_add((j & 0xFF) as u8));
            }
            let handle = pool.store(&payload).expect("zpool store");
            assert_eq!(handle.compressed_len(), len);
            live.push((handle, payload));
        } else {
            let idx = (splitmix64(&mut rng) as usize) % live.len();
            let (handle, expected) = live.swap_remove(idx);
            let got_len = pool.read(handle, &mut read_buf).expect("zpool read");
            assert_eq!(got_len, expected.len());
            assert_eq!(&read_buf[..got_len], expected.as_slice());
            pool.free(handle).expect("zpool free");
        }
    }

    // Drain remaining live entries in pseudo-random order.
    while !live.is_empty() {
        let idx = (splitmix64(&mut rng) as usize) % live.len();
        let (handle, expected) = live.swap_remove(idx);
        let got_len = pool.read(handle, &mut read_buf).expect("zpool read");
        assert_eq!(&read_buf[..got_len], expected.as_slice());
        pool.free(handle).expect("zpool free");
    }

    let zs = pool.stats();
    assert_eq!(zs.live_objects, 0);
    assert_eq!(zs.used_bytes, 0);
    assert_eq!(zs.allocated_slab_bytes, 0);
    assert_eq!(zs.live_slabs, 0);
    assert_eq!(zs.total_allocs, zs.total_frees);
    assert!(zs.total_allocs >= 6_000);
    assert_eq!(pool.backend().live_slab_pages, 0);
    assert_eq!(pool.backend().alloc_calls, pool.backend().free_calls);
}

#[test]
fn zram_swap_cache_10000_page_churn_zero_leaks() {
    let mut cache = ZramSwapCache::<PortableZramSimd, _>::with_backend(CountingSlabBackend::new());
    let mut mirror: Vec<Option<[u8; ZRAM_PAGE_SIZE]>> = alloc::vec![None; 128];
    let mut rng = 0x1234_5678_9ABC_DEF0u64;
    let mut out = [0u8; ZRAM_PAGE_SIZE];

    for round in 0..10_500usize {
        let slot = (splitmix64(&mut rng) as usize) % mirror.len();
        let op = splitmix64(&mut rng) % 10;
        if op < 6 {
            let page = match round % 5 {
                0 => [0u8; ZRAM_PAGE_SIZE],
                1 => make_text_page(round as u64),
                2 => make_elf_code_page(round as u64),
                3 => make_heap_page(round as u64),
                _ => make_incompressible_page(round as u64),
            };
            cache.store_page(slot, &page).unwrap();
            mirror[slot] = Some(page);
        } else if op < 8 {
            let present = cache.read_page(slot, &mut out).unwrap();
            match &mirror[slot] {
                Some(expected) => {
                    assert!(present);
                    assert_eq!(&out, expected);
                }
                None => assert!(!present),
            }
        } else {
            let freed = cache.free_page(slot).unwrap();
            assert_eq!(freed, mirror[slot].is_some());
            mirror[slot] = None;
        }
    }

    for (slot, expected_opt) in mirror.iter().enumerate() {
        let present = cache.read_page(slot, &mut out).unwrap();
        if let Some(expected) = expected_opt {
            assert!(present);
            assert_eq!(&out, expected);
            assert!(cache.free_page(slot).unwrap());
        } else {
            assert!(!present);
        }
    }

    let st = cache.stats();
    assert_eq!(st.zero_pages, 0);
    assert_eq!(st.compressed_pages, 0);
    assert_eq!(st.bypass_pages, 0);
    assert_eq!(st.zpool_used_bytes, 0);
    assert_eq!(st.zpool_allocated_bytes, 0);
    assert_eq!(st.bypass_bytes, 0);
    assert_eq!(cache.backend().live_slab_pages, 0);
    assert_eq!(
        cache.backend().alloc_calls,
        cache.backend().free_calls,
        "slab alloc/free mismatch"
    );
}

#[test]
fn rejects_corrupt_streams_double_frees_and_stale_handles() {
    let mut out = [0u8; ZRAM_PAGE_SIZE];
    assert_eq!(
        decompress_page::<PortableZramSimd>(&[], &mut out),
        Err(ZramError::CorruptStream)
    );
    // Truncated literal-length stream
    assert_eq!(
        decompress_page::<PortableZramSimd>(&[0xF0, 0xFF], &mut out),
        Err(ZramError::CorruptStream)
    );
    // Zero offset
    assert_eq!(
        decompress_page::<PortableZramSimd>(&[0x10, 0xAA, 0x00, 0x00], &mut out),
        Err(ZramError::CorruptStream)
    );
    // Offset exceeding decoded length
    assert_eq!(
        decompress_page::<PortableZramSimd>(&[0x10, 0xAA, 0x05, 0x00], &mut out),
        Err(ZramError::CorruptStream)
    );
    // Valid short stream not reaching 4096 bytes
    assert_eq!(
        decompress_page::<PortableZramSimd>(&[0x50, 1, 2, 3, 4, 5], &mut out),
        Err(ZramError::CorruptStream)
    );

    let mut pool = ZPool::new();
    assert_eq!(pool.store(&[]), Err(ZramError::InvalidSize));
    assert_eq!(
        pool.store(&[0u8; ZRAM_MAX_COMPRESSED_BYTES + 1]),
        Err(ZramError::InvalidSize)
    );

    let h1 = pool.store(&[1u8; 40]).unwrap();
    let _h2 = pool.store(&[2u8; 40]).unwrap();
    pool.free(h1).unwrap();
    assert_eq!(pool.free(h1), Err(ZramError::DoubleFree));
    assert_eq!(pool.read(h1, &mut out), Err(ZramError::InvalidHandle));
    pool.free(_h2).unwrap();

    // After entire slab is freed and reallocated, stale handle must fail generation check.
    let _h3 = pool.store(&[3u8; 40]).unwrap();
    assert_eq!(pool.free(h1), Err(ZramError::InvalidHandle));
    pool.free(_h3).unwrap();
}

#[test]
fn hal_arch_simd_and_frame_slab_backend_and_locked_zram() {
    let mut arena = AlignedArena([0u8; 512 * 1024]);
    let hhdm = arena.0.as_mut_ptr() as u64;
    let region = MemoryRegion {
        base: ZRAM_PAGE_SIZE as u64,
        len: (arena.0.len() - ZRAM_PAGE_SIZE) as u64,
        kind: MemoryKind::Usable,
        _pad: 0,
    };
    let frame_alloc = unsafe { BitmapFrameAllocator::init(&[region], hhdm, ZRAM_PAGE_SIZE) }
        .expect("bitmap frame allocator");
    let initial_free_frames = frame_alloc.free_frames();

    let locked: LockedZram<HalArchZramSimd<TestArch>, FrameSlabBackend<BitmapFrameAllocator>> =
        LockedZram::with_backend(FrameSlabBackend::new(frame_alloc, hhdm));

    {
        let mut guard = locked.lock();
        let elf = make_elf_code_page(99);
        let heap = make_heap_page(77);
        let zero = [0u8; ZRAM_PAGE_SIZE];
        let rand = make_incompressible_page(55);

        guard.store_page(0, &elf).unwrap();
        guard.store_page(1, &heap).unwrap();
        guard.store_page(2, &zero).unwrap();
        guard.store_page(3, &rand).unwrap();
        assert_eq!(guard.stats().simd_engine, "test-hal-arch");

        let mut buf = [0u8; ZRAM_PAGE_SIZE];
        assert!(guard.read_page(0, &mut buf).unwrap());
        assert_eq!(buf, elf);
        assert!(guard.read_page(1, &mut buf).unwrap());
        assert_eq!(buf, heap);
        assert!(guard.read_page(2, &mut buf).unwrap());
        assert_eq!(buf, zero);
        assert!(guard.read_page(3, &mut buf).unwrap());
        assert_eq!(buf, rand);

        for slot in 0..4 {
            assert!(guard.free_page(slot).unwrap());
        }
        assert_eq!(
            guard.backend().allocator().free_frames(),
            initial_free_frames,
            "all physical frames must be returned to BitmapFrameAllocator"
        );
    }
}
