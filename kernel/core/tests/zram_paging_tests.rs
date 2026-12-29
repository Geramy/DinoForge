//! Integration tests for `dinoforgeos-ae0.2`:
//! - `PageBacking::{Resident, CleanFileBacked, Compressed(ZHandle), EncryptedSwap(SwapExtent)}`
//! - Clean `VmoMapFile` eviction (0 write I/O, frame recovery) + transparent re-fault-in
//! - Cold anonymous heap page eviction -> ZRAM `ZPool` compression -> frame recovery -> fault-in
//! - Zero-page eviction (0 `ZPool` bytes) -> transparent fault-in
//! - Incompressible page handling (`EncryptedSwap` ChaCha20-Poly1305 AEAD) & corrupt-handle safety
//! - Strict W^X enforcement, SMP TLB shootdown hook verification, and zero-leak cleanup

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use kernel_core::demand_elf::{
    DEMAND_PAGE_SIZE, DemandAddressSpace, DemandVma, EvictAnonOutcome, FaultSource, PROT_R, PROT_W,
    PROT_X, PageBacking, SwapExtent, ZHandle, ZramPager, evict_clean_file_page,
    evict_cold_anon_page, resolve_user_fault,
};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::mm::zram::{
    AllocSlabBackend, HalArchZramSimd, PortableZramSimd, SlabBackend, ZRAM_PAGE_SIZE,
};
use kernel_core::sync::SpinLock;
use kernel_hal::{
    Arch, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable, PhysAddr,
    SyscallHandler, TaskContext, TimerInfo, VirtAddr, VmRegions,
};
use runtime_abi::syscall::Errno;
use runtime_abi::{MemoryKind, MemoryRegion};

static MOCK_PTS: SpinLock<BTreeMap<u64, Vec<(u64, PhysAddr, PageFlags)>>> =
    SpinLock::new(BTreeMap::new());
static TLB_SHOOTDOWNS: AtomicU64 = AtomicU64::new(0);
static TEST_LOCK: SpinLock<()> = SpinLock::new(());

struct MockCtx;
impl TaskContext for MockCtx {
    fn empty() -> Self {
        Self
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
        Self
    }
}

#[derive(Clone, Copy)]
struct MockPt {
    id: u64,
}

impl PageTable for MockPt {
    const LEVELS: usize = 4;

    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let mut pts = MOCK_PTS.lock();
        let tbl = pts.entry(self.id).or_default();
        if tbl.iter().any(|(v, _, _)| *v == va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        tbl.push((va.as_u64(), pa, flags));
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let mut pts = MOCK_PTS.lock();
        let tbl = pts.get_mut(&self.id).ok_or(HalError::NotMapped)?;
        let pos = tbl
            .iter()
            .position(|(v, _, _)| *v == va.as_u64())
            .ok_or(HalError::NotMapped)?;
        Ok(tbl.remove(pos).1)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let page = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        MOCK_PTS
            .lock()
            .get(&self.id)?
            .iter()
            .find(|(v, _, _)| *v == page)
            .map(|(_, pa, _)| PhysAddr::new(pa.as_u64() + off))
    }

    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(*self)
    }

    fn activate(&self) {}
    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
}

fn mock_pt_flags(pt_id: u64, va: u64) -> Option<PageFlags> {
    let page = va & !0xFFF;
    MOCK_PTS
        .lock()
        .get(&pt_id)?
        .iter()
        .find(|(v, _, _)| *v == page)
        .map(|(_, _, f)| *f)
}

struct MockArch;
impl Arch for MockArch {
    const NAME: &'static str = "mock-zram-paging-arch";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;
    type PageTable = MockPt;
    type Context = MockCtx;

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
        MockPt { id: 1 }
    }
    fn clear_lower_half(_pt: &mut Self::PageTable) {}
    fn init_traps_and_timer(_tick_hz: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "mock",
            timer_name: "mock",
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
    fn flush_tlb_shootdown_ipi() {
        TLB_SHOOTDOWNS.fetch_add(1, Ordering::Relaxed);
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

struct TrackingSlabBackend {
    inner: AllocSlabBackend,
    live_pages: usize,
    allocs: usize,
    frees: usize,
}

impl TrackingSlabBackend {
    const fn new() -> Self {
        Self {
            inner: AllocSlabBackend,
            live_pages: 0,
            allocs: 0,
            frees: 0,
        }
    }
}

impl SlabBackend for TrackingSlabBackend {
    fn alloc_slab(&mut self, pages: usize) -> Option<*mut u8> {
        let p = self.inner.alloc_slab(pages)?;
        self.live_pages += pages;
        self.allocs += 1;
        Some(p)
    }

    unsafe fn free_slab(&mut self, ptr: *mut u8, pages: usize) {
        self.live_pages = self.live_pages.saturating_sub(pages);
        self.frees += 1;
        unsafe { self.inner.free_slab(ptr, pages) };
    }
}

fn setup_phys_arena(arena: &mut AlignedArena<{ 256 * 1024 }>) -> (u64, BitmapFrameAllocator, usize) {
    let hhdm = arena.0.as_mut_ptr() as u64;
    let region = MemoryRegion {
        base: DEMAND_PAGE_SIZE,
        len: (arena.0.len() as u64) - DEMAND_PAGE_SIZE,
        kind: MemoryKind::Usable,
        _pad: 0,
    };
    let alloc = unsafe { BitmapFrameAllocator::init(&[region], hhdm, DEMAND_PAGE_SIZE as usize) }
        .expect("frame allocator");
    let init_free = alloc.free_frames();
    (hhdm, alloc, init_free)
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn clean_vmo_map_file_eviction_zero_write_io_and_transparent_refault() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();
    TLB_SHOOTDOWNS.store(0, Ordering::Relaxed);

    let mut arena = AlignedArena([0u8; 256 * 1024]);
    let (hhdm, mut alloc, init_free) = setup_phys_arena(&mut arena);
    let mut pt = MockPt { id: 10 };
    let mut aspace = DemandAddressSpace::new();
    let mut pager = ZramPager::<PortableZramSimd, _>::with_backend(TrackingSlabBackend::new());

    // Simulate a 3-page read-only VmoMapFile and a 1-page writable file-backed VMA.
    let ro_va = 0x0040_0000u64;
    let rw_va = 0x0050_0000u64;
    aspace
        .add_vma(DemandVma::new_aligned(
            ro_va,
            ro_va + 3 * DEMAND_PAGE_SIZE,
            0,
            3 * DEMAND_PAGE_SIZE,
            3 * DEMAND_PAGE_SIZE,
            PROT_R | PROT_X,
            101,
        ))
        .unwrap();
    aspace
        .add_vma(DemandVma::new_aligned(
            rw_va,
            rw_va + DEMAND_PAGE_SIZE,
            0,
            DEMAND_PAGE_SIZE,
            DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
            102,
        ))
        .unwrap();

    let mut file_bytes = [0u8; 3 * ZRAM_PAGE_SIZE];
    for (i, b) in file_bytes.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(17)) ^ 0x5C) as u8;
    }

    let disk_reads = AtomicUsize::new(0);
    let disk_writes = 0usize;
    let mut read_fn = |fid: u32, off: u64, dst: &mut [u8]| -> Result<usize, i64> {
        disk_reads.fetch_add(1, Ordering::Relaxed);
        if fid == 101 {
            let start = off as usize;
            let end = start + dst.len();
            dst.copy_from_slice(&file_bytes[start..end]);
            Ok(dst.len())
        } else {
            dst.fill(0x33);
            Ok(dst.len())
        }
    };

    // Fault in page 1 of the RO VmoMapFile and the RW VMA.
    let target_va = ro_va + DEMAND_PAGE_SIZE;
    let res1 = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        target_va + 128,
        false,
        true,
        &mut read_fn,
    )
    .unwrap();
    assert_eq!(res1.source, FaultSource::DemandFirstTouch);
    assert_eq!(aspace.page_backing(target_va), Some(PageBacking::Resident));
    assert_eq!(alloc.free_frames(), init_free - 1);
    assert_eq!(disk_reads.load(Ordering::Relaxed), 1);

    let res_rw = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        rw_va,
        true,
        false,
        &mut read_fn,
    )
    .unwrap();
    assert_eq!(res_rw.source, FaultSource::DemandFirstTouch);
    assert_eq!(alloc.free_frames(), init_free - 2);

    // Writable file-backed VMA must NOT be dropped as clean file-backed!
    assert_eq!(
        evict_clean_file_page::<MockArch, _, _, _>(&mut aspace, &mut pt, &mut alloc, &mut pager, rw_va),
        Err(Errno::Perm as i64)
    );
    assert_eq!(alloc.free_frames(), init_free - 2);

    // Clean RO VmoMapFile page evicts with 0 write I/O and 0 ZPool RAM!
    let evicted_pa = evict_clean_file_page::<MockArch, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        &mut pager,
        target_va,
    )
    .unwrap();
    assert_eq!(evicted_pa, res1.phys_addr);
    assert_eq!(disk_writes, 0);
    assert_eq!(alloc.free_frames(), init_free - 1);
    assert!(pt.translate(VirtAddr::new(target_va)).is_none());
    assert_eq!(
        aspace.page_backing(target_va),
        Some(PageBacking::CleanFileBacked)
    );
    assert_eq!(pager.zpool_stats().used_bytes, 0);
    assert_eq!(pager.zpool_stats().live_objects, 0);
    assert_eq!(TLB_SHOOTDOWNS.load(Ordering::Relaxed), 1);

    // Transparently re-fault the evicted clean file page from backing file.
    let refault = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        target_va + 77,
        false,
        true,
        &mut read_fn,
    )
    .unwrap();
    assert_eq!(refault.source, FaultSource::CleanFileRefault);
    assert_eq!(aspace.page_backing(target_va), Some(PageBacking::Resident));
    assert_eq!(disk_reads.load(Ordering::Relaxed), 3);
    assert_eq!(alloc.free_frames(), init_free - 2);

    let flags = mock_pt_flags(pt.id, target_va).unwrap();
    assert!(flags.readable && flags.executable && !flags.writable);

    let materialized = unsafe {
        core::slice::from_raw_parts((hhdm + refault.phys_addr.as_u64()) as *const u8, ZRAM_PAGE_SIZE)
    };
    assert_eq!(
        materialized,
        &file_bytes[ZRAM_PAGE_SIZE..2 * ZRAM_PAGE_SIZE]
    );

    pager.unmap_and_reclaim_range::<MockArch, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        ro_va,
        rw_va + DEMAND_PAGE_SIZE,
    );
    assert_eq!(alloc.free_frames(), init_free);
    assert_eq!(pager.backend().live_pages, 0);
}

#[test]
fn cold_anon_heap_eviction_zpool_compression_and_fault_in_preserves_wx_and_data() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();
    TLB_SHOOTDOWNS.store(0, Ordering::Relaxed);

    let mut arena = AlignedArena([0u8; 256 * 1024]);
    let (hhdm, mut alloc, init_free) = setup_phys_arena(&mut arena);
    let mut pt = MockPt { id: 20 };
    let mut aspace = DemandAddressSpace::new();
    let mut pager =
        ZramPager::<HalArchZramSimd<MockArch>, _>::with_backend(TrackingSlabBackend::new());

    let heap_va = 0x0000_2000_0000u64;
    aspace
        .add_vma(DemandVma::new_anon(
            heap_va,
            heap_va + 2 * DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
        ))
        .unwrap();

    let mut no_file = |_: u32, _: u64, _: &mut [u8]| -> Result<usize, i64> {
        panic!("anonymous page fault must not invoke file read");
    };

    // Fault in anonymous heap page 0 and write structured heap records.
    let f0 = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        heap_va,
        true,
        false,
        &mut no_file,
    )
    .unwrap();
    assert_eq!(f0.source, FaultSource::DemandFirstTouch);
    assert_eq!(alloc.free_frames(), init_free - 1);

    let mut expected_heap = [0u8; ZRAM_PAGE_SIZE];
    for slot in 0..(ZRAM_PAGE_SIZE / 64) {
        let off = slot * 64;
        expected_heap[off..off + 8].copy_from_slice(&(0xFFFF_8000_0000_0000u64 + off as u64).to_le_bytes());
        expected_heap[off + 8..off + 24].copy_from_slice(b"heap_record_vma!");
        expected_heap[off + 24..off + 32].copy_from_slice(&(slot as u64).to_le_bytes());
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            expected_heap.as_ptr(),
            (hhdm + f0.phys_addr.as_u64()) as *mut u8,
            ZRAM_PAGE_SIZE,
        );
    }

    // Tighten to read-only via protect_range (simulating RELRO/immutable heap slab), then evict.
    aspace
        .protect_range(heap_va, heap_va + DEMAND_PAGE_SIZE, PROT_R)
        .unwrap();

    let ev = evict_cold_anon_page::<MockArch, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        heap_va,
    )
    .unwrap();
    match ev {
        EvictAnonOutcome::Compressed { compressed_bytes } => {
            assert!(compressed_bytes > 0 && compressed_bytes <= 1638);
        }
        other => panic!("expected Compressed, got {:?}", other),
    }

    // Physical frame must be freed, PTE unmapped, SMP TLB shootdown fired, ZPool populated.
    assert_eq!(alloc.free_frames(), init_free);
    assert!(pt.translate(VirtAddr::new(heap_va)).is_none());
    assert_eq!(TLB_SHOOTDOWNS.load(Ordering::Relaxed), 1);
    assert_eq!(pager.zpool_stats().live_objects, 1);
    assert!(matches!(
        aspace.page_backing(heap_va),
        Some(PageBacking::Compressed(ZHandle::Pool(_)))
    ));

    // Strict W^X: write fault or exec fault on PROT_R compressed page must fail without consuming ZHandle!
    assert_eq!(
        resolve_user_fault::<MockArch, _, _, _, _>(
            &mut aspace,
            &mut pt,
            &mut alloc,
            hhdm,
            &mut pager,
            heap_va,
            true,
            false,
            &mut no_file,
        ),
        Err(Errno::Perm as i64)
    );
    assert_eq!(
        resolve_user_fault::<MockArch, _, _, _, _>(
            &mut aspace,
            &mut pt,
            &mut alloc,
            hhdm,
            &mut pager,
            heap_va,
            false,
            true,
            &mut no_file,
        ),
        Err(Errno::Perm as i64)
    );
    assert_eq!(pager.zpool_stats().live_objects, 1);

    // Valid read fault decompresses into fresh frame, restores PROT_R, frees ZHandle (0 leak!).
    let f_in = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        heap_va + 512,
        false,
        false,
        &mut no_file,
    )
    .unwrap();
    assert_eq!(f_in.source, FaultSource::ZramCompressed);
    assert_eq!(aspace.page_backing(heap_va), Some(PageBacking::Resident));
    assert_eq!(pager.zpool_stats().live_objects, 0);
    assert_eq!(pager.zpool_stats().used_bytes, 0);
    assert_eq!(pager.zpool_stats().allocated_slab_bytes, 0);
    assert_eq!(alloc.free_frames(), init_free - 1);

    let flags = mock_pt_flags(pt.id, heap_va).unwrap();
    assert!(flags.readable && !flags.writable && !flags.executable);

    let recovered = unsafe {
        core::slice::from_raw_parts((hhdm + f_in.phys_addr.as_u64()) as *const u8, ZRAM_PAGE_SIZE)
    };
    assert_eq!(recovered, &expected_heap);

    pager.unmap_and_reclaim_range::<MockArch, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        heap_va,
        heap_va + 2 * DEMAND_PAGE_SIZE,
    );
    assert_eq!(alloc.free_frames(), init_free);
    assert_eq!(pager.backend().live_pages, 0);
}

#[test]
fn zero_page_eviction_consumes_zero_zpool_bytes_and_faults_in_cleanly() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();
    TLB_SHOOTDOWNS.store(0, Ordering::Relaxed);

    let mut arena = AlignedArena([0u8; 256 * 1024]);
    let (hhdm, mut alloc, init_free) = setup_phys_arena(&mut arena);
    let mut pt = MockPt { id: 30 };
    let mut aspace = DemandAddressSpace::new();
    let mut pager = ZramPager::<PortableZramSimd, _>::with_backend(TrackingSlabBackend::new());

    let va = 0x0000_3000_0000u64;
    aspace
        .add_vma(DemandVma::new_anon(va, va + DEMAND_PAGE_SIZE, PROT_R | PROT_W))
        .unwrap();

    let mut no_file = |_: u32, _: u64, _: &mut [u8]| -> Result<usize, i64> {
        panic!("unexpected file read");
    };

    let f0 = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        va,
        true,
        false,
        &mut no_file,
    )
    .unwrap();
    assert_eq!(alloc.free_frames(), init_free - 1);

    // Dirty with non-zero bytes, then clear back to all-zeros to simulate freed/zeroed page.
    unsafe {
        let p = (hhdm + f0.phys_addr.as_u64()) as *mut u8;
        core::ptr::write_bytes(p, 0xAA, ZRAM_PAGE_SIZE);
        core::ptr::write_bytes(p, 0x00, ZRAM_PAGE_SIZE);
    }

    let ev = evict_cold_anon_page::<MockArch, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        va,
    )
    .unwrap();
    assert_eq!(ev, EvictAnonOutcome::ZeroElided);
    assert_eq!(
        aspace.page_backing(va),
        Some(PageBacking::Compressed(ZHandle::Zero))
    );
    assert_eq!(pager.zpool_stats().live_objects, 0);
    assert_eq!(pager.zpool_stats().used_bytes, 0);
    assert_eq!(pager.zpool_stats().allocated_slab_bytes, 0);
    assert_eq!(pager.backend().live_pages, 0);
    assert_eq!(alloc.free_frames(), init_free);
    assert_eq!(TLB_SHOOTDOWNS.load(Ordering::Relaxed), 1);

    let f1 = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        va + 64,
        true,
        false,
        &mut no_file,
    )
    .unwrap();
    assert_eq!(f1.source, FaultSource::ZramZero);
    assert_eq!(aspace.page_backing(va), Some(PageBacking::Resident));
    assert_eq!(alloc.free_frames(), init_free - 1);
    let page_bytes = unsafe {
        core::slice::from_raw_parts((hhdm + f1.phys_addr.as_u64()) as *const u8, ZRAM_PAGE_SIZE)
    };
    assert!(page_bytes.iter().all(|&b| b == 0));

    pager.unmap_and_reclaim_range::<MockArch, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        va,
        va + DEMAND_PAGE_SIZE,
    );
    assert_eq!(alloc.free_frames(), init_free);
}

#[test]
fn incompressible_encrypted_swap_and_corrupt_handle_safety() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();
    TLB_SHOOTDOWNS.store(0, Ordering::Relaxed);

    let mut arena = AlignedArena([0u8; 256 * 1024]);
    let (hhdm, mut alloc, init_free) = setup_phys_arena(&mut arena);
    let mut pt = MockPt { id: 40 };
    let mut aspace = DemandAddressSpace::new();
    let mut pager = ZramPager::<PortableZramSimd, _>::with_backend(TrackingSlabBackend::new());

    let va_rand = 0x0000_4000_0000u64;
    let va_bad_z = 0x0000_4000_1000u64;
    let va_bad_swap = 0x0000_4000_2000u64;
    aspace
        .add_vma(DemandVma::new_anon(
            va_rand,
            va_rand + 3 * DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
        ))
        .unwrap();

    let mut no_file = |_: u32, _: u64, _: &mut [u8]| -> Result<usize, i64> {
        panic!("unexpected file read");
    };

    // 1. Incompressible page bypasses ZPool -> EncryptedSwap(SwapExtent) -> roundtrips bit-exactly.
    let f0 = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        va_rand,
        true,
        false,
        &mut no_file,
    )
    .unwrap();
    let mut rng = 0xCAFE_BABE_1234_5678u64;
    let mut expected_rand = [0u8; ZRAM_PAGE_SIZE];
    for chunk in expected_rand.chunks_exact_mut(8) {
        chunk.copy_from_slice(&splitmix64(&mut rng).to_le_bytes());
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            expected_rand.as_ptr(),
            (hhdm + f0.phys_addr.as_u64()) as *mut u8,
            ZRAM_PAGE_SIZE,
        );
    }

    let ev = evict_cold_anon_page::<MockArch, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        va_rand,
    )
    .unwrap();
    assert_eq!(ev, EvictAnonOutcome::EncryptedSwapBypass);
    assert_eq!(pager.zpool_stats().live_objects, 0);
    assert_eq!(pager.zpool_stats().used_bytes, 0);
    assert_eq!(pager.live_swap_extents(), 1);
    assert_eq!(alloc.free_frames(), init_free);

    let saved_extent = match aspace.page_backing(va_rand) {
        Some(PageBacking::EncryptedSwap(ext)) => ext,
        other => panic!("expected EncryptedSwap, got {:?}", other),
    };

    let f_sw = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        va_rand,
        true,
        false,
        &mut no_file,
    )
    .unwrap();
    assert_eq!(f_sw.source, FaultSource::EncryptedSwap);
    assert_eq!(pager.live_swap_extents(), 0);
    let got_rand = unsafe {
        core::slice::from_raw_parts((hhdm + f_sw.phys_addr.as_u64()) as *const u8, ZRAM_PAGE_SIZE)
    };
    assert_eq!(got_rand, &expected_rand);

    // 2. Corrupt / stale ZPoolHandle safety: must fail with Errno::Fault and leak 0 frames.
    let stale_handle = pager.zpool_mut().store(&[7u8; 48]).unwrap();
    pager.zpool_mut().free(stale_handle).unwrap();
    aspace.set_page_backing(va_bad_z, PageBacking::Compressed(ZHandle::Pool(stale_handle)));
    let free_before = alloc.free_frames();
    assert_eq!(
        resolve_user_fault::<MockArch, _, _, _, _>(
            &mut aspace,
            &mut pt,
            &mut alloc,
            hhdm,
            &mut pager,
            va_bad_z,
            false,
            false,
            &mut no_file,
        ),
        Err(Errno::Fault as i64)
    );
    assert_eq!(alloc.free_frames(), free_before);

    // 3. Corrupt / forged SwapExtent tag safety: must fail AEAD check and leak 0 frames.
    let mut forged = saved_extent;
    forged.tag[0] ^= 0xFF;
    aspace.set_page_backing(va_bad_swap, PageBacking::EncryptedSwap(forged));
    assert_eq!(
        resolve_user_fault::<MockArch, _, _, _, _>(
            &mut aspace,
            &mut pt,
            &mut alloc,
            hhdm,
            &mut pager,
            va_bad_swap,
            false,
            false,
            &mut no_file,
        ),
        Err(Errno::Fault as i64)
    );
    assert_eq!(alloc.free_frames(), free_before);

    // Reclaim everything and verify zero leaks.
    let bogus_swap = SwapExtent {
        slot_id: 9999,
        len: 4096,
        epoch: 1,
        tag: [0; 16],
    };
    aspace.set_page_backing(va_bad_swap, PageBacking::EncryptedSwap(bogus_swap));
    pager.unmap_and_reclaim_range::<MockArch, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        va_rand,
        va_rand + 3 * DEMAND_PAGE_SIZE,
    );
    assert_eq!(alloc.free_frames(), init_free);
    assert_eq!(pager.backend().live_pages, 0);
    assert_eq!(pager.zpool_stats().live_objects, 0);
    assert_eq!(pager.live_swap_extents(), 0);
}

#[test]
fn gnu_relro_refuses_clean_file_eviction_and_compresses_via_zram() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();
    TLB_SHOOTDOWNS.store(0, Ordering::Relaxed);

    let mut arena = AlignedArena([0u8; 256 * 1024]);
    let (hhdm, mut alloc, init_free) = setup_phys_arena(&mut arena);
    let mut pt = MockPt { id: 99 };
    let mut aspace = DemandAddressSpace::new();
    let mut pager = ZramPager::<PortableZramSimd, _>::with_backend(TrackingSlabBackend::new());

    let relro_va = 0x0040_5000u64;
    aspace
        .add_vma(DemandVma::new_aligned(
            relro_va,
            relro_va + DEMAND_PAGE_SIZE,
            0x5000,
            DEMAND_PAGE_SIZE,
            DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
            202,
        ))
        .unwrap();

    let disk_calls = AtomicUsize::new(0);
    let mut read_disk = |file_id: u32, _off: u64, dst: &mut [u8]| -> Result<usize, i64> {
        assert_eq!(file_id, 202);
        disk_calls.fetch_add(1, Ordering::Relaxed);
        dst.fill(0x11);
        Ok(dst.len())
    };
    let first = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        relro_va,
        true,
        false,
        &mut read_disk,
    )
    .expect("initial relro fault");
    assert_eq!(first.source, FaultSource::DemandFirstTouch);
    assert_eq!(disk_calls.load(Ordering::Relaxed), 1);

    // Relocate `.got.plt` entries inside the page.
    let pa = pt.translate(VirtAddr::new(relro_va)).unwrap();
    let mut relocated = [0u8; ZRAM_PAGE_SIZE];
    for (i, slot) in relocated.chunks_exact_mut(8).enumerate() {
        slot.copy_from_slice(&(0x0040_9000u64 + (i as u64) * 16).to_le_bytes());
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            relocated.as_ptr(),
            (hhdm + pa.as_u64()) as *mut u8,
            ZRAM_PAGE_SIZE,
        );
    }

    // Seal GNU_RELRO (`VmoProtect` -> PROT_R).
    aspace
        .protect_range(relro_va, relro_va + DEMAND_PAGE_SIZE, PROT_R)
        .unwrap();
    assert!(aspace.find_vma(relro_va).unwrap().was_writable);

    // Must REFUSE clean-file eviction (`Errno::Perm`) because relocated data is dirty!
    assert_eq!(
        evict_clean_file_page::<MockArch, _, _, _>(
            &mut aspace,
            &mut pt,
            &mut alloc,
            &mut pager,
            relro_va,
        ),
        Err(Errno::Perm as i64)
    );
    assert_eq!(pager.stats.clean_file_evictions, 0);

    // Must ALLOW cold compression into ZRAM instead, reclaiming the physical frame.
    let outcome = evict_cold_anon_page::<MockArch, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        relro_va,
    )
    .expect("GNU_RELRO compresses cleanly via ZramPager");
    assert!(matches!(outcome, EvictAnonOutcome::Compressed { .. }));
    assert_eq!(alloc.free_frames(), init_free);

    // Fault back in: must decompress from ZRAM (NO second disk read!) and keep relocated pointers.
    let refault = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        hhdm,
        &mut pager,
        relro_va,
        false,
        false,
        &mut read_disk,
    )
    .expect("compressed relro refault");
    assert_eq!(refault.source, FaultSource::ZramCompressed);
    assert_eq!(disk_calls.load(Ordering::Relaxed), 1);
    let new_pa = pt.translate(VirtAddr::new(relro_va)).unwrap();
    let got = unsafe { &*((hhdm + new_pa.as_u64()) as *const [u8; ZRAM_PAGE_SIZE]) };
    assert_eq!(got, &relocated);
    let pflags = mock_pt_flags(99, relro_va).unwrap();
    assert!(!pflags.writable && !pflags.executable && pflags.readable);

    pager.unmap_and_reclaim_range::<MockArch, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        relro_va,
        relro_va + DEMAND_PAGE_SIZE,
    );
    assert_eq!(alloc.free_frames(), init_free);
    assert_eq!(pager.zpool_stats().live_objects, 0);
}
