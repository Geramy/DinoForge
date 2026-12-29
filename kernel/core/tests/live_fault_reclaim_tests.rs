//! Live integration tests for `state/faults.rs` + `mm/reclaim/live`:
//! - Transparent `2.5x` RAM oversubscription through `handle_user_page_fault`
//!   (ZRAM compression + zero-page elision + 64 KiB AEAD `SwapDmaEngine` batch offload & swap-in)
//! - Single-bit AEAD swap tamper rejection (`UserFaultResolution::Terminate { Errno::Fault }`)
//! - `MmapAnon` / `VmoUnmap` cleanup retiring `ZPool` & `SwapDmaEngine` entries
//! - Flash-wear & battery saver throttling in live fault reclamation

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_core::demand_elf::{DEMAND_PAGE_SIZE, DemandVma, PROT_R, PROT_W, PROT_X};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::mm::reclaim::{
    PowerMode, ReclaimPolicyConfig, StorageMediaKind, live_reclaim_stats, set_live_reclaim_policy,
    test_tamper_live_swap_slab,
};
use kernel_core::mm::zram::ZRAM_PAGE_SIZE;
use kernel_core::state::{
    UserFaultResolution, clear_runtime_test_pointers, configure_runtime_for_test,
    handle_user_page_fault, test_register_demand_vma,
};
use kernel_core::sync::SpinLock;
use kernel_hal::{
    Arch, CpuId, FrameAllocator, HalError, MsiConfig, NullBlockDevice, PageFlags, PageSize,
    PageTable, PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo,
    VirtAddr, VmRegions,
};
use runtime_abi::syscall::{Errno, SyscallNr};
use runtime_abi::{FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: SpinLock<()> = SpinLock::new(());
static MOCK_PT: SpinLock<BTreeMap<u64, (PhysAddr, PageFlags)>> = SpinLock::new(BTreeMap::new());
static ICACHE_FLUSHES: SpinLock<Vec<(u64, usize)>> = SpinLock::new(Vec::new());
static NEXT_TIMER_TICK: AtomicU64 = AtomicU64::new(1);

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
struct MockPt;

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
        let mut pt = MOCK_PT.lock();
        if pt.contains_key(&va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        pt.insert(va.as_u64(), (pa, flags));
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        MOCK_PT
            .lock()
            .remove(&va.as_u64())
            .map(|(pa, _)| pa)
            .ok_or(HalError::NotMapped)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let page = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        MOCK_PT
            .lock()
            .get(&page)
            .map(|(pa, _)| PhysAddr::new(pa.as_u64() + off))
    }

    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(*self)
    }

    fn activate(&self) {}

    fn reclaim_lower_half(&mut self, alloc: &mut impl FrameAllocator) -> usize {
        let entries: Vec<(u64, (PhysAddr, PageFlags))> = {
            let mut pt = MOCK_PT.lock();
            core::mem::take(&mut *pt).into_iter().collect()
        };
        let mut freed = 0usize;
        for (_, (pa, _)) in entries {
            alloc.dealloc_frame(pa);
            freed += 1;
        }
        freed
    }

    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
}

struct MockArch;
impl Arch for MockArch {
    const NAME: &'static str = "x86_64";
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
        MockPt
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
        NEXT_TIMER_TICK.fetch_add(1, Ordering::Relaxed)
    }
    fn allocate_msi(_target: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0xFEE0_0000,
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
    fn flush_icache_range(va: u64, len: usize) {
        ICACHE_FLUSHES.lock().push((va, len));
    }
}

struct MockPlatInfo;
impl PlatformInfo for MockPlatInfo {
    const MACHINE_ID: &'static str = "mock-live-reclaim";
    const TARGET_CPU: &'static str = "mock";
    const NUM_CORES: usize = 1;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 1;
    const USER_CORES_MASK: u64 = 1;
    const ALLOW_EXCLUSIVE_PINNING: bool = false;
    const REBAR_SPARSE_APERTURE: bool = false;
    const VIRTUAL_MMIO_BRIDGE: bool = false;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct MockPlatform;
impl PlatformDevices for MockPlatform {
    type Info = MockPlatInfo;
    type BootBlock = NullBlockDevice;

    fn init(_: &runtime_abi::BootInfo) -> Self {
        Self
    }
    fn write_console(&mut self, _: &str) {}
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn fill_compressible_4k(dst: &mut [u8; ZRAM_PAGE_SIZE], page_idx: usize) {
    let words = dst.len() / 8;
    for i in 0..words {
        let w = match i & 3 {
            0 => 0xAE05_C0DE_0000_0000 ^ (page_idx as u64).wrapping_mul(0x100_0000_01B3),
            1 => 0x0000_7FFF_0000_1000 + (page_idx as u64 & 0xFFFF),
            2 => 0xAA55_AA55_0000_0000 | (page_idx as u64),
            _ => 0,
        };
        dst[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
}

fn fill_incompressible_4k(dst: &mut [u8; ZRAM_PAGE_SIZE], page_idx: usize) {
    let mut seed = 0x517C_C1B7_2722_0A95 ^ ((page_idx as u64) << 12);
    for i in 0..(dst.len() / 8) {
        seed = splitmix64(seed.wrapping_add(i as u64));
        dst[i * 8..(i + 1) * 8].copy_from_slice(&seed.to_le_bytes());
    }
}

struct ArenaHarness {
    _backing: Vec<u8>,
    hhdm: u64,
    alloc: Box<BitmapFrameAllocator>,
    plat: Box<MockPlatform>,
}

impl ArenaHarness {
    fn new(usable_frames: usize) -> Self {
        let total_frames = usable_frames + 8;
        let mut backing = vec![0u8; total_frames * ZRAM_PAGE_SIZE];
        let hhdm = backing.as_mut_ptr() as u64;
        let regions = [MemoryRegion {
            base: ZRAM_PAGE_SIZE as u64,
            len: (usable_frames * ZRAM_PAGE_SIZE) as u64,
            kind: MemoryKind::Usable,
            _pad: 0,
        }];
        let alloc = Box::new(
            unsafe { BitmapFrameAllocator::init(&regions, hhdm, ZRAM_PAGE_SIZE) }
                .expect("init BitmapFrameAllocator"),
        );
        let plat = Box::new(MockPlatform);
        Self {
            _backing: backing,
            hhdm,
            alloc,
            plat,
        }
    }

    fn bind(&mut self) {
        MOCK_PT.lock().clear();
        let dev_ptr = (&mut *self.plat as *mut MockPlatform) as usize;
        let alloc_ptr = (&mut *self.alloc as *mut BitmapFrameAllocator) as usize;
        configure_runtime_for_test(dev_ptr, alloc_ptr, self.hhdm, None);
    }
}

impl Drop for ArenaHarness {
    fn drop(&mut self) {
        clear_runtime_test_pointers();
        MOCK_PT.lock().clear();
    }
}

#[test]
fn test_live_fault_2_5x_ram_oversubscription_roundtrip() {
    let _g = TEST_LOCK.lock();
    let mut h = ArenaHarness::new(128);
    h.bind();

    let mut cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);
    cfg.low_watermark_pct = 55;
    cfg.high_watermark_pct = 70;
    cfg.emergency_watermark_pct = 88;
    cfg.min_swap_batch_pages = 8;
    set_live_reclaim_policy(cfg);

    // 128 physical frames -> map & fault 320 pages = 2.5x RAM oversubscription!
    let total_pages = 320usize;
    let base_va = 0x2000_0000u64;
    let end_va = base_va + (total_pages as u64) * DEMAND_PAGE_SIZE;
    test_register_demand_vma(DemandVma::new_anon(base_va, end_va, PROT_R | PROT_W), None).unwrap();

    for p in 0..total_pages {
        let va = base_va + (p as u64) * DEMAND_PAGE_SIZE;
        let res =
            handle_user_page_fault::<MockArch, MockPlatform>(va, 0x40_1000, true, false, false);
        assert_eq!(res, UserFaultResolution::DemandMapped, "fault failed at page {p}");
        let pa = MOCK_PT.lock().get(&va).expect("page mapped").0;
        let slice = unsafe { &mut *((h.hhdm + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
        match p % 5 {
            0 => slice.fill(0),
            4 => fill_incompressible_4k(slice, p),
            _ => fill_compressible_4k(slice, p),
        }
    }

    let stats = live_reclaim_stats();
    assert!(stats.reclaim_passes > 0, "expected live reclaim passes");
    assert!(stats.zram_evictions > 0, "expected DinoZRam compressions");
    assert!(stats.zero_evictions > 0, "expected zero-page elisions");
    assert!(stats.swap_dma_slabs_flushed > 0, "expected 64 KiB SwapDma slabs");
    assert!(stats.swap_dma_pages_offloaded > 0, "expected offloaded swap pages");

    // Verify all 320 pages (2.5x RAM) re-fault back transparently with byte-exact content!
    let mut expected = [0u8; ZRAM_PAGE_SIZE];
    for p in (0..total_pages).rev() {
        let va = base_va + (p as u64) * DEMAND_PAGE_SIZE;
        if MOCK_PT.lock().get(&va).is_none() {
            let res = handle_user_page_fault::<MockArch, MockPlatform>(
                va, 0x40_2000, false, false, false,
            );
            assert_eq!(
                res,
                UserFaultResolution::DemandMapped,
                "refault failed at page {p}"
            );
        }
        let pa = MOCK_PT.lock().get(&va).expect("page present on verify").0;
        let got = unsafe { &*((h.hhdm + pa.as_u64()) as *const [u8; ZRAM_PAGE_SIZE]) };
        match p % 5 {
            0 => expected.fill(0),
            4 => fill_incompressible_4k(&mut expected, p),
            _ => fill_compressible_4k(&mut expected, p),
        }
        assert_eq!(
            got, &expected,
            "byte mismatch after 2.5x oversub reclaim at page {p}"
        );
    }

    let after = live_reclaim_stats();
    assert!(
        after.swap_dma_fault_ins > 0 || after.zram_fault_ins > 0,
        "expected compressed/swapped fault-ins during 2.5x verification"
    );
}

#[test]
fn test_live_fault_aead_tamper_terminates_process() {
    let _g = TEST_LOCK.lock();
    let mut h = ArenaHarness::new(128);
    h.bind();

    let mut cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);
    cfg.low_watermark_pct = 50;
    cfg.high_watermark_pct = 65;
    cfg.emergency_watermark_pct = 85;
    cfg.min_swap_batch_pages = 8;
    set_live_reclaim_policy(cfg);

    let total_pages = 256usize;
    let base_va = 0x3000_0000u64;
    test_register_demand_vma(
        DemandVma::new_anon(
            base_va,
            base_va + (total_pages as u64) * DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
        ),
        None,
    )
    .unwrap();

    for p in 0..total_pages {
        let va = base_va + (p as u64) * DEMAND_PAGE_SIZE;
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(va, 0x40_1000, true, false, false),
            UserFaultResolution::DemandMapped
        );
        let pa = MOCK_PT.lock().get(&va).unwrap().0;
        let slice = unsafe { &mut *((h.hhdm + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
        if p % 3 == 0 {
            fill_incompressible_4k(slice, p);
        } else {
            fill_compressible_4k(slice, p);
        }
    }

    let mut tampered_va = None;
    for p in 0..total_pages {
        let va = base_va + (p as u64) * DEMAND_PAGE_SIZE;
        if MOCK_PT.lock().get(&va).is_none() && test_tamper_live_swap_slab(1, va) {
            tampered_va = Some(va);
            break;
        }
    }
    let va = tampered_va.expect("expected at least one swapped page");
    let res = handle_user_page_fault::<MockArch, MockPlatform>(va, 0x40_2000, false, false, false);
    assert_eq!(
        res,
        UserFaultResolution::Terminate {
            errno: Errno::Fault as isize
        }
    );
    assert_eq!(live_reclaim_stats().aead_tamper_kills, 1);
}

#[test]
fn test_live_unmap_retires_zram_and_swap_entries() {
    let _g = TEST_LOCK.lock();
    let mut h = ArenaHarness::new(96);
    h.bind();

    let mut cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);
    cfg.low_watermark_pct = 50;
    cfg.high_watermark_pct = 65;
    cfg.min_swap_batch_pages = 8;
    set_live_reclaim_policy(cfg);

    let len = 192 * DEMAND_PAGE_SIZE;
    let va = kernel_core::syscall::syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0,
        len,
        (PROT_R | PROT_W) as u64,
        0x22,
        0,
        0,
    ) as u64;
    assert!(va >= 0x1000_0000);

    for p in 0..192usize {
        let pva = va + (p as u64) * DEMAND_PAGE_SIZE;
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(pva, 0x40_1000, true, false, false),
            UserFaultResolution::DemandMapped
        );
        let pa = MOCK_PT.lock().get(&pva).unwrap().0;
        let slice = unsafe { &mut *((h.hhdm + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
        if p % 3 == 0 {
            fill_incompressible_4k(slice, p);
        } else {
            fill_compressible_4k(slice, p);
        }
    }

    let rc = kernel_core::syscall::syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::VmoUnmap as u64,
        va,
        len,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(va, 0x40_2000, false, false, false),
        UserFaultResolution::Terminate {
            errno: Errno::Fault as isize
        }
    );
}

#[test]
fn test_wear_throttling_policy_in_live_reclaim() {
    let _g = TEST_LOCK.lock();
    let mut h = ArenaHarness::new(128);
    h.bind();

    let mut cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Sdmmc);
    cfg.power_mode = PowerMode::Saver;
    cfg.low_watermark_pct = 55;
    cfg.high_watermark_pct = 75;
    cfg.emergency_watermark_pct = 99;
    set_live_reclaim_policy(cfg);

    let total_pages = 144usize;
    let base_va = 0x4000_0000u64;
    test_register_demand_vma(
        DemandVma::new_anon(
            base_va,
            base_va + (total_pages as u64) * DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
        ),
        None,
    )
    .unwrap();

    for p in 0..total_pages {
        let va = base_va + (p as u64) * DEMAND_PAGE_SIZE;
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(va, 0x40_1000, true, false, false),
            UserFaultResolution::DemandMapped
        );
        let pa = MOCK_PT.lock().get(&va).unwrap().0;
        let slice = unsafe { &mut *((h.hhdm + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
        if p % 3 == 0 {
            fill_incompressible_4k(slice, p);
        } else {
            fill_compressible_4k(slice, p);
        }
    }

    let stats = live_reclaim_stats();
    assert!(
        stats.zram_evictions > 0,
        "expected DinoZRam compression under wear throttling"
    );
    assert_eq!(
        stats.swap_dma_slabs_flushed, 0,
        "expected Sdmmc + Saver mode to throttle flash writes below Emergency"
    );
    assert!(
        stats.swap_throttled_for_wear > 0,
        "expected wear-throttled counter increment"
    );
}

#[test]
fn test_gnu_relro_vmo_protect_never_drops_relocations_as_clean_file() {
    let _g = TEST_LOCK.lock();
    let mut h = ArenaHarness::new(128);
    h.bind();

    let mut cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);
    cfg.low_watermark_pct = 55;
    cfg.high_watermark_pct = 70;
    cfg.emergency_watermark_pct = 88;
    cfg.min_swap_batch_pages = 8;
    set_live_reclaim_policy(cfg);

    let relro_va = 0x1040_5000u64;
    let relro_vma = DemandVma::new_aligned(
        relro_va,
        relro_va + DEMAND_PAGE_SIZE,
        0,
        0,
        DEMAND_PAGE_SIZE,
        PROT_R | PROT_W,
        77,
    );
    assert!(relro_vma.was_writable);
    assert!(!relro_vma.is_shared_ro);
    test_register_demand_vma(relro_vma, None).unwrap();

    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(relro_va, 0x40_1000, true, false, false),
        UserFaultResolution::DemandMapped
    );
    let relro_pa = MOCK_PT.lock().get(&relro_va).expect("relro mapped").0;
    let relocated_word = 0xDEAD_BEEF_CAFE_0042u64.to_le_bytes();
    {
        let slice = unsafe { &mut *((h.hhdm + relro_pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
        for chunk in slice.chunks_exact_mut(8) {
            chunk.copy_from_slice(&relocated_word);
        }
    }

    // Seal GNU_RELRO via VmoProtect (PROT_R): must retain `was_writable = true`!
    let rc = kernel_core::syscall::syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::VmoProtect as u64,
        relro_va,
        DEMAND_PAGE_SIZE,
        PROT_R as u64,
        1,
        0,
        0,
    );
    assert_eq!(rc, 0);

    // Apply heavy anonymous allocation pressure (>1.8x RAM) to trigger live reclaim sweeps.
    let anon_base = 0x2000_0000u64;
    let anon_pages = 240usize;
    test_register_demand_vma(
        DemandVma::new_anon(
            anon_base,
            anon_base + (anon_pages as u64) * DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
        ),
        None,
    )
    .unwrap();
    for p in 0..anon_pages {
        let va = anon_base + (p as u64) * DEMAND_PAGE_SIZE;
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(va, 0x40_1000, true, false, false),
            UserFaultResolution::DemandMapped
        );
        let pa = MOCK_PT.lock().get(&va).unwrap().0;
        let slice = unsafe { &mut *((h.hhdm + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
        fill_compressible_4k(slice, p);
    }

    let stats = live_reclaim_stats();
    assert_eq!(
        stats.clean_file_drops, 0,
        "GNU_RELRO page must NEVER be evicted via clean_file_drops"
    );

    // If relro_va remained resident OR compressed/faulted back in, relocated bytes must be 100% intact.
    if MOCK_PT.lock().get(&relro_va).is_none() {
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(
                relro_va, 0x40_2000, false, false, false
            ),
            UserFaultResolution::DemandMapped
        );
    }
    let (final_pa, final_flags) = *MOCK_PT.lock().get(&relro_va).expect("relro accessible");
    assert!(!final_flags.writable && !final_flags.executable);
    let actual = unsafe { &*((h.hhdm + final_pa.as_u64()) as *const [u8; ZRAM_PAGE_SIZE]) };
    for chunk in actual.chunks_exact(8) {
        assert_eq!(chunk, &relocated_word, "GNU_RELRO relocation wiped!");
    }
}

fn fill_moderate_compressible_4k(dst: &mut [u8; ZRAM_PAGE_SIZE], page_idx: usize) {
    let mut seed = 0xD1A0_AE05_1234_5678u64 ^ ((page_idx as u64) << 16);
    for w in 0..64 {
        seed = splitmix64(seed.wrapping_add(w as u64));
        dst[w * 8..(w + 1) * 8].copy_from_slice(&seed.to_le_bytes());
    }
    for rep in 1..8 {
        dst.copy_within(0..512, rep * 512);
    }
}

#[test]
fn test_bounded_zpool_drain_with_zero_encrypted_swap_extents() {
    let _g = TEST_LOCK.lock();
    let mut h = ArenaHarness::new(128);
    h.bind();

    let mut cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);
    cfg.low_watermark_pct = 55;
    cfg.high_watermark_pct = 70;
    cfg.emergency_watermark_pct = 88;
    cfg.base_zram_max_pct = 5;
    cfg.min_swap_batch_pages = 8;
    set_live_reclaim_policy(cfg);

    // Moderate-entropy compressible + zero pages -> zero incompressible extents created, yet
    // ZPool fills past its 32 KiB soft limit and drains cleanly in 64 KiB SwapDma slabs
    // across 2.5x oversubscription.
    let total_pages = 320usize;
    let base_va = 0x5000_0000u64;
    test_register_demand_vma(
        DemandVma::new_anon(
            base_va,
            base_va + (total_pages as u64) * DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
        ),
        None,
    )
    .unwrap();

    for p in 0..total_pages {
        let va = base_va + (p as u64) * DEMAND_PAGE_SIZE;
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(va, 0x40_1000, true, false, false),
            UserFaultResolution::DemandMapped
        );
        let pa = MOCK_PT.lock().get(&va).unwrap().0;
        let slice = unsafe { &mut *((h.hhdm + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
        if p % 4 == 0 {
            slice.fill(0);
        } else {
            fill_moderate_compressible_4k(slice, p);
        }
    }

    let stats = live_reclaim_stats();
    assert!(stats.zram_evictions > 0);
    assert!(stats.zero_evictions > 0);
    assert!(stats.swap_dma_slabs_flushed > 0);
    assert!(stats.swap_dma_pages_offloaded >= 16);

    let mut expected = [0u8; ZRAM_PAGE_SIZE];
    for p in 0..total_pages {
        let va = base_va + (p as u64) * DEMAND_PAGE_SIZE;
        if MOCK_PT.lock().get(&va).is_none() {
            assert_eq!(
                handle_user_page_fault::<MockArch, MockPlatform>(
                    va, 0x40_2000, false, false, false
                ),
                UserFaultResolution::DemandMapped
            );
        }
        let pa = MOCK_PT.lock().get(&va).unwrap().0;
        let got = unsafe { &*((h.hhdm + pa.as_u64()) as *const [u8; ZRAM_PAGE_SIZE]) };
        if p % 4 == 0 {
            expected.fill(0);
        } else {
            fill_moderate_compressible_4k(&mut expected, p);
        }
        assert_eq!(got, &expected, "mismatch at page {p}");
    }
}

#[test]
fn test_executable_fault_in_flushes_icache_across_zram_and_swap_dma() {
    let _g = TEST_LOCK.lock();
    let mut h = ArenaHarness::new(128);
    h.bind();
    ICACHE_FLUSHES.lock().clear();

    let mut cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);
    cfg.low_watermark_pct = 55;
    cfg.high_watermark_pct = 70;
    cfg.emergency_watermark_pct = 88;
    cfg.base_zram_max_pct = 5;
    cfg.min_swap_batch_pages = 8;
    set_live_reclaim_policy(cfg);

    let jit_pages = 24usize;
    let jit_base = 0x1800_0000u64;
    test_register_demand_vma(
        DemandVma::new_anon(
            jit_base,
            jit_base + (jit_pages as u64) * DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
        ),
        None,
    )
    .unwrap();

    for p in 0..jit_pages {
        let va = jit_base + (p as u64) * DEMAND_PAGE_SIZE;
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(va, 0x40_1000, true, false, false),
            UserFaultResolution::DemandMapped
        );
        let pa = MOCK_PT.lock().get(&va).unwrap().0;
        let slice = unsafe { &mut *((h.hhdm + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
        if p % 4 == 0 {
            slice.fill(0);
        } else if p % 2 == 0 {
            fill_incompressible_4k(slice, p);
        } else {
            fill_moderate_compressible_4k(slice, p);
        }
    }

    assert_eq!(
        kernel_core::syscall::syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::VmoProtect as u64,
            jit_base,
            (jit_pages as u64) * DEMAND_PAGE_SIZE,
            (PROT_R | PROT_X) as u64,
            1,
            0,
            0,
        ),
        0
    );

    // Apply heavy anonymous pressure so JIT pages evict into ZRAM/Zero/SwapDMA.
    let anon_base = 0x6000_0000u64;
    let anon_pages = 260usize;
    test_register_demand_vma(
        DemandVma::new_anon(
            anon_base,
            anon_base + (anon_pages as u64) * DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
        ),
        None,
    )
    .unwrap();
    for p in 0..anon_pages {
        let va = anon_base + (p as u64) * DEMAND_PAGE_SIZE;
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(va, 0x40_1000, true, false, false),
            UserFaultResolution::DemandMapped
        );
        let pa = MOCK_PT.lock().get(&va).unwrap().0;
        let slice = unsafe { &mut *((h.hhdm + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
        fill_moderate_compressible_4k(slice, p);
    }

    let evicted_vas: Vec<u64> = (0..jit_pages)
        .map(|p| jit_base + (p as u64) * DEMAND_PAGE_SIZE)
        .filter(|va| MOCK_PT.lock().get(va).is_none())
        .collect();
    assert!(
        !evicted_vas.is_empty(),
        "expected executable JIT pages to be evicted under pressure"
    );

    ICACHE_FLUSHES.lock().clear();
    for &va in &evicted_vas {
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(va, va, false, true, false),
            UserFaultResolution::DemandMapped
        );
        let flags = MOCK_PT.lock().get(&va).expect("refaulted JIT page mapped").1;
        assert!(flags.executable && !flags.writable);
    }

    let flushes = ICACHE_FLUSHES.lock();
    for &va in &evicted_vas {
        assert!(
            flushes.contains(&(va, DEMAND_PAGE_SIZE as usize)),
            "missing flush_icache_range for executable refault at {va:#x}"
        );
    }
}
