//! Integration tests for `dinoforgeos-ae0.4` (`kernel_core::mm::reclaim`):
//! - Strict 3-step reclamation order:
//!   1. Clean `VmoMapFile` pages drop first (0 I/O)
//!   2. Cold `Opportunistic`/`Background`/`InactiveTab` anonymous pages compress into `DinoZRam`
//!   3. `64 KiB` AEAD batch-DMA swap slabs offload ONLY above high-watermark
//! - `PowerClass` ordering (`Opportunistic` -> `Background` -> inactive tabs -> `Interactive`)
//!   with `Critical` (`sessiond`, `audio-universal`, kernel) pinned below `Emergency`
//! - Flash-wear & battery protection (`PowerMode::Saver`/`Ultra` and `StorageMediaKind::Sdmmc`)
//!   throttling SSD/SD writes and boosting in-RAM `DinoZRam` expansion

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use kernel_core::demand_elf::{
    DEMAND_PAGE_SIZE, DemandAddressSpace, DemandVma, PROT_R, PROT_W, PROT_X, PageBacking,
    ZramPager, resolve_user_fault,
};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::mm::reclaim::{
    MemoryPressureLevel, PowerClass, PowerMode, ReclaimActionKind, ReclaimCandidate,
    ReclaimPolicyConfig, ReclaimProcessEntry, StorageMediaKind, execute_reclaim_pass,
    plan_reclaim_order,
};
use kernel_core::mm::swap_dma::{
    EphemeralSwapKey, SWAP_SLAB_BYTES, SwapBlockTransport, SwapDmaEngine, SwapDmaError,
    SwapEntropyQuality, SwapEntropySource, SwapSlabBuffer,
};
use kernel_core::mm::zram::{PortableZramSimd, ZRAM_PAGE_SIZE};
use kernel_core::sync::SpinLock;
use kernel_hal::{
    Arch, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable, PhysAddr,
    SyscallHandler, TaskContext, TimerInfo, VirtAddr, VmRegions,
};
use runtime_abi::{MemoryKind, MemoryRegion};

static TEST_LOCK: SpinLock<()> = SpinLock::new(());
static MOCK_PTS: SpinLock<BTreeMap<u64, Vec<(u64, PhysAddr, PageFlags)>>> =
    SpinLock::new(BTreeMap::new());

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

struct MockArch;
impl Arch for MockArch {
    const NAME: &'static str = "mock-reclaim-arch";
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
        0x5555_6666_7777_8888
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

struct MockEntropy([u8; 32]);
impl SwapEntropySource for MockEntropy {
    fn sample_entropy(&mut self) -> Option<([u8; 32], SwapEntropyQuality)> {
        Some((self.0, SwapEntropyQuality::HardwareSeeded))
    }
}

struct MockSwapDisk {
    disk: Vec<u8>,
    write_cmds: usize,
    read_cmds: usize,
}

impl MockSwapDisk {
    fn new(sectors: usize) -> Self {
        Self {
            disk: vec![0u8; sectors * 512],
            write_cmds: 0,
            read_cmds: 0,
        }
    }
}

impl<PT: PageTable, FA: FrameAllocator> SwapBlockTransport<PT, FA> for MockSwapDisk {
    fn sector_size_bytes(&self) -> u32 {
        512
    }
    fn capacity_sectors(&self) -> u64 {
        (self.disk.len() / 512) as u64
    }
    fn write_slab_64k(
        &mut self,
        _caller_pid: u32,
        lba_start: u64,
        slab: &SwapSlabBuffer,
        _pt: &mut PT,
        _alloc: &mut FA,
        _hhdm_offset: u64,
        _slab_va: u64,
    ) -> Result<usize, SwapDmaError> {
        let off = (lba_start as usize) * 512;
        self.disk[off..off + SWAP_SLAB_BYTES].copy_from_slice(&slab.bytes);
        self.write_cmds += 1;
        Ok(1)
    }
    fn read_slab_64k(
        &mut self,
        _caller_pid: u32,
        lba_start: u64,
        slab: &mut SwapSlabBuffer,
        _pt: &mut PT,
        _alloc: &mut FA,
        _hhdm_offset: u64,
        _slab_va: u64,
    ) -> Result<usize, SwapDmaError> {
        let off = (lba_start as usize) * 512;
        slab.bytes.copy_from_slice(&self.disk[off..off + SWAP_SLAB_BYTES]);
        self.read_cmds += 1;
        Ok(1)
    }
}

#[repr(align(4096))]
struct AlignedArena<const N: usize>([u8; N]);

fn setup_phys_arena(
    arena: &mut AlignedArena<{ 512 * 1024 }>,
) -> (u64, BitmapFrameAllocator, usize) {
    let hhdm = arena.0.as_mut_ptr() as u64;
    let region = MemoryRegion {
        base: DEMAND_PAGE_SIZE,
        len: (arena.0.len() as u64) - DEMAND_PAGE_SIZE,
        kind: MemoryKind::Usable,
        _pad: 0,
    };
    let alloc = unsafe { BitmapFrameAllocator::init(&[region], hhdm, DEMAND_PAGE_SIZE as usize) }
        .expect("bitmap frame allocator");
    let init_free = alloc.free_frames();
    (hhdm, alloc, init_free)
}

fn fill_compressible_frame(hhdm: u64, pa: PhysAddr, tag: u8) {
    let slice = unsafe { core::slice::from_raw_parts_mut((hhdm + pa.as_u64()) as *mut u8, 4096) };
    for (i, b) in slice.iter_mut().enumerate() {
        *b = tag.wrapping_add((i & 0x0F) as u8);
    }
}

#[test]
fn clean_file_drops_first_then_power_class_priority_protecting_critical() {
    let cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);

    let candidates = vec![
        ReclaimCandidate {
            proc_idx: 0,
            pid: 10, // Critical sessiond / audio-universal
            power_class: PowerClass::Critical,
            is_inactive_tab: false,
            page_va: 0x0040_0000,
            prot_flags: PROT_R | PROT_W,
            cold_age_ticks: 999,
            is_clean_file_backed: false,
            is_resident: true,
            is_compressed_zpool: false,
        },
        ReclaimCandidate {
            proc_idx: 1,
            pid: 20, // Active Interactive UI
            power_class: PowerClass::Interactive,
            is_inactive_tab: false,
            page_va: 0x0050_0000,
            prot_flags: PROT_R | PROT_W,
            cold_age_ticks: 500,
            is_clean_file_backed: false,
            is_resident: true,
            is_compressed_zpool: false,
        },
        ReclaimCandidate {
            proc_idx: 2,
            pid: 30, // Inactive background browser tab
            power_class: PowerClass::Interactive,
            is_inactive_tab: true,
            page_va: 0x0060_0000,
            prot_flags: PROT_R | PROT_W,
            cold_age_ticks: 300,
            is_clean_file_backed: false,
            is_resident: true,
            is_compressed_zpool: false,
        },
        ReclaimCandidate {
            proc_idx: 3,
            pid: 40, // Background daemon
            power_class: PowerClass::Background,
            is_inactive_tab: false,
            page_va: 0x0070_0000,
            prot_flags: PROT_R | PROT_W,
            cold_age_ticks: 200,
            is_clean_file_backed: false,
            is_resident: true,
            is_compressed_zpool: false,
        },
        ReclaimCandidate {
            proc_idx: 4,
            pid: 50, // Opportunistic indexer
            power_class: PowerClass::Opportunistic,
            is_inactive_tab: false,
            page_va: 0x0080_0000,
            prot_flags: PROT_R | PROT_W,
            cold_age_ticks: 100,
            is_clean_file_backed: false,
            is_resident: true,
            is_compressed_zpool: false,
        },
        ReclaimCandidate {
            proc_idx: 1,
            pid: 20, // Interactive clean RO VmoMapFile page -> MUST drop before any anon compression!
            power_class: PowerClass::Interactive,
            is_inactive_tab: false,
            page_va: 0x0090_0000,
            prot_flags: PROT_R | PROT_X,
            cold_age_ticks: 10,
            is_clean_file_backed: true,
            is_resident: true,
            is_compressed_zpool: false,
        },
    ];

    // Below emergency (82% = High pressure): Critical is completely protected; order is:
    // 1. Clean file page (pid 20, 0x900000)
    // 2. Opportunistic anon (pid 50)
    // 3. Background anon (pid 40)
    // 4. InactiveTab anon (pid 30)
    // 5. Interactive anon (pid 20, 0x500000)
    let (dec_high, plan_high, protected_high) =
        plan_reclaim_order(&cfg, 82, &candidates, 10);
    assert_eq!(dec_high.pressure, MemoryPressureLevel::High);
    assert!(!dec_high.allow_critical);
    assert_eq!(protected_high, 1);
    assert_eq!(plan_high.len(), 5);

    assert_eq!(plan_high[0].action, ReclaimActionKind::DropCleanFile);
    assert_eq!(plan_high[0].candidate.page_va, 0x0090_0000);
    assert_eq!(plan_high[1].action, ReclaimActionKind::CompressToZram);
    assert_eq!(plan_high[1].candidate.power_class, PowerClass::Opportunistic);
    assert_eq!(plan_high[2].candidate.power_class, PowerClass::Background);
    assert!(plan_high[3].candidate.is_inactive_tab);
    assert_eq!(plan_high[4].candidate.power_class, PowerClass::Interactive);
    assert!(!plan_high[4].candidate.is_inactive_tab);

    // At Emergency (96%): Critical page is unlocked ONLY as last resort after all others.
    let (dec_emerg, plan_emerg, protected_emerg) =
        plan_reclaim_order(&cfg, 96, &candidates, 10);
    assert_eq!(dec_emerg.pressure, MemoryPressureLevel::Emergency);
    assert!(dec_emerg.allow_critical);
    assert_eq!(protected_emerg, 0);
    assert_eq!(plan_emerg.len(), 6);
    assert_eq!(plan_emerg[5].candidate.power_class, PowerClass::Critical);
}

#[test]
fn power_saver_ultra_and_switch_sdmmc_throttle_flash_swap_and_boost_zram() {
    // Balanced + NVMe at High pressure: allows 64 KiB batch-DMA swap.
    let nvme_balanced = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);
    let d_nvme_mod = nvme_balanced.evaluate(MemoryPressureLevel::Moderate);
    assert!(!d_nvme_mod.allow_flash_swap);
    let d_nvme_high = nvme_balanced.evaluate(MemoryPressureLevel::High);
    assert!(d_nvme_high.allow_flash_swap);
    assert!(!d_nvme_high.swap_throttled_for_wear_or_battery);

    // Saver / Ultra on NVMe at High pressure: throttles flash swap & expands ZRAM cap.
    for mode in [PowerMode::Saver, PowerMode::Ultra] {
        let mut cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);
        cfg.power_mode = mode;
        let dec = cfg.evaluate(MemoryPressureLevel::High);
        assert!(!dec.allow_flash_swap);
        assert!(dec.swap_throttled_for_wear_or_battery);
        assert!(dec.prefer_zram_expansion);
        assert_eq!(dec.effective_zram_max_pct, 40);
    }

    // Nintendo Switch 1 Sdmmc in Balanced/Performance at High pressure: protects SDMMC wear!
    for mode in [PowerMode::Performance, PowerMode::Balanced] {
        let mut cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Sdmmc);
        cfg.power_mode = mode;
        let dec_high = cfg.evaluate(MemoryPressureLevel::High);
        assert!(!dec_high.allow_flash_swap);
        assert!(dec_high.swap_throttled_for_wear_or_battery);
        assert!(dec_high.prefer_zram_expansion);
        assert!(dec_high.effective_zram_max_pct > cfg.base_zram_max_pct);

        // Emergency OOM override allows flash swap even on Sdmmc to avoid hard OOM crash.
        let dec_emerg = cfg.evaluate(MemoryPressureLevel::Emergency);
        assert!(dec_emerg.allow_flash_swap);
    }
}

#[test]
fn live_3_step_reclaim_executes_clean_file_zram_swap_dma_and_sdmmc_throttle() {
    let _g = TEST_LOCK.lock();
    MOCK_PTS.lock().clear();

    let mut arena = AlignedArena([0u8; 512 * 1024]);
    let (hhdm, mut alloc, init_free) = setup_phys_arena(&mut arena);

    let mut pt_crit = MockPt { id: 1 };
    let mut pt_bg = MockPt { id: 2 };
    let mut pt_opp = MockPt { id: 3 };

    let mut as_crit = DemandAddressSpace::new();
    let mut as_bg = DemandAddressSpace::new();
    let mut as_opp = DemandAddressSpace::new();

    // Critical sessiond/audio-universal: 2 anonymous RW pages (must stay pinned!).
    let crit_va = 0x0040_0000u64;
    as_crit
        .add_vma(DemandVma::new_anon(crit_va, crit_va + 2 * DEMAND_PAGE_SIZE, PROT_R | PROT_W))
        .unwrap();

    // Background daemon: 2 clean RO VmoMapFile pages + 8 anon RW pages.
    let bg_file_va = 0x0050_0000u64;
    let bg_anon_va = 0x0060_0000u64;
    as_bg
        .add_vma(DemandVma::new_aligned(
            bg_file_va,
            bg_file_va + 2 * DEMAND_PAGE_SIZE,
            0,
            2 * DEMAND_PAGE_SIZE,
            2 * DEMAND_PAGE_SIZE,
            PROT_R,
            701,
        ))
        .unwrap();
    as_bg
        .add_vma(DemandVma::new_anon(
            bg_anon_va,
            bg_anon_va + 8 * DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
        ))
        .unwrap();

    // Opportunistic indexer: 10 anon RW pages.
    let opp_va = 0x0070_0000u64;
    as_opp
        .add_vma(DemandVma::new_anon(opp_va, opp_va + 10 * DEMAND_PAGE_SIZE, PROT_R | PROT_W))
        .unwrap();

    let mut pager = ZramPager::<PortableZramSimd>::new();
    let mut read_fn = |_fid: u32, off: u64, dst: &mut [u8]| -> Result<usize, i64> {
        dst.fill(((off / 4096) as u8).wrapping_add(0x41));
        Ok(dst.len())
    };

    let mut candidates = Vec::new();
    for i in 0..2u64 {
        let va = crit_va + i * DEMAND_PAGE_SIZE;
        let f = resolve_user_fault::<MockArch, _, _, _, _>(
            &mut as_crit,
            &mut pt_crit,
            &mut alloc,
            hhdm,
            &mut pager,
            va,
            true,
            false,
            &mut read_fn,
        )
        .unwrap();
        fill_compressible_frame(hhdm, f.phys_addr, 0x10 + i as u8);
        candidates.push(ReclaimCandidate {
            proc_idx: 0,
            pid: 1,
            power_class: PowerClass::Critical,
            is_inactive_tab: false,
            page_va: va,
            prot_flags: PROT_R | PROT_W,
            cold_age_ticks: 900,
            is_clean_file_backed: false,
            is_resident: true,
            is_compressed_zpool: false,
        });
    }

    for i in 0..2u64 {
        let va = bg_file_va + i * DEMAND_PAGE_SIZE;
        resolve_user_fault::<MockArch, _, _, _, _>(
            &mut as_bg,
            &mut pt_bg,
            &mut alloc,
            hhdm,
            &mut pager,
            va,
            false,
            false,
            &mut read_fn,
        )
        .unwrap();
        candidates.push(ReclaimCandidate {
            proc_idx: 1,
            pid: 2,
            power_class: PowerClass::Background,
            is_inactive_tab: false,
            page_va: va,
            prot_flags: PROT_R,
            cold_age_ticks: 50,
            is_clean_file_backed: true,
            is_resident: true,
            is_compressed_zpool: false,
        });
    }

    for i in 0..8u64 {
        let va = bg_anon_va + i * DEMAND_PAGE_SIZE;
        let f = resolve_user_fault::<MockArch, _, _, _, _>(
            &mut as_bg,
            &mut pt_bg,
            &mut alloc,
            hhdm,
            &mut pager,
            va,
            true,
            false,
            &mut read_fn,
        )
        .unwrap();
        fill_compressible_frame(hhdm, f.phys_addr, 0x50 + i as u8);
        candidates.push(ReclaimCandidate {
            proc_idx: 1,
            pid: 2,
            power_class: PowerClass::Background,
            is_inactive_tab: false,
            page_va: va,
            prot_flags: PROT_R | PROT_W,
            cold_age_ticks: 400 + i,
            is_clean_file_backed: false,
            is_resident: true,
            is_compressed_zpool: false,
        });
    }

    for i in 0..10u64 {
        let va = opp_va + i * DEMAND_PAGE_SIZE;
        let f = resolve_user_fault::<MockArch, _, _, _, _>(
            &mut as_opp,
            &mut pt_opp,
            &mut alloc,
            hhdm,
            &mut pager,
            va,
            true,
            false,
            &mut read_fn,
        )
        .unwrap();
        fill_compressible_frame(hhdm, f.phys_addr, 0x90 + i as u8);
        candidates.push(ReclaimCandidate {
            proc_idx: 2,
            pid: 3,
            power_class: PowerClass::Opportunistic,
            is_inactive_tab: false,
            page_va: va,
            prot_flags: PROT_R | PROT_W,
            cold_age_ticks: 300 + i,
            is_clean_file_backed: false,
            is_resident: true,
            is_compressed_zpool: false,
        });
    }

    let mut entropy = MockEntropy([0xE3; 32]);
    let key = EphemeralSwapKey::generate::<MockArch, _>(&mut entropy, 1).unwrap();
    let mut swap_engine = SwapDmaEngine::<PortableZramSimd>::new(key, 0, 2048).unwrap();
    let mut swap_disk = MockSwapDisk::new(2048);

    // 1. On Switch SDMMC at High pressure (84%): drops 2 clean file + compresses 18 anon pages
    // into DinoZRam, throttles Step 3 SDMMC writes (`write_cmds == 0`), protects 2 Critical pages!
    let sdmmc_cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Sdmmc);
    let stats_sdmmc = {
        let mut procs = [
            ReclaimProcessEntry {
                pid: 1,
                power_class: PowerClass::Critical,
                is_inactive_tab: false,
                aspace: &mut as_crit,
                pt: &mut pt_crit,
            },
            ReclaimProcessEntry {
                pid: 2,
                power_class: PowerClass::Background,
                is_inactive_tab: false,
                aspace: &mut as_bg,
                pt: &mut pt_bg,
            },
            ReclaimProcessEntry {
                pid: 3,
                power_class: PowerClass::Opportunistic,
                is_inactive_tab: false,
                aspace: &mut as_opp,
                pt: &mut pt_opp,
            },
        ];
        execute_reclaim_pass::<MockArch, _, _, _, _, _>(
            &sdmmc_cfg,
            84,
            20,
            true,
            &mut procs,
            &candidates,
            &mut alloc,
            hhdm,
            &mut pager,
            Some((&mut swap_engine, &mut swap_disk, 99, 0x9000_0000)),
        )
        .unwrap()
    };
    assert_eq!(stats_sdmmc.clean_file_dropped, 2);
    assert_eq!(stats_sdmmc.zram_compressed, 18);
    assert_eq!(stats_sdmmc.frames_reclaimed, 20);
    assert_eq!(stats_sdmmc.critical_pages_protected, 2);
    assert_eq!(stats_sdmmc.swap_throttled_for_wear, 1);
    assert_eq!(swap_disk.write_cmds, 0);
    assert_eq!(pager.zpool_stats().live_objects, 18);
    // Only the 2 Critical pages remain resident!
    assert_eq!(alloc.free_frames(), init_free - 2);
    assert!(pt_crit.translate(VirtAddr::new(crit_va)).is_some());
    assert!(pt_crit.translate(VirtAddr::new(crit_va + DEMAND_PAGE_SIZE)).is_some());
    assert_eq!(
        as_bg.page_backing(bg_file_va),
        Some(PageBacking::CleanFileBacked)
    );

    // 2. Now run Step 3 above high-watermark on NVMe Balanced -> packs 18 compressed ZPool pages
    // into 1 single 64 KiB encrypted batch-DMA slab and frees all 18 ZPool entries!
    let nvme_cfg = ReclaimPolicyConfig::default_balanced(StorageMediaKind::Nvme);
    let stats_nvme = {
        let mut procs = [
            ReclaimProcessEntry {
                pid: 1,
                power_class: PowerClass::Critical,
                is_inactive_tab: false,
                aspace: &mut as_crit,
                pt: &mut pt_crit,
            },
            ReclaimProcessEntry {
                pid: 2,
                power_class: PowerClass::Background,
                is_inactive_tab: false,
                aspace: &mut as_bg,
                pt: &mut pt_bg,
            },
            ReclaimProcessEntry {
                pid: 3,
                power_class: PowerClass::Opportunistic,
                is_inactive_tab: false,
                aspace: &mut as_opp,
                pt: &mut pt_opp,
            },
        ];
        execute_reclaim_pass::<MockArch, _, _, _, _, _>(
            &nvme_cfg,
            84,
            0,
            true,
            &mut procs,
            &candidates,
            &mut alloc,
            hhdm,
            &mut pager,
            Some((&mut swap_engine, &mut swap_disk, 99, 0x9000_0000)),
        )
        .unwrap()
    };
    assert_eq!(stats_nvme.swap_dma_slabs_flushed, 1);
    assert_eq!(stats_nvme.swap_dma_pages_offloaded, 18);
    assert!(stats_nvme.zpool_bytes_freed > 0);
    assert_eq!(swap_disk.write_cmds, 1);
    assert_eq!(pager.zpool_stats().live_objects, 0);
    assert_eq!(pager.zpool_stats().allocated_slab_bytes, 0);
    assert_eq!(swap_engine.live_swapped_pages(), 18);

    // 3. Verify bit-exact recovery from swap DMA for offloaded Opportunistic page + clean file refault!
    let mut recovered = [0u8; ZRAM_PAGE_SIZE];
    swap_engine
        .swap_in_page(
            &mut swap_disk,
            3,
            opp_va + 4 * DEMAND_PAGE_SIZE,
            &mut recovered,
            0,
            &mut pt_opp,
            &mut alloc,
            hhdm,
            0x9000_0000,
        )
        .unwrap();
    for (i, &b) in recovered.iter().enumerate() {
        assert_eq!(b, (0x90u8 + 4).wrapping_add((i & 0x0F) as u8));
    }

    let refault = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut as_bg,
        &mut pt_bg,
        &mut alloc,
        hhdm,
        &mut pager,
        bg_file_va,
        false,
        false,
        &mut read_fn,
    )
    .unwrap();
    let f_bytes = unsafe {
        core::slice::from_raw_parts((hhdm + refault.phys_addr.as_u64()) as *const u8, 4096)
    };
    assert!(f_bytes.iter().all(|&b| b == 0x41));
}
