//! Integration tests for `dinoforgeos-pr1.4`:
//! Verifies that hardcoded kernel limits (network sockets/RX/TX/OOO/ARP/IO-chunk,
//! IPC tables, user stack & VMA slabs, scheduler tasks/quantum/latency invariants,
//! and DinoZRam percentage caps/bypass/batch) dynamically expand & adjust live via
//! `sysconfig_rt::apply_verified_blob` without reboot while preserving schema &
//! security invariants.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use kernel_core::demand_elf::{
    DemandAddressSpace, DemandVma, EvictAnonOutcome, PROT_R, PROT_W, PageBacking, ZramPager,
    evict_cold_anon_batch,
};
use kernel_core::mm::zram::{PortableZramSimd, ZRAM_PAGE_SIZE, ZramError, ZramSwapCache};
use kernel_core::net_runtime::{net_io_chunk_limit, net_slab_telemetry, pump_live_vpp_burst_on_nic};
use kernel_core::sched::{
    CoreTopology, IRQ_HARD_LATENCY_CEILING_NS, KernelSchedCtx, PREEMPT_GRACE_HARD_CEILING_NS,
};
use kernel_core::state::{SCHEDULER, clear_runtime_test_pointers, configure_runtime_for_test};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::ipc::{
    clear_ipc_tables_for_test, ipc_allocated_slots, ipc_slab_limits, test_set_active_pid,
};
use kernel_core::syscall::syscall_dispatch;
use kernel_core::sysconfig_rt::{
    self, SysConfigVerifyError, current_arp_cache_limit, current_max_demand_vmas,
    current_user_stack_pages, current_zram_policy, set_system_ram_bytes, verify_candidate_blob,
};
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MemoryType, MsiConfig, PageFlags,
    PageSize, PageTable, PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext,
    TimerInfo, VirtAddr, VmRegions,
};
use kernel_net::nic::{NetDevice, NicOffloads};
use runtime_abi::BootInfo;
use runtime_abi::FingerprintMode;
use runtime_abi::sysconfig::SysConfigBlob;
use runtime_abi::syscall::{AF_INET, AF_UNIX, EPOLL_CLOEXEC, SOCK_NONBLOCK, SOCK_STREAM, SyscallNr};

static TEST_LOCK: SpinLock<()> = SpinLock::new(());
static MOCK_PTS: SpinLock<BTreeMap<u64, PhysAddr>> = SpinLock::new(BTreeMap::new());

#[derive(Clone, Copy)]
struct SlabTestCtx;
impl TaskContext for SlabTestCtx {
    fn empty() -> Self {
        Self
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
        Self
    }
}

#[derive(Clone, Copy)]
struct SlabTestPt;
impl PageTable for SlabTestPt {
    const LEVELS: usize = 4;
    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        _flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        MOCK_PTS.lock().insert(va.as_u64() & !0xFFF, pa);
        Ok(())
    }
    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        MOCK_PTS
            .lock()
            .remove(&(va.as_u64() & !0xFFF))
            .ok_or(HalError::NotMapped)
    }
    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        MOCK_PTS.lock().get(&(va.as_u64() & !0xFFF)).copied()
    }
    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self)
    }
    fn activate(&self) {}
    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
}

struct SlabTestArch;
impl Arch for SlabTestArch {
    type PageTable = SlabTestPt;
    type Context = SlabTestCtx;
    const NAME: &'static str = "x86_64";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;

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
        SlabTestPt
    }
    fn clear_lower_half(_pt: &mut Self::PageTable) {}
    fn init_traps_and_timer(_tick_hz: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "slab-test",
            timer_name: "slab-test",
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
        1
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
}

struct DummyBlk;
impl BlockDevice for DummyBlk {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        64
    }
    fn read_sector(&mut self, _lba: u64, _buf: &mut [u8]) -> Result<(), HalError> {
        Ok(())
    }
    fn write_sector(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), HalError> {
        Ok(())
    }
}

struct DummyInfo;
impl PlatformInfo for DummyInfo {
    const MACHINE_ID: &'static str = "slab-test";
    const TARGET_CPU: &'static str = "test-cpu";
    const NUM_CORES: usize = 4;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 0b1111;
    const USER_CORES_MASK: u64 = 0b1111;
    const ALLOW_EXCLUSIVE_PINNING: bool = false;
    const REBAR_SPARSE_APERTURE: bool = false;
    const VIRTUAL_MMIO_BRIDGE: bool = false;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct DummyPlatform(DummyBlk);
impl PlatformDevices for DummyPlatform {
    type Info = DummyInfo;
    type BootBlock = DummyBlk;
    fn init(_boot_info: &BootInfo) -> Self {
        Self(DummyBlk)
    }
    fn write_console(&mut self, _s: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.0)
    }
}

struct MockNic {
    rx_polls: usize,
}
impl NetDevice for MockNic {
    fn mac_addr(&self) -> [u8; 6] {
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]
    }
    fn offloads(&self) -> NicOffloads {
        NicOffloads(0)
    }
    fn tx_frame(&mut self, _frame: &[u8]) -> Result<(), HalError> {
        Ok(())
    }
    fn rx_poll(&mut self, _out: &mut [u8]) -> Result<Option<usize>, HalError> {
        self.rx_polls += 1;
        Ok(None)
    }
}

struct DummyFrameAlloc {
    deallocated: usize,
}
impl FrameAllocator for DummyFrameAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        None
    }
    fn alloc_contiguous(&mut self, _pages: usize) -> Option<PhysAddr> {
        None
    }
    fn dealloc_frame(&mut self, _frame: PhysAddr) {
        self.deallocated += 1;
    }
}

fn reset_env() {
    MOCK_PTS.lock().clear();
    sysconfig_rt::reset_for_test();
    configure_runtime_for_test(0, 0, 0, None);
    clear_ipc_tables_for_test();
    SCHEDULER
        .lock()
        .reset_with_topology(CoreTopology::new_for_cores(4, 0, 4, false));
    test_set_active_pid(1);
}

#[test]
fn live_net_slabs_expand_sockets_beyond_128_buffers_arp_and_io_chunk() {
    let _g = TEST_LOCK.lock();
    reset_env();

    assert_eq!(net_io_chunk_limit(), 65_536);
    assert_eq!(current_arp_cache_limit(), 32);
    assert_eq!(kernel_core::sysconfig_rt::current_net_slab_limits().max_sockets, 128);

    // Reject security downgrade and out-of-range fields cleanly.
    let mut bad_sec = SysConfigBlob::baseline_2g();
    bad_sec.header.generation = 2;
    bad_sec.security.enforce_wx = 0;
    bad_sec.seal_payload_sha256();
    assert!(matches!(
        verify_candidate_blob(
            &bad_sec,
            Some(&sysconfig_rt::read_active_blob()),
            32 << 30,
            true,
            None
        ),
        Err(SysConfigVerifyError::SchemaOrBounds(_))
    ));

    let mut bad_net = SysConfigBlob::baseline_2g();
    bad_net.header.generation = 2;
    bad_net.net.max_sockets = 999_999;
    bad_net.seal_payload_sha256();
    assert!(matches!(
        verify_candidate_blob(
            &bad_net,
            Some(&sysconfig_rt::read_active_blob()),
            32 << 30,
            true,
            None
        ),
        Err(SysConfigVerifyError::SchemaOrBounds(_))
    ));

    // Apply live tuned config without reboot.
    let ram = 32u64 << 30;
    set_system_ram_bytes(ram);
    let mut tuned = SysConfigBlob::baseline_2g();
    tuned.header.generation = 2;
    tuned.net.max_sockets = 320;
    tuned.net.tcp_rx_buf_bytes = 262_144;
    tuned.net.tcp_tx_buf_bytes = 131_072;
    tuned.net.udp_rx_buf_bytes = 131_072;
    tuned.net.ooo_seg_limit = 24;
    tuned.net.rx_batch_limit = 256;
    tuned.net.arp_cache_entries = 128;
    tuned.net.tcp_ecn_enabled = 1;
    tuned.seal_payload_sha256();
    assert!(tuned.validate_bounds_and_ram_with_release(ram, true).is_ok());

    let report = sysconfig_rt::apply_verified_blob::<SlabTestArch>(tuned, 0, 0, true, false)
        .expect("live swap must succeed");
    assert_eq!(report.generation, 2);
    assert_eq!(net_io_chunk_limit(), 262_144);
    assert_eq!(current_arp_cache_limit(), 128);

    // Open 160 AF_INET sockets via syscall (> static MAX_SOCKETS=128) without reboot.
    let mut caps = Vec::with_capacity(160);
    for _ in 0..160 {
        let rc = syscall_dispatch::<SlabTestArch, DummyPlatform>(
            SyscallNr::NetSocket as u64,
            AF_INET as u64,
            SOCK_STREAM as u64,
            0,
            0,
            0,
            0,
        );
        assert!(rc > 0, "socket above 128 must succeed cleanly: rc={rc}");
        caps.push(rc as u64);
    }

    let (arp_max, slot_count, slot150) = net_slab_telemetry(150);
    assert_eq!(arp_max, 128);
    assert!(slot_count >= 160);
    let (rx_cap, tx_cap, ooo_limit, ecn) = slot150.expect("slot 150 active");
    assert_eq!(rx_cap, 262_144);
    assert_eq!(tx_cap, 131_072);
    assert_eq!(ooo_limit, 24);
    assert!(ecn);

    let mut nic = MockNic { rx_polls: 0 };
    let _ = pump_live_vpp_burst_on_nic(&mut nic, 1_000);
    assert_eq!(nic.rx_polls, 1);

    for c in caps {
        assert_eq!(
            syscall_dispatch::<SlabTestArch, DummyPlatform>(
                SyscallNr::NetClose as u64,
                c,
                0,
                0,
                0,
                0,
                0,
            ),
            0
        );
    }

    reset_env();
    clear_runtime_test_pointers();
}

#[test]
fn live_ipc_slabs_lazy_allocate_and_expand_beyond_fixed_caps() {
    let _g = TEST_LOCK.lock();
    reset_env();

    let alloc_before = ipc_allocated_slots();
    assert_eq!(alloc_before, (0, 0, 0), "IPC tables must stay lazy before use");

    let ram = 16u64 << 30;
    set_system_ram_bytes(ram);
    let mut tuned = SysConfigBlob::baseline_2g();
    tuned.header.generation = 2;
    tuned.fs.max_open_fds = 4096;
    tuned.seal_payload_sha256();
    assert!(tuned.validate_bounds_and_ram_with_release(ram, true).is_ok());

    sysconfig_rt::apply_verified_blob::<SlabTestArch>(tuned, 0, 0, true, false).unwrap();
    assert_eq!(ipc_slab_limits(), (1024, 1024, 512));

    // Exceed old 256 eventfds -> 300 simultaneously live.
    let mut efds = Vec::with_capacity(300);
    for _ in 0..300 {
        let rc = syscall_dispatch::<SlabTestArch, DummyPlatform>(
            SyscallNr::EventFd as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        assert!(rc > 0, "eventfd >256 failed: {rc}");
        efds.push(rc as u64);
    }
    let alloc_after_efd = ipc_allocated_slots();
    assert!(alloc_after_efd.1 >= 300 && alloc_after_efd.1 <= 320);
    for fd in efds {
        let _ = syscall_dispatch::<SlabTestArch, DummyPlatform>(
            SyscallNr::FsClose as u64,
            fd,
            0,
            0,
            0,
            0,
            0,
        );
    }

    // Exceed old 128 epolls -> 160 simultaneously live.
    let mut eps = Vec::with_capacity(160);
    for _ in 0..160 {
        let rc = syscall_dispatch::<SlabTestArch, DummyPlatform>(
            SyscallNr::EpollCreate as u64,
            EPOLL_CLOEXEC as u64,
            0,
            0,
            0,
            0,
            0,
        );
        assert!(rc > 0, "epoll >128 failed: {rc}");
        eps.push(rc as u64);
    }
    assert!(ipc_allocated_slots().2 >= 160);
    for ep in eps {
        let _ = syscall_dispatch::<SlabTestArch, DummyPlatform>(
            SyscallNr::FsClose as u64,
            ep,
            0,
            0,
            0,
            0,
            0,
        );
    }

    // Exceed old 256 AF_UNIX sockets -> 280 simultaneously live.
    let mut usocks = Vec::with_capacity(280);
    for _ in 0..280 {
        let rc = syscall_dispatch::<SlabTestArch, DummyPlatform>(
            SyscallNr::NetSocket as u64,
            AF_UNIX as u64,
            (SOCK_STREAM | SOCK_NONBLOCK) as u64,
            0,
            0,
            0,
            0,
        );
        assert!(rc > 0, "AF_UNIX >256 failed: {rc}");
        usocks.push(rc as u64);
    }
    assert!(ipc_allocated_slots().0 >= 280);
    for us in usocks {
        let _ = syscall_dispatch::<SlabTestArch, DummyPlatform>(
            SyscallNr::NetClose as u64,
            us,
            0,
            0,
            0,
            0,
            0,
        );
    }

    reset_env();
    clear_runtime_test_pointers();
}

#[test]
fn live_sched_and_stack_slabs_expand_tasks_quantum_and_preserve_latency_ceilings() {
    let _g = TEST_LOCK.lock();
    reset_env();

    assert_eq!(current_user_stack_pages(4096), 2048);

    let ram = 32u64 << 30;
    set_system_ram_bytes(ram);
    let mut tuned = SysConfigBlob::baseline_2g();
    tuned.header.generation = 2;
    tuned.mm.user_stack_kb = 16_384; // 16 MiB
    tuned.mm.max_vmo_count = 8192;
    tuned.sched.max_tasks = 384;
    tuned.sched.max_threads = 768;
    tuned.sched.timeslice_us = 20_000; // 2 ticks at 10ms
    tuned.sched.grace_window_ns = 5_000_000; // 5 ms requested -> must clamp <= 50 us
    tuned.sched.wakeup_latency_us = 100; // 100 us requested -> must clamp <= 15 us IRQ ceiling
    tuned.sched.runqueue_depth_limit = 96;
    tuned.header.min_ram_bytes = tuned.estimate_ram_bytes();
    tuned.seal_payload_sha256();
    assert!(tuned.validate_bounds_and_ram_with_release(ram, true).is_ok());

    sysconfig_rt::apply_verified_blob::<SlabTestArch>(tuned, 0, 0, true, false).unwrap();

    assert_eq!(current_user_stack_pages(4096), 4096);
    assert_eq!(current_max_demand_vmas(), 8192 * 16);

    // DemandAddressSpace respects dynamic VMA ceiling from SysConfig.
    let mut aspace = DemandAddressSpace::new();
    aspace
        .add_vma(DemandVma::new_anon(0x2000_0000, 0x2000_4000, PROT_R | PROT_W))
        .unwrap();
    assert_eq!(aspace.vma_count(), 1);

    let mut sched = SCHEDULER.lock();
    sched.sync_from_sysconfig();
    assert_eq!(sched.task_capacity(), 768);
    assert_eq!(sched.default_quantum_ticks(), 2);
    assert!(
        sched.grace_window_ns() <= PREEMPT_GRACE_HARD_CEILING_NS,
        "grace window {} exceeded hard 50 us ceiling",
        sched.grace_window_ns()
    );
    assert!(
        sched.irq_hard_ceiling_ns() <= IRQ_HARD_LATENCY_CEILING_NS,
        "IRQ hard ceiling {} exceeded 15 us invariant",
        sched.irq_hard_ceiling_ns()
    );

    // Spawn 300 tasks (> fixed 256 MAX_TASKS) dynamically into extra_tasks.
    let qt = sched.default_quantum_ticks();
    for _ in 0..300 {
        sched
            .spawn_task(128, qt, 0b1111, KernelSchedCtx::empty_const())
            .expect("dynamic task slab > 256 must succeed");
    }
    assert!(sched.allocated_task_len() >= 300);
    assert_eq!(sched.active_task_count(), 300);
    drop(sched);

    reset_env();
    clear_runtime_test_pointers();
}

#[test]
fn live_zram_policy_enforces_ram_pct_cap_swap_batch_and_disabled_bypass() {
    let _g = TEST_LOCK.lock();
    reset_env();

    // 256 MiB minimum valid physical RAM with 5% ZRAM cap => ~12.8 MiB cap + 256 KiB batch (64 pages).
    let ram = 256u64 * 1024 * 1024;
    set_system_ram_bytes(ram);
    let mut cap_blob = SysConfigBlob::baseline_2g();
    cap_blob.header.generation = 2;
    cap_blob.mm.zram_enabled = 1;
    cap_blob.mm.zram_max_pct = 5;
    cap_blob.mm.swap_batch_kb = 256;
    cap_blob.net.max_sockets = 64;
    cap_blob.net.tcp_rx_buf_bytes = 65_536;
    cap_blob.net.tcp_tx_buf_bytes = 65_536;
    cap_blob.net.udp_rx_buf_bytes = 65_536;
    cap_blob.fs.max_open_fds = 512;
    cap_blob.fs.dcache_entries = 1024;
    cap_blob.fs.page_cache_mb = 8;
    cap_blob.sched.max_tasks = 128;
    cap_blob.sched.max_threads = 256;
    cap_blob.header.min_ram_bytes = cap_blob.estimate_ram_bytes();
    cap_blob.seal_payload_sha256();
    assert!(cap_blob.validate_bounds_and_ram_with_release(ram, true).is_ok());

    sysconfig_rt::apply_verified_blob::<SlabTestArch>(cap_blob, 0, 0, true, false).unwrap();

    let pol = current_zram_policy();
    assert!(pol.enabled);
    assert_eq!(pol.max_pct, 5);
    assert_eq!(pol.swap_batch_pages, 64);
    let expected_cap = ((ram as u128 * 5) / 100) as usize;
    assert_eq!(pol.max_bytes, expected_cap);

    let mut zram = ZramSwapCache::<PortableZramSimd>::new();
    zram.sync_policy_from_sysconfig();

    let mut page = [0u8; ZRAM_PAGE_SIZE];
    let mut lcg: u32 = 0x1357_9BDF;
    for b in page.iter_mut() {
        lcg = lcg.wrapping_mul(1664525).wrapping_add(1013904223);
        *b = (lcg >> 24) as u8;
    }
    let mut stored = 0usize;
    let mut hit_cap = false;
    for slot in 0..4096 {
        match zram.store_page(slot, &page) {
            Ok(_) => stored += 1,
            Err(ZramError::OutOfMemory) => {
                hit_cap = true;
                break;
            }
            Err(other) => panic!("unexpected ZRAM store error: {other:?}"),
        }
    }
    assert!(
        hit_cap,
        "ZRAM 5% cap must reject over-limit storage cleanly (stored={stored})"
    );
    assert!(stored > 0);
    drop(zram);

    // Generation 3: disable ZRAM live -> pager bypasses ZPool directly to encrypted swap
    // and respects `swap_batch_pages` = 4 (16 KiB).
    let mut off_blob = cap_blob;
    off_blob.header.generation = 3;
    off_blob.mm.zram_enabled = 0;
    off_blob.mm.zram_max_pct = 0;
    off_blob.mm.swap_batch_kb = 16;
    off_blob.header.min_ram_bytes = off_blob.estimate_ram_bytes();
    off_blob.seal_payload_sha256();
    assert!(off_blob.validate_bounds_and_ram_with_release(ram, true).is_ok());
    sysconfig_rt::apply_verified_blob::<SlabTestArch>(off_blob, 0, 0, true, false).unwrap();

    let off_pol = current_zram_policy();
    assert!(!off_pol.enabled);
    assert_eq!(off_pol.swap_batch_pages, 4);

    let mut pager = ZramPager::new();
    pager.sync_policy_from_sysconfig();
    assert_eq!(pager.swap_batch_pages(), 4);

    let mut mem_frames = vec![[0u8; 4096]; 16];
    let mut pt = SlabTestPt;
    let mut alloc = DummyFrameAlloc { deallocated: 0 };
    let mut evict_reqs = Vec::new();
    let mut aspace = DemandAddressSpace::new();
    aspace
        .add_vma(DemandVma::new_anon(
            0x3000_0000,
            0x3000_0000 + 16 * 4096,
            PROT_R | PROT_W,
        ))
        .unwrap();

    let rw_flags = PageFlags {
        readable: true,
        writable: true,
        executable: false,
        user: true,
        global: false,
        mem_type: MemoryType::NormalWriteBack,
    };
    for (i, frame) in mem_frames.iter_mut().enumerate() {
        for (j, b) in frame.iter_mut().enumerate() {
            *b = ((i * 19 + j) & 0xFF) as u8;
        }
        let va = 0x3000_0000 + (i as u64) * 4096;
        let pa = PhysAddr::new(frame.as_mut_ptr() as u64);
        pt.map(
            VirtAddr::new(va),
            pa,
            rw_flags,
            PageSize::Base,
            &mut alloc,
        )
        .unwrap();
        evict_reqs.push(va);
    }

    let outcomes = evict_cold_anon_batch::<SlabTestArch, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut alloc,
        0,
        &mut pager,
        &evict_reqs,
    )
    .expect("batch eviction must succeed");
    assert_eq!(
        outcomes.len(),
        4,
        "batch must clamp strictly to swap_batch_kb (4 pages)"
    );
    assert_eq!(alloc.deallocated, 4);
    for (idx, out) in outcomes.into_iter().enumerate() {
        assert!(matches!(out, EvictAnonOutcome::EncryptedSwapBypass));
        let va = 0x3000_0000 + (idx as u64) * 4096;
        assert!(matches!(
            aspace.page_backing(va),
            Some(PageBacking::EncryptedSwap(_))
        ));
    }
    assert_eq!(pager.zpool_stats().allocated_slab_bytes, 0);

    reset_env();
    clear_runtime_test_pointers();
}
