//! End-to-end tests for Kernel Live DVFS Governor, Boot `DramOppTable` loader,
//! proactive queue-lookahead interception, scheduler load telemetry, and Power syscalls.

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use kernel_core::power::{
    current_domain_freq_khz, init_from_boot_info_with_handoff, reset_power_for_test,
    set_eval_interval_ns_for_test, snapshot_power_state, tick_dvfs,
};
use kernel_core::sched::{CoreTopology, KernelSchedCtx};
use kernel_core::state::{clear_runtime_test_pointers, configure_runtime_for_test};
use kernel_core::{SCHEDULER, on_kernel_timer_tick, syscall_dispatch};
use kernel_dino_fs::DinoFs;
use kernel_driver_kit::power_crtp::{
    ClockDomain, DEFAULT_DVFS_BUS, record_driver_activity, record_pending_queue_hint,
    record_sched_load,
};
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{
    Errno, FS_OPEN_CREATE, FS_OPEN_WRITE, PowerStateAbi, SyscallNr,
};
use runtime_abi::{
    AbiSlice, BOOT_INFO_ABI_VERSION, BOOT_INFO_MAGIC, BootInfo, DRAM_OPP_FLAG_BOOT_ACTIVE,
    DRAM_OPP_FLAG_DOCKED_ONLY, DRAM_OPP_FLAG_TRAINED, DRAM_STEP_KHZ_133MHZ, DramOppEntry,
    DramOppTable, DramPlatformKind, EarlyUartKind, FingerprintMode, FirmwareTableKind,
    FramebufferInfo, write_raw_dram_opp_table,
};

static TEST_SERIAL: Mutex<()> = Mutex::new(());
static MOCK_NOW_NS: AtomicU64 = AtomicU64::new(100_000_000);

struct MockCtx;
impl TaskContext for MockCtx {
    fn empty() -> Self {
        Self
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
        Self
    }
}

struct MockPt;
impl PageTable for MockPt {
    const LEVELS: usize = 4;
    fn map(
        &mut self,
        _: VirtAddr,
        _: PhysAddr,
        _: PageFlags,
        _: PageSize,
        _: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        Ok(())
    }
    fn unmap(&mut self, _: VirtAddr) -> Result<PhysAddr, HalError> {
        Err(HalError::NotMapped)
    }
    fn translate(&self, _: VirtAddr) -> Option<PhysAddr> {
        None
    }
    fn clone_kernel_half(&self, _: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self)
    }
    fn activate(&self) {}
    fn flush_page_local(_: VirtAddr) {}
    fn flush_all_local() {}
}

struct MockArch;
impl Arch for MockArch {
    const NAME: &'static str = "aarch64";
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
    fn clear_lower_half(_: &mut Self::PageTable) {}
    fn init_traps_and_timer(_: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "mock-gic",
            timer_name: "mock-timer",
            tick_hz: 100,
            ticks_per_ms: 1,
        }
    }
    fn init_syscalls(_: SyscallHandler) {}
    fn allocate_msi(_: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0,
            data: vector as u32,
        }
    }
    fn cpu_id() -> CpuId {
        CpuId(0)
    }
    fn now_ns() -> u64 {
        MOCK_NOW_NS.load(Ordering::Relaxed)
    }
    fn timer_ticks() -> u64 {
        MOCK_NOW_NS.load(Ordering::Relaxed) / 10_000_000
    }
    fn enable_irqs() {}
    fn disable_irqs() {}
    fn halt_once() {}
    fn halt_loop() -> ! {
        loop {}
    }
    fn spin_hint() {}
    unsafe fn switch_context(_: *mut Self::Context, _: *const Self::Context) {}
    unsafe fn enter_userspace(_: u64, _: u64) -> isize {
        0
    }
    fn start_secondary_core(_: CpuId, _: u64) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
    fn set_user_tls(_: u64) {}
    fn get_user_tls() -> u64 {
        0
    }
    fn flush_icache_range(_: u64, _: usize) {}
    fn send_resched_ipi() {}
    fn arm_subtick_timer_ns(_: u64) {}
    fn register_timer_hook(_: fn()) {}
    fn register_resched_hook(_: fn()) {}
    fn exit_userspace(_: isize) -> ! {
        loop {}
    }
}

struct SwitchInfo;
impl PlatformInfo for SwitchInfo {
    const MACHINE_ID: &'static str = "nintendo-switch-1";
    const TARGET_CPU: &'static str = "cortex-a57";
    const NUM_CORES: usize = 4;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = false;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 0b0001;
    const USER_CORES_MASK: u64 = 0b1110;
    const ALLOW_EXCLUSIVE_PINNING: bool = true;
    const REBAR_SPARSE_APERTURE: bool = false;
    const VIRTUAL_MMIO_BRIDGE: bool = false;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = true;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = true;
}

struct MockBlock {
    sectors: Vec<[u8; 512]>,
    clock_khz: u32,
}

impl MockBlock {
    fn new(count: usize, clock_khz: u32) -> Self {
        Self {
            sectors: vec![[0u8; 512]; count],
            clock_khz,
        }
    }
}

impl BlockDevice for MockBlock {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        self.sectors.len() as u64
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        buf[..512].copy_from_slice(&self.sectors[idx]);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        self.sectors[idx].copy_from_slice(&buf[..512]);
        Ok(())
    }
    fn current_clock_khz(&self) -> u32 {
        self.clock_khz
    }
}

struct MockSwitchPlatform {
    console: String,
    block: MockBlock,
    power_modes: Vec<u8>,
    freq_updates: Vec<(u8, u32)>,
    gate_events: Vec<bool>,
    loaded_dram: Option<DramOppTable>,
}

impl MockSwitchPlatform {
    fn new() -> Self {
        Self {
            console: String::new(),
            block: MockBlock::new(4096, 50_000),
            power_modes: Vec::new(),
            freq_updates: Vec::new(),
            gate_events: Vec::new(),
            loaded_dram: None,
        }
    }
}

impl PlatformDevices for MockSwitchPlatform {
    type Info = SwitchInfo;
    type BootBlock = MockBlock;

    fn init(_: &BootInfo) -> Self {
        Self::new()
    }
    fn write_console(&mut self, s: &str) {
        self.console.push_str(s);
    }
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.block)
    }
    fn set_power_mode(&mut self, mode: u8) -> Result<(), HalError> {
        self.power_modes.push(mode);
        Ok(())
    }
    fn set_domain_freq_khz(&mut self, domain: u8, target_khz: u32) -> Result<u32, HalError> {
        self.freq_updates.push((domain, target_khz));
        if domain == ClockDomain::Storage as u8 {
            self.block.clock_khz = target_khz;
        }
        Ok(target_khz)
    }
    fn set_storage_clock_gated(&mut self, gated: bool) {
        self.gate_events.push(gated);
    }
    fn load_dram_opp_table(&mut self, table: &DramOppTable) {
        self.loaded_dram = Some(*table);
    }
}

fn make_boot_info(with_dram_handoff: bool) -> BootInfo {
    let mut bi = BootInfo {
        magic: BOOT_INFO_MAGIC,
        abi_version: BOOT_INFO_ABI_VERSION,
        struct_size: core::mem::size_of::<BootInfo>() as u32,
        hw_fingerprint: [0; 32],
        fingerprint_mode: FingerprintMode::Relaxed,
        fingerprint_matched: 1,
        _pad0: [0; 3],
        page_size: 4096,
        hhdm_offset: 0,
        kernel_phys_base: 0,
        kernel_virt_base: 0,
        kernel_size: 0,
        memory_map: AbiSlice::empty(),
        firmware_table_kind: FirmwareTableKind::None,
        _pad1: 0,
        firmware_table_phys: 0,
        has_framebuffer: 0,
        _pad2: [0; 7],
        framebuffer: FramebufferInfo::empty(),
        boot_volume_guid: [0; 16],
        initrd_phys_base: 0,
        initrd_size: 0,
        binpack_phys_base: 0,
        binpack_size: 0,
        early_uart_base: 0,
        early_uart_kind: EarlyUartKind::None,
        _pad3: 0,
    };
    if with_dram_handoff {
        bi.set_dram_opp_handoff();
    }
    bi
}

fn build_switch_dram_table() -> DramOppTable {
    let mut table = DramOppTable::new(
        DramPlatformKind::Tegra210Erista,
        0x03,
        4096,
        DRAM_STEP_KHZ_133MHZ,
    );
    for &(f, flags) in &[
        (204_000u32, DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_BOOT_ACTIVE),
        (408_000, DRAM_OPP_FLAG_TRAINED),
        (665_600, DRAM_OPP_FLAG_TRAINED),
        (800_000, DRAM_OPP_FLAG_TRAINED),
        (1_331_200, DRAM_OPP_FLAG_TRAINED),
        (1_600_000, DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_DOCKED_ONLY),
    ] {
        let mut e = DramOppEntry::zeroed();
        e.freq_khz = f;
        e.flags = flags;
        table.push_opp(e);
    }
    table.seal();
    table
}

#[test]
fn boot_loads_crc_sealed_dram_opp_table_and_rejects_corrupt_crc() {
    let _guard = TEST_SERIAL.lock().unwrap();
    reset_power_for_test();

    let table = build_switch_dram_table();
    let mut raw_buf = DramOppTable::new(DramPlatformKind::Unknown, 0, 0, 0);
    unsafe {
        write_raw_dram_opp_table((&mut raw_buf as *mut DramOppTable) as *mut u8, &table);
    }

    let boot_info = make_boot_info(true);
    let mut devs = MockSwitchPlatform::new();
    let loaded = init_from_boot_info_with_handoff(
        &boot_info,
        &mut devs,
        (&raw_buf as *const DramOppTable) as *const u8,
    );
    assert!(loaded, "valid CRC32 DramOppTable must load");
    assert_eq!(devs.loaded_dram, Some(table));
    assert!(
        devs.console
            .contains("[dram] DramOppTable loaded: platform=Tegra210Erista dram_id=3 trained=6/6 active=204000kHz"),
        "unexpected boot log: {}",
        devs.console
    );

    let snap = snapshot_power_state();
    assert_eq!(snap.dram_opp_count, 6);
    assert_eq!(snap.dram_platform, DramPlatformKind::Tegra210Erista as u8);
    assert_eq!(snap.dram_id, 3);
    assert_eq!(snap.domain_freq_khz[ClockDomain::DramEmc.idx()], 204_000);
    assert_eq!(snap.domain_freq_khz[ClockDomain::Storage.idx()], 50_000);

    // Corrupt a payload byte -> CRC32 must fail and static OPP defaults remain active.
    reset_power_for_test();
    raw_buf.entries[2].freq_khz ^= 0x1;
    let mut devs_bad = MockSwitchPlatform::new();
    let loaded_bad = init_from_boot_info_with_handoff(
        &boot_info,
        &mut devs_bad,
        (&raw_buf as *const DramOppTable) as *const u8,
    );
    assert!(!loaded_bad, "corrupt CRC DramOppTable must be rejected");
    assert!(devs_bad.loaded_dram.is_none());
    assert!(devs_bad.console.contains("[dram] WARN:"));
    assert_eq!(current_domain_freq_khz(ClockDomain::DramEmc), 800_000);
}

#[test]
fn proactive_queue_hint_prebursts_storage_and_dram_then_ramps_down_and_gates_sdclk() {
    let _guard = TEST_SERIAL.lock().unwrap();
    reset_power_for_test();

    let table = build_switch_dram_table();
    let mut raw_buf = table;
    raw_buf.seal();
    let boot_info = make_boot_info(true);
    let mut devs = MockSwitchPlatform::new();
    assert!(init_from_boot_info_with_handoff(
        &boot_info,
        &mut devs,
        (&raw_buf as *const DramOppTable) as *const u8,
    ));
    set_eval_interval_ns_for_test(1_000);

    // Proactive lookahead BEFORE storage dispatch -> immediate pre-burst on Storage & DramEmc.
    record_pending_queue_hint(ClockDomain::Storage, 8, 131_072);
    tick_dvfs(10_000, &mut devs);
    assert!(devs.freq_updates.contains(&(ClockDomain::Storage as u8, 204_000)));
    assert!(devs.freq_updates.contains(&(ClockDomain::DramEmc as u8, 1_331_200)));
    assert_eq!(current_domain_freq_khz(ClockDomain::Storage), 204_000);
    assert_eq!(current_domain_freq_khz(ClockDomain::DramEmc), 1_331_200);
    assert!(devs.gate_events.is_empty());

    // Queue drains -> sustained idle -> damped step-down and SDCLK gating.
    record_pending_queue_hint(ClockDomain::Storage, 0, 0);
    record_sched_load(0, 0, false, 4, 4);
    let mut now = 20_000u64;
    for _ in 0..24 {
        tick_dvfs(now, &mut devs);
        now += 10_000;
    }
    assert!(
        devs.gate_events.contains(&true),
        "idle storage must gate SDCLK"
    );
    assert_eq!(current_domain_freq_khz(ClockDomain::Storage), 25_000);
    assert_eq!(current_domain_freq_khz(ClockDomain::DramEmc), 204_000);
    assert_eq!(snapshot_power_state().storage_clock_gated, 1);

    // New storage activity immediately ungates and ramps up.
    record_driver_activity(ClockDomain::Storage, 65_536, 4);
    tick_dvfs(now + 10_000, &mut devs);
    assert_eq!(devs.gate_events.last(), Some(&false));
    assert_eq!(current_domain_freq_khz(ClockDomain::Storage), 204_000);
    assert_eq!(snapshot_power_state().storage_clock_gated, 0);
}

#[test]
fn power_syscalls_set_mode_get_state_and_dvfs_vote_work_end_to_end() {
    let _guard = TEST_SERIAL.lock().unwrap();
    reset_power_for_test();

    let table = build_switch_dram_table();
    let mut raw_buf = table;
    raw_buf.seal();
    let boot_info = make_boot_info(true);
    let mut devs = MockSwitchPlatform::new();
    assert!(init_from_boot_info_with_handoff(
        &boot_info,
        &mut devs,
        (&raw_buf as *const DramOppTable) as *const u8,
    ));
    set_eval_interval_ns_for_test(1_000);

    let dev_ptr = (&mut devs as *mut MockSwitchPlatform) as usize;
    configure_runtime_for_test(dev_ptr, 0, 0, None);
    MOCK_NOW_NS.store(500_000, Ordering::Relaxed);

    // PowerSetMode -> Turbo (4) forces immediate re-eval and ramps all domains to peak.
    let rc_turbo = syscall_dispatch::<MockArch, MockSwitchPlatform>(
        SyscallNr::PowerSetMode as u64,
        4,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc_turbo, 0);
    assert_eq!(devs.power_modes.last(), Some(&4));

    // PowerGetState copies PowerStateAbi into a valid user buffer.
    let mut out = PowerStateAbi::default();
    let rc_get = syscall_dispatch::<MockArch, MockSwitchPlatform>(
        SyscallNr::PowerGetState as u64,
        (&mut out as *mut PowerStateAbi) as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc_get, 0);
    assert_eq!(out.power_mode, 4);
    assert_eq!(out.dram_opp_count, 6);
    assert_eq!(out.domain_freq_khz[ClockDomain::Cpu.idx()], 1_785_000);
    assert_eq!(out.domain_freq_khz[ClockDomain::Storage.idx()], 204_000);
    assert!(out.transitions_total > 0);

    // Invalid PowerSetMode & bad PowerGetState pointers must fail cleanly.
    assert_eq!(
        syscall_dispatch::<MockArch, MockSwitchPlatform>(
            SyscallNr::PowerSetMode as u64,
            99,
            0,
            0,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockSwitchPlatform>(
            SyscallNr::PowerGetState as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        ),
        Errno::Fault as isize
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockSwitchPlatform>(
            SyscallNr::PowerGetState as u64,
            0xFFFF_8000_0000_0000,
            0,
            0,
            0,
            0,
            0,
        ),
        Errno::Fault as isize
    );

    // Switch to UltraSaver (0), ramp down, then apply DvfsVote floor on Storage.
    assert_eq!(
        syscall_dispatch::<MockArch, MockSwitchPlatform>(
            SyscallNr::PowerSetMode as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    for step in 1..=10u64 {
        tick_dvfs(600_000 + step * 10_000, &mut devs);
    }
    assert_eq!(current_domain_freq_khz(ClockDomain::Storage), 25_000);

    let rc_vote = syscall_dispatch::<MockArch, MockSwitchPlatform>(
        SyscallNr::DvfsVote as u64,
        0,
        ClockDomain::Storage as u64,
        204_000,
        0,
        0,
        0,
    );
    assert_eq!(rc_vote, 0);
    tick_dvfs(800_000, &mut devs);
    assert_eq!(current_domain_freq_khz(ClockDomain::Storage), 204_000);

    // Clear vote and validate bounds checks.
    assert_eq!(
        syscall_dispatch::<MockArch, MockSwitchPlatform>(
            SyscallNr::DvfsVote as u64,
            0,
            ClockDomain::Storage as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockSwitchPlatform>(
            SyscallNr::DvfsVote as u64,
            32,
            ClockDomain::Storage as u64,
            204_000,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockSwitchPlatform>(
            SyscallNr::DvfsVote as u64,
            0,
            99,
            204_000,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );

    clear_runtime_test_pointers();
}

#[test]
fn scheduler_timer_tick_feeds_dvfs_bus_and_write_cache_prebursts_storage() {
    let _guard = TEST_SERIAL.lock().unwrap();
    reset_power_for_test();

    let table = build_switch_dram_table();
    let mut raw_buf = table;
    raw_buf.seal();
    let boot_info = make_boot_info(true);
    let mut devs = MockSwitchPlatform::new();
    let fs = DinoFs::format(&mut devs.block, 1).expect("format DinoFs");
    assert!(init_from_boot_info_with_handoff(
        &boot_info,
        &mut devs,
        (&raw_buf as *const DramOppTable) as *const u8,
    ));
    set_eval_interval_ns_for_test(1_000);

    // Configure 4-core scheduler with all 4 cores active (including an RT task).
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(4, 1, 3, false));
        for prio in [220u8, 128, 128, 128] {
            let _ = sched.spawn_task(prio, 5, 0b1111, KernelSchedCtx::empty_const());
        }
        for cpu in 0..4u16 {
            assert!(sched.pick_next(cpu).is_some());
        }
    }

    let dev_ptr = (&mut devs as *mut MockSwitchPlatform) as usize;
    configure_runtime_for_test(dev_ptr, 0, 0, Some(fs));

    // Fire a live kernel timer tick -> scheduler publishes busy_pct=100 & urgent=true,
    // and registered DVFS hook immediately steps CPU to peak 1.785 GHz!
    MOCK_NOW_NS.store(200_000_000, Ordering::Relaxed);
    on_kernel_timer_tick::<MockArch>();
    let snap = DEFAULT_DVFS_BUS.snapshot_power_state();
    assert_eq!(snap.sched_busy_pct, 100);
    assert_eq!(snap.domain_freq_khz[ClockDomain::Cpu.idx()], 1_785_000);

    // Idle the scheduler and drain clocks down to minimum.
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(4, 1, 3, false));
    }
    for step in 1..=20u64 {
        MOCK_NOW_NS.store(200_000_000 + step * 20_000_000, Ordering::Relaxed);
        on_kernel_timer_tick::<MockArch>();
    }
    assert_eq!(current_domain_freq_khz(ClockDomain::Storage), 25_000);

    // Queue a 64 KiB write into FILE_WRITE_CACHE (before FsClose flushes to disk) ->
    // proactive queue hint must pre-burst Storage to 204 MHz before flush!
    let path = b"dvfs_burst.bin";
    let cap = syscall_dispatch::<MockArch, MockSwitchPlatform>(
        SyscallNr::FsOpen as u64,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_CREATE | FS_OPEN_WRITE,
        0,
        0,
        0,
    );
    assert!(cap >= 0, "FsOpen failed: {}", cap);
    let payload = vec![0xABu8; 65_536];
    let wr = syscall_dispatch::<MockArch, MockSwitchPlatform>(
        SyscallNr::FsWrite as u64,
        cap as u64,
        payload.as_ptr() as u64,
        payload.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(wr, payload.len() as isize);

    MOCK_NOW_NS.store(700_000_000, Ordering::Relaxed);
    on_kernel_timer_tick::<MockArch>();
    assert_eq!(
        current_domain_freq_khz(ClockDomain::Storage),
        204_000,
        "dirty write-back cache should proactively pre-burst Storage clock before flush"
    );

    // Close flushes & drains FILE_WRITE_CACHE -> clears pending hint -> idle ramps down again.
    let cl = syscall_dispatch::<MockArch, MockSwitchPlatform>(
        SyscallNr::FsClose as u64,
        cap as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(cl, 0);
    for step in 1..=20u64 {
        MOCK_NOW_NS.store(700_000_000 + step * 20_000_000, Ordering::Relaxed);
        on_kernel_timer_tick::<MockArch>();
    }
    assert_eq!(current_domain_freq_khz(ClockDomain::Storage), 25_000);
    assert_eq!(snapshot_power_state().storage_clock_gated, 1);

    clear_runtime_test_pointers();
}
