//! Integration tests for `dinoforgeos-36u.3`:
//! - Minimal-frame cooperative `YieldSafePoint` skipping SIMD save when lazy SIMD is clean
//! - Bounded `25 us` grace window + single `+15 us` verified critical-section extension (`<= 50 us` ceiling)
//! - Abuse-strike enforcement & grace revocation for uncooperative or fake-critical-section threads
//! - Exact `vruntime` chargeback fairness (`< 2%` skew across mixed workloads)
//! - Immediate hard preemption on RT/audio/UI hardware IRQ wakeup

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::cell::Cell;

use kernel_core::boot::kernel_trap_and_syscall_entry;
use kernel_core::elf_audit::{StaticSchedProfile, StaticWorkloadProfile};
use kernel_core::sched::{
    CoreTopology, PREEMPT_ABUSE_STRIKE_THRESHOLD, PREEMPT_GRACE_DEFAULT_NS,
    PREEMPT_GRACE_EXTENSION_NS, PREEMPT_GRACE_HARD_CEILING_NS, Scheduler, TaskState,
};
use kernel_core::state::{
    SCHEDULER, clear_runtime_test_pointers, configure_runtime_for_test, is_in_sched_user_thread,
    register_preempt_ops,
};
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::sched::{
    PREEMPT_CTL_ENABLED, PREEMPT_CTL_THROTTLED, PREEMPT_REQ_GRACE_EXPIRED, PREEMPT_REQ_HIGHER_PRIO,
    PREEMPT_REQ_NONE, PREEMPT_REQ_TIMESLICE_EXPIRED, PREEMPT_REQ_YIELD, PreemptControlPage,
    SCHED_CRIT_SPINLOCK, SchedCriticalRange, YIELD_SAFE_POINT_COOPERATIVE,
    YIELD_SAFE_POINT_EXIT_CRITICAL,
};
use runtime_abi::syscall::{Errno, SyscallNr};
use runtime_abi::{BootInfo, FingerprintMode};

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static MOCK_TICKS: AtomicU64 = AtomicU64::new(0);
static MOCK_NOW_NS: AtomicU64 = AtomicU64::new(0);
static LAZY_TRAP_ARMED: AtomicBool = AtomicBool::new(true);
static LAZY_SKIP_SWITCHES: AtomicU64 = AtomicU64::new(0);
static FULL_SIMD_SWITCHES: AtomicU64 = AtomicU64::new(0);

std::thread_local! {
    static TLS_CPU_ID: Cell<u32> = const { Cell::new(0) };
    static TLS_USER_TLS: Cell<u64> = const { Cell::new(0) };
}

#[derive(Clone, Copy, Default)]
struct MockLazyCtx {
    _tag: usize,
    _kstack_top: u64,
    simd_dirty: bool,
}

impl TaskContext for MockLazyCtx {
    fn empty() -> Self {
        Self {
            _tag: 0,
            _kstack_top: 0xFFFF_8000_0020_0000,
            simd_dirty: false,
        }
    }

    fn new_kernel_thread(_entry: fn(usize) -> !, arg: usize, stack_top: u64) -> Self {
        Self {
            _tag: arg,
            _kstack_top: stack_top.saturating_sub(1024),
            simd_dirty: false,
        }
    }

    fn simd_dirty(&self) -> bool {
        self.simd_dirty
    }

    fn set_simd_dirty(&mut self, dirty: bool) {
        self.simd_dirty = dirty;
    }
}

struct MockPt;
impl PageTable for MockPt {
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

struct MockLazyArch;
impl Arch for MockLazyArch {
    const NAME: &'static str = "aarch64";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;
    type PageTable = MockPt;
    type Context = MockLazyCtx;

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
    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "mock-irq",
            timer_name: "mock-timer",
            tick_hz,
            ticks_per_ms: 1000,
        }
    }
    fn init_syscalls(_handler: SyscallHandler) {}
    unsafe fn enter_userspace(_entry_va: u64, _user_sp: u64) -> isize {
        0
    }
    fn exit_userspace(_exit_code: isize) -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
    fn timer_ticks() -> u64 {
        MOCK_TICKS.load(Ordering::Relaxed)
    }
    fn now_ns() -> u64 {
        let override_ns = MOCK_NOW_NS.load(Ordering::Relaxed);
        if override_ns != 0 {
            override_ns
        } else {
            Self::timer_ticks().saturating_mul(10_000_000)
        }
    }
    fn allocate_msi(_target: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(_old: *mut Self::Context, _new: *const Self::Context) {
        FULL_SIMD_SWITCHES.fetch_add(1, Ordering::Relaxed);
    }
    fn simd_lazy_trapping_supported() -> bool {
        true
    }
    fn arm_lazy_simd_trap() {
        LAZY_TRAP_ARMED.store(true, Ordering::Release);
    }
    fn disarm_lazy_simd_trap() {
        LAZY_TRAP_ARMED.store(false, Ordering::Release);
    }
    fn is_lazy_simd_trap_armed() -> bool {
        LAZY_TRAP_ARMED.load(Ordering::Acquire)
    }
    unsafe fn switch_context_lazy(
        _old: *mut Self::Context,
        _new: *const Self::Context,
        old_simd_dirty: bool,
        new_simd_dirty: bool,
    ) {
        if !old_simd_dirty && !new_simd_dirty {
            LAZY_SKIP_SWITCHES.fetch_add(1, Ordering::Relaxed);
        } else {
            FULL_SIMD_SWITCHES.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn cpu_id() -> CpuId {
        CpuId(TLS_CPU_ID.with(|c| c.get()))
    }
    fn set_user_tls(base: u64) {
        TLS_USER_TLS.with(|t| t.set(base));
    }
    fn get_user_tls() -> u64 {
        TLS_USER_TLS.with(|t| t.get())
    }
    fn disable_irqs() {}
    fn enable_irqs() {}
    fn halt_once() {}
    fn halt_loop() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
    fn spin_hint() {}
}

struct MockInfo;
impl PlatformInfo for MockInfo {
    const MACHINE_ID: &'static str = "mock-sched";
    const TARGET_CPU: &'static str = "aarch64";
    const NUM_CORES: usize = 4;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Off;
    const KERNEL_CORES_MASK: u64 = 0b0001;
    const USER_CORES_MASK: u64 = 0b1110;
    const ALLOW_EXCLUSIVE_PINNING: bool = true;
    const REBAR_SPARSE_APERTURE: bool = false;
    const VIRTUAL_MMIO_BRIDGE: bool = false;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct MockDevs;
struct MockBlk;
impl BlockDevice for MockBlk {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        0
    }
    fn read_sector(&mut self, _lba: u64, _buf: &mut [u8]) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
    fn write_sector(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
}
impl PlatformDevices for MockDevs {
    type Info = MockInfo;
    type BootBlock = MockBlk;
    fn init(_boot_info: &BootInfo) -> Self {
        Self
    }
    fn write_console(&mut self, _s: &str) {}
}

fn test_topo() -> CoreTopology {
    CoreTopology::new_for_cores(4, 0b0001, 0b1110, true)
}

fn noop_trampoline(_arg: usize) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

fn profile_with_crit_range(start_pc: u64, end_pc: u64, kind: StaticWorkloadProfile) -> StaticSchedProfile {
    let mut prof = StaticSchedProfile::empty(183);
    prof.profile = kind;
    prof.sched_section_valid = true;
    prof.has_sched_section = true;
    prof.crit_range_count = 1;
    prof.crit_ranges[0] = SchedCriticalRange::new(start_pc, end_pc, SCHED_CRIT_SPINLOCK, 200);
    prof
}

#[test]
fn cooperative_yield_safe_point_skips_simd_save_when_lazy_simd_clean() {
    let _guard = TEST_LOCK.lock().unwrap();
    LAZY_TRAP_ARMED.store(true, Ordering::SeqCst);
    LAZY_SKIP_SWITCHES.store(0, Ordering::SeqCst);
    FULL_SIMD_SWITCHES.store(0, Ordering::SeqCst);
    MOCK_TICKS.store(1, Ordering::SeqCst);
    TLS_CPU_ID.with(|c| c.set(1));

    let mut devs = MockDevs;
    configure_runtime_for_test(&mut devs as *mut MockDevs as usize, 0, 0, None);
    register_preempt_ops::<MockLazyArch>();

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(test_topo());
        sched.set_preemptive_mode(true);

        let (_p1, t1) = sched
            .spawn_user_task::<MockLazyArch>(
                None,
                false,
                128,
                4,
                0b0010,
                None,
                0x40_1000,
                0x7000_0000,
                0,
                0,
                noop_trampoline,
            )
            .unwrap();
        let (_p2, t2) = sched
            .spawn_user_task::<MockLazyArch>(
                None,
                false,
                128,
                4,
                0b0010,
                None,
                0x40_2000,
                0x7001_0000,
                0,
                0,
                noop_trampoline,
            )
            .unwrap();
        sched.enable_preempt_control(t1, false);
        sched.enable_preempt_control(t2, false);
        let chosen = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(chosen).unwrap().tid, t1);
    }

    // Invalid flags or kernel PC rejected cleanly with -EINVAL.
    let rc_bad_flag = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::YieldSafePoint as u64,
        0x80,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc_bad_flag, Errno::Inval as isize);

    // Valid cooperative YieldSafePoint while lazy SIMD trap is armed (clean SIMD state!):
    // skips full SIMD bank save/restore!
    let rc = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::YieldSafePoint as u64,
        YIELD_SAFE_POINT_COOPERATIVE,
        0x40_1020,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(LAZY_SKIP_SWITCHES.load(Ordering::SeqCst), 1);
    assert_eq!(FULL_SIMD_SWITCHES.load(Ordering::SeqCst), 0);

    {
        let sched = SCHEDULER.lock();
        let cur_idx = sched.current_task(1).unwrap();
        let cur = sched.task(cur_idx).unwrap();
        assert_eq!(cur.user_entry_va, 0x40_2000);
    }

    // Now simulate thread 2 dirtying SIMD (hardware trap disarmed -> CR0.TS=0 / FPEN=0b11).
    LAZY_TRAP_ARMED.store(false, Ordering::SeqCst);
    MOCK_TICKS.store(2, Ordering::SeqCst);
    let rc2 = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::YieldSafePoint as u64,
        YIELD_SAFE_POINT_EXIT_CRITICAL,
        0x40_2040,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc2, 0);
    assert_eq!(FULL_SIMD_SWITCHES.load(Ordering::SeqCst), 1);

    clear_runtime_test_pointers();
}

#[test]
fn short_mutex_critical_section_completes_inside_grace_window_before_switch() {
    let mut sched = Scheduler::<MockLazyCtx>::new(test_topo());
    sched.set_preemptive_mode(true);

    let (_p1, t1) = sched
        .spawn_user_task::<MockLazyArch>(
            None,
            false,
            128,
            2,
            0b0010,
            None,
            0x40_1000,
            0x7000_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();
    let (_p2, t2) = sched
        .spawn_user_task::<MockLazyArch>(
            None,
            false,
            128,
            2,
            0b0010,
            None,
            0x40_2000,
            0x7001_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();

    sched.bind_sched_profile(
        t1,
        profile_with_crit_range(0x40_1000, 0x40_1040, StaticWorkloadProfile::BackgroundStream),
    );
    sched.enable_preempt_control(t2, false);

    let idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t1);

    // Tick 1 at 10ms: quantum 2 -> 1.
    assert!(!sched.on_timer_tick_on(1, 10_000_000));
    // Tick 2 at 20ms: quantum 1 -> 0. Task t1 enters 25us cooperative grace window!
    assert!(!sched.on_timer_tick_on(1, 20_000_000));
    {
        let ctl = sched.preempt_control_page(t1).unwrap();
        let req = unsafe { PreemptControlPage::atomic_load_preempt_requested(ctl) };
        assert_ne!(req & PREEMPT_REQ_YIELD, 0);
        assert_eq!(ctl.grace_deadline_ns, 20_000_000 + PREEMPT_GRACE_DEFAULT_NS);
        assert!(!sched.need_resched(1));
    }

    // Userspace enters critical section at PC 0x40_1018.
    unsafe {
        PreemptControlPage::atomic_store_in_critical_section(
            sched.preempt_control_page_mut(t1).unwrap(),
            1,
        );
    }
    // At +25us (20_025_000), PC is verified inside [0x40_1000, 0x40_1040) -> granted +15us extension!
    assert!(!sched.check_preempt_grace(1, 20_000_000 + PREEMPT_GRACE_DEFAULT_NS, 0x40_1018));
    {
        let ctl = sched.preempt_control_page(t1).unwrap();
        assert_eq!(
            ctl.grace_deadline_ns,
            20_000_000 + PREEMPT_GRACE_DEFAULT_NS + PREEMPT_GRACE_EXTENSION_NS
        );
        assert_eq!(ctl.abuse_strikes, 0);
        assert_eq!(sched.task(sched.current_task(1).unwrap()).unwrap().tid, t1);
    }

    // At +32us (inside extended 40us grace), t1 finishes critical section & calls YieldSafePoint!
    let plan = sched
        .yield_safe_point_on(
            1,
            20_032_000,
            YIELD_SAFE_POINT_EXIT_CRITICAL,
            0x40_1040,
            false,
        )
        .expect("should switch cleanly to t2");
    assert_eq!(sched.task(plan.next_idx.unwrap()).unwrap().tid, t2);
    sched.finish_context_switch(1);

    let t1_tcb = sched.task(sched.find_by_tid(t1).unwrap()).unwrap();
    assert_eq!(t1_tcb.preempt_ctl.preempt_requested, PREEMPT_REQ_NONE);
    assert_eq!(t1_tcb.preempt_ctl.in_critical_section, 0);
    assert_eq!(t1_tcb.preempt_ctl.abuse_strikes, 0);
    assert_eq!(t1_tcb.coop_yield_count, 1);
    assert_eq!(t1_tcb.grace_charged_ns, 32_000);
}

#[test]
fn uncooperative_and_fake_critical_section_threads_preempted_under_50us_and_penalized() {
    let mut sched = Scheduler::<MockLazyCtx>::new(test_topo());
    sched.set_preemptive_mode(true);

    let (_p1, t_bad) = sched
        .spawn_user_task::<MockLazyArch>(
            None,
            false,
            128,
            1,
            0b0010,
            None,
            0x40_1000,
            0x7000_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();
    let (_p2, t_good) = sched
        .spawn_user_task::<MockLazyArch>(
            None,
            false,
            128,
            1,
            0b0010,
            None,
            0x40_2000,
            0x7001_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();

    sched.bind_sched_profile(
        t_bad,
        profile_with_crit_range(0x40_1000, 0x40_1040, StaticWorkloadProfile::BackgroundStream),
    );
    sched.enable_preempt_control(t_good, false);

    // Strike 1: Forged `in_critical_section = 1` while PC is outside [0x40_1000, 0x40_1040).
    let idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_bad);
    assert!(!sched.on_timer_tick_on(1, 10_000_000));
    unsafe {
        PreemptControlPage::atomic_store_in_critical_section(
            sched.preempt_control_page_mut(t_bad).unwrap(),
            1,
        );
    }
    assert!(sched.check_preempt_grace(1, 10_005_000, 0x40_9999));
    assert_eq!(sched.preempt_control_page(t_bad).unwrap().abuse_strikes, 1);
    assert_ne!(
        sched.preempt_control_page(t_bad).unwrap().preempt_requested & PREEMPT_REQ_GRACE_EXPIRED,
        0
    );
    let idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_good);

    // Let t_good run its fair 10ms slice and yield cleanly so vruntime rotates back to t_bad.
    let _ = sched.yield_safe_point_on(1, 20_020_000, 0, 0x40_2010, false);
    sched.finish_context_switch(1);
    let idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_bad);

    // Strike 2: Legitimately in critical section [0x40_1000, 0x40_1040), gets +15us extension at +25us,
    // then still ignores PREEMPT_REQUESTED past 40us / <= 50us hard ceiling -> forced preemption!
    unsafe {
        PreemptControlPage::atomic_store_in_critical_section(
            sched.preempt_control_page_mut(t_bad).unwrap(),
            1,
        );
    }
    assert!(!sched.on_timer_tick_on(1, 30_000_000));
    // At +25us: 1 extension granted.
    assert!(!sched.check_preempt_grace(1, 30_025_000, 0x40_1020));
    // At +50us hard ceiling: unconditionally preempted!
    assert!(sched.check_preempt_grace(1, 30_000_000 + PREEMPT_GRACE_HARD_CEILING_NS, 0x40_1020));
    assert_eq!(sched.preempt_control_page(t_bad).unwrap().abuse_strikes, 2);
    let idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_good);

    let _ = sched.yield_safe_point_on(1, 40_100_000, 0, 0x40_2010, false);
    sched.finish_context_switch(1);
    let idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_bad);

    // Strike 3: Hits PREEMPT_ABUSE_STRIKE_THRESHOLD -> PREEMPT_CTL_THROTTLED set!
    assert!(!sched.on_timer_tick_on(1, 50_000_000));
    assert!(sched.check_preempt_grace(1, 50_025_000, 0x40_5000));
    let ctl = sched.preempt_control_page(t_bad).unwrap();
    assert_eq!(ctl.abuse_strikes, PREEMPT_ABUSE_STRIKE_THRESHOLD);
    assert_ne!(ctl.flags & PREEMPT_CTL_THROTTLED, 0);
    let idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_good);

    // Next quantum expiry for t_bad: zero grace granted (immediate hard preemption)!
    let _ = sched.yield_safe_point_on(1, 60_150_000, 0, 0x40_2010, false);
    sched.finish_context_switch(1);
    let idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_bad);
    assert!(sched.on_timer_tick_on(1, 70_000_000));
    assert_eq!(sched.preempt_control_page(t_bad).unwrap().grace_deadline_ns, 0);
}

#[test]
fn vruntime_chargeback_fairness_within_2_percent_across_mixed_workloads() {
    let mut sched = Scheduler::<MockLazyCtx>::new(test_topo());
    sched.set_preemptive_mode(true);

    let mut tids = [kernel_core::sched::Tid(0); 4];
    for (i, slot) in tids.iter_mut().enumerate() {
        let (_p, tid) = sched
            .spawn_user_task::<MockLazyArch>(
                None,
                false,
                128,
                1,
                0b0010,
                None,
                0x40_0000 + (i as u64) * 0x10_0000,
                0x7000_0000 + (i as u64) * 0x1_0000,
                0,
                0,
                noop_trampoline,
            )
            .unwrap();
        sched.bind_sched_profile(
            tid,
            profile_with_crit_range(
                0x40_1000,
                0x40_1040,
                StaticWorkloadProfile::SimdDense,
            ),
        );
        *slot = tid;
    }

    let mut now_ns = 1_000_000u64;
    for round in 0..160u64 {
        let cur_idx = sched.pick_next(1).unwrap();
        let cur_tid = sched.task(cur_idx).unwrap().tid;

        if cur_tid == tids[0] {
            // Task 0: runs 1ms slice, enters grace window, uses 35us inside mutex, yields cleanly.
            now_ns += 1_000_000;
            assert!(!sched.on_timer_tick_on(1, now_ns));
            now_ns += 25_000;
            let _ = sched.check_preempt_grace(1, now_ns, 0x40_1020);
            now_ns += 10_000;
            let _ = sched.yield_safe_point_on(1, now_ns, YIELD_SAFE_POINT_EXIT_CRITICAL, 0x40_1040, false);
            sched.finish_context_switch(1);
        } else if cur_tid == tids[1] {
            // Task 1: SIMD-heavy thread hitting 1ms slice + full 25us expiry -> hard-preempted.
            now_ns += 1_000_000;
            let need = sched.on_timer_tick_on(1, now_ns);
            if !need {
                now_ns += 25_000;
                assert!(sched.check_preempt_grace(1, now_ns, 0x50_2000));
            }
        } else if cur_tid == tids[2] {
            // Task 2: Cooperative worker yielding cleanly mid-slice at 600us.
            now_ns += 600_000;
            let _ = sched.yield_safe_point_on(
                1,
                now_ns,
                YIELD_SAFE_POINT_COOPERATIVE,
                0x60_1000 + round,
                false,
            );
            sched.finish_context_switch(1);
        } else {
            // Task 3: runs 1ms slice + 18us grace then cooperates.
            now_ns += 1_000_000;
            if !sched.on_timer_tick_on(1, now_ns) {
                now_ns += 18_000;
                let _ = sched.yield_safe_point_on(1, now_ns, 0, 0x70_1000, false);
                sched.finish_context_switch(1);
            }
        }
    }

    let runtimes: Vec<u64> = tids
        .iter()
        .map(|&tid| sched.task(sched.find_by_tid(tid).unwrap()).unwrap().total_runtime_ns)
        .collect();
    let total: u64 = runtimes.iter().sum();
    let mean = total as f64 / 4.0;
    for (i, &rt) in runtimes.iter().enumerate() {
        let rel_err = ((rt as f64) - mean).abs() / mean;
        assert!(
            rel_err < 0.02,
            "task {} runtime={} deviated {:.3}% from mean {:.1} (all={:?})",
            i,
            rt,
            rel_err * 100.0,
            mean,
            runtimes
        );
    }

    let t0 = sched.task(sched.find_by_tid(tids[0]).unwrap()).unwrap();
    assert!(t0.grace_charged_ns > 0);
}

#[test]
fn rt_audio_ui_irq_wakeup_performs_immediate_hard_preemption() {
    let mut sched = Scheduler::<MockLazyCtx>::new(test_topo());
    sched.set_preemptive_mode(true);

    let (_p_bg, t_bg) = sched
        .spawn_user_task::<MockLazyArch>(
            None,
            false,
            128,
            1,
            0b0010,
            None,
            0x40_1000,
            0x7000_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();
    let (_p_rt, t_rt) = sched
        .spawn_user_task::<MockLazyArch>(
            None,
            false,
            220,
            4,
            0b0010,
            None,
            0x50_1000,
            0x7001_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();

    sched.bind_sched_profile(
        t_bg,
        profile_with_crit_range(0x40_1000, 0x40_1040, StaticWorkloadProfile::BackgroundStream),
    );
    sched.bind_sched_profile(
        t_rt,
        profile_with_crit_range(0x50_1000, 0x50_1020, StaticWorkloadProfile::LatencyUi),
    );

    // Block RT/Audio/UI task on audio/display IRQ 0x52.
    const AUDIO_UI_IRQ: u32 = 0x52;
    sched.block_on_irq(t_rt, AUDIO_UI_IRQ).unwrap();
    assert_eq!(
        sched.task(sched.find_by_tid(t_rt).unwrap()).unwrap().state,
        TaskState::BlockedIrq {
            irq_vector: AUDIO_UI_IRQ
        }
    );

    // Background task runs and enters a 25us cooperative grace window.
    let idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx).unwrap().tid, t_bg);
    assert!(!sched.on_timer_tick_on(1, 10_000_000));
    assert!(sched.task(sched.find_by_tid(t_bg).unwrap()).unwrap().grace_active);
    assert!(!sched.need_resched(1));

    // Audio/UI hardware IRQ fires -> cancels background task's grace window immediately!
    assert_eq!(sched.wake_irq_urgent(AUDIO_UI_IRQ), 1);
    assert!(sched.need_resched(1));
    let bg_tcb = sched.task(sched.find_by_tid(t_bg).unwrap()).unwrap();
    assert!(!bg_tcb.grace_active);
    assert_ne!(
        bg_tcb.preempt_ctl.preempt_requested & PREEMPT_REQ_HIGHER_PRIO,
        0
    );

    // pick_next immediately switches to the RT/Audio/UI task!
    let next_idx = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(next_idx).unwrap().tid, t_rt);
}

#[test]
fn preempt_ctl_map_shares_page_for_zero_syscall_yield_and_abuse_detection() {
    let _guard = TEST_LOCK.lock().unwrap();
    MOCK_TICKS.store(1, Ordering::SeqCst);
    MOCK_NOW_NS.store(10_000_000, Ordering::SeqCst);
    TLS_CPU_ID.with(|c| c.set(1));

    let mut devs = MockDevs;
    configure_runtime_for_test(&mut devs as *mut MockDevs as usize, 0, 0, None);
    register_preempt_ops::<MockLazyArch>();

    let tid = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(test_topo());
        sched.set_preemptive_mode(true);
        let (_p, t) = sched
            .spawn_user_task::<MockLazyArch>(
                None,
                false,
                128,
                1,
                0b0010,
                None,
                0x40_1000,
                0x7000_0000,
                0,
                0,
                noop_trampoline,
            )
            .unwrap();
        sched.bind_sched_profile(
            t,
            profile_with_crit_range(0x40_1000, 0x40_1040, StaticWorkloadProfile::SimdDense),
        );
        let _ = sched.pick_next(1).unwrap();
        t
    };

    // Upper bits of user_flags rejected cleanly.
    let bad = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::PreemptCtlMap as u64,
        1u64 << 32,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(bad, Errno::Inval as isize);

    // Map shared PreemptControlPage for the running thread.
    let va1 = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::PreemptCtlMap as u64,
        0x1234,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(va1 > 0, "PreemptCtlMap failed: {}", va1);
    let va2 = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::PreemptCtlMap as u64,
        0x5678,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(va2, va1, "PreemptCtlMap must be idempotent per thread");

    let user_page = unsafe { &mut *(va1 as usize as *mut PreemptControlPage) };
    assert!(user_page.is_valid_v1());
    assert_ne!(user_page.flags & PREEMPT_CTL_ENABLED, 0);
    assert_eq!(user_page.user_flags, 0x5678);

    // Quantum expiry writes PREEMPT_REQ_YIELD + 25 us grace deadline directly into shared memory.
    {
        let mut sched = SCHEDULER.lock();
        assert!(!sched.on_timer_tick_on(1, 10_000_000));
        assert_eq!(sched.active_grace_deadline_ns(1), Some(10_025_000));
    }
    let req = unsafe { PreemptControlPage::atomic_load_preempt_requested(user_page) };
    assert_eq!(req, PREEMPT_REQ_YIELD | PREEMPT_REQ_TIMESLICE_EXPIRED);
    assert_eq!(
        unsafe { PreemptControlPage::atomic_load_grace_deadline_ns(user_page) },
        10_025_000
    );

    // Userspace sets in_critical_section = 1 in shared memory (zero syscall); verified PC gets +15 us.
    unsafe { PreemptControlPage::atomic_store_in_critical_section(user_page, 1) };
    {
        let mut sched = SCHEDULER.lock();
        assert!(!sched.check_preempt_grace(1, 10_025_000, 0x40_1020));
        assert_eq!(sched.active_grace_deadline_ns(1), Some(10_040_000));
    }
    assert_eq!(
        unsafe { PreemptControlPage::atomic_load_grace_deadline_ns(user_page) },
        10_040_000
    );

    // Forged in_critical_section = 1 at unverified PC immediately revokes grace + records strike on shared page.
    {
        let mut sched = SCHEDULER.lock();
        assert!(sched.check_preempt_grace(1, 10_030_000, 0x90_0000));
        assert_eq!(sched.active_grace_deadline_ns(1), None);
    }
    assert_eq!(unsafe { PreemptControlPage::atomic_load_abuse_strikes(user_page) }, 1);
    assert_ne!(
        unsafe { PreemptControlPage::atomic_load_preempt_requested(user_page) }
            & PREEMPT_REQ_GRACE_EXPIRED,
        0
    );

    // Clean exit + reap frees host-backed PreemptControlPage cleanly.
    {
        let mut sched = SCHEDULER.lock();
        sched.exit_current_on(1, 0);
        assert_eq!(sched.wait_tid(tid), Some(0));
    }

    MOCK_NOW_NS.store(0, Ordering::SeqCst);
    clear_runtime_test_pointers();
}

#[test]
fn subtick_clock_now_ns_drives_25us_plus_15us_within_50us_ceiling() {
    let _guard = TEST_LOCK.lock().unwrap();
    MOCK_TICKS.store(2, Ordering::SeqCst);
    MOCK_NOW_NS.store(20_005_000, Ordering::SeqCst);
    TLS_CPU_ID.with(|c| c.set(1));

    let mut devs = MockDevs;
    configure_runtime_for_test(&mut devs as *mut MockDevs as usize, 0, 0, None);
    register_preempt_ops::<MockLazyArch>();

    // ClockNowNs syscall exposes sub-tick monotonic nanoseconds.
    let ts0 = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::ClockNowNs as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(ts0, 20_005_000);

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(test_topo());
        sched.set_preemptive_mode(true);
        let (_p, t) = sched
            .spawn_user_task::<MockLazyArch>(
                None,
                false,
                128,
                1,
                0b0010,
                None,
                0x40_1000,
                0x7000_0000,
                0,
                0,
                noop_trampoline,
            )
            .unwrap();
        sched.bind_sched_profile(
            t,
            profile_with_crit_range(0x40_1000, 0x40_1040, StaticWorkloadProfile::SimdDense),
        );
        let _ = sched.pick_next(1).unwrap();
    }

    let va = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::PreemptCtlMap as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(va > 0);
    let user_page = unsafe { &mut *(va as usize as *mut PreemptControlPage) };

    // On timer tick at sub-tick timestamp 20_005_000 ns: 25 us grace window -> deadline 20_030_000 ns.
    {
        let mut sched = SCHEDULER.lock();
        assert!(!sched.on_timer_tick_on(1, 20_005_000));
        assert_eq!(sched.active_grace_deadline_ns(1), Some(20_030_000));
    }

    // Verified critical section extends +15 us to 20_045_000 ns (< 50 us hard ceiling at 20_055_000 ns).
    unsafe { PreemptControlPage::atomic_store_in_critical_section(user_page, 1) };
    MOCK_NOW_NS.store(20_030_000, Ordering::SeqCst);
    {
        let mut sched = SCHEDULER.lock();
        assert!(!sched.check_preempt_grace(1, 20_030_000, 0x40_1020));
        assert_eq!(sched.active_grace_deadline_ns(1), Some(20_045_000));
    }

    // Reaching +40 us (20_045_000 <= 20_055_000 hard ceiling) with extension already used forces hard preemption.
    MOCK_NOW_NS.store(20_045_000, Ordering::SeqCst);
    {
        let mut sched = SCHEDULER.lock();
        assert!(sched.check_preempt_grace(1, 20_045_000, 0x40_1020));
        assert_eq!(sched.active_grace_deadline_ns(1), None);
    }

    let _ = PREEMPT_GRACE_DEFAULT_NS + PREEMPT_GRACE_EXTENSION_NS <= PREEMPT_GRACE_HARD_CEILING_NS;
    MOCK_NOW_NS.store(0, Ordering::SeqCst);
    clear_runtime_test_pointers();
}

#[test]
fn yield_safe_point_updates_sched_flag_and_restores_resumed_user_tls() {
    let _guard = TEST_LOCK.lock().unwrap();
    LAZY_TRAP_ARMED.store(true, Ordering::SeqCst);
    LAZY_SKIP_SWITCHES.store(0, Ordering::SeqCst);
    MOCK_TICKS.store(1, Ordering::SeqCst);
    MOCK_NOW_NS.store(10_000_000, Ordering::SeqCst);
    TLS_CPU_ID.with(|c| c.set(1));

    let mut devs = MockDevs;
    configure_runtime_for_test(&mut devs as *mut MockDevs as usize, 0, 0, None);
    register_preempt_ops::<MockLazyArch>();

    let (t1, t2) = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(test_topo());
        sched.set_preemptive_mode(true);
        let (_p1, t1) = sched
            .spawn_user_task::<MockLazyArch>(
                None,
                false,
                128,
                2,
                0b0010,
                None,
                0x40_1000,
                0x7000_0000,
                0xAAAA_1111_0000,
                0,
                noop_trampoline,
            )
            .unwrap();
        let (_p2, t2) = sched
            .spawn_user_task::<MockLazyArch>(
                None,
                true,
                128,
                2,
                0b0010,
                None,
                0x40_2000,
                0x7001_0000,
                0xBBBB_2222_0000,
                0,
                noop_trampoline,
            )
            .unwrap();
        sched.enable_preempt_control(t1, true);
        sched.enable_preempt_control(t2, true);
        let first = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(first).unwrap().tid, t1);
        (t1, t2)
    };

    MockLazyArch::set_user_tls(0xAAAA_1111_0000);
    let rc1 = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::YieldSafePoint as u64,
        YIELD_SAFE_POINT_COOPERATIVE,
        0x40_1010,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc1, 0);
    assert!(is_in_sched_user_thread(1));
    assert_eq!(MockLazyArch::get_user_tls(), 0xBBBB_2222_0000);
    assert_eq!(LAZY_SKIP_SWITCHES.load(Ordering::Relaxed), 1);
    assert_eq!(SCHEDULER.lock().current_tid(1), Some(t2));

    MOCK_NOW_NS.store(25_000_000, Ordering::SeqCst);
    let rc2 = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::YieldSafePoint as u64,
        YIELD_SAFE_POINT_COOPERATIVE,
        0x40_2010,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc2, 0);
    assert!(is_in_sched_user_thread(1));
    assert_eq!(MockLazyArch::get_user_tls(), 0xAAAA_1111_0000);
    assert_eq!(LAZY_SKIP_SWITCHES.load(Ordering::Relaxed), 2);
    assert_eq!(SCHEDULER.lock().current_tid(1), Some(t1));

    MOCK_NOW_NS.store(0, Ordering::SeqCst);
    clear_runtime_test_pointers();
}

#[test]
fn sleep_ns_uses_subtick_clock_and_preempts_equal_prio_hog_on_wake() {
    let _guard = TEST_LOCK.lock().unwrap();
    MOCK_TICKS.store(1, Ordering::SeqCst);
    MOCK_NOW_NS.store(10_005_000, Ordering::SeqCst);
    TLS_CPU_ID.with(|c| c.set(1));

    let mut devs = MockDevs;
    configure_runtime_for_test(&mut devs as *mut MockDevs as usize, 0, 0, None);
    register_preempt_ops::<MockLazyArch>();

    let (t_sleeper, t_hog) = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(test_topo());
        sched.set_preemptive_mode(true);
        let (_p1, t_sleeper) = sched
            .spawn_user_task::<MockLazyArch>(
                None,
                false,
                128,
                4,
                0b0010,
                None,
                0x40_1000,
                0x7000_0000,
                0,
                0,
                noop_trampoline,
            )
            .unwrap();
        let (_p2, t_hog) = sched
            .spawn_user_task::<MockLazyArch>(
                None,
                true,
                128,
                4,
                0b0010,
                None,
                0x40_2000,
                0x7001_0000,
                0,
                0,
                noop_trampoline,
            )
            .unwrap();
        sched.enable_preempt_control(t_sleeper, true);
        sched.enable_preempt_control(t_hog, true);
        let first = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(first).unwrap().tid, t_sleeper);
        (t_sleeper, t_hog)
    };

    // Sleep for 2ms at sub-tick 10_005_000 ns -> wake_ns = 12_005_000 ns (switches to t_hog).
    let rc = kernel_trap_and_syscall_entry::<MockLazyArch, MockDevs>(
        SyscallNr::SleepNs as u64,
        2_000_000,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, 0);

    {
        let mut sched = SCHEDULER.lock();
        assert_eq!(
            sched.task(sched.find_by_tid(t_sleeper).unwrap()).unwrap().state,
            TaskState::BlockedSleep { wake_ns: 12_005_000 }
        );
        assert_eq!(sched.next_subtick_deadline_ns(1, 10_005_000), Some(12_005_000));
        // Hog runs and advances its vruntime_ns past the sleeper before sleeper wakes.
        assert_eq!(sched.current_tid(1), Some(t_hog));
        assert!(!sched.on_timer_tick_on(1, 12_000_000));
        // At 12_005_000 ns, sleeper wakes with lower vruntime and triggers preemption of equal-prio hog!
        assert!(sched.on_timer_tick_on(1, 12_005_000));
        let next = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(next).unwrap().tid, t_sleeper);
    }

    MOCK_NOW_NS.store(0, Ordering::SeqCst);
    clear_runtime_test_pointers();
}

#[test]
fn involuntary_sleeper_preemptions_preserve_quantum_and_accrue_abuse_strikes() {
    let mut sched = Scheduler::<MockLazyCtx>::new(test_topo());
    sched.set_preemptive_mode(true);

    let (_p1, t_forger) = sched
        .spawn_user_task::<MockLazyArch>(
            None,
            false,
            128,
            4,
            0b0010,
            None,
            0x40_1000,
            0x7000_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();
    let (_p2, t_monitor) = sched
        .spawn_user_task::<MockLazyArch>(
            None,
            true,
            128,
            4,
            0b0010,
            None,
            0x40_2000,
            0x7001_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();
    sched.enable_preempt_control(t_forger, false);
    sched.enable_preempt_control(t_monitor, false);

    // Forger claims in_critical_section=1 perpetually and never calls YieldSafePoint.
    unsafe {
        PreemptControlPage::atomic_store_in_critical_section(
            sched.preempt_control_page_mut(t_forger).unwrap(),
            1,
        );
    }

    let first = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(first).unwrap().tid, t_forger);

    // Simulate monitor repeatedly sleeping 15 ms (short of 40 ms quantum) while forger runs:
    // involuntary sleeper preemptions must preserve forger's remaining quantum_ticks so it
    // still hits quantum_ticks==0, enters grace, accrues 3 strikes, and gets throttled!
    let mut now_ns = 10_000_000u64;
    for _round in 0..30 {
        let mon_idx = sched.find_by_tid(t_monitor).unwrap();
        if sched.task(mon_idx).unwrap().state == TaskState::Ready {
            sched.task_mut(mon_idx).unwrap().state =
                TaskState::BlockedSleep { wake_ns: now_ns + 15_000_000 };
        }
        now_ns += 10_000_000;
        let resched = sched.on_timer_tick_on(1, now_ns);
        if sched.task(sched.find_by_tid(t_forger).unwrap()).unwrap().grace_active {
            now_ns += 30_000;
            assert!(sched.check_preempt_grace(1, now_ns, 0x90_0000));
            let _ = sched.pick_next(1);
        } else if resched {
            let picked = sched.pick_next(1).unwrap();
            if sched.task(picked).unwrap().tid == t_monitor {
                sched.sleep_until_on(1, now_ns + 15_000_000);
                let _ = sched.pick_next(1);
            }
        }
    }

    let f = sched.task(sched.find_by_tid(t_forger).unwrap()).unwrap();
    assert!(
        f.preempt_ctl_ref().abuse_strikes >= PREEMPT_ABUSE_STRIKE_THRESHOLD,
        "expected >= {} abuse strikes across periodic sleeper preemptions, got {}",
        PREEMPT_ABUSE_STRIKE_THRESHOLD,
        f.preempt_ctl_ref().abuse_strikes
    );
    assert_ne!(f.preempt_ctl_ref().flags & PREEMPT_CTL_THROTTLED, 0);
}
