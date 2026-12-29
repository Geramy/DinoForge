//! Integration tests for `dinoforgeos-36u.4`:
//! - Cache-line aligned `CpuSchedSummary` (`64B`, `align(64)`)
//! - Soonest-release core targeting on busy-all-cores NIC/NVMe card-IRQ wakeups
//! - `push_front(T_irq)` + `PREEMPT_REQUESTED` + tight `<= 15 us` hard IRQ latency ceiling
//! - P/E-core steering (`SimdDense`/`LatencyUi` -> P-core, `BackgroundStream` -> E-core)
//! - Honest `None` PMU fallback + real `MIDR_EL1` / `CPUID` hybrid P/E decoding

extern crate alloc;

use core::mem::{align_of, size_of};
use core::sync::atomic::Ordering;
use kernel_core::elf_audit::{StaticSchedProfile, StaticWorkloadProfile};
use kernel_core::sched::{
    CoreTopology, CpuSchedSummary, IRQ_HARD_LATENCY_CEILING_NS, Scheduler, Tid,
};
use kernel_hal::platform::{CoreClass, PmuStallSample};
use kernel_hal::{
    Arch, CpuId, FrameAllocator, HalError, PageFlags, PageSize, PageTable, PhysAddr, TaskContext,
    VirtAddr,
};
use runtime_abi::sched::{
    PREEMPT_REQ_NONE, PREEMPT_REQ_YIELD, PreemptControlPage, SCHED_CRIT_SPINLOCK,
    SchedCriticalRange, YIELD_SAFE_POINT_COOPERATIVE,
};

#[derive(Clone, Copy, Default)]
struct TestCtx {
    _tag: usize,
}

impl TaskContext for TestCtx {
    fn empty() -> Self {
        Self { _tag: 0 }
    }

    fn new_kernel_thread(_entry: fn(usize) -> !, arg: usize, _stack_top: u64) -> Self {
        Self { _tag: arg }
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

struct TestArch;
impl Arch for TestArch {
    const NAME: &'static str = "aarch64";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;
    type PageTable = MockPt;
    type Context = TestCtx;

    fn early_init() {}
    fn vm_regions() -> kernel_hal::VmRegions {
        kernel_hal::VmRegions {
            hhdm_base: 0,
            vmalloc_base: 0,
            mmio_base: 0,
            kernel_base: Self::KERNEL_BASE,
        }
    }
    fn active_page_table() -> Self::PageTable {
        unreachable!()
    }
    fn clear_lower_half(_pt: &mut Self::PageTable) {}
    fn init_traps_and_timer(_tick_hz: u32) -> kernel_hal::TimerInfo {
        unreachable!()
    }
    fn init_syscalls(_handler: kernel_hal::SyscallHandler) {}
    unsafe fn enter_userspace(_entry_va: u64, _user_sp: u64) -> isize {
        0
    }
    fn exit_userspace(_exit_code: isize) -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
    fn timer_ticks() -> u64 {
        0
    }
    fn allocate_msi(_target: CpuId, vector: u8) -> kernel_hal::MsiConfig {
        kernel_hal::MsiConfig {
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
        loop {
            core::hint::spin_loop();
        }
    }
    fn spin_hint() {}
}

fn four_shared_cores() -> CoreTopology {
    CoreTopology::new_for_cores(4, 0, 0b1111, true)
}

fn noop_trampoline(_arg: usize) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

fn make_profile(kind: StaticWorkloadProfile, crit: Option<(u64, u64)>) -> StaticSchedProfile {
    let mut p = StaticSchedProfile::empty(183);
    p.profile = kind;
    if let Some((s, e)) = crit {
        p.has_sched_section = true;
        p.sched_section_valid = true;
        p.crit_range_count = 1;
        p.crit_ranges[0] = SchedCriticalRange::new(s, e, SCHED_CRIT_SPINLOCK, 100);
    }
    p
}

fn spawn_on_cpu(
    sched: &mut Scheduler<TestCtx>,
    cpu: u16,
    prio: u8,
    quantum_ticks: u32,
    prof: StaticSchedProfile,
) -> Tid {
    let (_pid, tid) = sched
        .spawn_user_task::<TestArch>(
            None,
            false,
            prio,
            quantum_ticks,
            1u64 << cpu,
            None,
            0x40_0000 + (cpu as u64) * 0x10_0000,
            0x7000_0000 + (cpu as u64) * 0x1_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();
    sched.bind_sched_profile(tid, prof);
    tid
}

#[test]
fn cpu_sched_summary_is_exact_64_byte_cache_line() {
    assert_eq!(size_of::<CpuSchedSummary>(), 64);
    assert_eq!(align_of::<CpuSchedSummary>(), 64);
}

#[test]
fn busy_all_cores_card_irq_picks_soonest_release_avoiding_simd_and_critical_section() {
    let mut sched = Scheduler::<TestCtx>::new(four_shared_cores());
    sched.set_preemptive_mode(true);

    // Core 0: SimdDense mid-SIMD-burst
    let t0 = spawn_on_cpu(
        &mut sched,
        0,
        128,
        2,
        make_profile(StaticWorkloadProfile::SimdDense, None),
    );
    sched.mark_simd_dirty(t0);
    let idx0 = sched.pick_next(0).unwrap();
    assert_eq!(sched.task(idx0).unwrap().tid, t0);
    sched.set_cpu_summary_estimates(0, 100_000, 100_000);

    // Core 1: inside verified critical section
    let t1 = spawn_on_cpu(
        &mut sched,
        1,
        128,
        1,
        make_profile(
            StaticWorkloadProfile::BackgroundStream,
            Some((0x50_1000, 0x50_1040)),
        ),
    );
    let idx1 = sched.pick_next(1).unwrap();
    assert_eq!(sched.task(idx1).unwrap().tid, t1);
    unsafe {
        PreemptControlPage::atomic_store_in_critical_section(
            sched.preempt_control_page_mut(t1).unwrap(),
            1,
        );
    }
    sched.set_user_pc(t1, 0x50_1020);
    sched.refresh_cpu_summary(1);
    sched.set_cpu_summary_estimates(1, 100_000, 100_000);

    // Core 2: long remaining quantum (30 ms)
    let t2 = spawn_on_cpu(
        &mut sched,
        2,
        128,
        4,
        make_profile(StaticWorkloadProfile::BackgroundStream, None),
    );
    let idx2 = sched.pick_next(2).unwrap();
    assert_eq!(sched.task(idx2).unwrap().tid, t2);
    sched.set_cpu_summary_estimates(2, 30_000_000, 30_000_000);

    // Core 3: clean, short remaining safe-point (200 us)
    let t3 = spawn_on_cpu(
        &mut sched,
        3,
        128,
        1,
        make_profile(StaticWorkloadProfile::BackgroundStream, None),
    );
    let idx3 = sched.pick_next(3).unwrap();
    assert_eq!(sched.task(idx3).unwrap().tid, t3);
    sched.set_cpu_summary_estimates(3, 200_000, 200_000);

    // Spawn NIC/NVMe card-IRQ handler task (priority 128, eligible on all 4 cores) and block on IRQ 0x48.
    let (_p_irq, t_irq) = sched
        .spawn_user_task::<TestArch>(
            None,
            false,
            128,
            4,
            0b1111,
            None,
            0x80_0000,
            0x7100_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();
    sched.bind_sched_profile(
        t_irq,
        make_profile(StaticWorkloadProfile::IoBound, None),
    );
    const NVME_NIC_IRQ: u32 = 0x48;
    sched.block_on_irq(t_irq, NVME_NIC_IRQ).unwrap();

    // Also place a lower-urgency Ready task on Core 3 to verify `push_front(T_irq)` beats it!
    let _t_bg_q = spawn_on_cpu(
        &mut sched,
        3,
        120,
        4,
        make_profile(StaticWorkloadProfile::BackgroundStream, None),
    );

    // Card IRQ fires -> targets Core 3 (soonest release, avoiding Core 0 SIMD and Core 1 critical section),
    // pushes T_irq to the HEAD of Core 3's local runqueue, and sets PREEMPT_REQUESTED on Core 3!
    assert_eq!(sched.wake_irq(NVME_NIC_IRQ), 1);
    assert_eq!(sched.local_runqueue_head_tid(3), Some(t_irq));
    assert_eq!(sched.local_runqueue_len(0), 0);
    assert_eq!(sched.local_runqueue_len(1), 0);
    assert_eq!(sched.local_runqueue_len(2), 0);

    let ctl3 = sched.preempt_control_page(t3).unwrap();
    let req3 = unsafe { PreemptControlPage::atomic_load_preempt_requested(ctl3) };
    assert_ne!(req3 & PREEMPT_REQ_YIELD, 0);
    assert!(ctl3.grace_deadline_ns <= IRQ_HARD_LATENCY_CEILING_NS);

    // Also verify PMU LLC-stall discount: if Core 2 is stalled on LLC misses while Core 3 has 500 us
    // healthy safe-point, soonest-release picks stalled Core 2 (500_000 / 4 = 125_000 < 500_000)!
    sched.set_cpu_summary_estimates(2, 500_000, 500_000);
    sched.set_cpu_summary_estimates(3, 500_000, 500_000);
    sched.update_cpu_pmu_stall(2, true);
    sched.update_cpu_pmu_stall(3, false);
    let (_p_irq2, t_irq2) = sched
        .spawn_user_task::<TestArch>(
            None,
            false,
            128,
            4,
            0b1111,
            None,
            0x81_0000,
            0x7101_0000,
            0,
            0,
            noop_trampoline,
        )
        .unwrap();
    let idx2 = sched.find_by_tid(t_irq2).unwrap();
    assert_eq!(sched.select_soonest_release_core(idx2), Some(2));
}

#[test]
fn card_irq_runs_immediately_on_safepoint_or_at_15us_hard_ceiling() {
    // Path A: Cooperative safe-point release at +4 us runs T_irq immediately.
    {
        let mut sched = Scheduler::<TestCtx>::new(CoreTopology::new_for_cores(1, 0, 0b1, true));
        sched.set_preemptive_mode(true);
        let t_run = spawn_on_cpu(
            &mut sched,
            0,
            128,
            4,
            make_profile(StaticWorkloadProfile::BackgroundStream, None),
        );
        let idx_run = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(idx_run).unwrap().tid, t_run);
        let _ = sched.check_preempt_grace(0, 1_000_000, 0x40_0100);

        let (_p_irq, t_irq) = sched
            .spawn_user_task::<TestArch>(
                None,
                false,
                128,
                4,
                0b1,
                None,
                0x90_0000,
                0x7200_0000,
                0,
                0,
                noop_trampoline,
            )
            .unwrap();
        sched.bind_sched_profile(t_irq, make_profile(StaticWorkloadProfile::IoBound, None));
        sched.block_on_irq(t_irq, 0x55).unwrap();
        assert_eq!(sched.wake_irq(0x55), 1);

        let ctl = sched.preempt_control_page(t_run).unwrap();
        assert_ne!(ctl.preempt_requested, PREEMPT_REQ_NONE);
        assert_eq!(ctl.grace_deadline_ns, 1_000_000 + IRQ_HARD_LATENCY_CEILING_NS);
        assert!(!sched.need_resched(0));

        // Thread yields cooperatively at +4 us -> T_irq runs immediately!
        let plan = sched
            .yield_safe_point_on(0, 1_004_000, YIELD_SAFE_POINT_COOPERATIVE, 0x40_0140, false)
            .expect("immediate switch to T_irq");
        assert_eq!(sched.task(plan.next_idx.unwrap()).unwrap().tid, t_irq);
        sched.finish_context_switch(0);
        assert_eq!(sched.preempt_control_page(t_run).unwrap().abuse_strikes, 0);
    }

    // Path B: Uncooperative thread ignores PREEMPT_REQUESTED -> forcibly preempted at <= 15 us!
    {
        let mut sched = Scheduler::<TestCtx>::new(CoreTopology::new_for_cores(1, 0, 0b1, true));
        sched.set_preemptive_mode(true);
        let t_uncoop = spawn_on_cpu(
            &mut sched,
            0,
            128,
            4,
            make_profile(
                StaticWorkloadProfile::BackgroundStream,
                Some((0x40_1000, 0x40_1040)),
            ),
        );
        let idx_uncoop = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(idx_uncoop).unwrap().tid, t_uncoop);
        let _ = sched.check_preempt_grace(0, 5_000_000, 0x40_1010);

        let (_p_irq, t_irq) = sched
            .spawn_user_task::<TestArch>(
                None,
                false,
                128,
                4,
                0b1,
                None,
                0x91_0000,
                0x7201_0000,
                0,
                0,
                noop_trampoline,
            )
            .unwrap();
        sched.bind_sched_profile(t_irq, make_profile(StaticWorkloadProfile::IoBound, None));
        sched.block_on_irq(t_irq, 0x56).unwrap();
        assert_eq!(sched.wake_irq(0x56), 1);

        // Before 15 us (+10 us): still inside tight IRQ ceiling.
        assert!(!sched.check_preempt_grace(0, 5_010_000, 0x40_1020));
        // At 15 us ceiling (+15 us): unconditionally forced off CPU even inside critical section!
        assert!(sched.check_preempt_grace(0, 5_000_000 + IRQ_HARD_LATENCY_CEILING_NS, 0x40_1020));
        let chosen = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(chosen).unwrap().tid, t_irq);
    }
}

#[test]
fn pe_core_steering_and_honest_pmu_none_fallback() {
    let mut sched = Scheduler::<TestCtx>::new(four_shared_cores());
    sched.set_preemptive_mode(true);
    // Cores 0, 1 = Performance (P-cores); Cores 2, 3 = Efficiency (E-cores).
    sched.set_core_class(0, CoreClass::Performance);
    sched.set_core_class(1, CoreClass::Performance);
    sched.set_core_class(2, CoreClass::Efficiency);
    sched.set_core_class(3, CoreClass::Efficiency);

    // 1. SimdDense and LatencyUi steer to P-cores (0 or 1).
    let t_simd = spawn_on_cpu(
        &mut sched,
        0,
        128,
        4,
        make_profile(StaticWorkloadProfile::SimdDense, None),
    );
    let simd_idx = sched.find_by_tid(t_simd).unwrap();
    sched.task_mut(simd_idx).unwrap().cpu_affinity_mask = 0b1111;
    let simd_cpu = sched.select_soonest_release_core(simd_idx).unwrap();
    assert!(simd_cpu == 0 || simd_cpu == 1);

    let t_ui = spawn_on_cpu(
        &mut sched,
        1,
        128,
        4,
        make_profile(StaticWorkloadProfile::LatencyUi, None),
    );
    let ui_idx = sched.find_by_tid(t_ui).unwrap();
    sched.task_mut(ui_idx).unwrap().cpu_affinity_mask = 0b1111;
    sched.task_mut(ui_idx).unwrap().last_cpu = Some(1); // warm-cache P-core 1
    assert_eq!(sched.select_soonest_release_core(ui_idx), Some(1));

    // 2. BackgroundStream steers to E-cores (2 or 3), honoring warm-cache tie-break.
    let t_bg = spawn_on_cpu(
        &mut sched,
        2,
        128,
        4,
        make_profile(StaticWorkloadProfile::BackgroundStream, None),
    );
    let bg_idx = sched.find_by_tid(t_bg).unwrap();
    sched.task_mut(bg_idx).unwrap().cpu_affinity_mask = 0b1111;
    sched.task_mut(bg_idx).unwrap().last_cpu = Some(3); // warm-cache E-core 3
    assert_eq!(sched.select_soonest_release_core(bg_idx), Some(3));

    // 3. Honest None fallback when vPMU/PMU is absent via HAL Arch default, plus live PMU sampling via HAL Arch.
    assert!(!TestArch::pmu_supported());
    assert_eq!(TestArch::read_pmu_llc_stall(), None);
    assert_eq!(sched.sample_cpu_pmu::<TestArch>(0), None);
    assert_eq!(sched.cpu_summary(0).unwrap().pmu_llc_stall.load(Ordering::Acquire), 0);

    struct MockHybridPmuArch;
    impl Arch for MockHybridPmuArch {
        const NAME: &'static str = TestArch::NAME;
        const PAGE_SIZE: usize = TestArch::PAGE_SIZE;
        const CACHE_LINE: usize = TestArch::CACHE_LINE;
        const HHDM_OFFSET: u64 = TestArch::HHDM_OFFSET;
        const KERNEL_BASE: u64 = TestArch::KERNEL_BASE;
        type PageTable = MockPt;
        type Context = TestCtx;
        fn early_init() {}
        fn vm_regions() -> kernel_hal::VmRegions {
            TestArch::vm_regions()
        }
        fn active_page_table() -> Self::PageTable {
            unreachable!()
        }
        fn clear_lower_half(_pt: &mut Self::PageTable) {}
        fn init_traps_and_timer(_tick_hz: u32) -> kernel_hal::TimerInfo {
            unreachable!()
        }
        fn init_syscalls(_handler: kernel_hal::SyscallHandler) {}
        unsafe fn enter_userspace(_entry_va: u64, _user_sp: u64) -> isize {
            0
        }
        fn exit_userspace(_exit_code: isize) -> ! {
            TestArch::exit_userspace(0)
        }
        fn timer_ticks() -> u64 {
            0
        }
        fn allocate_msi(target: CpuId, vector: u8) -> kernel_hal::MsiConfig {
            TestArch::allocate_msi(target, vector)
        }
        unsafe fn switch_context(_old: *mut Self::Context, _new: *const Self::Context) {}
        fn cpu_id() -> CpuId {
            CpuId(0)
        }
        fn disable_irqs() {}
        fn enable_irqs() {}
        fn halt_once() {}
        fn halt_loop() -> ! {
            TestArch::halt_loop()
        }
        fn spin_hint() {}
        fn core_class(cpu: CpuId) -> CoreClass {
            if cpu.0 < 2 {
                CoreClass::Performance
            } else {
                CoreClass::Efficiency
            }
        }
        fn pmu_supported() -> bool {
            true
        }
        fn read_pmu_llc_stall() -> Option<PmuStallSample> {
            Some(PmuStallSample {
                cycles: 1000,
                llc_misses: 500,
                llc_stalled: true,
            })
        }
    }

    sched.set_core_classes_from_arch::<MockHybridPmuArch>();
    assert_eq!(
        sched.cpu_summary(0).unwrap().core_class.load(Ordering::Acquire),
        CoreClass::Performance as u8
    );
    assert_eq!(
        sched.cpu_summary(3).unwrap().core_class.load(Ordering::Acquire),
        CoreClass::Efficiency as u8
    );
    assert_eq!(sched.sample_cpu_pmu::<MockHybridPmuArch>(0), Some(true));
    assert_eq!(sched.cpu_summary(0).unwrap().pmu_llc_stall.load(Ordering::Acquire), 1);
}
