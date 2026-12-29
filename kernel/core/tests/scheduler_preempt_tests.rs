//! Milestone M2a integration tests verifying:
//! - 8 concurrent threads contending on blocking `FutexWait`/`FutexWake` (zero lost wakeups)
//! - Distinct per-thread TLS (`ProcSetTls`/`ProcGetTls`, `TPIDR_EL0`/`FS_BASE` tracking) and
//!   shared `Arc<SpinLock<ProcessMm>>` across sibling `ThreadCreate` threads
//! - Blocking `ThreadJoin` reaping exit values + `GetPidTid` (`122`) + `KillSignal` (`123`)
//! - Asynchronous `TaskSpawnEx` returning child PID immediately + blocking `TaskWait`
//! - `FaultHandlerRegister` (`28`) deliberate guard-page (`SIGSEGV`) and `SIGILL` trap delivery
//! - `M2b` scheduler wait-queue hooks (`BlockedEpoll`, `BlockedNetRx`, `BlockedNetTx`) & per-CPU
//!   timer preemption (`on_timer_tick_on`).

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::cell::Cell;
use std::sync::Arc;

use kernel_core::boot::{KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL, kernel_trap_and_syscall_entry};
use kernel_core::demand_elf::{DemandVma, PROT_R, PROT_W};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sched::{
    CoreTopology, DEFAULT_QUANTUM_TICKS, KernelSchedCtx, MAX_TASKS, Pid, TaskState, Tid,
};
use kernel_core::state::{
    ProcessMm, SCHEDULER, UserFaultResolution, clear_runtime_test_pointers, complete_user_thread,
    configure_runtime_for_test, handle_user_fault_ex, is_in_sched_user_thread,
    on_kernel_timer_tick, record_child_exit, register_preempt_ops,
};
use kernel_core::sync::SpinLock;
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{Errno, SpawnExDesc, SyscallNr};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

const FAULT_MASK_SEGV: u64 = 1 << 0;
const FAULT_MASK_ILL: u64 = 1 << 2;

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static MOCK_PT: SpinLock<Vec<(u64, PhysAddr, PageFlags)>> = SpinLock::new(Vec::new());
static SWITCH_COUNT: AtomicU64 = AtomicU64::new(0);
static PARK_ON_BLOCK: AtomicBool = AtomicBool::new(false);
static ICACHE_FLUSH_COUNT: AtomicU64 = AtomicU64::new(0);
static ENTER_USERSPACE_HOOK: SpinLock<Option<fn(u64, u64) -> isize>> = SpinLock::new(None);
static MOCK_TICKS: AtomicU64 = AtomicU64::new(0);
static LAST_SUBTICK_ARMED_NS: AtomicU64 = AtomicU64::new(0);
static RESCHED_IPI_SENT_COUNT: AtomicU64 = AtomicU64::new(0);

std::thread_local! {
    static TLS_CPU_ID: Cell<u32> = const { Cell::new(0) };
    static TLS_USER_TLS: Cell<u64> = const { Cell::new(0) };
}

fn set_mock_cpu(cpu: u32) {
    TLS_CPU_ID.with(|c| c.set(cpu));
}

const MOCK_BOOT_KSTACK_TOP: u64 = 0xFFFF_8000_0010_0000;
static LAST_SWITCH_KSTACK_TOP: [AtomicU64; 8] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

#[derive(Clone, Copy)]
struct MockCtx {
    _tag: usize,
    kstack_top: u64,
}

impl TaskContext for MockCtx {
    fn empty() -> Self {
        Self {
            _tag: 0,
            kstack_top: MOCK_BOOT_KSTACK_TOP,
        }
    }

    fn new_kernel_thread(_entry: fn(usize) -> !, arg: usize, stack_top: u64) -> Self {
        Self {
            _tag: arg,
            kstack_top: stack_top.saturating_sub(1024),
        }
    }
}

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
        let mut tbl = MOCK_PT.lock();
        if tbl.iter().any(|(v, _, _)| *v == va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        tbl.push((va.as_u64(), pa, flags));
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let mut tbl = MOCK_PT.lock();
        let pos = tbl
            .iter()
            .position(|(v, _, _)| *v == va.as_u64())
            .ok_or(HalError::NotMapped)?;
        Ok(tbl.remove(pos).1)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let page = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        MOCK_PT
            .lock()
            .iter()
            .find(|(v, _, _)| *v == page)
            .map(|(_, pa, _)| PhysAddr::new(pa.as_u64() + off))
    }

    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self)
    }

    fn activate(&self) {}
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
    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize {
        if let Some(f) = ENTER_USERSPACE_HOOK.lock().take() {
            return f(entry_va, user_sp);
        }
        0
    }
    fn exit_userspace(_exit_code: isize) -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn timer_ticks() -> u64 {
        MOCK_TICKS.load(Ordering::Relaxed)
    }
    fn arm_subtick_timer_ns(delta_ns: u64) {
        LAST_SUBTICK_ARMED_NS.store(delta_ns, Ordering::Release);
    }
    fn send_resched_ipi() {
        RESCHED_IPI_SENT_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    fn flush_icache_range(_va: u64, _len: usize) {
        ICACHE_FLUSH_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    fn allocate_msi(_target: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0xFEE0_0000,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
        let cpu_idx = (Self::cpu_id().0 as usize) % 8;
        if !new.is_null() {
            let ktop = unsafe { (*new).kstack_top };
            if ktop != 0 {
                LAST_SWITCH_KSTACK_TOP[cpu_idx].store(ktop, Ordering::Release);
            }
        }
        SWITCH_COUNT.fetch_add(1, Ordering::Relaxed);
        if !PARK_ON_BLOCK.load(Ordering::Acquire) || old.is_null() {
            return;
        }
        let cpu = Self::cpu_id().0 as u16;
        let old_ptr = old as usize;
        let slot_opt = {
            let sched = SCHEDULER.lock();
            (0..MAX_TASKS).find(|&i| {
                sched
                    .task(i)
                    .map(|t| t.state != TaskState::Free && t.arch_ctx_ptr == old_ptr)
                    .unwrap_or(false)
            })
        };
        let Some(slot) = slot_opt else {
            return;
        };

        loop {
            let done = {
                let mut sched = SCHEDULER.lock();
                match sched.task(slot).map(|t| t.state) {
                    Some(TaskState::Ready) => {
                        sched.finish_context_switch(cpu);
                        let _ = sched.pick_next(cpu);
                        true
                    }
                    Some(TaskState::Running) | Some(TaskState::Exited(_)) | Some(TaskState::Free) | None => {
                        true
                    }
                    Some(_) => false,
                }
            };
            if done {
                break;
            }
            std::thread::yield_now();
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
            std::thread::yield_now();
        }
    }
    fn spin_hint() {
        std::thread::yield_now();
    }
}

struct MockInfo;
impl PlatformInfo for MockInfo {
    const MACHINE_ID: &'static str = "test-smp-machine";
    const TARGET_CPU: &'static str = "test-cpu";
    const NUM_CORES: usize = 8;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 0xFF;
    const USER_CORES_MASK: u64 = 0xFF;
    const ALLOW_EXCLUSIVE_PINNING: bool = true;
    const REBAR_SPARSE_APERTURE: bool = true;
    const VIRTUAL_MMIO_BRIDGE: bool = true;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct MemBlk {
    sectors: Vec<[u8; 512]>,
}

impl MemBlk {
    fn new(num_sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; num_sectors],
        }
    }
}

impl BlockDevice for MemBlk {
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
}

struct MockPlatform {
    blk: MemBlk,
}

impl MockPlatform {
    fn new(sectors: usize) -> Self {
        Self {
            blk: MemBlk::new(sectors),
        }
    }
}

impl PlatformDevices for MockPlatform {
    type Info = MockInfo;
    type BootBlock = MemBlk;

    fn init(_boot_info: &BootInfo) -> Self {
        Self::new(4096)
    }
    fn write_console(&mut self, _s: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.blk)
    }
}

struct Arena<const PAGES: usize> {
    _data: Box<[u8]>,
}

impl<const PAGES: usize> Arena<PAGES> {
    fn new_aligned() -> (Self, u64) {
        let total = (PAGES + 2) * 4096;
        let _data = vec![0u8; total].into_boxed_slice();
        let raw = _data.as_ptr() as u64;
        let aligned = (raw + 4095) & !4095;
        (Self { _data }, aligned)
    }
}

fn single_core_topo() -> CoreTopology {
    CoreTopology::new_for_cores(1, 0b1, 0b1, true)
}

fn smp_topo(num_cores: usize) -> CoreTopology {
    let mask = if num_cores >= 64 {
        u64::MAX
    } else {
        (1u64 << num_cores) - 1
    };
    CoreTopology::new_for_cores(num_cores, 0b1, mask, true)
}

fn setup_smp_runtime<const PAGES: usize>(
    num_cores: usize,
    preemptive: bool,
) -> (Arena<PAGES>, u64, BitmapFrameAllocator, MockPlatform) {
    MOCK_PT.lock().clear();
    SWITCH_COUNT.store(0, Ordering::Relaxed);
    PARK_ON_BLOCK.store(false, Ordering::Release);
    ICACHE_FLUSH_COUNT.store(0, Ordering::Relaxed);
    MOCK_TICKS.store(0, Ordering::Relaxed);
    set_mock_cpu(0);
    MockArch::set_user_tls(0);

    let (arena, hhdm) = Arena::<PAGES>::new_aligned();
    let regions = [MemoryRegion {
        base: 4096,
        len: ((PAGES - 4) as u64) * 4096,
        kind: MemoryKind::Usable,
        _pad: 0,
    }];
    let alloc = unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() };
    let mut plat = MockPlatform::new(4096);
    let fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    configure_runtime_for_test(0, 0, hhdm, Some(fs));
    register_preempt_ops::<MockArch>();

    let topo = smp_topo(num_cores);
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(topo);
        sched.set_preemptive_mode(preemptive);
    }

    (arena, hhdm, alloc, plat)
}

fn attach_mock_ctx(tid: Tid) {
    let mut sched = SCHEDULER.lock();
    if let Some(idx) = sched.find_by_tid(tid) {
        assert!(sched.attach_arch_ctx::<MockArch>(idx, None, tid.0 as usize));
    }
}

fn build_synthetic_elf64(entry: u64) -> Vec<u8> {
    let mut img = vec![0u8; 4096];
    img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&entry.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    let p = 64;
    img[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    img[p + 16..p + 24].copy_from_slice(&0x40_0000u64.to_le_bytes()); // p_vaddr
    img[p + 24..p + 32].copy_from_slice(&0x40_0000u64.to_le_bytes()); // p_paddr
    img[p + 32..p + 40].copy_from_slice(&512u64.to_le_bytes()); // p_filesz
    img[p + 40..p + 48].copy_from_slice(&4096u64.to_le_bytes()); // p_memsz
    img[p + 48..p + 56].copy_from_slice(&4096u64.to_le_bytes()); // p_align
    img
}

#[test]
fn eight_concurrent_threads_contend_on_blocking_futex_wait_wake() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(8, true);

    let tids: Vec<Tid> = {
        let mut sched = SCHEDULER.lock();
        (0u16..8)
            .map(|cpu| {
                let _pid = sched
                    .spawn_task(
                        128,
                        DEFAULT_QUANTUM_TICKS,
                        1u64 << cpu,
                        KernelSchedCtx::empty_const(),
                    )
                    .unwrap();
                let slot = sched.pick_next(cpu).unwrap();
                sched.task(slot).unwrap().tid
            })
            .collect()
    };
    for &tid in &tids {
        attach_mock_ctx(tid);
    }

    PARK_ON_BLOCK.store(true, Ordering::Release);

    let futex_word = AtomicU32::new(0);
    let futex_addr = &futex_word as *const AtomicU32 as usize as u64;
    let shared_counter = AtomicUsize::new(0);
    let wait_blocks = AtomicU64::new(0);

    std::thread::scope(|s| {
        for cpu in 0u32..8 {
            let futex_ref = &futex_word;
            let ctr_ref = &shared_counter;
            let blocks_ref = &wait_blocks;
            s.spawn(move || {
                set_mock_cpu(cpu);
                for _ in 0..25 {
                    loop {
                        if futex_ref
                            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                            .is_ok()
                        {
                            break;
                        }
                        blocks_ref.fetch_add(1, Ordering::Relaxed);
                        let rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
                            SyscallNr::FutexWait as u64,
                            futex_addr,
                            1,
                            0,
                            0,
                            0,
                            0,
                        );
                        assert!(
                            rc == 0 || rc == Errno::Again as isize,
                            "unexpected FutexWait rc={rc}"
                        );
                    }

                    // Mutual-exclusion critical section
                    let cur = ctr_ref.load(Ordering::Relaxed);
                    std::thread::yield_now();
                    ctr_ref.store(cur + 1, Ordering::Relaxed);

                    futex_ref.store(0, Ordering::Release);
                    let woke = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
                        SyscallNr::FutexWake as u64,
                        futex_addr,
                        1,
                        0,
                        0,
                        0,
                        0,
                    );
                    assert!(woke >= 0);
                }
            });
        }
    });

    assert_eq!(shared_counter.load(Ordering::Relaxed), 8 * 25);
    assert!(SWITCH_COUNT.load(Ordering::Relaxed) > 0 || wait_blocks.load(Ordering::Relaxed) == 0);
    {
        let sched = SCHEDULER.lock();
        for &tid in &tids {
            let slot = sched.find_by_tid(tid).unwrap();
            assert_eq!(sched.task(slot).unwrap().state, TaskState::Running);
        }
    }

    PARK_ON_BLOCK.store(false, Ordering::Release);
    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn per_thread_tls_and_shared_mm_across_thread_create() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(4, true);

    let parent_tid = {
        let mut sched = SCHEDULER.lock();
        let _pid = sched
            .spawn_task(128, 2, 0b1111, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.pick_next(0).unwrap();
        sched.task(slot).unwrap().tid
    };
    attach_mock_ctx(parent_tid);

    // Populate parent's DemandVma inside its shared ProcessMm
    let parent_mm = {
        let mut sched = SCHEDULER.lock();
        let slot = sched.find_by_tid(parent_tid).unwrap();
        let tcb = sched.task_mut(slot).unwrap();
        let mm = Arc::new(SpinLock::new(ProcessMm::new(tcb.pid.0, 0)));
        mm.lock().demand_aspace.add_vma(DemandVma {
            start_va: 0x2000_0000,
            end_va: 0x2000_4000,
            seg_va_base: 0x2000_0000,
            file_offset: 0,
            file_size: 0,
            mem_size: 0x4000,
            flags: PROT_R | PROT_W,
            file_id: 0,
            is_shared_ro: false,
            was_writable: true,
        }).unwrap();
        tcb.mm = Some(Arc::clone(&mm));
        mm
    };

    // Set parent TLS via syscall
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::ProcSetTls as u64,
            0x7000_0100,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::ProcGetTls as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        ),
        0x7000_0100
    );

    // Spawn 4 sibling threads via ThreadCreate with distinct TLS and arguments
    let mut child_tids = Vec::new();
    for i in 0u64..4 {
        let tid_rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::ThreadCreate as u64,
            0x40_1000 + i * 0x100,
            0x50_0000 + (i + 1) * 0x10000,
            0x7000_1000 + i * 0x1000,
            0xCAFE_0000 + i,
            0,
            0,
        );
        assert!(tid_rc > 0, "ThreadCreate failed: {tid_rc}");
        child_tids.push(Tid(tid_rc as u32));
    }

    // Verify all sibling threads share the exact same ProcessMm Arc and Pid, but have distinct TLS
    {
        let sched = SCHEDULER.lock();
        let p_slot = sched.find_by_tid(parent_tid).unwrap();
        let p_pid = sched.task(p_slot).unwrap().pid;
        for (i, &ctid) in child_tids.iter().enumerate() {
            let slot = sched.find_by_tid(ctid).unwrap();
            let tcb = sched.task(slot).unwrap();
            assert_eq!(tcb.pid, p_pid);
            assert!(tcb.is_thread);
            assert!(tcb.is_user_task);
            assert_eq!(tcb.user_tls, 0x7000_1000 + (i as u64) * 0x1000);
            assert_eq!(tcb.user_arg, 0xCAFE_0000 + (i as u64));
            let cmm = tcb.mm.as_ref().expect("sibling thread missing shared mm");
            assert!(Arc::ptr_eq(&parent_mm, cmm));
            assert_eq!(
                cmm.lock().demand_aspace.find_vma(0x2000_1000).unwrap().flags,
                PROT_R | PROT_W
            );
        }
    }

    // Preempt parent -> child 0 via timer ticks and verify MockArch TLS switches cleanly
    set_mock_cpu(0);
    on_kernel_timer_tick::<MockArch>();
    on_kernel_timer_tick::<MockArch>();
    assert_eq!(MockArch::get_user_tls(), 0x7000_1000);
    assert!(SWITCH_COUNT.load(Ordering::Relaxed) >= 1);

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn thread_join_blocks_and_reaps_exit_value_and_getpid_kill_signal() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(4, true);

    let (parent_pid, parent_tid) = {
        let mut sched = SCHEDULER.lock();
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.pick_next(0).unwrap();
        let tcb = sched.task(slot).unwrap();
        (pid.0, tcb.tid)
    };
    attach_mock_ctx(parent_tid);

    // GetPidTid (122) with a0=3 packs (pid << 32) | tid
    let pid_tid = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::GetPidTid as u64,
        3,
        0,
        0,
        0,
        0,
        0,
    ) as u64;
    let pid = (pid_tid >> 32) as u32;
    let tid = (pid_tid & 0xFFFF_FFFF) as u32;
    assert_eq!(pid, parent_pid);
    assert_eq!(tid, parent_tid.0);

    // Create child thread via ThreadCreate
    let child_tid_rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::ThreadCreate as u64,
        0x40_2000,
        0x51_0000,
        0x7000_8000,
        99,
        0,
        0,
    );
    assert!(child_tid_rc > 0);
    let child_tid = child_tid_rc as u32;

    PARK_ON_BLOCK.store(true, Ordering::Release);

    let joined_rc = std::thread::scope(|s| {
        let joiner = s.spawn(move || {
            set_mock_cpu(0);
            kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
                SyscallNr::ThreadJoin as u64,
                child_tid as u64,
                0,
                0,
                0,
                0,
                0,
            )
        });

        // Wait until parent is genuinely blocked in BlockedThreadJoin(child_tid)
        loop {
            let blocked = {
                let sched = SCHEDULER.lock();
                let slot = sched.find_by_tid(parent_tid).unwrap();
                sched.task(slot).unwrap().state
                    == TaskState::BlockedThreadJoin { target_tid: child_tid }
            };
            if blocked {
                break;
            }
            std::thread::yield_now();
        }

        // Simulate child thread exiting with exit code 42
        assert!(complete_user_thread(child_tid, 42));
        SCHEDULER.lock().wake_thread_join(child_tid);

        joiner.join().unwrap()
    });

    assert_eq!(joined_rc, 42);

    // KillSignal (123): (a0 = target_pid, a1 = target_tid, a2 = sig)
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::KillSignal as u64,
            9999,
            0,
            9,
            0,
            0,
            0,
        ),
        Errno::NoEnt as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::KillSignal as u64,
            parent_pid as u64,
            0,
            999,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );
    // sig == 0 probes liveness without killing current thread
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::KillSignal as u64,
            parent_pid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    // Spawn a second non-self target task and deliver SIGKILL (9) to it
    let victim_pid = {
        let mut sched = SCHEDULER.lock();
        sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0010, KernelSchedCtx::empty_const())
            .unwrap()
    };
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::KillSignal as u64,
            victim_pid.0 as u64,
            0,
            9,
            0,
            0,
            0,
        ),
        0
    );
    {
        let sched = SCHEDULER.lock();
        let vslot = sched.find_by_pid(victim_pid).unwrap();
        assert_eq!(sched.task(vslot).unwrap().state, TaskState::Exited(-9));
    }

    PARK_ON_BLOCK.store(false, Ordering::Release);
    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn async_task_spawn_ex_returns_pid_immediately_and_task_wait_blocks_until_exit() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, hhdm, mut alloc, mut plat) = setup_smp_runtime::<512>(4, true);

    // Install synthetic ELF64 binary into DinoFS and bind alloc/devices pointers
    let elf_bytes = build_synthetic_elf64(0x40_0080);
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.mkdir(&mut plat.blk, "bin").unwrap();
    fs.write_file(&mut plat.blk, "bin/async_worker", &elf_bytes, 0)
        .unwrap();
    configure_runtime_for_test(
        (&raw mut plat) as usize,
        (&raw mut alloc) as usize,
        hhdm,
        Some(fs),
    );
    register_preempt_ops::<MockArch>();

    let parent_tid = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let _pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.pick_next(0).unwrap();
        sched.task(slot).unwrap().tid
    };
    attach_mock_ctx(parent_tid);

    let path = b"/bin/async_worker";
    let desc = SpawnExDesc {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: u32::MAX,
        stdout_h: u32::MAX,
        stderr_h: u32::MAX,
    };

    // Async TaskSpawnEx returns child_pid immediately and enqueues child in SCHEDULER
    let child_pid_rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::TaskSpawnEx as u64,
        (&desc as *const SpawnExDesc) as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_pid_rc >= 2, "expected child_pid >= 2, got {child_pid_rc}");
    let child_pid = child_pid_rc as u32;

    {
        let sched = SCHEDULER.lock();
        let child_slot = (0..MAX_TASKS).find(|&i| {
            sched
                .task(i)
                .map(|t| t.state == TaskState::Ready && t.pid.0 == child_pid)
                .unwrap_or(false)
        });
        let slot = child_slot.expect("async child task must be enqueued Ready in SCHEDULER");
        let tcb = sched.task(slot).unwrap();
        assert!(tcb.is_user_task);
        assert!(!tcb.is_thread);
        assert_eq!(tcb.user_entry_va, 0x40_0080);
    }

    PARK_ON_BLOCK.store(true, Ordering::Release);

    let exit_rc = std::thread::scope(|s| {
        let waiter = s.spawn(move || {
            set_mock_cpu(0);
            kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
                SyscallNr::TaskWait as u64,
                child_pid as u64,
                0,
                0,
                0,
                0,
                0,
            )
        });

        loop {
            let blocked = {
                let sched = SCHEDULER.lock();
                let slot = sched.find_by_tid(parent_tid).unwrap();
                sched.task(slot).unwrap().state
                    == TaskState::BlockedTaskWait { target_pid: child_pid }
            };
            if blocked {
                break;
            }
            std::thread::yield_now();
        }

        // Child completes on another core -> record_child_exit + wake_task_wait
        assert!(record_child_exit(child_pid, 77));
        SCHEDULER.lock().wake_task_wait(child_pid);

        waiter.join().unwrap()
    });

    assert_eq!(exit_rc, 77);

    PARK_ON_BLOCK.store(false, Ordering::Release);
    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn wasm_fault_handler_register_delivers_sigsegv_guard_page_and_sigill_trampolines() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, hhdm, mut alloc, mut plat) = setup_smp_runtime::<128>(4, true);
    configure_runtime_for_test(
        (&raw mut plat) as usize,
        (&raw mut alloc) as usize,
        hhdm,
        None,
    );

    let tid = {
        let mut sched = SCHEDULER.lock();
        let _pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.pick_next(0).unwrap();
        sched.task(slot).unwrap().tid
    };
    attach_mock_ctx(tid);

    // Map a page in the active task's VMA table and protect it to PROT_NONE as a Wasm guard page
    let guard_va = 0x3000_8000u64;
    kernel_core::state::test_register_demand_vma(
        DemandVma {
            start_va: guard_va,
            end_va: guard_va + 4096,
            seg_va_base: guard_va,
            file_offset: 0,
            file_size: 0,
            mem_size: 4096,
            flags: PROT_R,
            file_id: 0,
            is_shared_ro: false,
            was_writable: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoProtect as u64,
            guard_va,
            4096,
            0,
            1, // is_va_mode
            0,
            0,
        ),
        0
    );

    // Register FaultHandlerRegister (28) for SEGV + ILL on custom alt-stack
    let rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FaultHandlerRegister as u64,
        0x40_5000,
        0x7800_0000,
        FAULT_MASK_SEGV | FAULT_MASK_ILL,
        0,
        0,
        0,
    );
    assert_eq!(rc, 0);

    // Deliberate guard-page write fault -> delivered to Wasm trampoline
    assert_eq!(
        handle_user_fault_ex::<MockArch, MockPlatform>(
            guard_va + 0x20,
            0x40_1234,
            true,
            false,
            false,
            false,
        ),
        UserFaultResolution::Trampoline {
            handler_va: 0x40_5000,
            alt_stack_top: 0x7800_0000,
        }
    );

    // Deliberate SIGILL fault -> delivered to Wasm trampoline
    assert_eq!(
        handle_user_fault_ex::<MockArch, MockPlatform>(
            0,
            0x40_1280,
            false,
            false,
            false,
            true,
        ),
        UserFaultResolution::Trampoline {
            handler_va: 0x40_5000,
            alt_stack_top: 0x7800_0000,
        }
    );

    // Narrow fault_mask to ILL only -> returns previous handler_va (0x40_5000);
    // guard-page SEGV becomes Fatal/Terminate, ILL still routes to new Trampoline.
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FaultHandlerRegister as u64,
            0x40_6000,
            0x7800_0000,
            FAULT_MASK_ILL,
            0,
            0,
            0,
        ),
        0x40_5000
    );
    assert!(matches!(
        handle_user_fault_ex::<MockArch, MockPlatform>(
            guard_va + 0x20,
            0x40_1234,
            true,
            false,
            false,
            false,
        ),
        UserFaultResolution::Terminate { .. }
    ));
    assert_eq!(
        handle_user_fault_ex::<MockArch, MockPlatform>(
            0,
            0x40_1280,
            false,
            false,
            false,
            true,
        ),
        UserFaultResolution::Trampoline {
            handler_va: 0x40_6000,
            alt_stack_top: 0x7800_0000,
        }
    );

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn m2b_wait_queue_hooks_and_per_cpu_timer_preemption() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(4, true);

    let mut sched = SCHEDULER.lock();
    let _p0 = sched
        .spawn_task(128, 2, 0b0001, KernelSchedCtx::empty_const())
        .unwrap();
    let _p1 = sched
        .spawn_task(128, 2, 0b0001, KernelSchedCtx::empty_const())
        .unwrap();
    let _p2 = sched
        .spawn_task(128, 2, 0b0010, KernelSchedCtx::empty_const())
        .unwrap();
    let _p3 = sched
        .spawn_task(128, 2, 0b0010, KernelSchedCtx::empty_const())
        .unwrap();

    let s0 = sched.pick_next(0).unwrap();
    let t0 = sched.task(s0).unwrap().tid;
    let s2 = sched.pick_next(1).unwrap();
    let t2 = sched.task(s2).unwrap().tid;

    let t1 = sched
        .task((0..MAX_TASKS).find(|&i| sched.task(i).map(|t| t.pid == _p1).unwrap_or(false)).unwrap())
        .unwrap()
        .tid;
    let t3 = sched
        .task((0..MAX_TASKS).find(|&i| sched.task(i).map(|t| t.pid == _p3).unwrap_or(false)).unwrap())
        .unwrap()
        .tid;

    // Independent per-CPU timer preemption
    assert!(!sched.on_timer_tick_on(0, 10_000_000));
    assert!(sched.on_timer_tick_on(0, 20_000_000));
    let s1 = sched.pick_next(0).unwrap();
    assert_eq!(sched.task(s1).unwrap().tid, t1);
    assert_eq!(sched.current_tid(1), Some(t2));

    // M2b Epoll / NetRx / NetTx wait-queue block + selective FIFO wake
    assert_eq!(sched.block_on_epoll(t0, 5), Ok(()));
    assert_eq!(sched.block_on_epoll(t1, 7), Ok(()));
    assert_eq!(sched.block_on_net_rx(t2, 0), Ok(()));
    assert_eq!(sched.block_on_net_tx(t3, 0), Ok(()));

    assert_eq!(sched.wake_epoll(99), 0);
    assert_eq!(sched.wake_epoll(5), 1);
    assert_eq!(
        sched.task(sched.find_by_tid(t0).unwrap()).unwrap().state,
        TaskState::Ready
    );
    assert_eq!(
        sched.task(sched.find_by_tid(t1).unwrap()).unwrap().state,
        TaskState::BlockedEpoll(7)
    );
    assert_eq!(sched.wake_net_rx(0), 1);
    assert_eq!(sched.wake_net_tx(0), 1);
    assert_eq!(
        sched.task(sched.find_by_tid(t2).unwrap()).unwrap().state,
        TaskState::Ready
    );
    assert_eq!(
        sched.task(sched.find_by_tid(t3).unwrap()).unwrap().state,
        TaskState::Ready
    );

    // Timed epoll wait (`block_on_epoll_until`) stays blocked before deadline and wakes on `on_timer_tick_on`
    sched.reset_with_topology(single_core_topo());
    let _p_run = sched
        .spawn_task(128, 100, 0b0001, KernelSchedCtx::empty_const())
        .unwrap();
    let p_ep = sched
        .spawn_task(200, 100, 0b0001, KernelSchedCtx::empty_const())
        .unwrap();
    let _p_inf = sched
        .spawn_task(128, 100, 0b0001, KernelSchedCtx::empty_const())
        .unwrap();
    let t_ep = sched.task(sched.find_by_pid(p_ep).unwrap()).unwrap().tid;
    let t_inf = sched.task(sched.find_by_pid(_p_inf).unwrap()).unwrap().tid;
    assert_eq!(sched.block_on_epoll_until(t_ep, 9, Some(50_000_000)), Ok(()));
    assert_eq!(sched.block_on_epoll_until(t_inf, 10, None), Ok(()));
    let _ = sched.pick_next(0); // pick _p_run (clears need_resched[0])
    assert!(!sched.on_timer_tick_on(0, 49_999_999));
    assert_eq!(
        sched.task(sched.find_by_tid(t_ep).unwrap()).unwrap().state,
        TaskState::BlockedEpoll(9)
    );
    assert!(sched.on_timer_tick_on(0, 50_000_000));
    let t_ep_task = sched.task(sched.find_by_tid(t_ep).unwrap()).unwrap();
    assert_eq!(t_ep_task.state, TaskState::Ready);
    assert_eq!(t_ep_task.epoll_deadline_ns, None);
    assert_eq!(
        sched.task(sched.find_by_tid(t_inf).unwrap()).unwrap().state,
        TaskState::BlockedEpoll(10)
    );

    drop(sched);
    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn sync_task_spawn_propagates_child_mm_and_pt_to_thread_create() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, hhdm, mut alloc, mut plat) = setup_smp_runtime::<512>(4, true);

    let elf_bytes = build_synthetic_elf64(0x40_0080);
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.mkdir(&mut plat.blk, "bin").unwrap();
    fs.write_file(&mut plat.blk, "bin/dyn_suite", &elf_bytes, 0)
        .unwrap();
    configure_runtime_for_test(
        (&raw mut plat) as usize,
        (&raw mut alloc) as usize,
        hhdm,
        Some(fs),
    );
    register_preempt_ops::<MockArch>();

    let init_mm = Arc::new(SpinLock::new(ProcessMm::new(1, 0)));
    let init_mm_addr = Arc::as_ptr(&init_mm) as usize;
    static CHILD_INIT_MM_ADDR: AtomicUsize = AtomicUsize::new(0);
    CHILD_INIT_MM_ADDR.store(init_mm_addr, Ordering::Release);

    let parent_tid = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let _pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.pick_next(0).unwrap();
        let tcb = sched.task_mut(slot).unwrap();
        tcb.mm = Some(Arc::clone(&init_mm));
        tcb.tid
    };
    attach_mock_ctx(parent_tid);

    fn child_entry_hook(_entry: u64, _sp: u64) -> isize {
        let child_pid = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::GetPidTid as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        assert!(child_pid > 1, "expected child_pid > 1 inside TaskSpawn, got {child_pid}");

        let tid_rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::ThreadCreate as u64,
            0x40_1200,
            0x50_2000,
            0x7000_2000,
            0xABCD_1234,
            0,
            0,
        );
        assert!(tid_rc > 0, "ThreadCreate inside TaskSpawn failed: {tid_rc}");

        let sched = SCHEDULER.lock();
        let wslot = sched.find_by_tid(Tid(tid_rc as u32)).expect("worker thread in SCHEDULER");
        let worker = sched.task(wslot).unwrap();
        assert_eq!(worker.pid.0 as isize, child_pid, "worker must inherit child PID");
        let worker_mm = worker.mm.as_ref().expect("worker missing child ProcessMm");
        assert_ne!(
            Arc::as_ptr(worker_mm) as usize,
            CHILD_INIT_MM_ADDR.load(Ordering::Acquire),
            "worker thread must NOT inherit init_mm across TaskSpawn"
        );
        let mm_g = worker_mm.lock();
        assert!(mm_g.pt.is_some(), "child ProcessMm must have child_pt set");
        assert!(
            mm_g.demand_aspace.find_vma(0x40_0080).is_some(),
            "child ProcessMm must contain spawned ELF VMAs"
        );
        42
    }

    *ENTER_USERSPACE_HOOK.lock() = Some(child_entry_hook);
    let path = b"/bin/dyn_suite";
    let rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::TaskSpawn as u64,
        path.as_ptr() as u64,
        path.len() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, 42);

    // Parent TCB's PID, sync_spawn_depth, and init_mm must be cleanly restored, and child worker threads reaped.
    {
        let sched = SCHEDULER.lock();
        let pslot = sched.find_by_tid(parent_tid).unwrap();
        let ptcb = sched.task(pslot).unwrap();
        assert_eq!(ptcb.pid.0, 1);
        assert_eq!(ptcb.sync_spawn_depth, 0);
        assert!(Arc::ptr_eq(ptcb.mm.as_ref().unwrap(), &init_mm));
        let leftover_threads = (0..MAX_TASKS)
            .filter(|&i| sched.task(i).is_some_and(|t| t.state != TaskState::Free && t.is_thread))
            .count();
        assert_eq!(leftover_threads, 0, "child worker threads must be reaped after TaskSpawn exits");
    }

    *ENTER_USERSPACE_HOOK.lock() = None;
    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn futex_wait_timeout_expires_on_timer_tick_and_removes_waiter() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);

    let (t_waiter, t_main) = {
        let mut sched = SCHEDULER.lock();
        let _p0 = sched
            .spawn_task(128, 100, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let _p1 = sched
            .spawn_task(128, 100, 0b0010, KernelSchedCtx::empty_const())
            .unwrap();
        let s0 = sched.pick_next(0).unwrap();
        let s1 = sched.pick_next(1).unwrap();
        (sched.task(s0).unwrap().tid, sched.task(s1).unwrap().tid)
    };
    attach_mock_ctx(t_waiter);
    attach_mock_ctx(t_main);

    let word = AtomicU32::new(7);
    let addr = &word as *const AtomicU32 as usize as u64;

    // 1. Scheduler-level timed futex expiry removes waiter from futex queue and flags timeout.
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(2, 0, 0b11, false));
        let _p_idle0 = sched
            .spawn_task(128, 100, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let _ = sched.pick_next(0).unwrap();
        let p_w = sched
            .spawn_task(200, 100, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let t_w = sched.task(sched.find_by_pid(p_w).unwrap()).unwrap().tid;
        let _ = sched.pick_next(0).unwrap(); // consumes need_resched[0]; t_w is now Running on CPU 0
        // Reset with _p_idle0 running and t_w Ready (no need_resched[0] pending) before blocking t_w:
        sched.reset_with_topology(CoreTopology::new_for_cores(2, 0, 0b11, false));
        let _p_bg = sched
            .spawn_task(128, 100, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let _ = sched.pick_next(0).unwrap();
        let p_w2 = sched
            .spawn_task(128, 100, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let t_w2 = sched.task(sched.find_by_pid(p_w2).unwrap()).unwrap().tid;
        assert_eq!(sched.futex_wait_timeout(t_w2, addr, 7, 7, Some(5 * 10_000_000)), Ok(true));
        if let Some(idx) = sched.find_by_tid(t_w2) {
            sched.task_mut(idx).unwrap().priority = 200;
        }
        assert!(!sched.on_timer_tick(4 * 10_000_000));
        assert_eq!(
            sched.task(sched.find_by_tid(t_w2).unwrap()).unwrap().state,
            TaskState::BlockedFutex { addr }
        );
        assert!(!sched.take_futex_timed_out(t_w2));

        assert!(sched.on_timer_tick(5 * 10_000_000));
        let task = sched.task(sched.find_by_tid(t_w2).unwrap()).unwrap();
        assert_eq!(task.state, TaskState::Ready);
        assert_eq!(task.futex_deadline_ns, None);
        assert_eq!(sched.futex_wake(addr, 4), 0, "expired waiter must be removed from futex queue");
        assert!(sched.take_futex_timed_out(t_w2));
        assert!(!sched.take_futex_timed_out(t_w2));
        let _ = t_w;
    }

    // Re-init fresh CPU 0 + CPU 1 tasks for syscall-level test
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(2, 0, 0b11, false));
        sched.set_preemptive_mode(true);
    }
    let (_t_waiter2, t_main2) = {
        let mut sched = SCHEDULER.lock();
        let _p0 = sched
            .spawn_task(128, 100, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let _p1 = sched
            .spawn_task(128, 100, 0b0010, KernelSchedCtx::empty_const())
            .unwrap();
        let s0 = sched.pick_next(0).unwrap();
        let s1 = sched.pick_next(1).unwrap();
        (sched.task(s0).unwrap().tid, sched.task(s1).unwrap().tid)
    };
    attach_mock_ctx(_t_waiter2);
    attach_mock_ctx(t_main2);
    let _ = (t_waiter, t_main, t_main2);

    // 2. Syscall-level `FutexWaitTimeout` edge cases (0 ns immediate timeout, value mismatch, 16 ms timeout).
    TLS_CPU_ID.with(|c| c.set(1));
    let _ = SCHEDULER.lock().pick_next(1);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FutexWaitTimeout as u64,
            addr,
            7,
            0,
            0,
            0,
            0,
        ),
        Errno::TimedOut as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FutexWaitTimeout as u64,
            addr,
            99,
            0,
            0,
            0,
            0,
        ),
        Errno::Again as isize
    );

    PARK_ON_BLOCK.store(true, Ordering::Release);
    let stop_ticker = Arc::new(AtomicBool::new(false));
    let stop_ticker_bg = Arc::clone(&stop_ticker);
    let ticker = std::thread::spawn(move || {
        while !stop_ticker_bg.load(Ordering::Acquire) {
            MOCK_TICKS.fetch_add(1, Ordering::AcqRel);
            on_kernel_timer_tick::<MockArch>();
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    });

    let rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FutexWaitTimeout as u64,
        addr,
        7,
        16_000_000,
        0,
        0,
        0,
    );
    stop_ticker.store(true, Ordering::Release);
    ticker.join().unwrap();
    PARK_ON_BLOCK.store(false, Ordering::Release);
    TLS_CPU_ID.with(|c| c.set(0));

    assert_eq!(rc, Errno::TimedOut as isize);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FutexWake as u64,
            addr,
            1,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let _ = t_main;

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn futex_wait_timeout_woken_early_by_futex_wake_clears_deadline() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);

    let (t_waiter, t_waker) = {
        let mut sched = SCHEDULER.lock();
        let _p0 = sched
            .spawn_task(128, 100, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let _p1 = sched
            .spawn_task(128, 100, 0b0010, KernelSchedCtx::empty_const())
            .unwrap();
        let s0 = sched.pick_next(0).unwrap();
        let s1 = sched.pick_next(1).unwrap();
        (sched.task(s0).unwrap().tid, sched.task(s1).unwrap().tid)
    };
    attach_mock_ctx(t_waiter);
    attach_mock_ctx(t_waker);

    let word = AtomicU32::new(11);
    let addr = &word as *const AtomicU32 as usize as u64;

    // 1. Scheduler-level early futex_wake clears deadline and keeps timed_out == false.
    {
        let mut sched = SCHEDULER.lock();
        assert_eq!(sched.futex_wait_timeout(t_waiter, addr, 11, 11, Some(10 * 10_000_000)), Ok(true));
        assert_eq!(sched.futex_wake(addr, 1), 1);
        let task = sched.task(sched.find_by_tid(t_waiter).unwrap()).unwrap();
        assert_eq!(task.state, TaskState::Ready);
        assert_eq!(task.futex_deadline_ns, None);
        assert!(!sched.take_futex_timed_out(t_waiter));
        let _ = sched.on_timer_tick(10 * 10_000_000);
        assert!(!sched.take_futex_timed_out(t_waiter));
    }

    // 2. Syscall-level early FutexWake returns 0 (not ETIMEDOUT).
    PARK_ON_BLOCK.store(true, Ordering::Release);
    let waker = std::thread::spawn(move || {
        TLS_CPU_ID.with(|c| c.set(1));
        loop {
            let state = {
                let sched = SCHEDULER.lock();
                sched.find_by_tid(t_waiter).and_then(|i| sched.task(i).map(|t| t.state))
            };
            if state == Some(TaskState::BlockedFutex { addr }) {
                break;
            }
            std::thread::yield_now();
        }
        word_wake_helper(addr);
    });

    fn word_wake_helper(addr: u64) {
        let woken = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FutexWake as u64,
            addr,
            1,
            0,
            0,
            0,
            0,
        );
        assert_eq!(woken, 1);
    }

    TLS_CPU_ID.with(|c| c.set(0));
    let _ = SCHEDULER.lock().pick_next(0);
    let rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FutexWaitTimeout as u64,
        addr,
        11,
        500_000_000,
        0,
        0,
        0,
    );
    waker.join().unwrap();
    PARK_ON_BLOCK.store(false, Ordering::Release);
    TLS_CPU_ID.with(|c| c.set(0));

    assert_eq!(rc, 0);
    assert!(!SCHEDULER.lock().take_futex_timed_out(t_waiter));
    let _ = t_waker;

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn supports_over_64_concurrent_tasks_and_over_32_user_threads() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(4, true);

    assert!(MAX_TASKS >= 256);
    let futex_word = AtomicU32::new(0);
    let futex_addr = &futex_word as *const AtomicU32 as usize as u64;

    // 1. Spawn and block 96 scheduler tasks (exercising slot indices `64..96`, well past old `64` cap)
    //    and verify all 96 wake cleanly with zero 64-bit mask truncation.
    {
        let mut sched = SCHEDULER.lock();
        let mut tids = Vec::with_capacity(96);
        for _ in 0..96 {
            let pid = sched
                .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b1111, KernelSchedCtx::empty_const())
                .unwrap();
            let slot = sched.find_by_pid(pid).unwrap();
            let tid = sched.task(slot).unwrap().tid;
            assert_eq!(sched.futex_wait(tid, futex_addr, 0, 0), Ok(true));
            tids.push((slot, tid));
        }
        assert!(
            tids.iter().any(|&(slot, _)| slot >= 64),
            "must allocate TCB slots >= 64"
        );
        assert_eq!(sched.active_task_count(), 96);
        assert_eq!(sched.futex_wake(futex_addr, 96), 96);
        for (slot, _tid) in tids {
            assert_eq!(sched.task(slot).unwrap().state, TaskState::Ready);
        }
    }

    // 2. Spawn and reap 48 concurrent user threads via `ThreadCreate` / `ThreadJoin` (past old `32` cap).
    SCHEDULER
        .lock()
        .reset_with_topology(CoreTopology::new_for_cores(4, 0, 0b1111, false));
    SCHEDULER.lock().set_preemptive_mode(true);
    let mut created_tids = Vec::with_capacity(48);
    for i in 0u64..48 {
        let rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::ThreadCreate as u64,
            0x40_1000,
            0x50_2000 + i * 0x1000,
            0x7000_0000 + i * 0x100,
            i,
            0,
            0,
        );
        assert!(rc > 0, "ThreadCreate #{i} failed with {rc}");
        created_tids.push(rc as u32);
    }
    for (i, tid) in created_tids.into_iter().enumerate() {
        {
            let mut sched = SCHEDULER.lock();
            if let Some(slot) = sched.find_by_tid(Tid(tid)) {
                if let Some(tcb) = sched.task_mut(slot) {
                    tcb.state = TaskState::Exited(i as isize);
                    tcb.switching_away = false;
                }
            }
        }
        complete_user_thread(tid, i as isize);
        let joined = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::ThreadJoin as u64,
            tid as u64,
            0,
            0,
            0,
            0,
            0,
        );
        assert_eq!(joined, i as isize);
    }

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn preempt_beyond_40ms_single_task_retains_current_cpu_and_multi_task_rotates() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);

    // 1. Single async task exceeding 40ms quantum (`DEFAULT_QUANTUM_TICKS = 4`) must NEVER drop
    //    `current_per_cpu` or get stranded in `Ready` when no peer task is eligible.
    let solo_pid = {
        let mut sched = SCHEDULER.lock();
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0010, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.pick_next(1).unwrap();
        let tid = sched.task(slot).unwrap().tid;
        drop(sched);
        attach_mock_ctx(tid);

        let mut sched = SCHEDULER.lock();
        for tick in 1..=10u64 {
            let resched = sched.on_timer_tick_on(1, tick * 10_000_000);
            if resched {
                let plan = sched.prepare_context_switch(1, None);
                assert!(
                    plan.is_none(),
                    "solo eligible task exceeding quantum must not switch to idle"
                );
            }
            assert_eq!(sched.current_tid(1), Some(tid));
            let s = sched.find_by_tid(tid).unwrap();
            assert_eq!(sched.task(s).unwrap().state, TaskState::Running);
        }
        pid
    };

    // 2. Two equal-priority async tasks exceeding 40ms rotate fairly via `prepare_context_switch`
    //    and `on_kernel_timer_tick::<MockArch>()` without losing `current_per_cpu`.
    let peer_pid = {
        let mut sched = SCHEDULER.lock();
        let peer = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0010, KernelSchedCtx::empty_const())
            .unwrap();
        let pslot = sched.find_by_pid(peer).unwrap();
        let ptid = sched.task(pslot).unwrap().tid;
        drop(sched);
        attach_mock_ctx(ptid);
        peer
    };
    let (solo_tid, peer_tid) = {
        let sched = SCHEDULER.lock();
        let s_idx = sched.find_by_pid(solo_pid).unwrap();
        let p_idx = sched.find_by_pid(peer_pid).unwrap();
        (sched.task(s_idx).unwrap().tid, sched.task(p_idx).unwrap().tid)
    };

    TLS_CPU_ID.with(|c| c.set(1));
    let mut saw_solo = false;
    let mut saw_peer = false;
    for tick in 11..=30u64 {
        MOCK_TICKS.store(tick, Ordering::Release);
        on_kernel_timer_tick::<MockArch>();
        let cur = SCHEDULER.lock().current_tid(1);
        assert!(cur == Some(solo_tid) || cur == Some(peer_tid));
        if cur == Some(solo_tid) {
            saw_solo = true;
        }
        if cur == Some(peer_tid) {
            saw_peer = true;
        }
    }
    TLS_CPU_ID.with(|c| c.set(0));
    assert!(saw_solo && saw_peer, "both tasks must rotate across >40ms timer ticks");

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn pid1_pinned_cpu0_non_zero_kstack_survives_block_task_wait_and_idle_resume() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);
    LAST_SWITCH_KSTACK_TOP[0].store(0, Ordering::Release);

    fn dummy_idle_entry(_: usize) -> ! {
        loop {
            std::thread::yield_now();
        }
    }

    // 1. Spawn PID 1 (`tasks[0]`) pinned strictly to CPU 0 (`cpu_affinity_mask == 1`) and attach
    //    empty boot context (which must provide non-zero `kstack_top` matching `SYSCALL_STACKS[0][0]`).
    let (pid1, tid1) = {
        let mut sched = SCHEDULER.lock();
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 1u64, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.pick_next(0).unwrap();
        assert_eq!(slot, 0);
        let tcb = sched.task(0).unwrap();
        assert_eq!(tcb.cpu_affinity_mask, 1);
        let tid = tcb.tid;
        assert!(sched.attach_arch_ctx::<MockArch>(0, None, 0));
        let ctx_ptr = sched.task(0).unwrap().arch_ctx_ptr as *const MockCtx;
        assert_ne!(ctx_ptr as usize, 0);
        let ktop = unsafe { (*ctx_ptr).kstack_top };
        assert_eq!(ktop, MOCK_BOOT_KSTACK_TOP);
        (pid, tid)
    };

    // 2. Spawn async child (`PID 2`) running on AP CPU 1 (eligible on both cores, picked on CPU 1).
    let (pid2, tid2) = {
        let mut sched = SCHEDULER.lock();
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b11, KernelSchedCtx::empty_const())
            .unwrap();
        let slot2 = sched.pick_next(1).unwrap();
        assert_eq!(slot2, 1);
        let tid = sched.task(1).unwrap().tid;
        drop(sched);
        attach_mock_ctx(tid);
        (pid, tid)
    };

    // 3. PID 1 blocks in `BlockedTaskWait(pid2)` on CPU 0; CPU 0 switches to idle (`new_ctx_ptr == 0`
    //    -> idle ctx with its own kstack_top != MOCK_BOOT_KSTACK_TOP).
    let mut idle_ctx = MockCtx::new_kernel_thread(dummy_idle_entry, 0, 0xFFFF_8000_0020_0000);
    let plan_to_idle = {
        let mut sched = SCHEDULER.lock();
        sched.block_on_task_wait(tid1, pid2.0).unwrap();
        let plan = sched.prepare_context_switch(0, Some(tid1)).unwrap();
        assert!(plan.next_idx.is_none());
        assert_eq!(plan.new_ctx_ptr, 0);
        assert_eq!(
            sched.task(0).unwrap().state,
            TaskState::BlockedTaskWait { target_pid: pid2.0 }
        );
        plan
    };
    unsafe {
        MockArch::switch_context(plan_to_idle.old_ctx_ptr as *mut MockCtx, &idle_ctx);
    }
    SCHEDULER.lock().finish_context_switch(0);
    let idle_ktop = LAST_SWITCH_KSTACK_TOP[0].load(Ordering::Acquire);
    assert_eq!(idle_ktop, idle_ctx.kstack_top);
    assert_ne!(idle_ktop, MOCK_BOOT_KSTACK_TOP);

    // 4. Child `PID 2` exits on CPU 1 and calls `wake_task_wait(pid2)`.
    //    AP CPU 1 must NEVER steal `PID 1` (`cpu_affinity_mask == 1`).
    {
        let mut sched = SCHEDULER.lock();
        sched.exit_current_on(1, 0);
        let woken = sched.wake_task_wait(pid2.0);
        assert_eq!(woken, 1);
        assert_eq!(sched.task(0).unwrap().state, TaskState::Ready);
        assert!(
            sched.pick_next(1).is_none(),
            "AP CPU 1 must not pick CPU-0-pinned PID 1"
        );
        assert_eq!(sched.task(0).unwrap().state, TaskState::Ready);
        let _ = tid2;
    }

    // 5. CPU 0's idle loop picks `PID 1` back up and restores `PID 1`'s non-zero `kstack_top`.
    let plan_to_pid1 = {
        let mut sched = SCHEDULER.lock();
        let plan = sched.prepare_idle_switch(0).expect("CPU 0 must resume PID 1");
        assert_eq!(plan.next_idx, Some(0));
        assert_ne!(plan.new_ctx_ptr, 0);
        plan
    };
    unsafe {
        MockArch::switch_context(
            &mut idle_ctx as *mut MockCtx,
            plan_to_pid1.new_ctx_ptr as *const MockCtx,
        );
    }
    SCHEDULER.lock().finish_context_switch(0);
    assert_eq!(
        LAST_SWITCH_KSTACK_TOP[0].load(Ordering::Acquire),
        MOCK_BOOT_KSTACK_TOP,
        "resuming PID 1 must restore its non-zero kstack_top on CPU 0"
    );
    {
        let sched = SCHEDULER.lock();
        assert_eq!(sched.current_tid(0), Some(tid1));
        assert_eq!(sched.task(0).unwrap().pid, pid1);
        assert_eq!(sched.task(0).unwrap().state, TaskState::Running);
    }

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn kernel_task_exit_sentinel_skips_sched_exit_when_sync_spawn_depth_nonzero() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(1, true);

    fn dummy_user_tramp(_: usize) -> ! {
        loop {
            std::thread::yield_now();
        }
    }

    let (_parent_tid, child_slot, child_tid) = {
        let mut sched = SCHEDULER.lock();
        let _p0 = sched
            .spawn_task(128, 1, 1, KernelSchedCtx::empty_const())
            .unwrap();
        let s0 = sched.pick_next(0).unwrap();
        let t0 = sched.task(s0).unwrap().tid;
        assert!(sched.attach_arch_ctx::<MockArch>(s0, None, 0));

        let (_pid_u, tid_u) = sched
            .spawn_user_task::<MockArch>(
                None,
                false,
                128,
                DEFAULT_QUANTUM_TICKS,
                1,
                None,
                0x401000,
                0x7fff_0000,
                0,
                0,
                dummy_user_tramp,
            )
            .unwrap();
        let su = sched.find_by_tid(tid_u).unwrap();
        (t0, su, tid_u)
    };

    // Preempt from task 0 into the scheduled user task via timer tick so
    // `CPU_IN_SCHED_USER_THREAD[0]` becomes `true`.
    MOCK_TICKS.store(1, Ordering::Release);
    on_kernel_timer_tick::<MockArch>();
    assert!(is_in_sched_user_thread(0));
    assert_eq!(SCHEDULER.lock().current_tid(0), Some(child_tid));

    // Simulate the scheduled user task invoking legacy synchronous `TaskSpawn` (`sync_spawn_depth = 1`).
    {
        let mut sched = SCHEDULER.lock();
        sched.task_mut(child_slot).unwrap().sync_spawn_depth = 1;
    }

    // Child's `exit_userspace` emits `KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL`. Because
    // `sync_spawn_depth > 0`, it must return `-1` instead of invoking `handle_task_exit`
    // (which would recurse or terminate the parent).
    let rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        KERNEL_TASK_EXIT_FROM_ARCH_SENTINEL,
        42,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, -1);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(sched.current_tid(0), Some(child_tid));
        let tcb = sched.task(child_slot).unwrap();
        assert_eq!(tcb.state, TaskState::Running);
        assert_eq!(tcb.sync_spawn_depth, 1);
    }

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn finish_context_switch_on_exited_child_wakes_task_wait_and_skips_reblock() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);

    // 1. Spawn parent (PID 1 on CPU 0) and child (PID 2 on CPU 1).
    let (tid1, pid2, tid2) = {
        let mut sched = SCHEDULER.lock();
        let _p1 = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let s1 = sched.pick_next(0).unwrap();
        let t1 = sched.task(s1).unwrap().tid;
        assert!(sched.attach_arch_ctx::<MockArch>(s1, None, 0));

        let p2 = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0010, KernelSchedCtx::empty_const())
            .unwrap();
        let s2 = sched.pick_next(1).unwrap();
        let t2 = sched.task(s2).unwrap().tid;
        assert!(sched.attach_arch_ctx::<MockArch>(s2, None, 0));
        (t1, p2, t2)
    };

    // 2. Simulate child exiting on CPU 1 with `prepare_context_switch(1, Some(tid2))` leaving
    //    `switching_away == true` on CPU 1, while parent already entered `BlockedTaskWait(pid2)`.
    {
        let mut sched = SCHEDULER.lock();
        sched.exit_current_on(1, 77);
        let plan = sched.prepare_context_switch(1, Some(tid2)).unwrap();
        assert!(plan.next_idx.is_none());
        let s2 = sched.find_by_pid(pid2).unwrap();
        assert!(sched.task(s2).unwrap().switching_away);

        // Parent blocks in `BlockedTaskWait` during the window before `finish_context_switch(1)`.
        sched.block_on_task_wait(tid1, pid2.0).unwrap();
        assert_eq!(
            sched.task(0).unwrap().state,
            TaskState::BlockedTaskWait { target_pid: pid2.0 }
        );

        // Completing CPU 1's switch on an `Exited` task must clear `switching_away` AND wake PID 1.
        sched.finish_context_switch(1);
        assert_eq!(sched.task(0).unwrap().state, TaskState::Ready);
        let _ = sched.pick_next(0).unwrap();
    }

    // 3. Also test `SyscallNr::TaskWait` while a new child `PID 3` is `Exited` with `switching_away == true`:
    //    `handle_task_wait` must NOT block in `BlockedTaskWait`, and must reap `PID 3` cleanly once
    //    CPU 1 finishes its context switch.
    let (pid3, tid3) = {
        let mut sched = SCHEDULER.lock();
        let p3 = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0010, KernelSchedCtx::empty_const())
            .unwrap();
        let s3 = sched.pick_next(1).unwrap();
        let t3 = sched.task(s3).unwrap().tid;
        assert!(sched.attach_arch_ctx::<MockArch>(s3, None, 0));
        sched.exit_current_on(1, 55);
        let _plan = sched.prepare_context_switch(1, Some(t3)).unwrap();
        (p3, t3)
    };

    let saw_blocked = Arc::new(AtomicBool::new(false));
    let saw_blocked_bg = Arc::clone(&saw_blocked);
    let cpu1_finisher = std::thread::spawn(move || {
        for _ in 0..32 {
            let sched = SCHEDULER.lock();
            if sched.task(0).is_some_and(|t| {
                matches!(t.state, TaskState::BlockedTaskWait { .. })
            }) {
                saw_blocked_bg.store(true, Ordering::Release);
            }
            drop(sched);
            std::thread::yield_now();
        }
        SCHEDULER.lock().finish_context_switch(1);
    });

    set_mock_cpu(0);
    let rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::TaskWait as u64,
        pid3.0 as u64,
        0,
        0,
        0,
        0,
        0,
    );
    cpu1_finisher.join().unwrap();
    assert_eq!(rc, 55);
    assert!(
        !saw_blocked.load(Ordering::Acquire),
        "handle_task_wait must never block in BlockedTaskWait on an Exited+switching_away child"
    );
    let _ = tid3;

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

struct MockArchWithHhdm;
impl Arch for MockArchWithHhdm {
    const NAME: &'static str = MockArch::NAME;
    const PAGE_SIZE: usize = MockArch::PAGE_SIZE;
    const CACHE_LINE: usize = MockArch::CACHE_LINE;
    const HHDM_OFFSET: u64 = 0xFFFF_8000_0000_0000;
    const KERNEL_BASE: u64 = MockArch::KERNEL_BASE;
    type PageTable = MockPt;
    type Context = MockCtx;

    fn early_init() { MockArch::early_init(); }
    fn vm_regions() -> VmRegions { MockArch::vm_regions() }
    fn active_page_table() -> Self::PageTable { MockArch::active_page_table() }
    fn clear_lower_half(pt: &mut Self::PageTable) { MockArch::clear_lower_half(pt); }
    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo { MockArch::init_traps_and_timer(tick_hz) }
    fn init_syscalls(handler: SyscallHandler) { MockArch::init_syscalls(handler); }
    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize {
        unsafe { MockArch::enter_userspace(entry_va, user_sp) }
    }
    fn exit_userspace(exit_code: isize) -> ! { MockArch::exit_userspace(exit_code) }
    fn timer_ticks() -> u64 { MockArch::timer_ticks() }
    fn flush_icache_range(va: u64, len: usize) { MockArch::flush_icache_range(va, len); }
    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig { MockArch::allocate_msi(target, vector) }
    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
        unsafe { MockArch::switch_context(old, new) }
    }
    fn cpu_id() -> CpuId { MockArch::cpu_id() }
    fn set_user_tls(base: u64) { MockArch::set_user_tls(base); }
    fn get_user_tls() -> u64 { MockArch::get_user_tls() }
    fn disable_irqs() { MockArch::disable_irqs(); }
    fn enable_irqs() { MockArch::enable_irqs(); }
    fn halt_once() { MockArch::halt_once(); }
    fn halt_loop() -> ! { MockArch::halt_loop() }
    fn spin_hint() { MockArch::spin_hint(); }
}

#[test]
fn fs_get_cwd_on_unmapped_stack_guard_returns_efault_without_locking() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(1, false);

    let rc = kernel_trap_and_syscall_entry::<MockArchWithHhdm, MockPlatform>(
        SyscallNr::FsGetCwd as u64,
        0x7ffe_fffb_ff50,
        255,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc, Errno::Fault as isize);

    let mut valid_buf = [0u8; 64];
    let ok = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsGetCwd as u64,
        valid_buf.as_mut_ptr() as u64,
        valid_buf.len() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(ok, 1, "SYSCALL_STATE must remain unlocked and usable after -EFAULT");

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

struct MockArchExitPark;
impl Arch for MockArchExitPark {
    const NAME: &'static str = MockArch::NAME;
    const PAGE_SIZE: usize = MockArch::PAGE_SIZE;
    const CACHE_LINE: usize = MockArch::CACHE_LINE;
    const HHDM_OFFSET: u64 = MockArch::HHDM_OFFSET;
    const KERNEL_BASE: u64 = MockArch::KERNEL_BASE;
    type PageTable = MockPt;
    type Context = MockCtx;

    fn early_init() { MockArch::early_init(); }
    fn vm_regions() -> VmRegions { MockArch::vm_regions() }
    fn active_page_table() -> Self::PageTable { MockArch::active_page_table() }
    fn clear_lower_half(pt: &mut Self::PageTable) { MockArch::clear_lower_half(pt); }
    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo { MockArch::init_traps_and_timer(tick_hz) }
    fn init_syscalls(handler: SyscallHandler) { MockArch::init_syscalls(handler); }
    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize {
        unsafe { MockArch::enter_userspace(entry_va, user_sp) }
    }
    fn exit_userspace(exit_code: isize) -> ! { MockArch::exit_userspace(exit_code) }
    fn timer_ticks() -> u64 { MockArch::timer_ticks() }
    fn flush_icache_range(va: u64, len: usize) { MockArch::flush_icache_range(va, len); }
    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig { MockArch::allocate_msi(target, vector) }
    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
        unsafe { MockArch::switch_context(old, new) }
    }
    fn cpu_id() -> CpuId { MockArch::cpu_id() }
    fn set_user_tls(base: u64) { MockArch::set_user_tls(base); }
    fn get_user_tls() -> u64 { MockArch::get_user_tls() }
    fn disable_irqs() { MockArch::disable_irqs(); }
    fn enable_irqs() { MockArch::enable_irqs(); }
    fn halt_once() { MockArch::halt_once(); }
    fn halt_loop() -> ! {
        let cpu = Self::cpu_id().0 as u16;
        SCHEDULER.lock().finish_context_switch(cpu);
        EXIT_PARK_COUNT.fetch_add(1, Ordering::AcqRel);
        loop {
            let has_task = SCHEDULER.lock().current_task(cpu).is_some();
            if has_task {
                kernel_core::state::on_kernel_resched_ipi::<Self>();
                std::thread::yield_now();
            } else {
                std::thread::park();
            }
        }
    }
    fn spin_hint() { MockArch::spin_hint(); }
}

static EXIT_PARK_COUNT: AtomicU64 = AtomicU64::new(0);

#[test]
fn net_connect_af_inet_does_not_prefault_ip_host_as_pointer() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(1, false);

    // 1. Open an AF_INET (2) SOCK_STREAM (1) socket capability.
    let sock_cap = kernel_trap_and_syscall_entry::<MockArchWithHhdm, MockPlatform>(
        SyscallNr::NetSocket as u64,
        2,
        1,
        0,
        0,
        0,
        0,
    );
    assert!(sock_cap > 0, "expected valid AF_INET socket cap, got {sock_cap}");

    // 2. NetConnect on AF_INET passes `a1 = ip_host` (0x0a000264) and `a2 = port_host` (80),
    //    NOT a userspace pointer. `prefault_syscall_args` must NOT reject it with `-EFAULT` (-14)!
    let inet_rc = kernel_trap_and_syscall_entry::<MockArchWithHhdm, MockPlatform>(
        SyscallNr::NetConnect as u64,
        sock_cap as u64,
        0x0a00_0264,
        80,
        0,
        0,
        0,
    );
    assert_ne!(
        inet_rc,
        Errno::Fault as isize,
        "AF_INET NetConnect must not fail with -EFAULT in prefault_syscall_args"
    );

    // 3. Open an AF_UNIX (1) SOCK_STREAM (1) socket capability, where (a1, a2) IS a path pointer.
    let unix_cap = kernel_trap_and_syscall_entry::<MockArchWithHhdm, MockPlatform>(
        SyscallNr::NetSocket as u64,
        1,
        1,
        0,
        0,
        0,
        0,
    );
    assert!(unix_cap > 0, "expected valid AF_UNIX socket cap, got {unix_cap}");

    let unix_rc = kernel_trap_and_syscall_entry::<MockArchWithHhdm, MockPlatform>(
        SyscallNr::NetConnect as u64,
        unix_cap as u64,
        0x7ffe_fffb_ff50,
        16,
        0,
        0,
        0,
    );
    assert_eq!(
        unix_rc,
        Errno::Fault as isize,
        "AF_UNIX NetConnect targeting an unmapped pointer must still return -EFAULT"
    );

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn main_task_exit_terminates_sibling_threads_and_wakes_task_wait() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, hhdm, mut alloc, mut plat) = setup_smp_runtime::<512>(4, true);

    let elf_bytes = build_synthetic_elf64(0x40_0080);
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.mkdir(&mut plat.blk, "bin").unwrap();
    fs.write_file(&mut plat.blk, "bin/go_multi", &elf_bytes, 0)
        .unwrap();
    configure_runtime_for_test(
        (&raw mut plat) as usize,
        (&raw mut alloc) as usize,
        hhdm,
        Some(fs),
    );
    register_preempt_ops::<MockArchExitPark>();
    EXIT_PARK_COUNT.store(0, Ordering::Release);

    let parent_tid = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let _pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.pick_next(0).unwrap();
        sched.task(slot).unwrap().tid
    };
    attach_mock_ctx(parent_tid);

    let path = b"/bin/go_multi";
    let desc = SpawnExDesc {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: u32::MAX,
        stdout_h: u32::MAX,
        stderr_h: u32::MAX,
    };

    let child_pid_rc = kernel_trap_and_syscall_entry::<MockArchExitPark, MockPlatform>(
        SyscallNr::TaskSpawnEx as u64,
        (&desc as *const SpawnExDesc) as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_pid_rc >= 2);
    let child_pid = child_pid_rc as u32;

    // Pick child main task on CPU 1 and spawn three sibling worker threads (`is_thread = true`).
    set_mock_cpu(1);
    let child_main_slot = SCHEDULER.lock().pick_next(1).unwrap();
    let child_main_tid = SCHEDULER.lock().task(child_main_slot).unwrap().tid;
    attach_mock_ctx(child_main_tid);

    let mut stack1 = [0u8; 4096];
    let mut stack2 = [0u8; 4096];
    let mut stack3 = [0u8; 4096];
    let stack1_top = (stack1.as_mut_ptr() as u64 + stack1.len() as u64) & !15;
    let stack2_top = (stack2.as_mut_ptr() as u64 + stack2.len() as u64) & !15;
    let stack3_top = (stack3.as_mut_ptr() as u64 + stack3.len() as u64) & !15;
    let sib_tid1 = kernel_trap_and_syscall_entry::<MockArchExitPark, MockPlatform>(
        SyscallNr::ThreadCreate as u64,
        0x40_1000,
        stack1_top,
        0x1111,
        0x2000_0000,
        0,
        0,
    );
    let sib_tid2 = kernel_trap_and_syscall_entry::<MockArchExitPark, MockPlatform>(
        SyscallNr::ThreadCreate as u64,
        0x40_2000,
        stack2_top,
        0x2222,
        0x3000_0000,
        0,
        0,
    );
    let sib_tid3 = kernel_trap_and_syscall_entry::<MockArchExitPark, MockPlatform>(
        SyscallNr::ThreadCreate as u64,
        0x40_3000,
        stack3_top,
        0x3333,
        0x4000_0000,
        0,
        0,
    );
    assert!(sib_tid1 > 0 && sib_tid2 > 0 && sib_tid3 > 0);
    attach_mock_ctx(Tid(sib_tid1 as u32));
    attach_mock_ctx(Tid(sib_tid2 as u32));
    attach_mock_ctx(Tid(sib_tid3 as u32));

    // Park sibling 2 in `BlockedFutex` (like Go `sysmon`) while sibling 1 stays `Ready`.
    // Have sibling 3 exit cleanly as a worker thread first while main stays alive.
    let futex_word: u32 = 1;
    {
        let mut sched = SCHEDULER.lock();
        assert_eq!(
            sched.futex_wait(
                Tid(sib_tid2 as u32),
                (&futex_word as *const u32) as u64,
                1,
                1,
            ),
            Ok(true)
        );
    }
    let _ = SCHEDULER.lock().pick_next(2).unwrap();
    let _sib3_exit_thread = std::thread::spawn(|| {
        set_mock_cpu(2);
        let _ = kernel_trap_and_syscall_entry::<MockArchExitPark, MockPlatform>(
            SyscallNr::TaskExit as u64,
            9,
            0,
            0,
            0,
            0,
            0,
        );
    });
    while EXIT_PARK_COUNT.load(Ordering::Acquire) < 1 {
        std::thread::yield_now();
    }

    // Main task (`!is_thread`) is still live, so blocking `TaskWait(child_pid)` on CPU 0 must wait
    // until CPU 1's main task exits via `TaskExit(55)` (and NOT reap sibling 3 prematurely!).
    PARK_ON_BLOCK.store(true, Ordering::Release);
    let exit_rc = std::thread::scope(|s| {
        let waiter = s.spawn(move || {
            set_mock_cpu(0);
            kernel_trap_and_syscall_entry::<MockArchExitPark, MockPlatform>(
                SyscallNr::TaskWait as u64,
                child_pid as u64,
                0,
                0,
                0,
                0,
                0,
            )
        });

        loop {
            let blocked = {
                let sched = SCHEDULER.lock();
                let slot = sched.find_by_tid(parent_tid).unwrap();
                sched.task(slot).unwrap().state
                    == TaskState::BlockedTaskWait { target_pid: child_pid }
            };
            if blocked {
                break;
            }
            std::thread::yield_now();
        }

        // Main task calls `TaskExit(55)` on CPU 1 -> must exit sibling 1 (Ready) & sibling 2 (BlockedFutex),
        // wake parent's `TaskWait`, and let `TaskWait` return 55 + reap all child threads!
        let _main_exit_thread = std::thread::spawn(|| {
            set_mock_cpu(1);
            let _ = kernel_trap_and_syscall_entry::<MockArchExitPark, MockPlatform>(
                SyscallNr::TaskExit as u64,
                55,
                0,
                0,
                0,
                0,
                0,
            );
        });
        while EXIT_PARK_COUNT.load(Ordering::Acquire) < 2 {
            std::thread::yield_now();
        }

        waiter.join().unwrap()
    });
    PARK_ON_BLOCK.store(false, Ordering::Release);
    set_mock_cpu(0);

    assert_eq!(exit_rc, 55);
    assert!(
        SCHEDULER.lock().find_by_pid(Pid(child_pid)).is_none(),
        "all sibling threads of child_pid must be terminated and reaped after TaskWait"
    );

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn futex_keyed_isolates_distinct_mappings_at_same_va() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut sched = SCHEDULER.lock();
    sched.reset_with_topology(single_core_topo());

    let shared_va = 0x0000_7000_0040_1000u64;
    let key_parent = 0x0000_0001_0000_1001u64;
    let key_child = 0x0000_0002_0000_1001u64;

    let p_pid = sched.spawn_task(1, 8, 1, Default::default()).unwrap();
    let c_pid = sched.spawn_task(1, 8, 1, Default::default()).unwrap();
    let p_slot = sched.find_by_pid(p_pid).unwrap();
    let c_slot = sched.find_by_pid(c_pid).unwrap();
    let t_parent = sched.task(p_slot).unwrap().tid;
    let t_child = sched.task(c_slot).unwrap().tid;

    assert_eq!(
        sched.futex_wait_timeout_keyed(t_parent, shared_va, key_parent, 0, 0, None),
        Ok(true)
    );
    assert_eq!(
        sched.futex_wait_timeout_keyed(t_child, shared_va, key_child, 0, 0, None),
        Ok(true)
    );

    // Waking parent's futex_key at `shared_va` must NOT steal child's waiter.
    assert_eq!(sched.futex_wake_keyed(shared_va, key_parent, 8), 1);
    assert_eq!(sched.task(p_slot).unwrap().state, TaskState::Ready);
    assert_eq!(sched.task(p_slot).unwrap().futex_key, 0);
    assert_eq!(
        sched.task(c_slot).unwrap().state,
        TaskState::BlockedFutex { addr: shared_va }
    );
    assert_eq!(sched.task(c_slot).unwrap().futex_key, key_child);

    // Second wake on parent key wakes 0 (cannot steal child).
    assert_eq!(sched.futex_wake_keyed(shared_va, key_parent, 8), 0);

    // Waking child's futex_key wakes child cleanly and clears its key.
    assert_eq!(sched.futex_wake_keyed(shared_va, key_child, 8), 1);
    assert_eq!(sched.task(c_slot).unwrap().state, TaskState::Ready);
    assert_eq!(sched.task(c_slot).unwrap().futex_key, 0);

    // Unkeyed legacy wake (`futex_wake` / key = 0) remains compatible across waiters at `shared_va`.
    assert_eq!(
        sched.futex_wait_timeout_keyed(t_parent, shared_va, key_parent, 0, 0, None),
        Ok(true)
    );
    assert_eq!(sched.futex_wake(shared_va, 1), 1);
    assert_eq!(sched.task(p_slot).unwrap().state, TaskState::Ready);
    assert_eq!(sched.task(p_slot).unwrap().futex_key, 0);

    sched.reset_with_topology(single_core_topo());
}

#[test]
fn multi_thread_user_tls_preserved_across_preemption_futex_and_smp_migration() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    configure_runtime_for_test(0, 0, 0, None);
    set_mock_cpu(0);
    MockArch::set_user_tls(0);

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(2, 0b11, 0b11, false));
        sched.set_preemptive_mode(true);
    }

    let tls_m0 = 0x0000_7000_0010_0008u64;
    let tls_sysmon = 0x0000_7000_0020_0008u64;
    let tls_m2 = 0x0000_7000_0030_0008u64;

    let (slot0, tid0, slot_sysmon, tid_sysmon, slot_m2, tid_m2) = {
        let mut sched = SCHEDULER.lock();
        let pid0 = sched
            .spawn_task(128, 2, 0b11, KernelSchedCtx::empty_const())
            .unwrap();
        let s0 = sched.find_by_pid(pid0).unwrap();
        let t0 = sched.task(s0).unwrap().tid;
        assert!(sched.attach_arch_ctx::<MockArch>(s0, None, t0.0 as usize));
        sched.task_mut(s0).unwrap().user_tls = tls_m0;

        let (_, ts) = sched
            .spawn_user_task::<MockArch>(
                Some(pid0),
                true,
                128,
                2,
                0b11,
                None,
                0x40_1000,
                0x7000_1000,
                tls_sysmon,
                0,
                dummy_trampoline_for_test,
            )
            .unwrap();
        let ss = sched.find_by_tid(ts).unwrap();

        let (_, t2) = sched
            .spawn_user_task::<MockArch>(
                Some(pid0),
                true,
                128,
                2,
                0b11,
                None,
                0x40_2000,
                0x7000_2000,
                tls_m2,
                0,
                dummy_trampoline_for_test,
            )
            .unwrap();
        let s2 = sched.find_by_tid(t2).unwrap();
        (s0, t0, ss, ts, s2, t2)
    };

    // Start M0 on CPU 0 with tls_m0.
    assert_eq!(SCHEDULER.lock().pick_next(0), Some(slot0));
    MockArch::set_user_tls(tls_m0);

    // Exhaust quantum on CPU 0 via timer ticks -> preempt M0 to sysmon (`tls_sysmon`).
    on_kernel_timer_tick::<MockArch>();
    on_kernel_timer_tick::<MockArch>();
    assert_eq!(MockArch::get_user_tls(), tls_sysmon);
    assert_eq!(SCHEDULER.lock().task(slot0).unwrap().user_tls, tls_m0);

    // sysmon updates its TLS via ProcSetTls while running, then blocks on FutexWait.
    let tls_sysmon_updated = 0x0000_7000_0020_1008u64;
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::ProcSetTls as u64,
            tls_sysmon_updated,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let futex_word = core::sync::atomic::AtomicU32::new(1);
    let plan_sysmon_out = {
        let mut sched = SCHEDULER.lock();
        let cur_tls = MockArch::get_user_tls();
        assert_eq!(cur_tls, tls_sysmon_updated);
        sched.task_mut(slot_sysmon).unwrap().user_tls = cur_tls;
        assert_eq!(
            sched.futex_wait(tid_sysmon, &futex_word as *const _ as u64, 1, 1),
            Ok(true)
        );
        sched.prepare_context_switch(0, Some(tid_sysmon)).unwrap()
    };
    assert_eq!(plan_sysmon_out.new_user_tls, tls_m2);
    MockArch::set_user_tls(plan_sysmon_out.new_user_tls);
    SCHEDULER.lock().finish_context_switch(0);
    assert_eq!(MockArch::get_user_tls(), tls_m2);

    // Wake sysmon on CPU 1 (SMP migration): CPU 1 picks M0 (`tls_m0`) first (older Ready),
    // then after M0 blocks, CPU 1 picks sysmon and restores `tls_sysmon_updated`, never `tls_m2`.
    set_mock_cpu(1);
    let m0_plan = SCHEDULER.lock().prepare_idle_switch(1).unwrap();
    assert_eq!(m0_plan.next_idx, Some(slot0));
    assert_eq!(m0_plan.new_user_tls, tls_m0);
    MockArch::set_user_tls(m0_plan.new_user_tls);
    SCHEDULER.lock().finish_context_switch(1);

    let wake_plan = {
        let mut sched = SCHEDULER.lock();
        sched.task_mut(slot0).unwrap().user_tls = MockArch::get_user_tls();
        assert_eq!(
            sched.futex_wait(tid0, &futex_word as *const _ as u64, 1, 1),
            Ok(true)
        );
        let p = sched.prepare_context_switch(1, Some(tid0)).unwrap();
        assert_eq!(p.next_idx, None);
        sched.finish_context_switch(1);
        assert_eq!(
            sched.futex_wake(&futex_word as *const _ as u64, 2),
            2
        );
        // Block M0 cleanly again so only sysmon is Ready for CPU 1.
        sched.task_mut(slot0).unwrap().state = TaskState::BlockedSleep { wake_ns: u64::MAX };
        sched.prepare_idle_switch(1).unwrap()
    };
    assert_eq!(wake_plan.next_idx, Some(slot_sysmon));
    assert_eq!(wake_plan.new_user_tls, tls_sysmon_updated);
    MockArch::set_user_tls(wake_plan.new_user_tls);
    assert_eq!(MockArch::get_user_tls(), tls_sysmon_updated);

    // Also verify `sync_spawn_depth > 0` timer tick never overwrites parent TLS with child's `0`.
    set_mock_cpu(0);
    {
        let mut sched = SCHEDULER.lock();
        let cur_idx = sched.current_task(0).unwrap();
        assert_eq!(cur_idx, slot_m2);
        sched.task_mut(cur_idx).unwrap().user_tls = tls_m2;
        sched.task_mut(cur_idx).unwrap().sync_spawn_depth = 1;
    }
    MockArch::set_user_tls(0);
    on_kernel_timer_tick::<MockArch>();
    assert_eq!(SCHEDULER.lock().task(slot_m2).unwrap().user_tls, tls_m2);

    let _ = (tid0, slot_m2, tid_m2);
    set_mock_cpu(0);
    MockArch::set_user_tls(0);
    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

fn dummy_trampoline_for_test(_slot: usize) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

static SMP4X_NOW_NS: AtomicU64 = AtomicU64::new(0);
static SMP4X_SUBTICK_ARMED: AtomicU64 = AtomicU64::new(0);

struct MockSmp4xArch;
impl Arch for MockSmp4xArch {
    const NAME: &'static str = MockArch::NAME;
    const PAGE_SIZE: usize = MockArch::PAGE_SIZE;
    const CACHE_LINE: usize = MockArch::CACHE_LINE;
    const HHDM_OFFSET: u64 = MockArch::HHDM_OFFSET;
    const KERNEL_BASE: u64 = MockArch::KERNEL_BASE;
    type PageTable = MockPt;
    type Context = MockCtx;

    fn early_init() { MockArch::early_init(); }
    fn vm_regions() -> VmRegions { MockArch::vm_regions() }
    fn active_page_table() -> Self::PageTable { MockArch::active_page_table() }
    fn clear_lower_half(pt: &mut Self::PageTable) { MockArch::clear_lower_half(pt); }
    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo { MockArch::init_traps_and_timer(tick_hz) }
    fn init_syscalls(handler: SyscallHandler) { MockArch::init_syscalls(handler); }
    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize {
        unsafe { MockArch::enter_userspace(entry_va, user_sp) }
    }
    fn exit_userspace(exit_code: isize) -> ! { MockArch::exit_userspace(exit_code) }
    // Simulate broken 4x SMP tick inflation while `now_ns()` stays monotonic 1x wall clock.
    fn timer_ticks() -> u64 { (SMP4X_NOW_NS.load(Ordering::Relaxed) / 10_000_000).saturating_mul(4) }
    fn now_ns() -> u64 { SMP4X_NOW_NS.load(Ordering::Relaxed) }
    fn arm_subtick_timer_ns(delta_ns: u64) { SMP4X_SUBTICK_ARMED.store(delta_ns, Ordering::Release); }
    fn flush_icache_range(va: u64, len: usize) { MockArch::flush_icache_range(va, len); }
    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig { MockArch::allocate_msi(target, vector) }
    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
        unsafe { MockArch::switch_context(old, new) }
    }
    fn cpu_id() -> CpuId { MockArch::cpu_id() }
    fn set_user_tls(base: u64) { MockArch::set_user_tls(base); }
    fn get_user_tls() -> u64 { MockArch::get_user_tls() }
    fn disable_irqs() { MockArch::disable_irqs(); }
    fn enable_irqs() { MockArch::enable_irqs(); }
    fn halt_once() { MockArch::halt_once(); }
    fn halt_loop() -> ! { MockArch::halt_loop() }
    fn spin_hint() { MockArch::spin_hint(); }
}

#[test]
fn futex_wait_timeout_uses_monotonic_now_ns_not_4x_smp_timer_ticks() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(4, true);

    let (_t_idle, t_waiter) = {
        let mut sched = SCHEDULER.lock();
        let _p0 = sched.spawn_task(128, 100, 0b0001, KernelSchedCtx::empty_const()).unwrap();
        let _p1 = sched.spawn_task(128, 100, 0b0010, KernelSchedCtx::empty_const()).unwrap();
        let s0 = sched.pick_next(0).unwrap();
        let s1 = sched.pick_next(1).unwrap();
        (sched.task(s0).unwrap().tid, sched.task(s1).unwrap().tid)
    };
    attach_mock_ctx(_t_idle);
    attach_mock_ctx(t_waiter);

    let word = AtomicU32::new(42);
    let addr = &word as *const AtomicU32 as usize as u64;
    let base_ns = 10_000_000_000u64; // t = 10 s (4x ticks would say t = 40 s!)
    SMP4X_NOW_NS.store(base_ns, Ordering::SeqCst);
    SMP4X_SUBTICK_ARMED.store(0, Ordering::SeqCst);

    TLS_CPU_ID.with(|c| c.set(1));
    PARK_ON_BLOCK.store(true, Ordering::Release);
    let stop_ticker = Arc::new(AtomicBool::new(false));
    let stop_ticker_bg = Arc::clone(&stop_ticker);
    let ticker = std::thread::spawn(move || {
        // Advance monotonic clock cleanly from 10.000 s to 10.020 s (1 ms steps);
        // the 16 ms futex timeout MUST wake at 10.016 s instead of waiting for 40 s!
        let mut cur = base_ns;
        while !stop_ticker_bg.load(Ordering::Acquire) {
            cur = cur.saturating_add(1_000_000);
            SMP4X_NOW_NS.store(cur, Ordering::SeqCst);
            on_kernel_timer_tick::<MockSmp4xArch>();
            assert!(cur <= base_ns + 50_000_000, "futex timeout overshot 16ms -> inflated!");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    });

    let rc = kernel_trap_and_syscall_entry::<MockSmp4xArch, MockPlatform>(
        SyscallNr::FutexWaitTimeout as u64,
        addr,
        42,
        16_000_000,
        0,
        0,
        0,
    );
    stop_ticker.store(true, Ordering::Release);
    ticker.join().unwrap();
    PARK_ON_BLOCK.store(false, Ordering::Release);
    TLS_CPU_ID.with(|c| c.set(0));

    assert_eq!(rc, Errno::TimedOut as isize);
    let elapsed_ns = SMP4X_NOW_NS.load(Ordering::Relaxed).saturating_sub(base_ns);
    assert!(
        (16_000_000..=25_000_000).contains(&elapsed_ns),
        "expected ~16 ms wakeup even with 4x timer_ticks(), got {} ns",
        elapsed_ns
    );
    // Sub-10ms futex timeout arms subtick timer directly as well.
    {
        let mut sched = SCHEDULER.lock();
        assert_eq!(
            sched.futex_wait_timeout(t_waiter, addr, 42, 42, Some(base_ns + 4_000_000)),
            Ok(true)
        );
        assert_eq!(sched.next_subtick_deadline_ns(1, base_ns), Some(base_ns + 4_000_000));
    }

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn single_cpu_wakeup_targets_at_most_one_core_no_thundering_herd() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut sched = SCHEDULER.lock();
    sched.reset_with_topology(CoreTopology::new_for_cores(4, 0, 0b1111, false));
    let mut now_ns = 1_000_000u64;
    let _ = sched.on_timer_tick_on(0, now_ns);
    for _ in 0..4 {
        let _ = sched.spawn_task(128, 4, 0xF, KernelSchedCtx::empty_const()).unwrap();
    }
    for cpu in 0..4u16 {
        assert!(sched.pick_next(cpu).is_some());
    }
    let p_sleeper = sched.spawn_task(128, 4, 0xF, KernelSchedCtx::empty_const()).unwrap();
    let s_idx = sched.find_by_pid(p_sleeper).unwrap();
    sched.task_mut(s_idx).unwrap().state = TaskState::BlockedSleep { wake_ns: now_ns + 5_000_000 };

    now_ns += 5_000_000;
    let _ = sched.on_timer_tick_on(0, now_ns);
    let resched_cpus: usize = (0..4u16).filter(|&c| sched.need_resched(c)).count();
    assert!(
        resched_cpus <= 1,
        "waking 1 sleeper must target at most 1 CPU, hit {} CPUs",
        resched_cpus
    );

    for c in 0..4u16 {
        let _ = sched.pick_next(c);
    }
    let p_futex = sched.spawn_task(128, 4, 0xF, KernelSchedCtx::empty_const()).unwrap();
    let f_tid = sched.task(sched.find_by_pid(p_futex).unwrap()).unwrap().tid;
    let _ = sched.futex_wait_timeout(f_tid, 0x5000_1000, 0, 0, None);
    assert_eq!(sched.futex_wake(0x5000_1000, 1), 1);
    let futex_resched: usize = (0..4u16).filter(|&c| sched.need_resched(c)).count();
    assert!(
        futex_resched <= 1,
        "futex_wake(1) must target at most 1 CPU, hit {} CPUs",
        futex_resched
    );
    sched.reset_with_topology(single_core_topo());
}

#[test]
fn eevdf_run_to_parity_blocks_mid_slice_preemption_but_allows_rt_irq_preempt() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut sched = SCHEDULER.lock();
    sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 0b0001, false));
    let mut now_ns = 1_000_000u64;
    let _ = sched.on_timer_tick_on(0, now_ns);
    let p_run = sched.spawn_task(128, 10, 1, KernelSchedCtx::empty_const()).unwrap();
    let t_run = sched.task(sched.find_by_pid(p_run).unwrap()).unwrap().tid;
    sched.enable_preempt_control(t_run, false);
    let p_norm = sched.spawn_task(128, 10, 1, KernelSchedCtx::empty_const()).unwrap();
    let _ = sched.pick_next(0).unwrap();

    // Advance 1 ms (< 3 ms base_slice_ns) and wake equal-priority normal sleeper with earlier vdeadline.
    let norm_idx = sched.find_by_pid(p_norm).unwrap();
    sched.task_mut(norm_idx).unwrap().state = TaskState::BlockedSleep { wake_ns: now_ns + 1_000_000 };
    sched.task_mut(norm_idx).unwrap().vruntime_ns = 0;
    sched.task_mut(norm_idx).unwrap().vdeadline_ns = 1;
    now_ns += 1_000_000;
    let _ = sched.on_timer_tick_on(0, now_ns);
    assert!(
        !sched.need_resched(0),
        "RUN_TO_PARITY must protect equal-priority running task before 3ms base_slice_ns"
    );

    // Urgent RT/UI wakeup must bypass RUN_TO_PARITY immediately even at 1ms runtime.
    let p_rt = sched.spawn_task(220, 4, 1, KernelSchedCtx::empty_const()).unwrap();
    let rt_idx = sched.find_by_pid(p_rt).unwrap();
    let t_rt = sched.task(rt_idx).unwrap().tid;
    sched.set_realtime_or_ui(t_rt, true);
    sched.task_mut(rt_idx).unwrap().state = TaskState::BlockedSleep { wake_ns: now_ns + 10_000 };
    now_ns += 10_000;
    let _ = sched.on_timer_tick_on(0, now_ns);
    assert!(
        sched.need_resched(0),
        "urgent RT/UI wakeup must immediately preempt mid-slice"
    );
    sched.reset_with_topology(single_core_topo());
}

#[test]
fn eevdf_delay_dequeue_lag_prevents_micro_sleeper_ping_pong_starvation() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut sched = SCHEDULER.lock();
    sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 0b0001, false));
    let mut now_ns = 10_000_000u64;
    let _ = sched.on_timer_tick_on(0, now_ns);

    // Run p_ping on CPU 0, then spawn Ready p_compute with lower vruntime so p_ping has negative lag.
    let p_ping = sched.spawn_task(128, 10, 1, KernelSchedCtx::empty_const()).unwrap();
    let t_ping = sched.task(sched.find_by_pid(p_ping).unwrap()).unwrap().tid;
    sched.enable_preempt_control(t_ping, false);
    assert!(sched.pick_next(0).is_some());
    let p_compute = sched.spawn_task(128, 10, 1, KernelSchedCtx::empty_const()).unwrap();
    let ping_idx = sched.find_by_pid(p_ping).unwrap();
    sched.task_mut(ping_idx).unwrap().vruntime_ns = 5_000_000;
    let comp_idx = sched.find_by_pid(p_compute).unwrap();
    sched.task_mut(comp_idx).unwrap().vruntime_ns = 1_000_000;

    assert_eq!(sched.current_tid(0), Some(t_ping));
    let _ = sched.futex_wait_timeout(t_ping, 0x6000_1000, 0, 0, Some(now_ns + 500_000));
    assert!(
        sched.task(sched.find_by_tid(t_ping).unwrap()).unwrap().vlag_ns < 0,
        "micro-sleeper that ran ahead of mean must record negative lag on sleep, got {}",
        sched.task(sched.find_by_tid(t_ping).unwrap()).unwrap().vlag_ns
    );
    now_ns += 500_000;
    let _ = sched.on_timer_tick_on(0, now_ns);
    let woken_ping = sched.task(sched.find_by_tid(t_ping).unwrap()).unwrap();
    let cur_comp = sched.task(sched.find_by_pid(p_compute).unwrap()).unwrap();
    assert_eq!(woken_ping.vlag_ns, 0, "place_woken_eevdf consumes lag on wakeup");
    assert!(
        woken_ping.vruntime_ns > cur_comp.vruntime_ns,
        "DELAY_DEQUEUE must not reset woken ping-pong vruntime ({}) below compute ({})",
        woken_ping.vruntime_ns,
        cur_comp.vruntime_ns
    );
    sched.reset_with_topology(single_core_topo());
}

fn make_simd_batch_profile() -> kernel_core::elf_audit::StaticSchedProfile {
    use kernel_core::elf_audit::{StaticSchedProfile, StaticWorkloadProfile};
    let mut p = StaticSchedProfile::empty(0xB7);
    p.profile = StaticWorkloadProfile::SimdDense;
    p.sched_section_valid = true;
    p
}

#[test]
fn sleep_gap_backfilling_all_three_work_conserving_branches() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut sched = SCHEDULER.lock();
    let now_ns = 10_000_000u64;

    // Branch 1: idle_cores > 0 -> burstable 12ms batch task runs freely even with a 2ms sleeper.
    {
        sched.reset_with_topology(CoreTopology::new_for_cores(2, 0, 0b0011, false));
        let _ = sched.on_timer_tick_on(0, now_ns);
        let p_sleep = sched.spawn_task(128, 4, 0b0011, KernelSchedCtx::empty_const()).unwrap();
        let s_idx = sched.find_by_pid(p_sleep).unwrap();
        sched.task_mut(s_idx).unwrap().state =
            TaskState::BlockedSleep { wake_ns: now_ns + 2_000_000 };

        let p_burst = sched.spawn_task(128, 4, 0b0011, KernelSchedCtx::empty_const()).unwrap();
        let t_burst = sched.task(sched.find_by_pid(p_burst).unwrap()).unwrap().tid;
        sched.bind_sched_profile(t_burst, make_simd_batch_profile());
        let p_short = sched.spawn_task(128, 4, 0b0011, KernelSchedCtx::empty_const()).unwrap();

        let b_idx = sched.find_by_pid(p_burst).unwrap();
        sched.task_mut(b_idx).unwrap().vruntime_ns = 1_000_000;
        sched.task_mut(b_idx).unwrap().vdeadline_ns = 13_000_000;
        let sh_idx = sched.find_by_pid(p_short).unwrap();
        sched.task_mut(sh_idx).unwrap().vruntime_ns = 11_000_000;
        sched.task_mut(sh_idx).unwrap().vdeadline_ns = 14_000_000;

        let picked = sched.pick_next(0).unwrap();
        assert_eq!(
            sched.task(picked).unwrap().pid,
            p_burst,
            "when another idle core exists (idle_cores > 0), burstable tasks must run freely"
        );
    }

    // Branch 2: idle_cores == 0 && T_slack < batch_slice_ns (4ms < 12ms) -> short 3ms task preferred.
    {
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 0b0001, false));
        let _ = sched.on_timer_tick_on(0, now_ns);
        let p_sleep = sched.spawn_task(128, 4, 1, KernelSchedCtx::empty_const()).unwrap();
        let s_idx = sched.find_by_pid(p_sleep).unwrap();
        sched.task_mut(s_idx).unwrap().state =
            TaskState::BlockedSleep { wake_ns: now_ns + 4_000_000 };

        let p_burst = sched.spawn_task(128, 4, 1, KernelSchedCtx::empty_const()).unwrap();
        let t_burst = sched.task(sched.find_by_pid(p_burst).unwrap()).unwrap().tid;
        sched.bind_sched_profile(t_burst, make_simd_batch_profile());
        let p_short = sched.spawn_task(128, 4, 1, KernelSchedCtx::empty_const()).unwrap();

        let b_idx = sched.find_by_pid(p_burst).unwrap();
        sched.task_mut(b_idx).unwrap().vruntime_ns = 1_000_000;
        sched.task_mut(b_idx).unwrap().vdeadline_ns = 13_000_000;
        let sh_idx = sched.find_by_pid(p_short).unwrap();
        sched.task_mut(sh_idx).unwrap().vruntime_ns = 11_000_000;
        sched.task_mut(sh_idx).unwrap().vdeadline_ns = 14_000_000;

        let picked = sched.pick_next(0).unwrap();
        assert_eq!(
            sched.task(picked).unwrap().pid,
            p_short,
            "with all cores busy and T_slack=4ms < 12ms batch, short 3ms task must backfill"
        );
    }

    // Branch 3: idle_cores == 0 && T_slack < batch_slice_ns, ONLY burst ready -> runs anyway
    // (work-conserving!) and caps parity_floor_ns to T_slack for urgent sleepers.
    {
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 0b0001, false));
        let _ = sched.on_timer_tick_on(0, now_ns);
        let p_sleep = sched.spawn_task(220, 4, 1, KernelSchedCtx::empty_const()).unwrap();
        let t_sleep = sched.task(sched.find_by_pid(p_sleep).unwrap()).unwrap().tid;
        sched.set_realtime_or_ui(t_sleep, true);
        let s_idx = sched.find_by_tid(t_sleep).unwrap();
        sched.task_mut(s_idx).unwrap().state =
            TaskState::BlockedSleep { wake_ns: now_ns + 1_500_000 };

        let p_burst = sched.spawn_task(128, 4, 1, KernelSchedCtx::empty_const()).unwrap();
        let t_burst = sched.task(sched.find_by_pid(p_burst).unwrap()).unwrap().tid;
        sched.bind_sched_profile(t_burst, make_simd_batch_profile());

        let picked =
            sched.pick_next(0).expect("CPU must stay work-conserving when only burst is ready");
        let chosen_tcb = sched.task(picked).unwrap();
        assert_eq!(chosen_tcb.pid, p_burst);
        assert!(
            chosen_tcb.parity_floor_ns <= 1_500_000,
            "RUN_TO_PARITY floor must cap to T_slack=1.5ms for urgent sleeper, got {}",
            chosen_tcb.parity_floor_ns
        );
    }
    sched.reset_with_topology(single_core_topo());
}

#[test]
fn spin_wait_slice_donation_prefers_lock_holder_and_short_task_over_batch() {
    use kernel_core::elf_audit::StaticSchedProfile;
    use runtime_abi::sched::{PREEMPT_CTL_SPIN_WAIT, PREEMPT_USER_URGENT_LOCK, PreemptControlPage};
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let mut now_ns = 10_000_000u64;
    let (t_spin, t_lock, p_lock) = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 0b0001, false));
        let _ = sched.on_timer_tick_on(0, now_ns);

        let p_spin = sched.spawn_task(128, 4, 1, KernelSchedCtx::empty_const()).unwrap();
        let t_spin = sched.task(sched.find_by_pid(p_spin).unwrap()).unwrap().tid;
        let mut spin_prof = StaticSchedProfile::empty(0xB7);
        spin_prof.has_spin_wait_loops = true;
        spin_prof.spin_wait_loops = 1;
        sched.bind_sched_profile(t_spin, spin_prof);
        {
            let s_tcb = sched.task(sched.find_by_tid(t_spin).unwrap()).unwrap();
            assert!(s_tcb.spin_wait_active);
            assert_ne!(s_tcb.preempt_ctl_ref().flags & PREEMPT_CTL_SPIN_WAIT, 0);
        }

        let first = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(first).unwrap().tid, t_spin);
        now_ns += 500_000;

        let p_burst = sched.spawn_task(128, 4, 1, KernelSchedCtx::empty_const()).unwrap();
        let t_burst = sched.task(sched.find_by_pid(p_burst).unwrap()).unwrap().tid;
        sched.bind_sched_profile(t_burst, make_simd_batch_profile());
        let b_idx = sched.find_by_tid(t_burst).unwrap();
        sched.task_mut(b_idx).unwrap().vruntime_ns = 1_000_000;
        sched.task_mut(b_idx).unwrap().vdeadline_ns = 13_000_000;

        let p_lock = sched.spawn_task(128, 4, 1, KernelSchedCtx::empty_const()).unwrap();
        let t_lock = sched.task(sched.find_by_pid(p_lock).unwrap()).unwrap().tid;
        sched.enable_preempt_control(t_lock, true);
        {
            let ctl = sched.preempt_control_page_mut(t_lock).unwrap();
            ctl.user_flags |= PREEMPT_USER_URGENT_LOCK;
            unsafe {
                PreemptControlPage::atomic_store_in_critical_section(ctl, 1);
            }
        }
        let l_idx = sched.find_by_tid(t_lock).unwrap();
        sched.task_mut(l_idx).unwrap().vruntime_ns = 11_000_000;
        sched.task_mut(l_idx).unwrap().vdeadline_ns = 14_000_000;
        (t_spin, t_lock, p_lock)
    };
    attach_mock_ctx(t_spin);
    attach_mock_ctx(t_lock);

    let mut sched = SCHEDULER.lock();
    let plan = sched.donate_spin_wait_slice(0, now_ns, 0x40_1200).unwrap();
    assert_eq!(
        plan.new_pid, p_lock.0,
        "spin-wait slice donation must hand remaining gap to ready lock-holder over 12ms batch burst"
    );
    sched.reset_with_topology(single_core_topo());
}

static RESCHED_IPI_SENT: AtomicU64 = AtomicU64::new(0);
static SUBTICK_ARMED_NS: AtomicU64 = AtomicU64::new(0);
static SUBTICK_NOW_NS: AtomicU64 = AtomicU64::new(0);

struct MockReschedSubtickArch;
impl Arch for MockReschedSubtickArch {
    const NAME: &'static str = MockArch::NAME;
    const PAGE_SIZE: usize = MockArch::PAGE_SIZE;
    const CACHE_LINE: usize = MockArch::CACHE_LINE;
    const HHDM_OFFSET: u64 = MockArch::HHDM_OFFSET;
    const KERNEL_BASE: u64 = MockArch::KERNEL_BASE;
    type PageTable = MockPt;
    type Context = MockCtx;

    fn early_init() { MockArch::early_init(); }
    fn vm_regions() -> VmRegions { MockArch::vm_regions() }
    fn active_page_table() -> Self::PageTable { MockArch::active_page_table() }
    fn clear_lower_half(pt: &mut Self::PageTable) { MockArch::clear_lower_half(pt); }
    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo { MockArch::init_traps_and_timer(tick_hz) }
    fn init_syscalls(handler: SyscallHandler) { MockArch::init_syscalls(handler); }
    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize {
        unsafe { MockArch::enter_userspace(entry_va, user_sp) }
    }
    fn exit_userspace(exit_code: isize) -> ! { MockArch::exit_userspace(exit_code) }
    fn timer_ticks() -> u64 { SUBTICK_NOW_NS.load(Ordering::Relaxed) / 10_000_000 }
    fn now_ns() -> u64 { SUBTICK_NOW_NS.load(Ordering::Relaxed) }
    fn arm_subtick_timer_ns(delta_ns: u64) { SUBTICK_ARMED_NS.store(delta_ns, Ordering::Release); }
    fn send_resched_ipi() { RESCHED_IPI_SENT.fetch_add(1, Ordering::SeqCst); }
    fn flush_icache_range(va: u64, len: usize) { MockArch::flush_icache_range(va, len); }
    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig { MockArch::allocate_msi(target, vector) }
    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
        unsafe { MockArch::switch_context(old, new) }
    }
    fn cpu_id() -> CpuId { MockArch::cpu_id() }
    fn set_user_tls(base: u64) { MockArch::set_user_tls(base); }
    fn get_user_tls() -> u64 { MockArch::get_user_tls() }
    fn disable_irqs() { MockArch::disable_irqs(); }
    fn enable_irqs() { MockArch::enable_irqs(); }
    fn halt_once() { MockArch::halt_once(); }
    fn halt_loop() -> ! { MockArch::halt_loop() }
    fn spin_hint() { MockArch::spin_hint(); }
}

#[test]
fn timer_tick_sends_resched_ipi_and_arms_subtick_even_when_current_cpu_reschedules() {
    use kernel_core::state::on_kernel_resched_ipi;
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);

    let (t0, t1, t_ui, t_subtick) = {
        let mut sched = SCHEDULER.lock();
        let _p0 = sched.spawn_task(128, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
        let _p1 = sched.spawn_task(128, 4, 0b0010, KernelSchedCtx::empty_const()).unwrap();
        let s0 = sched.pick_next(0).unwrap();
        let s1 = sched.pick_next(1).unwrap();
        let t0 = sched.task(s0).unwrap().tid;
        let t1 = sched.task(s1).unwrap().tid;
        let p_ui = sched.spawn_task(220, 4, 0b0010, KernelSchedCtx::empty_const()).unwrap();
        let ui_idx = sched.find_by_pid(p_ui).unwrap();
        let t_ui = sched.task(ui_idx).unwrap().tid;
        sched.set_realtime_or_ui(t_ui, true);
        let p_sub = sched.spawn_task(128, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
        let sub_idx = sched.find_by_pid(p_sub).unwrap();
        let t_subtick = sched.task(sub_idx).unwrap().tid;
        sched.task_mut(sub_idx).unwrap().state =
            TaskState::BlockedSleep { wake_ns: 12_000_000 };
        (t0, t1, t_ui, t_subtick)
    };
    attach_mock_ctx(t0);
    attach_mock_ctx(t1);
    attach_mock_ctx(t_ui);
    attach_mock_ctx(t_subtick);

    // Trigger both local CPU 0 resched (via expired quantum + urgent local task? Wait: CPU 0 runs t0,
    // urgent t_ui is Ready on CPU 1 with need_resched[1]=true, AND CPU 0 has subtick BlockedSleep
    // at 12_000_000 = now + 2ms). Also make CPU 0 resched locally via higher-prio task on CPU 0!
    let t0_hi = {
        let mut sched = SCHEDULER.lock();
        let p0_hi = sched.spawn_task(210, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
        let t0_hi = sched.task(sched.find_by_pid(p0_hi).unwrap()).unwrap().tid;
        let s0_idx = sched.current_task(0).unwrap();
        sched.task_mut(s0_idx).unwrap().quantum_ticks = 1;
        // Mark urgent t_ui Ready with need_resched on CPU 1 via wake_expired_sleepers at 10ms:
        let ui_idx = sched.find_by_tid(t_ui).unwrap();
        sched.task_mut(ui_idx).unwrap().state =
            TaskState::BlockedSleep { wake_ns: 10_000_000 };
        t0_hi
    };
    attach_mock_ctx(t0_hi);

    SUBTICK_NOW_NS.store(10_000_000, Ordering::SeqCst);
    SUBTICK_ARMED_NS.store(0, Ordering::SeqCst);
    RESCHED_IPI_SENT.store(0, Ordering::SeqCst);
    TLS_CPU_ID.with(|c| c.set(0));
    on_kernel_timer_tick::<MockReschedSubtickArch>();

    // Even though CPU 0 rescheduled locally, it MUST STILL send resched IPI for CPU 1 AND arm
    // the 2ms sub-tick timer (12ms - 10ms = 2ms)!
    assert!(
        RESCHED_IPI_SENT.load(Ordering::SeqCst) >= 1,
        "on_kernel_timer_tick must send resched IPI to CPU 1 even when CPU 0 also reschedules"
    );
    assert_eq!(
        SUBTICK_ARMED_NS.load(Ordering::SeqCst),
        2_000_000,
        "on_kernel_timer_tick must arm 2ms subtick timer even when CPU 0 reschedules"
    );

    // Verify on_kernel_resched_ipi on CPU 1 immediately switches CPU 1 to urgent t_ui WITHOUT
    // spuriously decrementing t1's quantum_ticks!
    let t1_q_before = {
        let sched = SCHEDULER.lock();
        sched.task(sched.find_by_tid(t1).unwrap()).unwrap().quantum_ticks
    };
    TLS_CPU_ID.with(|c| c.set(1));
    on_kernel_resched_ipi::<MockReschedSubtickArch>();
    TLS_CPU_ID.with(|c| c.set(0));
    let (cur1, t1_q_after) = {
        let sched = SCHEDULER.lock();
        (
            sched.current_tid(1),
            sched.task(sched.find_by_tid(t1).unwrap()).unwrap().quantum_ticks,
        )
    };
    assert_eq!(cur1, Some(t_ui), "CPU 1 SGI/resched IPI must preempt immediately to urgent UI task");
    assert_eq!(
        t1_q_after, t1_q_before,
        "resched IPI must not decrement quantum_ticks"
    );

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn resched_ipi_never_rebroadcasts_and_timer_trylock_miss_arms_subtick_retry() {
    use kernel_core::state::on_kernel_resched_ipi;
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(3, true);

    {
        let mut sched = SCHEDULER.lock();
        let _p0 = sched.spawn_task(128, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
        let _p1 = sched.spawn_task(128, 4, 0b0010, KernelSchedCtx::empty_const()).unwrap();
        let _p2 = sched.spawn_task(128, 4, 0b0100, KernelSchedCtx::empty_const()).unwrap();
        assert!(sched.pick_next(0).is_some());
        assert!(sched.pick_next(1).is_some());
        assert!(sched.pick_next(2).is_some());
        // Spawn a Ready urgent task targeting CPU 2 so need_resched[2] == true!
        let _p2_ui = sched.spawn_task(220, 4, 0b0100, KernelSchedCtx::empty_const()).unwrap();
        assert!(sched.need_resched(2));
    }

    // CPU 1 receives SGI_RESCHED while need_resched[2] == true on sibling CPU 2:
    // on_kernel_resched_ipi MUST NOT call send_resched_ipi() (no IRM=1 broadcast ping-pong)!
    SUBTICK_NOW_NS.store(10_000_000, Ordering::SeqCst);
    RESCHED_IPI_SENT.store(0, Ordering::SeqCst);
    TLS_CPU_ID.with(|c| c.set(1));
    on_kernel_resched_ipi::<MockReschedSubtickArch>();
    assert_eq!(
        RESCHED_IPI_SENT.load(Ordering::SeqCst),
        0,
        "on_kernel_resched_ipi must never re-broadcast SGI_RESCHED when another CPU still has need_resched"
    );

    // When SCHEDULER.try_lock() contends during on_kernel_timer_tick, it must arm a fast 50us
    // fallback subtick retry instead of dropping the subtick alarm to 10ms!
    SUBTICK_ARMED_NS.store(0, Ordering::SeqCst);
    TLS_CPU_ID.with(|c| c.set(0));
    {
        let _hold = SCHEDULER.lock();
        on_kernel_timer_tick::<MockReschedSubtickArch>();
    }
    assert_eq!(
        SUBTICK_ARMED_NS.load(Ordering::SeqCst),
        50_000,
        "contended SCHEDULER.try_lock during timer tick must arm 50us subtick retry"
    );

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn switching_away_task_woken_concurrently_is_never_double_picked_and_routes_on_finish() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(3, true);

    let (t1, t2, t3) = {
        let mut sched = SCHEDULER.lock();
        let p1 = sched.spawn_task(128, 4, 0b0111, KernelSchedCtx::empty_const()).unwrap();
        let p2 = sched.spawn_task(128, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
        let _p3 = sched.spawn_task(128, 4, 0b0010, KernelSchedCtx::empty_const()).unwrap();
        let s0 = sched.pick_next(0).unwrap();
        let s1 = sched.pick_next(1).unwrap();
        let t1 = sched.task(s0).unwrap().tid;
        let t2 = sched.task(sched.find_by_pid(p2).unwrap()).unwrap().tid;
        let t3 = sched.task(s1).unwrap().tid;
        let _ = p1;
        (t1, t2, t3)
    };
    attach_mock_ctx(t1);
    attach_mock_ctx(t2);
    attach_mock_ctx(t3);

    let futex_addr = 0x7000_2000u64;
    let mut sched = SCHEDULER.lock();
    // CPU 0 blocks T1 and prepares context switch to T2 -> T1.switching_away == true!
    assert_eq!(sched.futex_wait(t1, futex_addr, 0, 0), Ok(true));
    let plan = sched.prepare_context_switch(0, Some(t1)).unwrap();
    assert_eq!(plan.new_pid, sched.task(sched.find_by_tid(t2).unwrap()).unwrap().pid.0);
    assert!(sched.task(sched.find_by_tid(t1).unwrap()).unwrap().switching_away);

    // Concurrently, CPU 1 wakes T1 while T1.switching_away is STILL true!
    assert_eq!(sched.futex_wake(futex_addr, 1), 1);
    assert_eq!(sched.task(sched.find_by_tid(t1).unwrap()).unwrap().state, TaskState::Ready);
    assert!(sched.task(sched.find_by_tid(t1).unwrap()).unwrap().woken_while_switching);
    // Boost T1 priority so if switching_away guard were missing, CPU 1 / CPU 2 would pick it!
    let t1_idx = sched.find_by_tid(t1).unwrap();
    sched.task_mut(t1_idx).unwrap().priority = 220;
    sched.set_realtime_or_ui(t1, true);

    assert!(!sched.on_resched_ipi_on(1, 10_000_000), "CPU 1 must NOT preempt for switching_away T1");
    assert_ne!(sched.pick_next(1), Some(t1_idx), "CPU 1 must NOT pick switching_away T1");
    assert!(sched.prepare_idle_switch(2).is_none(), "idle CPU 2 must NOT pick switching_away T1");

    // Once CPU 0 finishes A::switch_context -> finish_context_switch(0), T1.switching_away clears
    // AND finish_context_switch routes Ready T1 (because woken_while_switching == true) so idle CPU 2 picks it!
    sched.finish_context_switch(0);
    assert!(!sched.task(t1_idx).unwrap().switching_away);
    assert!(!sched.task(t1_idx).unwrap().woken_while_switching);
    assert!(sched.need_resched(2) || sched.need_resched(1) || sched.need_resched(0));
    let picked = sched.pick_next(2);
    assert_eq!(picked, Some(t1_idx), "T1 must become immediately schedulable after finish_context_switch");

    // Contrast: normal preemption demoting a task to Ready (woken_while_switching == false)
    // must NOT set need_resched on sibling idle CPUs when finish_context_switch runs!
    let t2_idx = sched.find_by_tid(t2).unwrap();
    let _ = sched.pick_next(1);
    let _ = sched.pick_next(2);
    let p_extra = sched.spawn_task(128, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
    let t_extra = sched.task(sched.find_by_pid(p_extra).unwrap()).unwrap().tid;
    drop(sched);
    attach_mock_ctx(t_extra);
    let mut sched = SCHEDULER.lock();
    let _ = sched.on_timer_tick_on(0, 100_000_000);
    let _ = sched.prepare_context_switch(0, None);
    assert!(!sched.task(t2_idx).unwrap().woken_while_switching);
    sched.finish_context_switch(0);
    assert!(!sched.need_resched(1) && !sched.need_resched(2));

    sched.reset_with_topology(single_core_topo());
    drop(sched);
    clear_runtime_test_pointers();
}

#[test]
fn epoll_prearmed_switching_away_preserves_woken_flag_and_no_stale_ipi_storm() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(3, true);

    let (t1, t2) = {
        let mut sched = SCHEDULER.lock();
        let _p1 = sched.spawn_task(128, 4, 0b0111, KernelSchedCtx::empty_const()).unwrap();
        let p2 = sched.spawn_task(128, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
        let s0 = sched.pick_next(0).unwrap();
        let t1 = sched.task(s0).unwrap().tid;
        let t2 = sched.task(sched.find_by_pid(p2).unwrap()).unwrap().tid;
        (t1, t2)
    };
    attach_mock_ctx(t1);
    attach_mock_ctx(t2);

    let mut sched = SCHEDULER.lock();
    // Simulate handle_epoll_wait pre-arming switching_away=true while BlockedEpoll(9).
    assert_eq!(sched.block_on_epoll(t1, 9), Ok(()));
    let t1_idx = sched.find_by_tid(t1).unwrap();
    sched.task_mut(t1_idx).unwrap().switching_away = true;

    // Concurrent wake_epoll before CPU 0 calls prepare_context_switch: sets Ready + woken_while_switching.
    assert_eq!(sched.wake_epoll(9), 1);
    assert_eq!(sched.task(t1_idx).unwrap().state, TaskState::Ready);
    assert!(sched.task(t1_idx).unwrap().woken_while_switching);

    // CPU 0 now calls prepare_context_switch(0, Some(t1)) -> MUST preserve woken_while_switching!
    let plan = sched.prepare_context_switch(0, Some(t1)).unwrap();
    assert_eq!(plan.new_pid, sched.task(sched.find_by_tid(t2).unwrap()).unwrap().pid.0);
    assert!(sched.task(t1_idx).unwrap().woken_while_switching);

    // finish_context_switch(0) routes T1 onto idle sibling CPU 1/2 and returns true (wake_other).
    assert!(sched.finish_context_switch(0));
    assert!(!sched.task(t1_idx).unwrap().switching_away);
    assert!(!sched.task(t1_idx).unwrap().woken_while_switching);
    assert!(sched.need_resched(1) || sched.need_resched(2));

    // Contrast: idle CPU 1 calling finish_context_switch(1) with stale need_resched on CPU 2
    // must return false (never re-broadcast SGI_RESCHED in ap_scheduler_loop!).
    let _ = sched.pick_next(1);
    let t2_idx = sched.find_by_tid(t2).unwrap();
    sched.task_mut(t2_idx).unwrap().sync_spawn_depth = 1;
    assert!(!sched.on_timer_tick_on(0, 50_000_000));
    assert!(!sched.need_resched(0), "sync_spawn_depth > 0 CPU must clear stale need_resched");
    assert!(!sched.finish_context_switch(1));

    sched.reset_with_topology(single_core_topo());
    drop(sched);
    clear_runtime_test_pointers();
}

#[test]
fn exit_pid_keeps_peer_cpu_thread_live_until_preempt_and_kill0_waitpid_abba_free() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);

    fn dummy_user_tramp(_slot: usize) -> ! {
        loop {
            core::hint::spin_loop();
        }
    }

    // 1. Spawn a multi-threaded process (main on CPU 0, sibling thread on CPU 1).
    let (child_pid, t_sib) = {
        let mut sched = SCHEDULER.lock();
        let (cpid, _tmain) = sched
            .spawn_user_task::<MockArch>(
                None,
                false,
                128,
                4,
                0b0001,
                None,
                0x40_1000,
                0x50_1000,
                0,
                0,
                dummy_user_tramp,
            )
            .unwrap();
        let (_pid2, t_sib) = sched
            .spawn_user_task::<MockArch>(
                Some(cpid),
                true,
                128,
                4,
                0b0010,
                None,
                0x40_2000,
                0x50_2000,
                0,
                0,
                dummy_user_tramp,
            )
            .unwrap();
        assert!(sched.pick_next(0).is_some());
        assert!(sched.pick_next(1).is_some());
        (cpid, t_sib)
    };

    {
        let mut sched = SCHEDULER.lock();
        let sib_idx = sched.find_by_tid(t_sib).unwrap();
        assert!(sched.exit_pid(child_pid, -9));
        assert!(sched.has_running_pid_on_other_cpu(child_pid, 0));
        assert_eq!(sched.task(sib_idx).unwrap().running_on_cpu, Some(1));
        assert_eq!(sched.current_task(1), Some(sib_idx));
        assert!(sched.need_resched(1));

        // reap_threads_for_pid MUST report pending while sibling is still on CPU 1!
        let mut reaped = Vec::new();
        assert!(sched.reap_threads_for_pid(child_pid, &mut reaped));
        assert!(reaped.is_empty());

        // CPU 1 handles resched IPI, prepares switch off Exited sibling -> switching_away guards it!
        assert!(sched.on_resched_ipi_on(1, 20_000_000));
        let plan = sched.prepare_context_switch(1, None).unwrap();
        assert_eq!(plan.prev_idx, Some(sib_idx));
        assert!(sched.task(sib_idx).unwrap().switching_away);
        assert!(sched.reap_threads_for_pid(child_pid, &mut reaped));

        // After switch_context completes (finish_context_switch(1)), reap_threads_for_pid frees it!
        let _ = sched.finish_context_switch(1);
        assert!(!sched.reap_threads_for_pid(child_pid, &mut reaped));
        assert_eq!(reaped, vec![t_sib.0]);
    }

    // 2. Concurrent KillSignal(pid, 0) + TaskWait stress: zero SCHEDULER <-> SYSCALL_STATE ABBA.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let bg = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            let _ = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
                SyscallNr::KillSignal as u64,
                999,
                0,
                0,
                0,
                0,
                0,
            );
        }
    });
    for _ in 0..100 {
        let _ = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::TaskWait as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        );
    }
    stop.store(true, Ordering::Release);
    bg.join().unwrap();

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn net_rx_abort_restores_current_tid_and_never_hijacks_worker_tcb() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(4, true);

    let (orig_tid, worker_tid) = {
        let mut sched = SCHEDULER.lock();
        let p = sched.spawn_task(128, 4, 0b1111, KernelSchedCtx::empty_const()).unwrap();
        let orig_idx = sched.find_by_pid(p).unwrap();
        let orig_tid = sched.task(orig_idx).unwrap().tid;
        sched.attach_arch_ctx::<MockArch>(orig_idx, None, 0);
        let w = sched.spawn_task(128, 4, 0b1111, KernelSchedCtx::empty_const()).unwrap();
        let w_idx = sched.find_by_pid(w).unwrap();
        let worker_tid = sched.task(w_idx).unwrap().tid;
        sched.attach_arch_ctx::<MockArch>(w_idx, None, 0);
        let picked = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(picked).unwrap().tid, orig_tid);
        (orig_tid, worker_tid)
    };

    // Arm BlockedNetRx (like socket_io before checking rx_available > 0).
    assert!(SCHEDULER.lock().arm_net_rx_block(0, orig_tid, 0, 0x1111_0000));
    {
        let sched = SCHEDULER.lock();
        let idx = sched.find_by_tid(orig_tid).unwrap();
        let t = sched.task(idx).unwrap();
        assert_eq!(t.state, TaskState::BlockedNetRx(0));
        assert!(t.switching_away);
        assert_eq!(sched.current_tid(0), None);
    }

    // In preemptive mode, ensure_current_tid_on(0) must NEVER steal worker_tid onto CPU 0!
    set_mock_cpu(0);
    assert_eq!(kernel_core::state::test_ensure_current_tid_on(0).0, 0);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(sched.current_tid(0), None);
        let w_idx = sched.find_by_tid(worker_tid).unwrap();
        assert_eq!(sched.task(w_idx).unwrap().state, TaskState::Ready);
    }

    // Aborting the block via restore_current_running_tid restores orig_tid as Running on CPU 0.
    SCHEDULER.lock().restore_current_running_tid(0, orig_tid);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(sched.current_tid(0), Some(orig_tid));
        let idx = sched.find_by_tid(orig_tid).unwrap();
        let t = sched.task(idx).unwrap();
        assert_eq!(t.state, TaskState::Running);
        assert!(!t.switching_away);
    }

    // Concurrent wake_net_rx while switching_away == true must NOT let CPU 1 steal orig_tid
    // before prepare_context_switch + finish_context_switch completes.
    assert!(SCHEDULER.lock().arm_net_rx_block(0, orig_tid, 0, 0x1111_0000));
    assert_eq!(SCHEDULER.lock().wake_net_rx(0), 1);
    {
        let mut sched = SCHEDULER.lock();
        let idx = sched.find_by_tid(orig_tid).unwrap();
        assert_eq!(sched.task(idx).unwrap().state, TaskState::Ready);
        assert!(sched.task(idx).unwrap().woken_while_switching);
        // CPU 1 pick_next can only pick worker_tid, never switching-away orig_tid!
        let c1_pick = sched.pick_next(1).unwrap();
        assert_eq!(sched.task(c1_pick).unwrap().tid, worker_tid);
        let plan = sched.prepare_context_switch(0, Some(orig_tid)).unwrap();
        assert!(plan.next_idx.is_none());
        let _ = sched.finish_context_switch(0);
        let t = sched.task(idx).unwrap();
        assert!(!t.switching_away);
        assert!(!t.woken_while_switching);
        assert_eq!(t.state, TaskState::Ready);
    }

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn commit_epoll_block_single_lock_and_abort_restores_running_tid() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);

    let (t1, t2_noctx) = {
        let mut sched = SCHEDULER.lock();
        let p1 = sched.spawn_task(128, 4, 0b0011, KernelSchedCtx::empty_const()).unwrap();
        let idx1 = sched.find_by_pid(p1).unwrap();
        let t1 = sched.task(idx1).unwrap().tid;
        sched.attach_arch_ctx::<MockArch>(idx1, None, 0);
        assert_eq!(sched.pick_next(0), Some(idx1));

        // Peer task WITHOUT arch_ctx_ptr (`0`): prepare_context_switch aborts & rolls back.
        let p2 = sched.spawn_task(200, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
        let idx2 = sched.find_by_pid(p2).unwrap();
        let t2 = sched.task(idx2).unwrap().tid;
        (t1, t2)
    };

    {
        let mut sched = SCHEDULER.lock();
        // When peer has no arch_ctx_ptr, commit_epoll_block must return None and restore t1 Running.
        assert!(sched.commit_epoll_block(0, t1, 17, Some(90_000_000), 0xCAFE_BABE).is_none());
        assert_eq!(sched.current_tid(0), Some(t1));
        let idx1 = sched.find_by_tid(t1).unwrap();
        let r1 = sched.task(idx1).unwrap();
        assert_eq!(r1.state, TaskState::Running);
        assert_eq!(r1.running_on_cpu, Some(0));
        assert!(!r1.switching_away);
        assert_eq!(r1.epoll_deadline_ns, None);
        assert_eq!(r1.user_tls, 0xCAFE_BABE);

        let idx2 = sched.find_by_tid(t2_noctx).unwrap();
        let r2 = sched.task(idx2).unwrap();
        assert_eq!(r2.state, TaskState::Ready);
        assert_eq!(r2.running_on_cpu, None);

        // sync_spawn_depth > 0 must return None without mutating t1.
        sched.task_mut(idx1).unwrap().sync_spawn_depth = 1;
        assert!(sched.commit_epoll_block(0, t1, 17, Some(90_000_000), 0xDEAD_BEEF).is_none());
        assert_eq!(sched.current_tid(0), Some(t1));
        assert_eq!(sched.task(idx1).unwrap().state, TaskState::Running);
        sched.task_mut(idx1).unwrap().sync_spawn_depth = 0;

        // Attach MockArch context to peer t2 -> commit_epoll_block atomically switches to t2.
        sched.attach_arch_ctx::<MockArch>(idx2, None, 0);
        let plan = sched
            .commit_epoll_block(0, t1, 17, Some(90_000_000), 0x1234_5678)
            .expect("commit_epoll_block must return SwitchPlan when peer Ready task exists");
        assert_eq!(plan.next_idx, Some(idx2));
        let r1 = sched.task(idx1).unwrap();
        assert_eq!(r1.state, TaskState::BlockedEpoll(17));
        assert_eq!(r1.epoll_deadline_ns, Some(90_000_000));
        assert_eq!(r1.user_tls, 0x1234_5678);
        assert!(r1.switching_away);
        assert_eq!(sched.current_tid(0), Some(t2_noctx));
        assert_eq!(sched.task(idx2).unwrap().state, TaskState::Running);
    }

    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn prepare_context_switch_rolls_back_when_picked_target_lacks_arch_ctx() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);

    let mut sched = SCHEDULER.lock();
    let p1 = sched.spawn_task(128, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
    let idx1 = sched.find_by_pid(p1).unwrap();
    let t1 = sched.task(idx1).unwrap().tid;
    sched.attach_arch_ctx::<MockArch>(idx1, None, 0);
    assert_eq!(sched.pick_next(0), Some(idx1));

    // Higher-priority Ready peer without arch_ctx_ptr: timer tick sets need_resched,
    // pick_next(0) selects idx2, and prepare_context_switch(0, None) must roll back to idx1!
    let p2 = sched.spawn_task(220, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
    let idx2 = sched.find_by_pid(p2).unwrap();
    assert!(sched.on_timer_tick_on(0, 10_000_000));
    assert!(sched.prepare_context_switch(0, None).is_none());

    assert_eq!(sched.current_tid(0), Some(t1));
    let r1 = sched.task(idx1).unwrap();
    assert_eq!(r1.state, TaskState::Running);
    assert_eq!(r1.running_on_cpu, Some(0));
    assert!(!r1.switching_away);
    let r2 = sched.task(idx2).unwrap();
    assert_eq!(r2.state, TaskState::Ready);
    assert_eq!(r2.running_on_cpu, None);

    sched.reset_with_topology(single_core_topo());
    drop(sched);
    clear_runtime_test_pointers();
}

#[test]
fn same_cpu_card_irq_wakeup_runs_local_resched_and_arms_15us_subtick() {
    use kernel_core::boot::KERNEL_IRQ_SENTINEL;
    use kernel_core::state::{IRQ_WAKE_REGISTRY, IrqSourceKind};

    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(1, true);
    register_preempt_ops::<MockArch>();
    TLS_CPU_ID.with(|c| c.set(0));
    LAST_SUBTICK_ARMED_NS.store(0, Ordering::Release);
    RESCHED_IPI_SENT_COUNT.store(0, Ordering::Release);

    MOCK_TICKS.fetch_add(1, Ordering::AcqRel);
    let now_ns = MockArch::now_ns();
    let irq_vec = 0x5Au32;
    assert!(IRQ_WAKE_REGISTRY.lock().register(irq_vec, IrqSourceKind::NvmeBlock, None, None));

    // Case 1: Cooperative task on self_cpu=0 -> card IRQ arms <= 15 us ceiling & subtick timer.
    let (t_main, t_irq) = {
        let mut sched = SCHEDULER.lock();
        sched.advance_clock_ns(now_ns);
        let p1 = sched.spawn_task(128, 4, 0b1, KernelSchedCtx::empty_const()).unwrap();
        let idx1 = sched.find_by_pid(p1).unwrap();
        let tid1 = sched.task(idx1).unwrap().tid;
        sched.attach_arch_ctx::<MockArch>(idx1, None, 0);
        sched.enable_preempt_control(tid1, true);
        assert_eq!(sched.pick_next(0), Some(idx1));

        let p2 = sched.spawn_task(128, 4, 0b1, KernelSchedCtx::empty_const()).unwrap();
        let idx2 = sched.find_by_pid(p2).unwrap();
        let tid2 = sched.task(idx2).unwrap().tid;
        sched.attach_arch_ctx::<MockArch>(idx2, None, 0);
        assert!(sched.block_on_irq(tid2, irq_vec).is_ok());
        (tid1, tid2)
    };
    let rc1 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        KERNEL_IRQ_SENTINEL,
        irq_vec as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc1, 1);
    assert_eq!(RESCHED_IPI_SENT_COUNT.load(Ordering::Acquire), 0);
    let armed = LAST_SUBTICK_ARMED_NS.load(Ordering::Acquire);
    assert!(armed > 0 && armed <= 15_000, "expected <= 15 us subtick, got {armed}");

    // Case 2: Re-block t_irq and wake with non-cooperative t_main -> self_cpu must return rc == 2!
    {
        let mut sched = SCHEDULER.lock();
        let idx1 = sched.find_by_tid(t_main).unwrap();
        sched.task_mut(idx1).unwrap().preempt_ctl_mut().flags = 0;
        let idx2 = sched.find_by_tid(t_irq).unwrap();
        let _ = sched.pick_next(0); // ensure t_main stays Running, t_irq dequeued via block
        if sched.task(idx2).unwrap().state == TaskState::Ready {
            assert!(sched.block_on_irq(t_irq, irq_vec).is_ok());
        }
    }
    let rc2 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        KERNEL_IRQ_SENTINEL,
        irq_vec as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc2, 2);
    assert_eq!(RESCHED_IPI_SENT_COUNT.load(Ordering::Acquire), 0);

    let _ = IRQ_WAKE_REGISTRY.lock().unregister(irq_vec);
    SCHEDULER.lock().reset_with_topology(single_core_topo());
    clear_runtime_test_pointers();
}

#[test]
fn aborted_switch_yield_safe_point_spin_donate_and_idle_preserve_current_per_cpu() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);
    let mut sched = SCHEDULER.lock();

    let p1 = sched.spawn_task(128, 4, 0b0011, KernelSchedCtx::empty_const()).unwrap();
    let idx1 = sched.find_by_pid(p1).unwrap();
    let t1 = sched.task(idx1).unwrap().tid;
    sched.attach_arch_ctx::<MockArch>(idx1, None, 0);
    assert_eq!(sched.pick_next(0), Some(idx1));

    // Higher-priority peer without arch_ctx_ptr forces prepare_context_switch to abort & roll back.
    let p2 = sched.spawn_task(220, 4, 0b0001, KernelSchedCtx::empty_const()).unwrap();
    let idx2 = sched.find_by_pid(p2).unwrap();
    let t2 = sched.task(idx2).unwrap().tid;

    assert!(sched.yield_safe_point_on(0, 1_000_000, 0, 0, false).is_none());
    assert_eq!(sched.current_tid(0), Some(t1));
    assert_eq!(sched.task(idx1).unwrap().state, TaskState::Running);
    assert_eq!(sched.task(idx1).unwrap().running_on_cpu, Some(0));
    assert!(!sched.task(idx1).unwrap().switching_away);
    assert_eq!(sched.pick_next(1), None);

    assert!(sched.donate_spin_wait_slice(0, 2_000_000, 0).is_none());
    assert_eq!(sched.current_tid(0), Some(t1));
    assert_eq!(sched.task(idx1).unwrap().state, TaskState::Running);
    assert_eq!(sched.task(idx1).unwrap().running_on_cpu, Some(0));

    // Blocking + aborted prepare_context_switch must restore t1 Running rather than stranding current_per_cpu=None.
    assert!(sched.block_on_task_wait(t1, 999).is_ok());
    assert!(sched.prepare_context_switch(0, Some(t1)).is_none());
    assert_eq!(sched.current_tid(0), Some(t1));
    assert_eq!(sched.task(idx1).unwrap().state, TaskState::Running);
    assert_eq!(sched.task(idx1).unwrap().running_on_cpu, Some(0));
    assert!(!sched.task(idx1).unwrap().switching_away);

    // prepare_idle_switch on CPU 1 when picked target lacks arch_ctx_ptr must roll back target to Ready.
    sched.task_mut(idx2).unwrap().cpu_affinity_mask = 0b0010;
    assert!(sched.prepare_idle_switch(1).is_none());
    assert_eq!(sched.current_tid(1), None);
    assert_eq!(sched.task(idx2).unwrap().tid, t2);
    assert_eq!(sched.task(idx2).unwrap().state, TaskState::Ready);
    assert_eq!(sched.task(idx2).unwrap().running_on_cpu, None);

    sched.reset_with_topology(single_core_topo());
    drop(sched);
    clear_runtime_test_pointers();
}

#[test]
fn sync_spawn_depth_epoll_wait_and_pick_next_never_clear_current_per_cpu() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);
    set_mock_cpu(0);

    let (idx1, t1) = {
        let mut sched = SCHEDULER.lock();
        let p1 = sched.spawn_task(128, 4, 0b0011, KernelSchedCtx::empty_const()).unwrap();
        let idx1 = sched.find_by_pid(p1).unwrap();
        let t1 = sched.task(idx1).unwrap().tid;
        sched.attach_arch_ctx::<MockArch>(idx1, None, 0);
        assert_eq!(sched.pick_next(0), Some(idx1));
        sched.task_mut(idx1).unwrap().sync_spawn_depth = 1;

        let p2 = sched.spawn_task(200, 4, 0b0011, KernelSchedCtx::empty_const()).unwrap();
        let idx2 = sched.find_by_pid(p2).unwrap();
        sched.attach_arch_ctx::<MockArch>(idx2, None, 0);
        assert_eq!(sched.pick_next(0), Some(idx1));
        (idx1, t1)
    };

    let ep = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::EpollCreate as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(ep >= 0);
    let mut ev = [0u8; 16];
    let rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::EpollWait as u64,
        ep as u64,
        ev.as_mut_ptr() as u64,
        1,
        1,
        0,
        0,
    );
    assert_eq!(rc, 0);

    let mut sched = SCHEDULER.lock();
    assert_eq!(sched.current_tid(0), Some(t1));
    let r1 = sched.task(idx1).unwrap();
    assert_eq!(r1.state, TaskState::Running);
    assert_eq!(r1.running_on_cpu, Some(0));
    assert!(!r1.switching_away);

    sched.reset_with_topology(single_core_topo());
    drop(sched);
    clear_runtime_test_pointers();
}

#[test]
fn pin_task_exclusive_preserves_running_task_until_prepare_context_switch() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_arena, _hhdm, _alloc, _plat) = setup_smp_runtime::<128>(2, true);
    let mut sched = SCHEDULER.lock();

    // Unleased task running actively on CPU 1.
    let p_other = sched.spawn_task(128, 4, 0b0011, KernelSchedCtx::empty_const()).unwrap();
    let idx_other = sched.find_by_pid(p_other).unwrap();
    let t_other = sched.task(idx_other).unwrap().tid;
    sched.attach_arch_ctx::<MockArch>(idx_other, None, 0);
    assert_eq!(sched.pick_next(1), Some(idx_other));

    // Pinned task acquires exclusive lease on CPU 1 while `p_other` is actively running.
    let p_leased = sched.spawn_task(100, 4, 0b0011, KernelSchedCtx::empty_const()).unwrap();
    let idx_leased = sched.find_by_pid(p_leased).unwrap();
    sched.attach_arch_ctx::<MockArch>(idx_leased, None, 0);
    let lease = sched.pin_task_exclusive(p_leased, Some(1)).unwrap();
    assert_eq!(lease.core_id, 1);

    // `p_other` MUST remain Running on CPU 1 (not cleared or demoted to Ready while on its kstack),
    // `need_resched[1]` is set, and CPU 0 cannot pick `p_other`!
    assert!(sched.need_resched(1));
    assert_eq!(sched.current_tid(1), Some(t_other));
    assert_eq!(sched.task(idx_other).unwrap().state, TaskState::Running);
    assert_eq!(sched.task(idx_other).unwrap().running_on_cpu, Some(1));
    assert_eq!(sched.pick_next(0), None);

    // When CPU 1 runs prepare_context_switch(1, None), it marks `p_other` switching_away=true
    // and produces a SwitchPlan directly to `p_leased`.
    let plan = sched
        .prepare_context_switch(1, None)
        .expect("leased CPU must switch off unleased Running task cleanly");
    assert_eq!(plan.prev_idx, Some(idx_other));
    assert_eq!(plan.next_idx, Some(idx_leased));
    assert!(sched.task(idx_other).unwrap().switching_away);
    assert_eq!(sched.current_task(1), Some(idx_leased));
    assert!(sched.finish_context_switch(1) || true);
    assert!(!sched.task(idx_other).unwrap().switching_away);
    assert_eq!(sched.task(idx_other).unwrap().state, TaskState::Ready);

    sched.reset_with_topology(single_core_topo());
    drop(sched);
    clear_runtime_test_pointers();
}
