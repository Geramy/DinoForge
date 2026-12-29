//! Regression tests for `TaskWait` (`reap.rs`) sibling-thread vs main-task matching,
//! lost-wakeup closure, and `TaskSpawnEx` + `TaskWait` frame/slot reclamation.

extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::BTreeMap;
use std::sync::Mutex;

use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sched::{CoreTopology, KernelSchedCtx, Pid, Scheduler, TaskState};
use kernel_core::state::{
    SCHEDULER, clear_runtime_test_pointers, configure_runtime_for_test, register_preempt_ops,
    set_elf_verify_policy, test_seed_fs_file,
};
use kernel_core::syscall::ipc::{clear_ipc_tables_for_test, test_set_active_pid};
use kernel_core::syscall::syscall_dispatch;
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::elf_sig::ElfVerifyPolicy;
use runtime_abi::syscall::{
    AF_UNIX, ChildExtraFdDesc, Errno, MAX_SPAWN_EXTRA_FDS, SOCK_NONBLOCK, SOCK_STREAM,
    STDIO_CAP_CLOSED, STDIO_KIND_PIPE, STDIO_KIND_SOCKET, SpawnExDesc, SpawnExFdsDesc, SpawnFdMap,
    SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: Mutex<()> = Mutex::new(());
static MOCK_TICKS: AtomicU64 = AtomicU64::new(100);

#[derive(Clone, Copy)]
struct TestCtx {
    _sp: u64,
}
impl TaskContext for TestCtx {
    fn empty() -> Self {
        Self { _sp: 0 }
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, sp: u64) -> Self {
        Self { _sp: sp }
    }
}

#[derive(Default)]
struct TestPt {
    mappings: BTreeMap<u64, PhysAddr>,
}
impl PageTable for TestPt {
    const LEVELS: usize = 4;
    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        _: PageFlags,
        _: PageSize,
        _: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        self.mappings.insert(va.as_u64(), pa);
        Ok(())
    }
    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        Ok(self.mappings.remove(&va.as_u64()).unwrap_or(PhysAddr::new(0)))
    }
    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        self.mappings.get(&(va.as_u64() & !0xFFF)).copied()
    }
    fn clone_kernel_half(&self, _: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self::default())
    }
    fn activate(&self) {}
    fn flush_page_local(_: VirtAddr) {}
    fn flush_all_local() {}
    fn reclaim_lower_half(&mut self, alloc: &mut impl FrameAllocator) -> usize {
        let mut freed = 0usize;
        let keys: Vec<u64> = self.mappings.keys().copied().collect();
        for va in keys {
            if let Some(pa) = self.mappings.remove(&va)
                && pa.as_u64() != 0
            {
                alloc.dealloc_frame(pa);
                freed += 1;
            }
        }
        freed
    }
}

struct TestArch;
impl Arch for TestArch {
    type PageTable = TestPt;
    type Context = TestCtx;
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
        TestPt::default()
    }
    fn clear_lower_half(_: &mut Self::PageTable) {}
    fn init_traps_and_timer(_: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "mock",
            timer_name: "mock",
            tick_hz: 100,
            ticks_per_ms: 1,
        }
    }
    fn init_syscalls(_: SyscallHandler) {}
    unsafe fn enter_userspace(_: u64, _: u64) -> isize {
        0
    }
    fn exit_userspace(_: isize) -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn timer_ticks() -> u64 {
        MOCK_TICKS.fetch_add(1, Ordering::Relaxed)
    }
    fn allocate_msi(_: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0xFEE0_0000,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(_: *mut Self::Context, _: *const Self::Context) {}
    fn cpu_id() -> CpuId {
        CpuId(0)
    }
    fn set_user_tls(_: u64) {}
    fn get_user_tls() -> u64 {
        0
    }
    fn disable_irqs() {}
    fn enable_irqs() {}
    fn halt_once() {
        std::thread::yield_now();
    }
    fn halt_loop() -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn spin_hint() {
        std::thread::yield_now();
    }
}

struct TestInfo;
impl PlatformInfo for TestInfo {
    const MACHINE_ID: &'static str = "test-reap";
    const TARGET_CPU: &'static str = "test-cpu";
    const NUM_CORES: usize = 2;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 0b01;
    const USER_CORES_MASK: u64 = 0b11;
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
    fn new(sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; sectors],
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

struct TestPlatform {
    blk: MemBlk,
}
impl PlatformDevices for TestPlatform {
    type Info = TestInfo;
    type BootBlock = MemBlk;
    fn init(_: &BootInfo) -> Self {
        Self {
            blk: MemBlk::new(4096),
        }
    }
    fn write_console(&mut self, _: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.blk)
    }
}

fn build_minimal_elf64(machine: u16, entry_va: u64, code: &[u8]) -> Vec<u8> {
    let seg_off = 0x1000usize;
    let seg_len = code.len().max(16);
    let mut elf = vec![0u8; seg_off + seg_len];
    elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&machine.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&entry_va.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());

    let p = 64usize;
    elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[p + 8..p + 16].copy_from_slice(&(seg_off as u64).to_le_bytes());
    elf[p + 16..p + 24].copy_from_slice(&(entry_va & !0xFFF).to_le_bytes());
    elf[p + 24..p + 32].copy_from_slice(&(entry_va & !0xFFF).to_le_bytes());
    elf[p + 32..p + 40].copy_from_slice(&(seg_len as u64).to_le_bytes());
    elf[p + 40..p + 48].copy_from_slice(&(seg_len as u64).to_le_bytes());
    elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[seg_off..seg_off + code.len()].copy_from_slice(code);
    elf
}

struct Harness {
    _arena: Box<[u8]>,
    _alloc: Box<BitmapFrameAllocator>,
    _plat: Box<TestPlatform>,
}

impl Harness {
    fn new(frame_count: usize) -> Self {
        clear_runtime_test_pointers();
        clear_ipc_tables_for_test();
        let topo = CoreTopology::new_for_cores(2, 0b01, 0b11, true);
        *SCHEDULER.lock() = Scheduler::new(topo);

        let _arena = vec![0u8; (frame_count + 4) * 4096].into_boxed_slice();
        let hhdm = ((_arena.as_ptr() as u64) + 4095) & !4095;
        let regions = [MemoryRegion {
            base: 4096,
            len: (frame_count as u64) * 4096,
            kind: MemoryKind::Usable,
            _pad: 0,
        }];
        let mut _alloc =
            Box::new(unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() });
        let boot_info: BootInfo = unsafe { core::mem::zeroed() };
        let mut _plat = Box::new(TestPlatform::init(&boot_info));
        let fs = DinoFs::format(&mut _plat.blk, 2).unwrap();
        let dev_ptr = (&mut *_plat as *mut TestPlatform) as usize;
        let alloc_ptr = (&mut *_alloc as *mut BitmapFrameAllocator) as usize;
        configure_runtime_for_test(dev_ptr, alloc_ptr, hhdm, Some(fs));
        test_set_active_pid(1);
        set_elf_verify_policy(ElfVerifyPolicy::UnlockedDev);
        register_preempt_ops::<TestArch>();
        SCHEDULER.lock().set_preemptive_mode(true);
        Self {
            _arena,
            _alloc,
            _plat,
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        SCHEDULER.lock().set_preemptive_mode(false);
        clear_ipc_tables_for_test();
        clear_runtime_test_pointers();
    }
}

fn dummy_trampoline(_: usize) -> ! {
    loop {
        std::thread::yield_now();
    }
}

#[test]
fn test_waitpid_prefers_main_task_over_earlier_sibling_thread() {
    let _g = TEST_LOCK.lock().unwrap();
    let _h = Harness::new(128);

    // Put a sibling thread at a LOWER scheduler slot index than the main task for Pid(42),
    // verifying TaskWait prefers `!is_thread` instead of mistaking the sibling thread for alive.
    let (sib_tid, main_tid) = {
        let mut sched = SCHEDULER.lock();
        let (_, filler_tid) = sched
            .spawn_user_task::<TestArch>(Some(Pid(10)), false, 128, 4, 0b11, None, 0x4000, 0x8000, 0, 0, dummy_trampoline)
            .unwrap();
        let (_, sib_tid) = sched
            .spawn_user_task::<TestArch>(Some(Pid(42)), true, 128, 4, 0b11, None, 0x4000, 0x8000, 0, 0, dummy_trampoline)
            .unwrap();
        // Free filler slot? Actually sib_tid is already before main_tid! Spawn main_tid next:
        let _ = filler_tid;
        let (_, main_tid) = sched
            .spawn_user_task::<TestArch>(Some(Pid(42)), false, 128, 4, 0b11, None, 0x4000, 0x8000, 0, 0, dummy_trampoline)
            .unwrap();
        // Mark ONLY main task Exited(77) while sibling is still Ready (slot 1 < slot 2).
        let main_idx = sched.find_by_tid(main_tid).unwrap();
        sched.task_mut(main_idx).unwrap().state = TaskState::Exited(77);
        (sib_tid, main_tid)
    };
    assert_ne!(sib_tid, main_tid);

    let rc = syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::TaskWait as u64, 42, 0, 0, 0, 0, 0);
    assert_eq!(rc, 77);

    // Both main task and sibling thread must be cleaned up cleanly.
    let sched = SCHEDULER.lock();
    assert!(sched.find_by_tid(main_tid).is_none());
    assert!(sched.find_by_tid(sib_tid).is_none());
}

#[test]
fn test_repeated_spawn_ex_and_wait_reclaims_frames_and_child_slots_without_nomem() {
    let _g = TEST_LOCK.lock().unwrap();
    // Tight 200-frame pool: 80 * 4 stack frames = 320 > 200, and 80 > MAX_CHILD_PROCS (64),
    // proving every TaskSpawnEx + TaskWait cycle frees physical frames, scheduler TCBs, and child slots.
    let mut h = Harness::new(200);
    let elf = build_minimal_elf64(62, 0x401000, &[0x90; 64]);
    test_seed_fs_file(&mut h._plat.blk, "/bin/tiny", &elf).expect("seed /bin/tiny");

    let path = b"/bin/tiny";
    let desc = SpawnExDesc {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: STDIO_CAP_CLOSED,
        stdout_h: STDIO_CAP_CLOSED,
        stderr_h: STDIO_CAP_CLOSED,
    };

    for i in 0..80 {
        let pid = syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::TaskSpawnEx as u64,
            (&desc as *const SpawnExDesc) as u64,
            0,
            0,
            0,
            0,
            0,
        );
        assert!(pid > 1, "cycle {i} TaskSpawnEx unexpectedly failed with {pid}");
        assert_ne!(pid, Errno::NoMem as isize);

        assert!(SCHEDULER.lock().exit_pid(Pid(pid as u32), 9));
        let wait_rc = syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::TaskWait as u64,
            pid as u64,
            0,
            0,
            0,
            0,
            0,
        );
        assert_eq!(wait_rc, 9);
    }
}

#[test]
fn test_waitpid_minus_one_never_steals_another_parents_child() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut h = Harness::new(128);
    let elf = build_minimal_elf64(62, 0x401000, &[0x90; 64]);
    test_seed_fs_file(&mut h._plat.blk, "/bin/tiny2", &elf).expect("seed /bin/tiny2");

    let path = b"/bin/tiny2";
    let desc = SpawnExDesc {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: STDIO_CAP_CLOSED,
        stdout_h: STDIO_CAP_CLOSED,
        stderr_h: STDIO_CAP_CLOSED,
    };

    // Parent A (PID 10) spawns Child 1 (`pid1`) and Child 1 exits with code 42.
    test_set_active_pid(10);
    let pid1 = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::TaskSpawnEx as u64,
        (&desc as *const SpawnExDesc) as u64,
        0, 0, 0, 0, 0,
    );
    assert!(pid1 > 1);
    assert!(SCHEDULER.lock().exit_pid(Pid(pid1 as u32), 42));

    // Parent B (PID 20) calls waitpid(-1) before spawning any child: must return NoEnt, NOT steal pid1.
    test_set_active_pid(20);
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::TaskWait as u64, 0, 0, 0, 0, 0, 0),
        Errno::NoEnt as isize
    );

    // Parent B spawns running Child 2 (`pid2`) and must NOT steal exited Child 1 via waitpid(-1) or waitpid(pid1).
    let pid2 = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::TaskSpawnEx as u64,
        (&desc as *const SpawnExDesc) as u64,
        0, 0, 0, 0, 0,
    );
    assert!(pid2 > 1 && pid2 != pid1);
    SCHEDULER.lock().set_preemptive_mode(false);
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::TaskWait as u64, 0, 0, 0, 0, 0, 0),
        Errno::Again as isize
    );
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::TaskWait as u64, pid1 as u64, 0, 0, 0, 0, 0),
        Errno::NoEnt as isize
    );

    // Parent A still reaps Child 1 cleanly via waitpid(-1)!
    test_set_active_pid(10);
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::TaskWait as u64, 0, 0, 0, 0, 0, 0),
        42
    );

    // Child 2 exits with 7 and Parent B reaps Child 2 cleanly via waitpid(-1).
    assert!(SCHEDULER.lock().exit_pid(Pid(pid2 as u32), 7));
    test_set_active_pid(20);
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::TaskWait as u64, 0, 0, 0, 0, 0, 0),
        7
    );
}

#[test]
fn test_task_spawn_ex_fds_transfers_extra_fds_and_releases_on_exit() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut h = Harness::new(128);
    let ppid = {
        let mut sched = SCHEDULER.lock();
        let ppid = sched.spawn_task(128, 4, 0xF, KernelSchedCtx::empty_const()).unwrap();
        assert_eq!(sched.pick_next(0), sched.find_by_pid(ppid));
        ppid
    };
    let elf = build_minimal_elf64(62, 0x401000, &[0x90; 64]);
    test_seed_fs_file(&mut h._plat.blk, "/bin/fork_child", &elf).expect("seed /bin/fork_child");

    let sys = |nr: SyscallNr, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64| {
        syscall_dispatch::<TestArch, TestPlatform>(nr as u64, a0, a1, a2, a3, a4, a5)
    };

    let mut sock_pair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            (SOCK_STREAM | SOCK_NONBLOCK) as u64,
            0,
            sock_pair.as_mut_ptr() as u64,
            0,
            0
        ),
        0
    );
    let mut pipe_pair = [0u32; 2];
    assert_eq!(sys(SyscallNr::PipeCreate, pipe_pair.as_mut_ptr() as u64, 0, 0, 0, 0, 0), 0);

    let path = b"/bin/fork_child";
    let base = SpawnExDesc {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: STDIO_CAP_CLOSED,
        stdout_h: STDIO_CAP_CLOSED,
        stderr_h: STDIO_CAP_CLOSED,
    };

    // 1. Validation checks: child_fd < 3, duplicate child_fd, bad/closed cap, count > MAX.
    let bad_fd2 = [SpawnFdMap {
        child_fd: 2,
        cap_id: sock_pair[1],
    }];
    let d_bad_fd2 = SpawnExFdsDesc {
        base,
        extra_ptr: bad_fd2.as_ptr() as u64,
        extra_count: 1,
    };
    assert_eq!(
        sys(SyscallNr::TaskSpawnExFds, &d_bad_fd2 as *const _ as u64, 0, 0, 0, 0, 0),
        Errno::Inval as isize
    );

    let dup_fd3 = [
        SpawnFdMap {
            child_fd: 3,
            cap_id: sock_pair[1],
        },
        SpawnFdMap {
            child_fd: 3,
            cap_id: pipe_pair[1],
        },
    ];
    let d_dup = SpawnExFdsDesc {
        base,
        extra_ptr: dup_fd3.as_ptr() as u64,
        extra_count: 2,
    };
    assert_eq!(
        sys(SyscallNr::TaskSpawnExFds, &d_dup as *const _ as u64, 0, 0, 0, 0, 0),
        Errno::Inval as isize
    );

    let bad_cap_closed = [SpawnFdMap {
        child_fd: 3,
        cap_id: STDIO_CAP_CLOSED,
    }];
    let d_closed = SpawnExFdsDesc {
        base,
        extra_ptr: bad_cap_closed.as_ptr() as u64,
        extra_count: 1,
    };
    assert_eq!(
        sys(SyscallNr::TaskSpawnExFds, &d_closed as *const _ as u64, 0, 0, 0, 0, 0),
        Errno::BadCap as isize
    );

    let bad_cap_unknown = [
        SpawnFdMap {
            child_fd: 3,
            cap_id: sock_pair[1],
        },
        SpawnFdMap {
            child_fd: 4,
            cap_id: 0x00FF_EE11,
        },
    ];
    let d_unknown = SpawnExFdsDesc {
        base,
        extra_ptr: bad_cap_unknown.as_ptr() as u64,
        extra_count: 2,
    };
    assert_eq!(
        sys(SyscallNr::TaskSpawnExFds, &d_unknown as *const _ as u64, 0, 0, 0, 0, 0),
        Errno::BadCap as isize
    );

    let d_too_many = SpawnExFdsDesc {
        base,
        extra_ptr: bad_fd2.as_ptr() as u64,
        extra_count: (MAX_SPAWN_EXTRA_FDS + 1) as u64,
    };
    assert_eq!(
        sys(SyscallNr::TaskSpawnExFds, &d_too_many as *const _ as u64, 0, 0, 0, 0, 0),
        Errno::Inval as isize
    );

    // 2. Valid spawn with fd=3 (NODE_CHANNEL_FD AF_UNIX) and fd=7 (pipe write end).
    let extra_maps = [
        SpawnFdMap {
            child_fd: 3,
            cap_id: sock_pair[1],
        },
        SpawnFdMap {
            child_fd: 7,
            cap_id: pipe_pair[1],
        },
    ];
    let spawn_desc = SpawnExFdsDesc {
        base,
        extra_ptr: extra_maps.as_ptr() as u64,
        extra_count: extra_maps.len() as u64,
    };
    let child_pid = sys(
        SyscallNr::TaskSpawnExFds,
        &spawn_desc as *const _ as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_pid >= 2, "expected child_pid >= 2, got {child_pid}");
    let cpid = child_pid as u32;

    // Parent immediately closes its own copies of child's ends; child keeps both alive.
    assert_eq!(sys(SyscallNr::FsClose, sock_pair[1] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pipe_pair[1] as u64, 0, 0, 0, 0, 0), 0);

    // Verify parent's read ends are NOT EOF yet (child retains refcounts!).
    let mut tmp = [0u8; 16];
    assert_eq!(
        sys(SyscallNr::NetRecv, sock_pair[0] as u64, tmp.as_mut_ptr() as u64, 16, 0, 0, 0),
        Errno::Again as isize
    );

    // Switch CPU 0 to child so `TaskGetExtraFds` inspects child's PCB.
    {
        let mut sched = SCHEDULER.lock();
        let cidx = sched.find_by_pid(Pid(cpid)).unwrap();
        sched.task_mut(cidx).unwrap().priority = 200;
        assert_eq!(sched.pick_next(0), Some(cidx));
    }

    assert_eq!(sys(SyscallNr::TaskGetExtraFds, 0, 0, 0, 0, 0, 0), 2);
    assert_eq!(
        sys(SyscallNr::TaskGetExtraFds, tmp.as_mut_ptr() as u64, 8, 0, 0, 0, 0),
        Errno::Inval as isize
    );

    let mut one = [ChildExtraFdDesc {
        child_fd: 0,
        cap_id: 0,
        kind: 0,
        _pad: 0,
    }; 1];
    assert_eq!(
        sys(
            SyscallNr::TaskGetExtraFds,
            one.as_mut_ptr() as u64,
            core::mem::size_of::<ChildExtraFdDesc>() as u64,
            0,
            0,
            0,
            0
        ),
        1
    );
    assert_eq!(one[0].child_fd, 3);
    assert_eq!(one[0].kind, STDIO_KIND_SOCKET);

    let mut out = [ChildExtraFdDesc {
        child_fd: 0,
        cap_id: 0,
        kind: 0,
        _pad: 0,
    }; 4];
    assert_eq!(
        sys(
            SyscallNr::TaskGetExtraFds,
            out.as_mut_ptr() as u64,
            (out.len() * core::mem::size_of::<ChildExtraFdDesc>()) as u64,
            0,
            0,
            0,
            0
        ),
        2
    );
    assert_eq!(out[0].child_fd, 3);
    assert_eq!(out[0].kind, STDIO_KIND_SOCKET);
    assert_ne!(out[0].cap_id, 0);
    assert_ne!(out[0].cap_id, sock_pair[1]);

    assert_eq!(out[1].child_fd, 7);
    assert_eq!(out[1].kind, STDIO_KIND_PIPE);
    assert_ne!(out[1].cap_id, 0);
    assert_ne!(out[1].cap_id, pipe_pair[1]);

    // Child writes to both inherited FDs -> parent reads exact payloads!
    assert_eq!(
        sys(SyscallNr::NetSend, out[0].cap_id as u64, b"IPC3".as_ptr() as u64, 4, 0, 0, 0),
        4
    );
    assert_eq!(
        sys(SyscallNr::FsWrite, out[1].cap_id as u64, b"PIPE7".as_ptr() as u64, 5, 0, 0, 0),
        5
    );
    assert_eq!(
        sys(SyscallNr::NetRecv, sock_pair[0] as u64, tmp.as_mut_ptr() as u64, 16, 0, 0, 0),
        4
    );
    assert_eq!(&tmp[..4], b"IPC3");
    assert_eq!(
        sys(SyscallNr::FsRead, pipe_pair[0] as u64, tmp.as_mut_ptr() as u64, 16, 0, 0, 0),
        5
    );
    assert_eq!(&tmp[..5], b"PIPE7");

    // Restore parent on CPU 0, then kill/reap child -> extra_fds caps MUST close cleanly (EOF on both!).
    {
        let mut sched = SCHEDULER.lock();
        let pidx = sched.find_by_pid(ppid).unwrap();
        let cidx = sched.find_by_pid(Pid(cpid)).unwrap();
        sched.task_mut(cidx).unwrap().priority = 128;
        sched.task_mut(pidx).unwrap().priority = 220;
        assert_eq!(sched.pick_next(0), Some(pidx));
    }
    assert_eq!(sys(SyscallNr::KillSignal, cpid as u64, 0, 9, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::TaskWait, cpid as u64, 0, 0, 0, 0, 0), -9);

    assert_eq!(
        sys(SyscallNr::NetRecv, sock_pair[0] as u64, tmp.as_mut_ptr() as u64, 16, 0, 0, 0),
        0
    );
    assert_eq!(
        sys(SyscallNr::FsRead, pipe_pair[0] as u64, tmp.as_mut_ptr() as u64, 16, 0, 0, 0),
        0
    );
    assert_eq!(sys(SyscallNr::FsClose, sock_pair[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pipe_pair[0] as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn test_wait_pid_and_wait_tid_refuse_to_free_kstack_while_running_on_peer_cpu() {
    let _g = TEST_LOCK.lock().unwrap();
    let _h = Harness::new(128);

    let mut sched = SCHEDULER.lock();
    let (_, main_tid) = sched
        .spawn_user_task::<TestArch>(
            Some(Pid(77)),
            false,
            128,
            4,
            0b11,
            None,
            0x4000,
            0x8000,
            0,
            0,
            dummy_trampoline,
        )
        .unwrap();
    let (_, sib_tid) = sched
        .spawn_user_task::<TestArch>(
            Some(Pid(77)),
            true,
            128,
            4,
            0b11,
            None,
            0x4000,
            0x8000,
            0,
            0,
            dummy_trampoline,
        )
        .unwrap();

    // Pick both on CPU 0 and CPU 1 so both have `running_on_cpu.is_some()` and non-zero
    // `kstack_ptr` / `arch_ctx_ptr`.
    let idx0 = sched.pick_next(0).unwrap();
    let idx1 = sched.pick_next(1).unwrap();
    assert!(sched.task(idx0).unwrap().kstack_ptr != 0);
    assert!(sched.task(idx0).unwrap().arch_ctx_ptr != 0);
    assert!(sched.task(idx1).unwrap().kstack_ptr != 0);
    assert!(sched.task(idx1).unwrap().arch_ctx_ptr != 0);

    // Mark Pid(77) Exited(-9) via `exit_pid`: neither wait_pid nor wait_tid may free their
    // kernel stacks / arch contexts while `running_on_cpu.is_some()`!
    assert!(sched.exit_pid(Pid(77), -9));
    assert_eq!(sched.wait_pid(Pid(77)), None);
    assert_eq!(sched.wait_tid(sib_tid), None);
    assert_eq!(sched.wait_tid(main_tid), None);
    assert!(sched.task(idx0).unwrap().kstack_ptr != 0);
    assert!(sched.task(idx1).unwrap().kstack_ptr != 0);

    // Simulate peer CPUs completing their context switch off the exited tasks (`exit_current_on` +
    // `finish_context_switch`), clearing `running_on_cpu` & `switching_away`.
    sched.exit_current_on(0, -9);
    sched.exit_current_on(1, -9);
    let _ = sched.finish_context_switch(0);
    let _ = sched.finish_context_switch(1);

    assert_eq!(sched.wait_tid(sib_tid), Some(-9));
    assert_eq!(sched.wait_pid(Pid(77)), Some(-9));
    assert!(sched.find_by_pid(Pid(77)).is_none());
}

#[test]
fn test_task_wait_wnohang_returns_again_while_running_and_reaps_on_exit() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut h = Harness::new(128);
    let ppid = {
        let mut sched = SCHEDULER.lock();
        let ppid = sched.spawn_task(128, 4, 0xF, KernelSchedCtx::empty_const()).unwrap();
        assert_eq!(sched.pick_next(0), sched.find_by_pid(ppid));
        ppid
    };
    let elf = build_minimal_elf64(62, 0x401000, &[0x90; 64]);
    test_seed_fs_file(&mut h._plat.blk, "/bin/wnohang_child", &elf).expect("seed /bin/wnohang_child");

    let sys = |nr: SyscallNr, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64| {
        syscall_dispatch::<TestArch, TestPlatform>(nr as u64, a0, a1, a2, a3, a4, a5)
    };

    // No children yet -> WNOHANG returns Errno::NoEnt (-ECHILD).
    assert_eq!(sys(SyscallNr::TaskWait, 0, 1, 0, 0, 0, 0), Errno::NoEnt as isize);

    let path = b"/bin/wnohang_child";
    let desc = SpawnExDesc {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: STDIO_CAP_CLOSED,
        stdout_h: STDIO_CAP_CLOSED,
        stderr_h: STDIO_CAP_CLOSED,
    };
    let child_pid = sys(SyscallNr::TaskSpawnEx, &desc as *const _ as u64, 0, 0, 0, 0, 0);
    assert!(child_pid >= 2, "expected child_pid >= 2, got {child_pid}");
    let cpid = child_pid as u32;
    let _ = ppid;

    // While child is still running (even in preemptive mode!), TaskWait(cpid, WNOHANG=1)
    // and TaskWait(0, WNOHANG=1) must immediately return Errno::Again without blocking.
    assert_eq!(sys(SyscallNr::TaskWait, cpid as u64, 1, 0, 0, 0, 0), Errno::Again as isize);
    assert_eq!(sys(SyscallNr::TaskWait, 0, 1, 0, 0, 0, 0), Errno::Again as isize);

    // Non-existent PID with WNOHANG still returns Errno::NoEnt.
    assert_eq!(sys(SyscallNr::TaskWait, 99_999, 1, 0, 0, 0, 0), Errno::NoEnt as isize);

    // Mark child exited(42) -> TaskWait(cpid, WNOHANG=1) reaps exit code cleanly!
    assert!(SCHEDULER.lock().exit_pid(Pid(cpid), 42));
    assert_eq!(sys(SyscallNr::TaskWait, cpid as u64, 1, 0, 0, 0, 0), 42);

    // Already reaped -> subsequent WNOHANG returns Errno::NoEnt.
    assert_eq!(sys(SyscallNr::TaskWait, cpid as u64, 1, 0, 0, 0, 0), Errno::NoEnt as isize);
}
