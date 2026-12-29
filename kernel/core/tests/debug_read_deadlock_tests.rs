//! Regression tests proving blocking `SyscallNr::DebugRead` drops `SYSCALL_STATE.lock()`
//! between polls and yields/halts cleanly instead of holding `SYSCALL_STATE` in a spin loop.

extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::VecDeque;
use std::sync::Mutex;

use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sched::{CoreTopology, Scheduler};
use kernel_core::state::{
    SCHEDULER, clear_runtime_test_pointers, configure_runtime_for_test, register_preempt_ops,
};
use kernel_core::syscall::ipc::{clear_ipc_tables_for_test, test_set_active_pid};
use kernel_core::syscall::syscall_dispatch;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{Errno, SyscallNr};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: Mutex<()> = Mutex::new(());
static MOCK_CONSOLE_RX: Mutex<VecDeque<u8>> = Mutex::new(VecDeque::new());
static MOCK_CONSOLE_TX: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static HALT_COUNT: AtomicU64 = AtomicU64::new(0);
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
struct TestPt;
impl PageTable for TestPt {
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
        Ok(PhysAddr::new(0))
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
        TestPt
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
        HALT_COUNT.fetch_add(1, Ordering::Release);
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
    const MACHINE_ID: &'static str = "test-debug-read";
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

struct EmptyBlk;
impl BlockDevice for EmptyBlk {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        128
    }
    fn read_sector(&mut self, _: u64, _: &mut [u8]) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
    fn write_sector(&mut self, _: u64, _: &[u8]) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
}

struct TestPlatform {
    blk: EmptyBlk,
}
impl PlatformDevices for TestPlatform {
    type Info = TestInfo;
    type BootBlock = EmptyBlk;
    fn init(_: &BootInfo) -> Self {
        Self { blk: EmptyBlk }
    }
    fn write_console(&mut self, s: &str) {
        MOCK_CONSOLE_TX.lock().unwrap().extend_from_slice(s.as_bytes());
    }
    fn read_console_byte(&mut self) -> Option<u8> {
        MOCK_CONSOLE_RX.lock().unwrap().pop_front()
    }
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.blk)
    }
}

struct TestHarness {
    _arena: Box<[u8]>,
    _alloc: Box<BitmapFrameAllocator>,
    _plat: Box<TestPlatform>,
}

impl TestHarness {
    fn new() -> Self {
        clear_runtime_test_pointers();
        clear_ipc_tables_for_test();
        MOCK_CONSOLE_RX.lock().unwrap().clear();
        MOCK_CONSOLE_TX.lock().unwrap().clear();
        HALT_COUNT.store(0, Ordering::Release);
        let topo = CoreTopology::new_for_cores(2, 0b01, 0b11, true);
        *SCHEDULER.lock() = Scheduler::new(topo);

        let _arena = vec![0u8; 66 * 4096].into_boxed_slice();
        let hhdm = ((_arena.as_ptr() as u64) + 4095) & !4095;
        let regions = [MemoryRegion {
            base: 4096,
            len: 64 * 4096,
            kind: MemoryKind::Usable,
            _pad: 0,
        }];
        let mut _alloc =
            Box::new(unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() });
        let boot_info: BootInfo = unsafe { core::mem::zeroed() };
        let mut _plat = Box::new(TestPlatform::init(&boot_info));
        let dev_ptr = (&mut *_plat as *mut TestPlatform) as usize;
        let alloc_ptr = (&mut *_alloc as *mut BitmapFrameAllocator) as usize;
        configure_runtime_for_test(dev_ptr, alloc_ptr, hhdm, None);
        test_set_active_pid(1);
        register_preempt_ops::<TestArch>();
        SCHEDULER.lock().set_preemptive_mode(true);
        Self {
            _arena,
            _alloc,
            _plat,
        }
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        SCHEDULER.lock().set_preemptive_mode(false);
        clear_ipc_tables_for_test();
        clear_runtime_test_pointers();
    }
}

#[test]
fn test_blocking_debug_read_releases_syscall_state_and_halts() {
    let _g = TEST_LOCK.lock().unwrap();
    let _h = TestHarness::new();

    // Pointer validation & non-blocking empty check.
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::DebugRead as u64, 0, 1, 0, 0, 0, 0),
        Errno::Inval as isize
    );
    let mut byte_buf = [0u8; 4];
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::DebugRead as u64,
            byte_buf.as_mut_ptr() as u64,
            0,
            0,
            0,
            0,
            0
        ),
        Errno::Inval as isize
    );
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::DebugRead as u64,
            byte_buf.as_mut_ptr() as u64,
            1,
            0,
            0,
            0,
            0
        ),
        0
    );

    // Blocking wait on an empty console must drop SYSCALL_STATE and yield/halt cleanly.
    let buf_addr = byte_buf.as_mut_ptr() as u64;
    let reader = std::thread::spawn(move || {
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::DebugRead as u64,
            buf_addr,
            1,
            1,
            0,
            0,
            0,
        )
    });

    // Wait until the reader has executed at least 3 halt/yield cycles while idle.
    let start = std::time::Instant::now();
    while HALT_COUNT.load(Ordering::Acquire) < 3 {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "blocking DebugRead did not reach halt_once()"
        );
        std::thread::yield_now();
    }

    // Prove SYSCALL_STATE is NOT held by blocking DebugRead: concurrent DebugWrite & PID lookup
    // must complete immediately without deadlocking.
    let msg = b"alive";
    let wr = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::DebugWrite as u64,
        msg.as_ptr() as u64,
        msg.len() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(wr, msg.len() as isize);
    assert_eq!(MOCK_CONSOLE_TX.lock().unwrap().as_slice(), b"alive");
    test_set_active_pid(1);

    // Deliver a console byte and verify DebugRead wakes cleanly and reads it.
    MOCK_CONSOLE_RX.lock().unwrap().push_back(b'Q');
    let rc = reader.join().unwrap();
    assert_eq!(rc, 1);
    assert_eq!(byte_buf[0], b'Q');
}
