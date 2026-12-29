//! Milestone M2b integration tests (`dinoforgeos-jfg.3`):
//! - Heap-allocated resource tables (`MAX_CAPS >= 1024`, `MAX_CHANNELS >= 256` x `4096B`, `MAX_PIPES >= 128` x `65536B`, `MAX_SOCKETS >= 128` x `65536B`)
//! - Unified FD multiplexing, `epoll` (`EPOLLET`, `EPOLLONESHOT`, `EPOLLHUP`), `eventfd` (`EFD_SEMAPHORE`, `EFD_NONBLOCK`)
//! - Cross-process `AF_UNIX` `socketpair`, `bind`/`listen`/`accept`, `SCM_RIGHTS` capability transfer across distinct PIDs
//! - Interrupt-driven NIC wakeup via `KernelIrqWakeSink` + `handle_nic_irq` + non-blocking TCP sockets (`SO_ERROR`, zero busy-spin)
//! - `>= 256B` DinoFS v4 paths, `fstat`, `fcntl` dup/cloexec, `flock`, `PendingConsentQueue` non-auto-approve, `GetRandom`, `Gfx*Layer`

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_core::cap::{CHANNEL_MAX_MSG_BYTES, MAX_CAPS, MAX_CHANNELS, MAX_CAP_PATH_LEN};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::net_runtime::{
    KernelIrqWakeSink, handle_nic_irq, register_net_poll_ops, test_seed_net_arp,
};
use kernel_core::pipe::{MAX_PIPES, PIPE_CAPACITY};
use kernel_core::sandbox::{ConsentPolicy, SandboxContext};
use kernel_core::sched::{CoreTopology, DEFAULT_QUANTUM_TICKS, KernelSchedCtx, Scheduler, TaskState, Tid};
use kernel_core::state::{
    CHANNELS, PIPES, SCHEDULER, clear_runtime_test_pointers, configure_runtime_for_test,
    register_preempt_ops,
};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::fs::{
    F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL, FD_CLOEXEC, LOCK_EX, LOCK_NB, LOCK_SH,
    LOCK_UN, O_NONBLOCK, fcntl_fd, flock_fd,
};
use kernel_core::syscall::ipc::{
    clear_ipc_tables_for_test, test_cap_vmo_virt, test_epoll_id, test_set_active_pid,
};
use kernel_core::syscall::sec_perm::{test_register_process_sandbox, test_set_sandbox};
use kernel_core::syscall::syscall_dispatch;
use kernel_dino_fs::DinoFs;
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use kernel_net::eth_arp::{ETH_TYPE_IPV4, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_TCP, Ipv4Header};
use kernel_net::sockets::MAX_SOCKETS;
use kernel_net::tcp_udp::{TCP_ACK, TCP_PSH, TCP_SYN, TcpSegment};
use runtime_abi::syscall::{
    AF_INET, AF_UNIX, CapId, EFD_NONBLOCK, EFD_SEMAPHORE, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
    EPOLL_CTL_MOD, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLOUT, EPOLLRDHUP, EpollEvent,
    Errno,
    FS_OPEN_CREATE, FS_OPEN_READ, FS_OPEN_WRITE, FileStat, MSG_DONTWAIT, MSG_PEEK,
    PendingConsentAbi, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM, SOL_SOCKET,
    STDIO_CAP_CLOSED, STDIO_KIND_CONSOLE, STDIO_KIND_DEVNULL, STDIO_KIND_FILE, STDIO_KIND_PIPE,
    SocketMsgDesc, SpawnExDesc, StdioSlotDesc, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static MOCK_TICKS: AtomicU64 = AtomicU64::new(100);
static TIMER_STEP_ON_SWITCH: AtomicBool = AtomicBool::new(false);
static MOCK_NIC_QUEUE: SpinLock<Vec<Vec<u8>>> = SpinLock::new(Vec::new());
static MOCK_NIC_TX: SpinLock<Vec<Vec<u8>>> = SpinLock::new(Vec::new());
static ENTER_USERSPACE_CB: SpinLock<Option<fn() -> isize>> = SpinLock::new(None);
static HALT_CB: SpinLock<Option<fn()>> = SpinLock::new(None);
static SWITCH_CTX_CB: SpinLock<Option<fn()>> = SpinLock::new(None);

#[derive(Clone, Copy)]
struct TestCtx {
    regs: [u64; 4],
}
impl TaskContext for TestCtx {
    fn empty() -> Self {
        Self { regs: [0; 4] }
    }
    fn new_kernel_thread(_: fn(usize) -> !, arg: usize, sp: u64) -> Self {
        Self {
            regs: [arg as u64, sp, 0, 0],
        }
    }
}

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
    fn flush_page_local(_va: VirtAddr) {}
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
    fn init_traps_and_timer(_tick_hz: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "mock",
            timer_name: "mock",
            tick_hz: 100,
            ticks_per_ms: 1,
        }
    }
    fn init_syscalls(_: SyscallHandler) {}
    unsafe fn enter_userspace(_: u64, _: u64) -> isize {
        if let Some(cb) = *ENTER_USERSPACE_CB.lock() {
            cb()
        } else {
            0
        }
    }
    fn exit_userspace(_: isize) -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn timer_ticks() -> u64 {
        MOCK_TICKS.load(Ordering::Relaxed)
    }
    fn flush_icache_range(_: u64, _: usize) {}
    fn allocate_msi(_: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0xFEE0_0000,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(_: *mut Self::Context, new: *const Self::Context) {
        let _ = unsafe { (*new).regs[0] };
        let cb = *SWITCH_CTX_CB.lock();
        if let Some(f) = cb {
            f();
        }
        if !TIMER_STEP_ON_SWITCH.load(Ordering::Acquire) {
            return;
        }
        loop {
            let tick = MOCK_TICKS.fetch_add(1, Ordering::Relaxed) + 1;
            let now_ns = tick.saturating_mul(10_000_000);
            let ready = {
                let mut sched = SCHEDULER.lock();
                let _ = sched.on_timer_tick_on(0, now_ns);
                if sched
                    .task(0)
                    .is_some_and(|t| matches!(t.state, TaskState::Ready | TaskState::Running))
                {
                    sched.finish_context_switch(0);
                    let _ = sched.pick_next(0);
                    true
                } else {
                    false
                }
            };
            if ready {
                break;
            }
        }
    }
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
        if let Some(cb) = *HALT_CB.lock() {
            cb();
        } else {
            MOCK_TICKS.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn halt_loop() -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn spin_hint() {}
    fn send_resched_ipi() {
        RESCHED_IPI_COUNT.fetch_add(1, Ordering::Relaxed);
    }
}

static RESCHED_IPI_COUNT: AtomicU64 = AtomicU64::new(0);

struct TestInfo;
impl PlatformInfo for TestInfo {
    const MACHINE_ID: &'static str = "test-m2b";
    const TARGET_CPU: &'static str = "test-cpu";
    const NUM_CORES: usize = 4;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 0b0001;
    const USER_CORES_MASK: u64 = 0b1110;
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
    mac: [u8; 6],
}

impl TestPlatform {
    fn new(sectors: usize) -> Self {
        Self {
            blk: MemBlk::new(sectors),
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x15],
        }
    }
}

impl PlatformDevices for TestPlatform {
    type Info = TestInfo;
    type BootBlock = MemBlk;

    fn init(_: &BootInfo) -> Self {
        Self::new(4096)
    }
    fn write_console(&mut self, _s: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.blk)
    }
    fn net_mac(&self) -> Option<[u8; 6]> {
        Some(self.mac)
    }
    fn net_tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        MOCK_NIC_TX.lock().push(frame.to_vec());
        Ok(())
    }
    fn net_rx_poll(&mut self, buf: &mut [u8]) -> Result<Option<usize>, HalError> {
        let mut q = MOCK_NIC_QUEUE.lock();
        if q.is_empty() {
            return Ok(None);
        }
        let pkt = q.remove(0);
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok(Some(n))
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TestIoVec {
    base: u64,
    len: usize,
}

struct Arena {
    _data: Box<[u8]>,
}

impl Arena {
    fn new_aligned(pages: usize) -> (Self, u64) {
        let total = (pages + 2) * 4096;
        let _data = vec![0u8; total].into_boxed_slice();
        let raw = _data.as_ptr() as u64;
        let aligned = (raw + 4095) & !4095;
        (Self { _data }, aligned)
    }
}

struct Harness {
    _arena: Arena,
    _alloc: Box<BitmapFrameAllocator>,
    _plat: Box<TestPlatform>,
}

impl Harness {
    fn new() -> Self {
        MOCK_NIC_QUEUE.lock().clear();
        MOCK_NIC_TX.lock().clear();
        clear_runtime_test_pointers();
        clear_ipc_tables_for_test();
        *PIPES.lock() = kernel_core::pipe::PipeTable::new();
        *CHANNELS.lock() = kernel_core::cap::ChannelTable::new();
        let topo = CoreTopology::new_for_cores(4, 0b0001, 0b1111, true);
        *SCHEDULER.lock() = Scheduler::new(topo);

        let (_arena, hhdm) = Arena::new_aligned(256);
        let regions = [MemoryRegion {
            base: 4096,
            len: 256 * 4096,
            kind: MemoryKind::Usable,
            _pad: 0,
        }];
        let mut _alloc = Box::new(unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() });
        let mut _plat = Box::new(TestPlatform::new(4096));
        let fs = DinoFs::format(&mut _plat.blk, 2).unwrap();

        let dev_ptr = (&mut *_plat as *mut TestPlatform) as usize;
        let alloc_ptr = (&mut *_alloc as *mut BitmapFrameAllocator) as usize;
        configure_runtime_for_test(dev_ptr, alloc_ptr, hhdm, Some(fs));
        test_seed_net_arp(
            [10, 0, 2, 15],
            [10, 0, 2, 2],
            _plat.mac,
            [10, 0, 2, 2],
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        );
        test_set_active_pid(1);
        test_set_sandbox(SandboxContext::unrestricted_root(), "");
        register_preempt_ops::<TestArch>();
        register_net_poll_ops::<TestArch, TestPlatform>();
        Self {
            _arena,
            _alloc,
            _plat,
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        *HALT_CB.lock() = None;
        *SWITCH_CTX_CB.lock() = None;
        *ENTER_USERSPACE_CB.lock() = None;
        TIMER_STEP_ON_SWITCH.store(false, Ordering::Release);
        clear_ipc_tables_for_test();
        clear_runtime_test_pointers();
    }
}

#[inline]
fn sys(nr: SyscallNr, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    syscall_dispatch::<TestArch, TestPlatform>(nr as u64, a0, a1, a2, a3, a4, a5)
}

#[test]
fn resource_limits_heap_allocated_128_pipes_64k_rings_and_4096b_channels() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    assert!(MAX_CAPS >= 1024);
    assert!(MAX_CHANNELS >= 256);
    assert!(CHANNEL_MAX_MSG_BYTES >= 4096);
    assert!(MAX_PIPES >= 128);
    assert_eq!(PIPE_CAPACITY, 65_536);
    assert!(MAX_SOCKETS >= 128);

    // Allocate 128 concurrent pipes; 129th must return NoMem (TableFull).
    let mut caps = Vec::with_capacity(MAX_PIPES);
    for _ in 0..MAX_PIPES {
        let mut pair = [0u32; 2];
        let rc = sys(SyscallNr::PipeCreate, pair.as_mut_ptr() as u64, 0, 0, 0, 0, 0);
        assert_eq!(rc, 0);
        caps.push(pair);
    }
    let mut extra = [0u32; 2];
    assert_eq!(
        sys(SyscallNr::PipeCreate, extra.as_mut_ptr() as u64, 0, 0, 0, 0, 0),
        Errno::NoMem as isize
    );

    // Exercise full 64 KiB wraparound on pipe #0 (writes > 4 KiB).
    let [r0, w0] = caps[0];
    let payload = vec![0x5Au8; 40_000];
    assert_eq!(
        sys(SyscallNr::FsWrite, w0 as u64, payload.as_ptr() as u64, payload.len() as u64, 0, 0, 0),
        40_000
    );
    let mut rx = vec![0u8; 20_000];
    assert_eq!(
        sys(SyscallNr::FsRead, r0 as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0),
        20_000
    );
    assert!(rx.iter().all(|&b| b == 0x5A));

    // Write another 45,536 bytes -> wraps ring to exact 65,536B full.
    let fill = vec![0xA5u8; 45_536];
    assert_eq!(
        sys(SyscallNr::FsWrite, w0 as u64, fill.as_ptr() as u64, fill.len() as u64, 0, 0, 0),
        45_536
    );
    let one = [0xFFu8; 1];
    assert_eq!(
        sys(SyscallNr::FsWrite, w0 as u64, one.as_ptr() as u64, 1, 0, 0, 0),
        Errno::Again as isize
    );

    for [r, w] in caps {
        assert_eq!(sys(SyscallNr::FsClose, r as u64, 0, 0, 0, 0, 0), 0);
        assert_eq!(sys(SyscallNr::FsClose, w as u64, 0, 0, 0, 0, 0), 0);
    }

    // Channel 4096B message + capability transfer round-trip.
    let mut peer = 0u32;
    let ch_a = sys(SyscallNr::ChannelCreate, &mut peer as *mut u32 as u64, 0, 0, 0, 0, 0);
    assert!(ch_a > 0);
    let big_msg = vec![0x3Cu8; 4096];
    let pass_cap = [99u32];
    assert_eq!(
        sys(
            SyscallNr::ChannelSend,
            ch_a as u64,
            big_msg.as_ptr() as u64,
            big_msg.len() as u64,
            pass_cap.as_ptr() as u64,
            1,
            0
        ),
        4096
    );
    let mut got_msg = vec![0u8; 4096];
    let mut got_caps = [0u32; 4];
    let mut got_caps_len = 0u32;
    assert_eq!(
        sys(
            SyscallNr::ChannelRecv,
            peer as u64,
            got_msg.as_mut_ptr() as u64,
            got_msg.len() as u64,
            got_caps.as_mut_ptr() as u64,
            got_caps.len() as u64,
            &mut got_caps_len as *mut u32 as u64,
        ),
        4096
    );
    assert_eq!(got_caps_len, 1);
    assert_eq!(got_caps[0], 99);
    assert!(got_msg.iter().all(|&b| b == 0x3C));
}

#[test]
fn eventfd_semaphore_and_epoll_edge_oneshot_pipe_hup() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    assert_eq!(core::mem::size_of::<EpollEvent>(), 16);

    let efd = sys(SyscallNr::EventFd, 2, (EFD_SEMAPHORE | EFD_NONBLOCK) as u64, 0, 0, 0, 0);
    assert!(efd > 0);

    let mut pipe = [0u32; 2];
    assert_eq!(sys(SyscallNr::PipeCreate, pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0), 0);

    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);

    let ev_efd = EpollEvent {
        events: EPOLLIN | EPOLLET,
        _pad: 0,
        data: 0x1111,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            efd as u64,
            &ev_efd as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );
    let ev_pipe = EpollEvent {
        events: EPOLLIN | EPOLLONESHOT,
        _pad: 0,
        data: 0x2222,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            pipe[0] as u64,
            &ev_pipe as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );

    let mut events = [EpollEvent::empty(); 4];
    let n1 = sys(SyscallNr::EpollWait, ep as u64, events.as_mut_ptr() as u64, 4, 0, 0, 0);
    assert_eq!(n1, 1);
    assert_eq!(events[0].data, 0x1111);
    assert_ne!(events[0].events & EPOLLIN, 0);

    // EPOLLET must NOT re-fire until edge resets or writes again.
    let n2 = sys(SyscallNr::EpollWait, ep as u64, events.as_mut_ptr() as u64, 4, 0, 0, 0);
    assert_eq!(n2, 0);

    // Drain semaphore twice (returns 1 each time), third read returns EAGAIN.
    let mut val = [0u8; 8];
    assert_eq!(sys(SyscallNr::FsRead, efd as u64, val.as_mut_ptr() as u64, 8, 0, 0, 0), 8);
    assert_eq!(u64::from_le_bytes(val), 1);
    assert_eq!(sys(SyscallNr::FsRead, efd as u64, val.as_mut_ptr() as u64, 8, 0, 0, 0), 8);
    assert_eq!(u64::from_le_bytes(val), 1);
    assert_eq!(
        sys(SyscallNr::FsRead, efd as u64, val.as_mut_ptr() as u64, 8, 0, 0, 0),
        Errno::Again as isize
    );

    // Write 5 to eventfd -> edge transitions 0->1 -> fires again!
    let add = 5u64.to_le_bytes();
    assert_eq!(sys(SyscallNr::FsWrite, efd as u64, add.as_ptr() as u64, 8, 0, 0, 0), 8);
    assert_eq!(sys(SyscallNr::FsWrite, pipe[1] as u64, b"hi".as_ptr() as u64, 2, 0, 0, 0), 2);

    let n3 = sys(SyscallNr::EpollWait, ep as u64, events.as_mut_ptr() as u64, 4, 0, 0, 0);
    assert_eq!(n3, 2);

    // efd edge already fired and pipe[0] had EPOLLONESHOT -> silent until MOD.
    let n4 = sys(SyscallNr::EpollWait, ep as u64, events.as_mut_ptr() as u64, 4, 0, 0, 0);
    assert_eq!(n4, 0);

    // Re-arm pipe[0] via MOD, close write end -> EPOLLHUP fires!
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_MOD as u64,
            pipe[0] as u64,
            &ev_pipe as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(sys(SyscallNr::FsClose, pipe[1] as u64, 0, 0, 0, 0, 0), 0);
    let n5 = sys(SyscallNr::EpollWait, ep as u64, events.as_mut_ptr() as u64, 4, 0, 0, 0);
    assert_eq!(n5, 1);
    assert_eq!(events[0].data, 0x2222);
    assert_ne!(events[0].events & EPOLLHUP, 0);

    assert_eq!(
        sys(SyscallNr::EpollCtl, ep as u64, EPOLL_CTL_DEL as u64, efd as u64, 0, 0, 0),
        0
    );
}

#[test]
fn nonblocking_tcp_socket_and_irq_wake_sink_wakeup() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let peer_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let peer_ip = [10, 0, 2, 2];

    let sock = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(sock > 0);

    let ip_u32 = u32::from_be_bytes(peer_ip) as u64;
    // Non-blocking connect sends SYN and returns EAGAIN while handshake is in progress!
    assert_eq!(
        sys(SyscallNr::NetConnect, sock as u64, ip_u32, 8080, 0, 0, 0),
        Errno::Again as isize
    );

    // Inspect transmitted SYN frame to build authentic peer SYN-ACK!
    let syn_frame = MOCK_NIC_TX.lock().pop().expect("SYN frame transmitted");
    let eth = EthHeader::parse(&syn_frame).unwrap();
    let ip = Ipv4Header::parse(&syn_frame[eth.payload_offset..]).unwrap();
    let syn_seg = TcpSegment::parse(&syn_frame[eth.payload_offset + ip.ihl_bytes..]).unwrap();
    assert_ne!(syn_seg.flags & TCP_SYN, 0);

    let local_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x15];
    let mut rx_frame = vec![0u8; 128];
    let el = EthHeader::write(local_mac, peer_mac, ETH_TYPE_IPV4, &mut rx_frame).unwrap();
    let synack_len = TcpSegment::build(
        peer_ip,
        [10, 0, 2, 15],
        8080,
        syn_seg.src_port,
        0xCAFE_0001,
        syn_seg.seq + 1,
        TCP_SYN | TCP_ACK,
        65535,
        &[],
        &mut rx_frame[el + 20..],
    )
    .unwrap();
    let il = Ipv4Header::write(peer_ip, [10, 0, 2, 15], IP_PROTO_TCP, synack_len, &mut rx_frame[el..])
        .unwrap();
    rx_frame.truncate(el + il + synack_len);
    MOCK_NIC_QUEUE.lock().push(rx_frame);

    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let ev = EpollEvent {
        events: EPOLLIN | EPOLLOUT,
        _pad: 0,
        data: 0xFACE,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            sock as u64,
            &ev as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );

    // Block one task on NetRx(0) and one task on Epoll(ep_id):
    // handle_nic_irq -> KernelIrqWakeSink wakes BOTH without busy-spin!
    let ep_id = test_epoll_id(CapId(ep as u32)).unwrap();
    let (slot1, slot2) = {
        let mut sched = SCHEDULER.lock();
        let pid1 = sched.spawn_task(10, DEFAULT_QUANTUM_TICKS, 0b1111, KernelSchedCtx::empty()).unwrap();
        let pid2 = sched.spawn_task(10, DEFAULT_QUANTUM_TICKS, 0b1111, KernelSchedCtx::empty()).unwrap();
        let s1 = sched.find_by_pid(pid1).unwrap();
        let s2 = sched.find_by_pid(pid2).unwrap();
        let t1 = sched.task(s1).unwrap().tid;
        let t2 = sched.task(s2).unwrap().tid;
        sched.block_on_net_rx(t1, 0).unwrap();
        sched.block_on_epoll(t2, ep_id).unwrap();
        assert_eq!(sched.task(s1).unwrap().state, TaskState::BlockedNetRx(0));
        assert_eq!(sched.task(s2).unwrap().state, TaskState::BlockedEpoll(ep_id));
        (s1, s2)
    };

    // Fire NIC IRQ -> drives SocketTable + KernelIrqWakeSink!
    handle_nic_irq(0);

    {
        let sched = SCHEDULER.lock();
        assert_eq!(sched.task(slot1).unwrap().state, TaskState::Ready);
        assert_eq!(sched.task(slot2).unwrap().state, TaskState::Ready);
    }

    // EpollWait now immediately reports EPOLLOUT (socket reached Established)!
    let mut ready = [EpollEvent::empty(); 2];
    assert_eq!(sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, 0, 0, 0), 1);
    assert_ne!(ready[0].events & EPOLLOUT, 0);

    // Inject incoming TCP PSH+ACK data frame from peer -> KernelIrqWakeSink -> nonblocking NetRecv gets payload!
    let mut data_frame = vec![0u8; 256];
    let el2 = EthHeader::write(local_mac, peer_mac, ETH_TYPE_IPV4, &mut data_frame).unwrap();
    let seg_len = TcpSegment::build(
        peer_ip,
        [10, 0, 2, 15],
        8080,
        syn_seg.src_port,
        0xCAFE_0002,
        syn_seg.seq + 1,
        TCP_PSH | TCP_ACK,
        65535,
        b"HELLO_IRQ_TCP",
        &mut data_frame[el2 + 20..],
    )
    .unwrap();
    let il2 =
        Ipv4Header::write(peer_ip, [10, 0, 2, 15], IP_PROTO_TCP, seg_len, &mut data_frame[el2..])
            .unwrap();
    data_frame.truncate(el2 + il2 + seg_len);
    MOCK_NIC_QUEUE.lock().push(data_frame);

    KernelIrqWakeSink.wake_rx_waiters(0);
    let mut rx_buf = [0u8; 64];
    let got = sys(
        SyscallNr::NetRecv,
        sock as u64,
        rx_buf.as_mut_ptr() as u64,
        rx_buf.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(got, 13);
    assert_eq!(&rx_buf[..13], b"HELLO_IRQ_TCP");

    // Nonblocking empty recv returns EAGAIN immediately!
    assert_eq!(
        sys(
            SyscallNr::NetRecv,
            sock as u64,
            rx_buf.as_mut_ptr() as u64,
            rx_buf.len() as u64,
            0,
            0,
            0
        ),
        Errno::Again as isize
    );

    // SO_ERROR & getsockname checks
    let mut so_err = 99i32;
    assert_eq!(
        sys(
            SyscallNr::SocketSetOpt,
            sock as u64,
            SOL_SOCKET as u64,
            4, // SO_ERROR
            &mut so_err as *mut i32 as u64,
            4,
            0
        ),
        0
    );
    assert_eq!(so_err, 0);

    let mut sa_buf = [0u8; 16];
    let mut sa_len = 16u32;
    assert_eq!(
        sys(
            SyscallNr::SocketGetSockName,
            sock as u64,
            1, // peer
            sa_buf.as_mut_ptr() as u64,
            &mut sa_len as *mut u32 as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(sa_len, 16);
    assert_eq!(&sa_buf[4..8], &peer_ip);
}

#[test]
fn cross_process_af_unix_bind_listen_accept_and_scm_rights_vmo_transfer() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    // Verify socketpair bidirectional stream + close EOF.
    let mut pair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            SOCK_STREAM as u64,
            0,
            pair.as_mut_ptr() as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(sys(SyscallNr::FsWrite, pair[0] as u64, b"ping".as_ptr() as u64, 4, 0, 0, 0), 4);
    let mut pbuf = [0u8; 8];
    assert_eq!(sys(SyscallNr::FsRead, pair[1] as u64, pbuf.as_mut_ptr() as u64, 8, 0, 0, 0), 4);
    assert_eq!(&pbuf[..4], b"ping");

    // Process 10 (sessiond WindowServer) binds `/run/loom-compositor.sock` & listens.
    test_set_active_pid(10);
    let srv = sys(
        SyscallNr::NetSocket,
        AF_UNIX as u64,
        (SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(srv > 0);
    let sock_path = b"/run/loom-compositor.sock";
    assert_eq!(
        sys(
            SyscallNr::SocketBind,
            srv as u64,
            sock_path.as_ptr() as u64,
            sock_path.len() as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(sys(SyscallNr::SocketListen, srv as u64, 16, 0, 0, 0, 0), 0);

    // Process 11 (external client) connects to `/run/loom-compositor.sock`.
    test_set_active_pid(11);
    let cli = sys(SyscallNr::NetSocket, AF_UNIX as u64, SOCK_STREAM as u64, 0, 0, 0, 0);
    assert!(cli > 0);
    assert_eq!(
        sys(
            SyscallNr::NetConnect,
            cli as u64,
            sock_path.as_ptr() as u64,
            sock_path.len() as u64,
            0,
            0,
            0
        ),
        0
    );

    // Process 10 accepts client connection.
    test_set_active_pid(10);
    let conn = sys(SyscallNr::SocketAccept, srv as u64, 0, 0, 0, 0, 0);
    assert!(conn > 0);

    // Process 10 creates a VMO (4096B) and a pipe, populates the VMO, and sends BOTH via SCM_RIGHTS!
    let vmo_cap = sys(SyscallNr::VmoCreate, 4096, 0, 0, 0, 0, 0);
    assert!(vmo_cap > 0);
    let (vmo_virt, _) = test_cap_vmo_virt(CapId(vmo_cap as u32)).unwrap();
    unsafe {
        core::ptr::copy_nonoverlapping(b"LOOM_SURFACE_MAGIC".as_ptr(), vmo_virt as *mut u8, 18);
    }

    let mut hdr = b"HANDLE_GRANT".to_vec();
    let iov_send = TestIoVec {
        base: hdr.as_mut_ptr() as u64,
        len: hdr.len(),
    };
    let send_caps = [vmo_cap as u32, pair[0]];
    let send_desc = SocketMsgDesc {
        iov_ptr: &iov_send as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: send_caps.as_ptr() as u64,
        rights_count: send_caps.len(),
        flags: 0,
        _pad: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::SocketSendMsg,
            conn as u64,
            &send_desc as *const SocketMsgDesc as u64,
            0,
            0,
            0,
            0
        ),
        12
    );
    // Close Process 10's copy of pair[0] AFTER queuing SCM_RIGHTS — retained ref must survive!
    assert_eq!(sys(SyscallNr::FsClose, pair[0] as u64, 0, 0, 0, 0, 0), 0);

    // Switch to Process 11 and receive message + SCM_RIGHTS capabilities!
    test_set_active_pid(11);
    let mut rx_buf = [0u8; 32];
    let iov_recv = TestIoVec {
        base: rx_buf.as_mut_ptr() as u64,
        len: rx_buf.len(),
    };
    let mut recv_caps = [0u32; 4];
    let mut recv_desc = SocketMsgDesc {
        iov_ptr: &iov_recv as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: recv_caps.as_mut_ptr() as u64,
        rights_count: recv_caps.len(),
        flags: 0,
        _pad: 0,
    };
    let n = sys(
        SyscallNr::SocketRecvMsg,
        cli as u64,
        &mut recv_desc as *mut SocketMsgDesc as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(n, 12);
    assert_eq!(&rx_buf[..12], b"HANDLE_GRANT");
    assert_eq!(recv_desc.rights_count, 2);

    // Receiver MUST get brand-new distinct CapIds!
    let recv_vmo = CapId(recv_caps[0]);
    let recv_pipe_w = CapId(recv_caps[1]);
    assert_ne!(recv_vmo.0, vmo_cap as u32);

    let (recv_virt, _) = test_cap_vmo_virt(recv_vmo).unwrap();
    let magic = unsafe { core::slice::from_raw_parts(recv_virt as *const u8, 18) };
    assert_eq!(magic, b"LOOM_SURFACE_MAGIC");

    // Verify retained pipe write end transferred from PID 10 still writes into pair[1]!
    assert_eq!(
        sys(SyscallNr::FsWrite, recv_pipe_w.0 as u64, b"scm_ok".as_ptr() as u64, 6, 0, 0, 0),
        6
    );
    let mut pipe_in = [0u8; 16];
    assert_eq!(
        sys(SyscallNr::FsRead, pair[1] as u64, pipe_in.as_mut_ptr() as u64, 16, 0, 0, 0),
        6
    );
    assert_eq!(&pipe_in[..6], b"scm_ok");

    // Check getsockname on connected client returns `/run/loom-compositor.sock`.
    let mut peer_name = [0u8; 64];
    let mut peer_len = 64u32;
    assert_eq!(
        sys(
            SyscallNr::SocketGetSockName,
            cli as u64,
            1,
            peer_name.as_mut_ptr() as u64,
            &mut peer_len as *mut u32 as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(&peer_name[..peer_len as usize], sock_path);
}

#[test]
fn long_256b_paths_fstat_readdir_rename_unlink_flock_and_fcntl() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    // Build a deep nested path > 180B (well past old 48B/64B limits, within MAX_CAP_PATH_LEN=256).
    let dir_a = "/workspaces/very-long-organization-name/project-dinoforge-os-kernel-ipc-subsystem";
    let dir_b = "/workspaces/very-long-organization-name/project-dinoforge-os-kernel-ipc-subsystem/deep-module-directory-tree-exceeding-128-bytes-easily-with-extra-segment";
    let long_file = "/workspaces/very-long-organization-name/project-dinoforge-os-kernel-ipc-subsystem/deep-module-directory-tree-exceeding-128-bytes-easily-with-extra-segment/config_file_with_long_name_for_v4_test.toml";
    let long_file_renamed = "/workspaces/very-long-organization-name/project-dinoforge-os-kernel-ipc-subsystem/deep-module-directory-tree-exceeding-128-bytes-easily-with-extra-segment/renamed_v4.toml";
    assert!(long_file.len() > 180 && long_file.len() < MAX_CAP_PATH_LEN);

    assert_eq!(sys(SyscallNr::FsMkdir, b"/workspaces".as_ptr() as u64, 11, 0, 0, 0, 0), 0);
    assert_eq!(
        sys(
            SyscallNr::FsMkdir,
            b"/workspaces/very-long-organization-name".as_ptr() as u64,
            41,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(sys(SyscallNr::FsMkdir, dir_a.as_ptr() as u64, dir_a.len() as u64, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsMkdir, dir_b.as_ptr() as u64, dir_b.len() as u64, 0, 0, 0, 0), 0);

    // Chdir into > 64B directory and verify FsGetCwd returns full cwd_ext path.
    assert_eq!(sys(SyscallNr::FsChdir, dir_b.as_ptr() as u64, dir_b.len() as u64, 0, 0, 0, 0), 0);
    let mut cwd_out = [0u8; 256];
    let cwd_n = sys(SyscallNr::FsGetCwd, cwd_out.as_mut_ptr() as u64, 256, 0, 0, 0, 0);
    assert_eq!(cwd_n as usize, dir_b.len());
    assert_eq!(&cwd_out[..cwd_n as usize], dir_b.as_bytes());

    let rel_name = b"config_file_with_long_name_for_v4_test.toml";
    let fd = sys(
        SyscallNr::FsOpen,
        rel_name.as_ptr() as u64,
        rel_name.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(fd > 0);
    assert_eq!(sys(SyscallNr::FsWrite, fd as u64, b"DINOFS_V4".as_ptr() as u64, 9, 0, 0, 0), 9);

    // fstat via FsStat with a1 == 0!
    let mut st = FileStat {
        size_bytes: 0,
        crc32c: 0,
        kind: 0,
    };
    assert_eq!(sys(SyscallNr::FsStat, fd as u64, 0, &mut st as *mut FileStat as u64, 0, 0, 0), 0);
    assert_eq!(st.size_bytes, 9);
    assert_eq!(st.kind, 1);

    // flock conflict & unlock across duplicate FD (via fcntl F_DUPFD_CLOEXEC)
    let dup_fd = fcntl_fd(CapId(fd as u32), F_DUPFD_CLOEXEC, 0);
    assert!(dup_fd > 0 && dup_fd != fd);
    assert_eq!(fcntl_fd(CapId(dup_fd as u32), F_GETFD, 0), FD_CLOEXEC as isize);
    assert_eq!(fcntl_fd(CapId(dup_fd as u32), F_SETFD, 0), 0);
    assert_eq!(fcntl_fd(CapId(dup_fd as u32), F_GETFD, 0), 0);
    assert_eq!(fcntl_fd(CapId(fd as u32), F_SETFL, O_NONBLOCK as u64), 0);
    assert_ne!(fcntl_fd(CapId(fd as u32), F_GETFL, 0) & (O_NONBLOCK as isize), 0);

    assert_eq!(flock_fd(CapId(fd as u32), LOCK_EX | LOCK_NB), 0);
    assert_eq!(flock_fd(CapId(dup_fd as u32), LOCK_SH | LOCK_NB), Errno::Again as isize);
    assert_eq!(flock_fd(CapId(fd as u32), LOCK_UN), 0);
    assert_eq!(flock_fd(CapId(dup_fd as u32), LOCK_SH | LOCK_NB), 0);

    assert_eq!(sys(SyscallNr::FsClose, fd as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, dup_fd as u64, 0, 0, 0, 0, 0), 0);

    // readdir (`FsList`) inside long directory, rename, and unlink!
    let mut list_buf = [0u8; 512];
    let ln = sys(
        SyscallNr::FsList,
        list_buf.as_mut_ptr() as u64,
        512,
        dir_b.as_ptr() as u64,
        dir_b.len() as u64,
        0,
        0,
    );
    assert!(ln > 0);
    let listed = core::str::from_utf8(&list_buf[..ln as usize]).unwrap();
    assert!(listed.contains("config_file_with_long_name_for_v4_test.toml"));

    assert_eq!(
        sys(
            SyscallNr::FsRename,
            long_file.as_ptr() as u64,
            long_file.len() as u64,
            long_file_renamed.as_ptr() as u64,
            long_file_renamed.len() as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(
        sys(
            SyscallNr::FsUnlink,
            long_file_renamed.as_ptr() as u64,
            long_file_renamed.len() as u64,
            0,
            0,
            0,
            0
        ),
        0
    );
}

#[test]
fn pending_consent_never_auto_approves_socket_fs_and_getrandom_gfx_layers() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    // Configure sandboxed app with no net grant and restricted path prefix `/apps/demo/`.
    let mut ctx = SandboxContext {
        uid: 1000,
        service_id: 0,
        unrestricted: false,
        allowed_devices_mask: 0,
        allow_net: false,
        max_vmo_bytes: 1024 * 1024,
        path_prefixes: [[0u8; 256]; 8],
        path_prefix_lens: [0u16; 8],
        path_prefix_count: 0,
        consent_policy: ConsentPolicy::InteractivePromptRequired,
        ..SandboxContext::unrestricted_root()
    };
    assert!(ctx.add_path_prefix("apps/demo/"));

    test_set_sandbox(ctx, "demo-browser");

    // Out-of-sandbox FsOpen MUST queue in PendingConsentQueue and return EAGAIN (never auto-approve)!
    let secret_path = b"/users/admin/notes.txt";
    assert_eq!(
        sys(
            SyscallNr::FsOpen,
            secret_path.as_ptr() as u64,
            secret_path.len() as u64,
            FS_OPEN_READ,
            0,
            0,
            0
        ),
        Errno::Again as isize
    );

    // NetSocket MUST also queue in PendingConsentQueue and return EAGAIN!
    assert_eq!(
        sys(SyscallNr::NetSocket, AF_INET as u64, SOCK_DGRAM as u64, 0, 0, 0, 0),
        Errno::Again as isize
    );

    // Untrusted app CANNOT poll or decide its own consent prompt!
    let mut pending_abi = PendingConsentAbi::empty();
    assert_eq!(
        sys(
            SyscallNr::PermPollPending,
            &mut pending_abi as *mut PendingConsentAbi as u64,
            0,
            0,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );

    // Switch to trusted `sessiond` (`service_id = 2`) to inspect and explicitly approve NET consent.
    test_set_sandbox(
        SandboxContext::for_service(2, "data/services/sessiond/", 0, false),
        "sessiond",
    );

    assert_eq!(
        sys(
            SyscallNr::PermPollPending,
            &mut pending_abi as *mut PendingConsentAbi as u64,
            0,
            0,
            0,
            0,
            0
        ),
        1
    );
    let net_req_id = pending_abi.req_id;
    assert_eq!(sys(SyscallNr::PermDecide, net_req_id as u64, 1, 0, 0, 0, 0), 1);

    // Deny the remaining PATH request (`notes.txt`)!
    assert_eq!(
        sys(
            SyscallNr::PermPollPending,
            &mut pending_abi as *mut PendingConsentAbi as u64,
            0,
            0,
            0,
            0,
            0
        ),
        1
    );
    assert_eq!(sys(SyscallNr::PermDecide, pending_abi.req_id as u64, 0, 0, 0, 0, 0), 0);

    // Switch back to demo-browser with approved `allow_net = true`: socket bind/listen succeeds!
    let mut next_ctx = ctx;
    next_ctx.allow_net = true;
    test_set_sandbox(next_ctx, "demo-browser");

    let udp = sys(SyscallNr::NetSocket, AF_INET as u64, SOCK_DGRAM as u64, 0, 0, 0, 0);
    assert!(udp > 0);
    let addr = [10, 0, 2, 15, 0x1F, 0x90]; // 10.0.2.15:8080
    assert_eq!(sys(SyscallNr::SocketBind, udp as u64, addr.as_ptr() as u64, 6, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, udp as u64, 0, 0, 0, 0, 0), 0);

    // Denied path request must now be rejected with Errno::Perm!
    assert_eq!(
        sys(
            SyscallNr::FsOpen,
            secret_path.as_ptr() as u64,
            secret_path.len() as u64,
            FS_OPEN_READ,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );

    // Verify GetRandom (`121`) produces distinct 32-byte CSPRNG outputs.
    test_set_sandbox(SandboxContext::unrestricted_root(), "");
    let mut r1 = [0u8; 32];
    let mut r2 = [0u8; 32];
    assert_eq!(sys(SyscallNr::GetRandom, r1.as_mut_ptr() as u64, 32, 0, 0, 0, 0), 32);
    assert_eq!(sys(SyscallNr::GetRandom, r2.as_mut_ptr() as u64, 32, 0, 0, 0, 0), 32);
    assert!(r1.iter().any(|&b| b != 0));
    assert_ne!(r1, r2);

    // Verify GfxCreateLayer (74) -> GfxSetLayerProps (77) -> GfxDestroyLayer (75).
    let lid = sys(SyscallNr::GfxCreateLayer, 128, 64, 0, 3, 0, 0);
    assert!(lid >= 1);
    let packed_xy = (100u64 & 0xFFFF_FFFF) | ((200u64 & 0xFFFF_FFFF) << 32);
    assert_eq!(sys(SyscallNr::GfxSetLayerProps, lid as u64, packed_xy, 5, 1, 0, 0), 0);
    assert_eq!(sys(SyscallNr::GfxDestroyLayer, lid as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn sessiond_af_unix_bind_listen_accept_bypasses_net_consent_while_af_inet_enforces_it() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    // `sessiond`-like sandbox with `allow_net == false` + `InteractivePromptRequired`.
    let mut sessiond_ctx = SandboxContext::for_service(2, "data/services/sessiond/", 0, false);
    sessiond_ctx.consent_policy = ConsentPolicy::InteractivePromptRequired;
    test_set_sandbox(sessiond_ctx, "sessiond");

    // 1. AF_UNIX socket bind/listen/accept MUST succeed without triggering PendingConsentQueue (`sessiond:net`)!
    let srv = sys(
        SyscallNr::NetSocket,
        AF_UNIX as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(srv > 0);
    let sock_path = b"/run/loom-compositor.sock";
    assert_eq!(
        sys(
            SyscallNr::SocketBind,
            srv as u64,
            sock_path.as_ptr() as u64,
            sock_path.len() as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(sys(SyscallNr::SocketListen, srv as u64, 16, 0, 0, 0, 0), 0);

    let cli = sys(SyscallNr::NetSocket, AF_UNIX as u64, SOCK_STREAM as u64, 0, 0, 0, 0);
    assert!(cli > 0);
    assert_eq!(
        sys(
            SyscallNr::NetConnect,
            cli as u64,
            sock_path.as_ptr() as u64,
            sock_path.len() as u64,
            0,
            0,
            0
        ),
        0
    );
    let accepted = sys(SyscallNr::SocketAccept, srv as u64, 0, 0, 0, 0, 0);
    assert!(accepted > 0);

    // Zero net consent prompts queued by AF_UNIX operations!
    let mut pending_abi = PendingConsentAbi::empty();
    assert_eq!(
        sys(
            SyscallNr::PermPollPending,
            &mut pending_abi as *mut PendingConsentAbi as u64,
            0,
            0,
            0,
            0,
            0
        ),
        0
    );

    // 2. AF_INET bind/listen with `allow_net == false` MUST still enforce PendingConsentQueue!
    test_set_sandbox(SandboxContext::unrestricted_root(), "sessiond");
    let tcp = sys(SyscallNr::NetSocket, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0);
    assert!(tcp > 0);

    test_set_sandbox(sessiond_ctx, "sessiond");
    let inet_addr = [10, 0, 2, 15, 0x1F, 0x91]; // 10.0.2.15:8081
    assert_eq!(
        sys(
            SyscallNr::SocketBind,
            tcp as u64,
            inet_addr.as_ptr() as u64,
            6,
            0,
            0,
            0
        ),
        Errno::Again as isize
    );
    assert_eq!(sys(SyscallNr::SocketListen, tcp as u64, 8, 0, 0, 0, 0), Errno::Again as isize);
    assert_eq!(sys(SyscallNr::SocketAccept, tcp as u64, 0, 0, 0, 0, 0), Errno::Again as isize);

    assert_eq!(
        sys(
            SyscallNr::PermPollPending,
            &mut pending_abi as *mut PendingConsentAbi as u64,
            0,
            0,
            0,
            0,
            0
        ),
        1
    );
    assert_eq!(sys(SyscallNr::FsClose, accepted as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, cli as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, srv as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, tcp as u64, 0, 0, 0, 0, 0), 0);
}

fn build_test_elf64(entry: u64) -> Vec<u8> {
    let mut img = vec![0u8; 4096];
    img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&entry.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&1u16.to_le_bytes());

    let p = 64;
    img[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());
    img[p + 16..p + 24].copy_from_slice(&0x40_0000u64.to_le_bytes());
    img[p + 24..p + 32].copy_from_slice(&0x40_0000u64.to_le_bytes());
    img[p + 32..p + 40].copy_from_slice(&512u64.to_le_bytes());
    img[p + 40..p + 48].copy_from_slice(&4096u64.to_le_bytes());
    img[p + 48..p + 56].copy_from_slice(&4096u64.to_le_bytes());
    img
}

#[test]
fn sandboxed_parent_spawns_unrestricted_child_per_pid_isolation() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    // Seed DinoFS with `/bin/unrestricted_tool`, `/lib/libc++.so.1`, and `/data/services/sessiond/state.db`.
    for d in [
        "/bin",
        "/lib",
        "/data",
        "/data/services",
        "/data/services/sessiond",
    ] {
        assert_eq!(sys(SyscallNr::FsMkdir, d.as_ptr() as u64, d.len() as u64, 0, 0, 0, 0), 0);
    }
    let elf_bytes = build_test_elf64(0x40_0080);
    let tool_path = "/bin/unrestricted_tool";
    let tool_fd = sys(
        SyscallNr::FsOpen,
        tool_path.as_ptr() as u64,
        tool_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(tool_fd > 0);
    assert_eq!(
        sys(SyscallNr::FsWrite, tool_fd as u64, elf_bytes.as_ptr() as u64, elf_bytes.len() as u64, 0, 0, 0),
        elf_bytes.len() as isize
    );
    assert_eq!(sys(SyscallNr::FsClose, tool_fd as u64, 0, 0, 0, 0, 0), 0);

    let lib_path = "/lib/libc++.so.1";
    let lib_fd = sys(
        SyscallNr::FsOpen,
        lib_path.as_ptr() as u64,
        lib_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(lib_fd > 0);
    assert_eq!(
        sys(SyscallNr::FsWrite, lib_fd as u64, b"LIBCXX_OK".as_ptr() as u64, 9, 0, 0, 0),
        9
    );
    assert_eq!(sys(SyscallNr::FsClose, lib_fd as u64, 0, 0, 0, 0, 0), 0);

    let state_path = "/data/services/sessiond/state.db";
    let sfd = sys(
        SyscallNr::FsOpen,
        state_path.as_ptr() as u64,
        state_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(sfd > 0);
    assert_eq!(
        sys(SyscallNr::FsWrite, sfd as u64, b"INIT".as_ptr() as u64, 4, 0, 0, 0),
        4
    );
    assert_eq!(sys(SyscallNr::FsClose, sfd as u64, 0, 0, 0, 0, 0), 0);

    // Schedule sandboxed `sessiond` parent task in SCHEDULER (PID allocated by scheduler, e.g. 1).
    let parent_pid = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(slot).unwrap().pid, pid);
        pid.0
    };
    let parent_sb = SandboxContext::for_service(2, "data/services/sessiond/", 0, false);
    test_register_process_sandbox(parent_pid, parent_sb, "sessiond");

    // Verify sandboxed parent can open its own service data but CANNOT open `/lib/libc++.so.1`!
    let ok_fd = sys(
        SyscallNr::FsOpen,
        state_path.as_ptr() as u64,
        state_path.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(ok_fd > 0);
    assert_eq!(sys(SyscallNr::FsClose, ok_fd as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        sys(
            SyscallNr::FsOpen,
            lib_path.as_ptr() as u64,
            lib_path.len() as u64,
            FS_OPEN_READ,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );

    // Parent spawns `/bin/unrestricted_tool` via TaskSpawnEx -> child gets `unrestricted_root()` PCB!
    let desc = SpawnExDesc {
        path_ptr: tool_path.as_ptr() as u64,
        path_len: tool_path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: u32::MAX,
        stdout_h: u32::MAX,
        stderr_h: u32::MAX,
    };
    let child_pid_rc = sys(
        SyscallNr::TaskSpawnEx,
        (&desc as *const SpawnExDesc) as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_pid_rc >= 2, "expected child_pid >= 2, got {child_pid_rc}");
    let child_pid = child_pid_rc as u32;
    assert_ne!(child_pid, parent_pid);

    // Switch CPU 0 to `child_pid`: child MUST open `/lib/libc++.so.1` cleanly despite parent's sandbox!
    {
        let mut sched = SCHEDULER.lock();
        sched.yield_current();
        let slot = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(slot).unwrap().pid.0, child_pid);
    }
    assert_eq!(
        sys(SyscallNr::GetPidTid, 0, 0, 0, 0, 0, 0),
        child_pid as isize
    );
    let child_lib_fd = sys(
        SyscallNr::FsOpen,
        lib_path.as_ptr() as u64,
        lib_path.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(child_lib_fd > 0, "unrestricted child failed to open /lib/libc++.so.1: {child_lib_fd}");
    let mut lib_buf = [0u8; 16];
    assert_eq!(
        sys(
            SyscallNr::FsRead,
            child_lib_fd as u64,
            lib_buf.as_mut_ptr() as u64,
            16,
            0,
            0,
            0
        ),
        9
    );
    assert_eq!(&lib_buf[..9], b"LIBCXX_OK");
    assert_eq!(sys(SyscallNr::FsClose, child_lib_fd as u64, 0, 0, 0, 0, 0), 0);

    // Switch CPU 0 back to `parent_pid`: parent MUST remain strictly sandboxed!
    {
        let mut sched = SCHEDULER.lock();
        sched.yield_current();
        let slot = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(slot).unwrap().pid.0, parent_pid);
    }
    assert_eq!(
        sys(SyscallNr::GetPidTid, 0, 0, 0, 0, 0, 0),
        parent_pid as isize
    );
    assert_eq!(
        sys(
            SyscallNr::FsOpen,
            lib_path.as_ptr() as u64,
            lib_path.len() as u64,
            FS_OPEN_READ,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );
}

#[test]
fn nonblocking_af_unix_accept_and_recvmsg_return_again_without_deadlock() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    // Enable preemptive mode + active scheduled task so `accept`/`recvmsg` exercise the
    // live single-CPU QEMU path (previously deadlocked holding `UNIX_SOCKETS` across `match`).
    {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.find_by_pid(pid).unwrap();
        let tid = sched.task(slot).unwrap().tid;
        assert!(sched.attach_arch_ctx::<TestArch>(slot, None, tid.0 as usize));
        let _ = sched.pick_next(0).unwrap();
    }

    // 1. Non-blocking AF_UNIX listener `accept()` with empty backlog -> immediate Errno::Again.
    let srv = sys(
        SyscallNr::NetSocket,
        AF_UNIX as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(srv > 0);
    let path = b"/run/nonblock-accept-test.sock";
    assert_eq!(
        sys(SyscallNr::SocketBind, srv as u64, path.as_ptr() as u64, path.len() as u64, 0, 0, 0),
        0
    );
    assert_eq!(sys(SyscallNr::SocketListen, srv as u64, 8, 0, 0, 0, 0), 0);
    assert_eq!(
        sys(SyscallNr::SocketAccept, srv as u64, 0, 0, 0, 0, 0),
        Errno::Again as isize
    );
    // Also test accept(..., SOCK_NONBLOCK) on a blocking listener!
    let srv_blk = sys(SyscallNr::NetSocket, AF_UNIX as u64, SOCK_STREAM as u64, 0, 0, 0, 0);
    assert!(srv_blk > 0);
    let path2 = b"/run/nonblock-accept-flag.sock";
    assert_eq!(
        sys(SyscallNr::SocketBind, srv_blk as u64, path2.as_ptr() as u64, path2.len() as u64, 0, 0, 0),
        0
    );
    assert_eq!(sys(SyscallNr::SocketListen, srv_blk as u64, 8, 0, 0, 0, 0), 0);
    assert_eq!(
        sys(SyscallNr::SocketAccept, srv_blk as u64, 0, 0, SOCK_NONBLOCK as u64, 0, 0),
        Errno::Again as isize
    );

    // 2. Non-blocking AF_UNIX `socketpair` + `recvmsg()` on empty RX queue -> immediate Errno::Again.
    let mut pair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            (SOCK_STREAM | SOCK_NONBLOCK) as u64,
            0,
            pair.as_mut_ptr() as u64,
            0,
            0
        ),
        0
    );
    let mut rx_buf = [0u8; 32];
    let iov = TestIoVec {
        base: rx_buf.as_mut_ptr() as u64,
        len: rx_buf.len(),
    };
    let mut caps_out = [0u32; 4];
    let mut msg = SocketMsgDesc {
        iov_ptr: &iov as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: caps_out.as_mut_ptr() as u64,
        rights_count: caps_out.len(),
        flags: 0,
        _pad: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::SocketRecvMsg,
            pair[0] as u64,
            &mut msg as *mut SocketMsgDesc as u64,
            0,
            0,
            0,
            0
        ),
        Errno::Again as isize
    );

    // 3. `EpollWait(..., timeout_ms = 0)` with non-ready sockets returns `0` cleanly without blocking.
    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let ev = EpollEvent {
        events: EPOLLIN,
        _pad: 0,
        data: 0xBEEF,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            srv as u64,
            &ev as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );
    let mut ready = [EpollEvent::empty(); 2];
    assert_eq!(
        sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, 0, 0, 0),
        0
    );

    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[1] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, srv_blk as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, srv as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn epoll_wait_with_positive_timeout_wakes_and_returns_zero_on_deadline() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.find_by_pid(pid).unwrap();
        let tid = sched.task(slot).unwrap().tid;
        assert!(sched.attach_arch_ctx::<TestArch>(slot, None, tid.0 as usize));
        let _ = sched.pick_next(0).unwrap();
    }

    let mut pipe = [0u32; 2];
    assert_eq!(sys(SyscallNr::PipeCreate, pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0), 0);
    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);

    let ev = EpollEvent {
        events: EPOLLIN,
        _pad: 0,
        data: 0x1234,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            pipe[0] as u64,
            &ev as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );

    let start_ticks = MOCK_TICKS.load(Ordering::Relaxed);
    TIMER_STEP_ON_SWITCH.store(true, Ordering::Release);
    let mut ready = [EpollEvent::empty(); 2];
    let rc = sys(
        SyscallNr::EpollWait,
        ep as u64,
        ready.as_mut_ptr() as u64,
        2,
        25, // 25 ms -> 3 timer ticks (@ 10ms/tick)
        0,
        0,
    );
    TIMER_STEP_ON_SWITCH.store(false, Ordering::Release);

    assert_eq!(rc, 0, "expected EpollWait timeout expiry to return 0, got {rc}");
    let end_ticks = MOCK_TICKS.load(Ordering::Relaxed);
    assert!(
        end_ticks >= start_ticks + 3,
        "expected timer ticks to advance >= 30ms past 25ms deadline (start={start_ticks}, end={end_ticks})"
    );

    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pipe[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pipe[1] as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn task_spawn_ex_stdio_pipe_inheritance_get_stdio_and_parent_close_keeps_pipe_alive() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    assert_eq!(sys(SyscallNr::FsMkdir, b"/bin".as_ptr() as u64, 4, 0, 0, 0, 0), 0);
    let elf_bytes = build_test_elf64(0x40_0080);
    let tool_path = "/bin/ninja";
    let tool_fd = sys(
        SyscallNr::FsOpen,
        tool_path.as_ptr() as u64,
        tool_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(tool_fd > 0);
    assert_eq!(
        sys(SyscallNr::FsWrite, tool_fd as u64, elf_bytes.as_ptr() as u64, elf_bytes.len() as u64, 0, 0, 0),
        elf_bytes.len() as isize
    );
    assert_eq!(sys(SyscallNr::FsClose, tool_fd as u64, 0, 0, 0, 0, 0), 0);

    let parent_pid = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(slot).unwrap().pid, pid);
        pid.0
    };

    // Parent creates stdout/stderr pipe and attaches epoll on read-end.
    let mut pipe = [0u32; 2];
    assert_eq!(sys(SyscallNr::PipeCreate, pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0), 0);
    let [r_cap, w_cap] = pipe;

    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let ev = EpollEvent {
        events: EPOLLIN | EPOLLHUP,
        _pad: 0,
        data: 0xAA,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            r_cap as u64,
            &ev as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );

    // Spawn child redirecting BOTH stdout & stderr to `w_cap`, and stdin to console (0).
    let desc = SpawnExDesc {
        path_ptr: tool_path.as_ptr() as u64,
        path_len: tool_path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: 0,
        stdout_h: w_cap,
        stderr_h: w_cap,
    };
    let child_pid_rc = sys(
        SyscallNr::TaskSpawnEx,
        (&desc as *const SpawnExDesc) as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_pid_rc >= 2, "expected child_pid >= 2, got {child_pid_rc}");
    let child_pid = child_pid_rc as u32;
    assert_ne!(child_pid, parent_pid);

    // Parent immediately closes its own write end (POSIX `posix_spawn` + `close(pipe[1])`).
    assert_eq!(sys(SyscallNr::FsClose, w_cap as u64, 0, 0, 0, 0, 0), 0);

    // Pipe write-end MUST stay alive via child's retained stdio caps (Again, NOT EOF 0!).
    let mut probe = [0u8; 8];
    assert_eq!(
        sys(SyscallNr::FsRead, r_cap as u64, probe.as_mut_ptr() as u64, probe.len() as u64, 0, 0, 0),
        Errno::Again as isize
    );

    // Switch CPU 0 to child and inspect TaskGetStdio.
    {
        let mut sched = SCHEDULER.lock();
        sched.yield_current();
        let slot = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(slot).unwrap().pid.0, child_pid);
    }

    let mut child_slots = [StdioSlotDesc::empty(); 3];
    assert_eq!(
        sys(
            SyscallNr::TaskGetStdio,
            child_slots.as_mut_ptr() as u64,
            core::mem::size_of::<[StdioSlotDesc; 3]>() as u64,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(
        child_slots[0],
        StdioSlotDesc {
            cap_id: 0,
            kind: STDIO_KIND_CONSOLE,
        }
    );
    assert_eq!(child_slots[1].kind, STDIO_KIND_PIPE);
    assert_ne!(child_slots[1].cap_id, 0);
    assert_ne!(child_slots[1].cap_id, w_cap);
    assert_eq!(child_slots[2].kind, STDIO_KIND_PIPE);
    assert_ne!(child_slots[2].cap_id, 0);
    assert_ne!(child_slots[2].cap_id, w_cap);
    assert_ne!(child_slots[2].cap_id, child_slots[1].cap_id);

    // Child writes via stdout child cap and closes stdout, then writes via stderr child cap
    // and intentionally exits WITHOUT closing stderr child cap!
    let msg1 = b"1.12.1\n";
    assert_eq!(
        sys(
            SyscallNr::FsWrite,
            child_slots[1].cap_id as u64,
            msg1.as_ptr() as u64,
            msg1.len() as u64,
            0,
            0,
            0
        ),
        msg1.len() as isize
    );
    assert_eq!(sys(SyscallNr::FsClose, child_slots[1].cap_id as u64, 0, 0, 0, 0, 0), 0);

    let msg2 = b"ninja-err\n";
    assert_eq!(
        sys(
            SyscallNr::FsWrite,
            child_slots[2].cap_id as u64,
            msg2.as_ptr() as u64,
            msg2.len() as u64,
            0,
            0,
            0
        ),
        msg2.len() as isize
    );

    // Switch CPU 0 back to parent and terminate + reap child (child never closed slot 2).
    {
        let mut sched = SCHEDULER.lock();
        sched.yield_current();
        let slot = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(slot).unwrap().pid.0, parent_pid);
    }
    assert_eq!(sys(SyscallNr::KillSignal, child_pid as u64, 0, 15, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::TaskWait, child_pid as u64, 0, 0, 0, 0, 0), -15);

    // Child's unclosed stderr cap must have been cleaned up (no double-release, no leaked cap).
    assert_eq!(
        sys(SyscallNr::FsClose, child_slots[2].cap_id as u64, 0, 0, 0, 0, 0),
        Errno::BadCap as isize
    );

    // Parent reads exact bytes and hits immediate EOF (0) + EPOLLHUP!
    let mut out = [0u8; 32];
    let n = sys(SyscallNr::FsRead, r_cap as u64, out.as_mut_ptr() as u64, out.len() as u64, 0, 0, 0);
    assert_eq!(n, (msg1.len() + msg2.len()) as isize);
    assert_eq!(&out[..n as usize], b"1.12.1\nninja-err\n");
    assert_eq!(
        sys(SyscallNr::FsRead, r_cap as u64, out.as_mut_ptr() as u64, out.len() as u64, 0, 0, 0),
        0
    );

    let mut ready = [EpollEvent::empty(); 2];
    let ev_n = sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, 0, 0, 0);
    assert_eq!(ev_n, 1);
    assert_ne!(ready[0].events & EPOLLHUP, 0);

    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, r_cap as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn net_send_recv_clamp_over_64k_msg_peek_udp_sendto_and_af_inet6_rejection() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    // 1. AF_INET6 (10) must return -EAFNOSUPPORT (-97) so musl falls back cleanly to IPv4.
    assert_eq!(
        sys(SyscallNr::NetSocket, 10, SOCK_STREAM as u64, 0, 0, 0, 0),
        Errno::AfNoSupport as isize
    );

    // 2. Establish non-blocking TCP socket to 10.0.2.2:8080 and inject peer payload.
    let peer_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let peer_ip = [10, 0, 2, 2];
    let local_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x15];
    let sock = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(sock > 0);
    assert_eq!(
        sys(
            SyscallNr::NetConnect,
            sock as u64,
            u32::from_be_bytes(peer_ip) as u64,
            8080,
            0,
            0,
            0
        ),
        Errno::Again as isize
    );
    let syn_frame = MOCK_NIC_TX.lock().pop().expect("SYN frame transmitted");
    let eth = EthHeader::parse(&syn_frame).unwrap();
    let ip = Ipv4Header::parse(&syn_frame[eth.payload_offset..]).unwrap();
    let syn_seg = TcpSegment::parse(&syn_frame[eth.payload_offset + ip.ihl_bytes..]).unwrap();

    let mut synack_frame = vec![0u8; 128];
    let el = EthHeader::write(local_mac, peer_mac, ETH_TYPE_IPV4, &mut synack_frame).unwrap();
    let synack_len = TcpSegment::build(
        peer_ip,
        [10, 0, 2, 15],
        8080,
        syn_seg.src_port,
        0xBEEF_0001,
        syn_seg.seq + 1,
        TCP_SYN | TCP_ACK,
        65535,
        &[],
        &mut synack_frame[el + 20..],
    )
    .unwrap();
    let il = Ipv4Header::write(
        peer_ip,
        [10, 0, 2, 15],
        IP_PROTO_TCP,
        synack_len,
        &mut synack_frame[el..],
    )
    .unwrap();
    synack_frame.truncate(el + il + synack_len);
    MOCK_NIC_QUEUE.lock().push(synack_frame);
    handle_nic_irq(0);

    // Send with len > 65536 (e.g. 102_400 like curl/Go buffers) must clamp cleanly, NOT return EINVAL.
    let big_tx = vec![0x5Au8; 102_400];
    let sent = sys(
        SyscallNr::NetSend,
        sock as u64,
        big_tx.as_ptr() as u64,
        big_tx.len() as u64,
        0,
        0,
        0,
    );
    assert!(sent > 0 && sent <= 65536, "expected clamped positive send, got {sent}");

    // Inject inbound TCP payload and verify MSG_PEEK via NetRecv & SocketRecvMsg is non-destructive,
    // plus NetRecv with len = 102_400 clamps instead of returning EINVAL.
    let mut data_frame = vec![0u8; 256];
    let el2 = EthHeader::write(local_mac, peer_mac, ETH_TYPE_IPV4, &mut data_frame).unwrap();
    let seg_len = TcpSegment::build(
        peer_ip,
        [10, 0, 2, 15],
        8080,
        syn_seg.src_port,
        0xBEEF_0002,
        syn_seg.seq + 1,
        TCP_PSH | TCP_ACK,
        65535,
        b"PEEK_HELLO_WORLD",
        &mut data_frame[el2 + 20..],
    )
    .unwrap();
    let il2 = Ipv4Header::write(
        peer_ip,
        [10, 0, 2, 15],
        IP_PROTO_TCP,
        seg_len,
        &mut data_frame[el2..],
    )
    .unwrap();
    data_frame.truncate(el2 + il2 + seg_len);
    MOCK_NIC_QUEUE.lock().push(data_frame);
    handle_nic_irq(0);

    let mut big_rx = vec![0u8; 102_400];
    let peek1 = sys(
        SyscallNr::NetRecv,
        sock as u64,
        big_rx.as_mut_ptr() as u64,
        big_rx.len() as u64,
        MSG_PEEK as u64,
        0,
        0,
    );
    assert_eq!(peek1, 16);
    assert_eq!(&big_rx[..16], b"PEEK_HELLO_WORLD");

    // Second peek via SocketRecvMsg still sees identical bytes!
    let mut msg_buf = [0u8; 32];
    let iov = TestIoVec {
        base: msg_buf.as_mut_ptr() as u64,
        len: msg_buf.len(),
    };
    let mut desc = SocketMsgDesc {
        iov_ptr: &iov as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: 0,
        rights_count: 0,
        flags: MSG_PEEK,
        _pad: 0,
    };
    let peek2 = sys(
        SyscallNr::SocketRecvMsg,
        sock as u64,
        &mut desc as *mut SocketMsgDesc as u64,
        MSG_PEEK as u64,
        0,
        0,
        0,
    );
    assert_eq!(peek2, 16);
    assert_eq!(&msg_buf[..16], b"PEEK_HELLO_WORLD");

    // Consuming NetRecv drains the 16 bytes, then MSG_DONTWAIT returns EAGAIN.
    big_rx.fill(0);
    let drain = sys(
        SyscallNr::NetRecv,
        sock as u64,
        big_rx.as_mut_ptr() as u64,
        big_rx.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(drain, 16);
    assert_eq!(&big_rx[..16], b"PEEK_HELLO_WORLD");
    assert_eq!(
        sys(
            SyscallNr::NetRecv,
            sock as u64,
            big_rx.as_mut_ptr() as u64,
            big_rx.len() as u64,
            MSG_DONTWAIT as u64,
            0,
            0
        ),
        Errno::Again as isize
    );

    // 3. Verify AF_UNIX SocketRecvMsg MSG_PEEK is non-destructive too.
    let mut upair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            SOCK_STREAM as u64,
            0,
            upair.as_mut_ptr() as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(
        sys(SyscallNr::FsWrite, upair[0] as u64, b"UNIX_PEEK".as_ptr() as u64, 9, 0, 0, 0),
        9
    );
    msg_buf.fill(0);
    let u_peek = sys(
        SyscallNr::SocketRecvMsg,
        upair[1] as u64,
        &mut desc as *mut SocketMsgDesc as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(u_peek, 9);
    assert_eq!(&msg_buf[..9], b"UNIX_PEEK");
    msg_buf.fill(0);
    let u_read = sys(
        SyscallNr::FsRead,
        upair[1] as u64,
        msg_buf.as_mut_ptr() as u64,
        9,
        0,
        0,
        0,
    );
    assert_eq!(u_read, 9);
    assert_eq!(&msg_buf[..9], b"UNIX_PEEK");

    // 4. Unconnected UDP socket: empty recvmsg returns -EAGAIN (never 0 EOF!),
    //    and sendto (a4=ip_host, a5=port_host) sends DNS query & records peer addr.
    let udp = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_DGRAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(udp > 0);
    desc.flags = 0;
    assert_eq!(
        sys(
            SyscallNr::SocketRecvMsg,
            udp as u64,
            &mut desc as *mut SocketMsgDesc as u64,
            0,
            0,
            0,
            0
        ),
        Errno::Again as isize
    );

    let dns_ip_host = u32::from_be_bytes([10, 0, 2, 3]) as u64;
    test_seed_net_arp(
        [10, 0, 2, 15],
        [10, 0, 2, 2],
        local_mac,
        [10, 0, 2, 3],
        [0x52, 0x55, 0x0A, 0x00, 0x02, 0x03],
    );
    MOCK_NIC_TX.lock().clear();
    let dns_q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00";
    assert_eq!(
        sys(
            SyscallNr::NetSend,
            udp as u64,
            dns_q.as_ptr() as u64,
            dns_q.len() as u64,
            0,
            dns_ip_host,
            53
        ),
        dns_q.len() as isize
    );
    let tx_udp = MOCK_NIC_TX.lock().pop().expect("UDP DNS frame emitted");
    assert!(tx_udp.len() >= 14 + 20 + 8 + dns_q.len());
    assert_eq!(&tx_udp[14 + 16..14 + 20], &[10, 0, 2, 3]);
    assert_eq!(u16::from_be_bytes([tx_udp[14 + 22], tx_udp[14 + 23]]), 53);

    let mut sa_buf = [0u8; 16];
    let mut sa_len = 16u32;
    assert_eq!(
        sys(
            SyscallNr::SocketGetSockName,
            udp as u64,
            1, // getpeername
            sa_buf.as_mut_ptr() as u64,
            &mut sa_len as *mut u32 as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(&sa_buf[4..8], &[10, 0, 2, 3]);
    assert_eq!(u16::from_be_bytes([sa_buf[2], sa_buf[3]]), 53);

    assert_eq!(sys(SyscallNr::FsClose, sock as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, upair[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, upair[1] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, udp as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn task_spawn_ex_stdio_devnull_closed_sync_cleanup_and_bad_cap_validation() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    assert_eq!(sys(SyscallNr::FsMkdir, b"/bin".as_ptr() as u64, 4, 0, 0, 0, 0), 0);
    let elf_bytes = build_test_elf64(0x40_0080);
    let tool_path = "/bin/echo_sync";
    let tool_fd = sys(
        SyscallNr::FsOpen,
        tool_path.as_ptr() as u64,
        tool_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(tool_fd > 0);
    assert_eq!(
        sys(SyscallNr::FsWrite, tool_fd as u64, elf_bytes.as_ptr() as u64, elf_bytes.len() as u64, 0, 0, 0),
        elf_bytes.len() as isize
    );
    assert_eq!(sys(SyscallNr::FsClose, tool_fd as u64, 0, 0, 0, 0, 0), 0);

    // Prepare a log file capability for stdout and a pipe for stderr.
    let log_path = "/sync.log";
    let log_fd = sys(
        SyscallNr::FsOpen,
        log_path.as_ptr() as u64,
        log_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(log_fd > 0);
    let log_cap = log_fd as u32;

    let mut pipe = [0u32; 2];
    assert_eq!(sys(SyscallNr::PipeCreate, pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0), 0);
    let [r_cap, w_cap] = pipe;

    // Validation checks: invalid cap and non-stdio VMO cap must return BadCap; undersized TaskGetStdio -> Inval.
    let vmo_cap = sys(SyscallNr::VmoCreate, 4096, 0, 0, 0, 0, 0) as u32;
    assert!(vmo_cap > 0);
    let bad_desc = SpawnExDesc {
        path_ptr: tool_path.as_ptr() as u64,
        path_len: tool_path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: STDIO_CAP_CLOSED,
        stdout_h: vmo_cap,
        stderr_h: 0,
    };
    assert_eq!(
        sys(SyscallNr::TaskSpawnEx, (&bad_desc as *const SpawnExDesc) as u64, 0, 0, 0, 0, 0),
        Errno::BadCap as isize
    );
    let mut small_buf = [StdioSlotDesc::empty(); 3];
    assert_eq!(
        sys(SyscallNr::TaskGetStdio, small_buf.as_mut_ptr() as u64, 8, 0, 0, 0, 0),
        Errno::Inval as isize
    );

    // Parent's own default TaskGetStdio slots are CONSOLE.
    assert_eq!(
        sys(
            SyscallNr::TaskGetStdio,
            small_buf.as_mut_ptr() as u64,
            core::mem::size_of::<[StdioSlotDesc; 3]>() as u64,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(small_buf, [StdioSlotDesc { cap_id: 0, kind: STDIO_KIND_CONSOLE }; 3]);

    // Sync TaskSpawnEx (`preemptive = false`): stdin = STDIO_CAP_CLOSED -> DEVNULL, stdout = file, stderr = pipe.
    fn sync_child_body() -> isize {
        let mut slots = [StdioSlotDesc::empty(); 3];
        let rc = sys(
            SyscallNr::TaskGetStdio,
            slots.as_mut_ptr() as u64,
            core::mem::size_of::<[StdioSlotDesc; 3]>() as u64,
            0,
            0,
            0,
            0,
        );
        assert_eq!(rc, 0);
        assert_eq!(
            slots[0],
            StdioSlotDesc {
                cap_id: 0,
                kind: STDIO_KIND_DEVNULL,
            }
        );
        assert_eq!(slots[1].kind, STDIO_KIND_FILE);
        assert_ne!(slots[1].cap_id, 0);
        assert_eq!(slots[2].kind, STDIO_KIND_PIPE);
        assert_ne!(slots[2].cap_id, 0);

        let fmsg = b"FILE_OUT";
        assert_eq!(
            sys(
                SyscallNr::FsWrite,
                slots[1].cap_id as u64,
                fmsg.as_ptr() as u64,
                fmsg.len() as u64,
                0,
                0,
                0
            ),
            fmsg.len() as isize
        );
        // Close stdout explicitly, leave stderr unclosed to exercise sync exit cleanup.
        assert_eq!(sys(SyscallNr::FsClose, slots[1].cap_id as u64, 0, 0, 0, 0, 0), 0);

        let pmsg = b"SYNC_PIPE";
        assert_eq!(
            sys(
                SyscallNr::FsWrite,
                slots[2].cap_id as u64,
                pmsg.as_ptr() as u64,
                pmsg.len() as u64,
                0,
                0,
                0
            ),
            pmsg.len() as isize
        );
        0
    }

    *ENTER_USERSPACE_CB.lock() = Some(sync_child_body);
    let sync_desc = SpawnExDesc {
        path_ptr: tool_path.as_ptr() as u64,
        path_len: tool_path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: STDIO_CAP_CLOSED,
        stdout_h: log_cap,
        stderr_h: w_cap,
    };
    let pid_rc = sys(
        SyscallNr::TaskSpawnEx,
        (&sync_desc as *const SpawnExDesc) as u64,
        0,
        0,
        0,
        0,
        0,
    );
    *ENTER_USERSPACE_CB.lock() = None;
    assert!(pid_rc >= 2);

    // Parent stdio slots must be restored to CONSOLE after sync child returns.
    assert_eq!(
        sys(
            SyscallNr::TaskGetStdio,
            small_buf.as_mut_ptr() as u64,
            core::mem::size_of::<[StdioSlotDesc; 3]>() as u64,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(small_buf, [StdioSlotDesc { cap_id: 0, kind: STDIO_KIND_CONSOLE }; 3]);

    // Closing parent's `w_cap` must now drop pipe writers to 0 immediately (since child's leaked cap was cleaned on sync return).
    assert_eq!(sys(SyscallNr::FsClose, w_cap as u64, 0, 0, 0, 0, 0), 0);
    let mut pbuf = [0u8; 16];
    assert_eq!(
        sys(SyscallNr::FsRead, r_cap as u64, pbuf.as_mut_ptr() as u64, pbuf.len() as u64, 0, 0, 0),
        9
    );
    assert_eq!(&pbuf[..9], b"SYNC_PIPE");
    assert_eq!(
        sys(SyscallNr::FsRead, r_cap as u64, pbuf.as_mut_ptr() as u64, pbuf.len() as u64, 0, 0, 0),
        0
    );

    // Verify file content written by child.
    let mut fbuf = [0u8; 16];
    assert_eq!(
        sys(SyscallNr::FsRead, log_cap as u64, fbuf.as_mut_ptr() as u64, fbuf.len() as u64, 0, 0, 0),
        8
    );
    assert_eq!(&fbuf[..8], b"FILE_OUT");

    assert_eq!(sys(SyscallNr::FsClose, log_cap as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, r_cap as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn sync_spawn_depth_epoll_wait_uses_halt_and_observes_pipe_epollin_epollhup_draining_all_bytes() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    // Simulate a process running inside `user/init -> TaskSpawn` (`sync_spawn_depth == 1`)
    // even though the global scheduler is in preemptive mode (`cmake -G Ninja`).
    let slot = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.find_by_pid(pid).unwrap();
        let tid = sched.task(slot).unwrap().tid;
        assert!(sched.attach_arch_ctx::<TestArch>(slot, None, tid.0 as usize));
        let picked = sched.pick_next(0).unwrap();
        assert_eq!(picked, slot);
        sched.task_mut(slot).unwrap().sync_spawn_depth = 1;
        slot
    };

    let mut pipe = [0u32; 2];
    assert_eq!(sys(SyscallNr::PipeCreate, pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0), 0);
    let [r_cap, w_cap] = pipe;

    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let ev = EpollEvent {
        events: EPOLLIN,
        _pad: 0,
        data: 0xBEEF,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            r_cap as u64,
            &ev as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );

    // 1. Verify positive timeout expires cleanly via `halt_once` ticks without marking BlockedEpoll.
    let mut ready = [EpollEvent::empty(); 2];
    let t0 = MOCK_TICKS.load(Ordering::Relaxed);
    let to_rc = sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, 25, 0, 0);
    assert_eq!(to_rc, 0);
    assert!(MOCK_TICKS.load(Ordering::Relaxed) >= t0 + 3);
    assert_eq!(
        SCHEDULER.lock().task(slot).unwrap().state,
        TaskState::Running,
        "sync_spawn_depth > 0 task must never be left in BlockedEpoll"
    );

    // 2. Verify infinite timeout (`-1`) survives > 8 non-timer halts, halts until ninja writes
    //    stdout + closes write end, and delivers BOTH EPOLLIN | EPOLLHUP while preserving all bytes.
    static HALT_STEPS: AtomicU64 = AtomicU64::new(0);
    static TARGET_W_CAP: AtomicU64 = AtomicU64::new(0);
    HALT_STEPS.store(0, Ordering::Release);
    TARGET_W_CAP.store(w_cap as u64, Ordering::Release);

    fn simulate_async_ninja_write_and_exit() {
        let step = HALT_STEPS.fetch_add(1, Ordering::AcqRel) + 1;
        // First 12 halts do NOT advance timer ticks: must NOT trigger early 8-halt abort!
        if step == 15 {
            let cap = TARGET_W_CAP.load(Ordering::Acquire);
            let msg = b"1.12.1\n";
            assert_eq!(
                sys(SyscallNr::FsWrite, cap, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0),
                msg.len() as isize
            );
            assert_eq!(sys(SyscallNr::FsClose, cap, 0, 0, 0, 0, 0), 0);
        }
    }

    *HALT_CB.lock() = Some(simulate_async_ninja_write_and_exit);
    let ev_n = sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, -1i32 as u64, 0, 0);
    *HALT_CB.lock() = None;

    assert_eq!(HALT_STEPS.load(Ordering::Acquire), 15);
    assert_eq!(ev_n, 1);
    assert_eq!(ready[0].data, 0xBEEF);
    assert_eq!(ready[0].events & (EPOLLIN | EPOLLHUP), EPOLLIN | EPOLLHUP);
    assert_eq!(SCHEDULER.lock().task(slot).unwrap().state, TaskState::Running);

    // Pipe read MUST drain all buffered bytes BEFORE returning 0 (EOF) even after writers == 0.
    let mut out = [0u8; 32];
    let n = sys(SyscallNr::FsRead, r_cap as u64, out.as_mut_ptr() as u64, out.len() as u64, 0, 0, 0);
    assert_eq!(n, 7);
    assert_eq!(&out[..7], b"1.12.1\n");
    assert_eq!(
        sys(SyscallNr::FsRead, r_cap as u64, out.as_mut_ptr() as u64, out.len() as u64, 0, 0, 0),
        0
    );

    // Subsequent epoll_wait sees only EPOLLHUP (buffer drained, writers == 0).
    let ev_hup = sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, 0, 0, 0);
    assert_eq!(ev_hup, 1);
    assert_eq!(ready[0].events & (EPOLLIN | EPOLLHUP), EPOLLHUP);

    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, r_cap as u64, 0, 0, 0, 0, 0), 0);
}

static PREFAULT_MAPPED_PAGE_BASE: AtomicU64 = AtomicU64::new(0);

struct PrefaultPt;
impl PageTable for PrefaultPt {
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
    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let base = PREFAULT_MAPPED_PAGE_BASE.load(Ordering::Acquire);
        let addr = va.as_u64() & !0xFFF;
        if base != 0 && addr == base {
            Some(PhysAddr::new(addr))
        } else {
            None
        }
    }
    fn clone_kernel_half(&self, _: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self)
    }
    fn activate(&self) {}
    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
}

struct PrefaultArch;
impl Arch for PrefaultArch {
    type PageTable = PrefaultPt;
    type Context = TestCtx;
    const NAME: &'static str = "x86_64";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0xFFFF_0000_0000_0000;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;

    fn early_init() {}
    fn vm_regions() -> VmRegions {
        VmRegions {
            hhdm_base: Self::HHDM_OFFSET,
            vmalloc_base: 0,
            mmio_base: 0,
            kernel_base: Self::KERNEL_BASE,
        }
    }
    fn active_page_table() -> Self::PageTable {
        PrefaultPt
    }
    fn clear_lower_half(_: &mut Self::PageTable) {}
    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo {
        TestArch::init_traps_and_timer(tick_hz)
    }
    fn init_syscalls(_: SyscallHandler) {}
    unsafe fn enter_userspace(_: u64, _: u64) -> isize {
        0
    }
    fn exit_userspace(code: isize) -> ! {
        TestArch::exit_userspace(code)
    }
    fn timer_ticks() -> u64 {
        TestArch::timer_ticks()
    }
    fn flush_icache_range(_: u64, _: usize) {}
    fn allocate_msi(cpu: CpuId, vector: u8) -> MsiConfig {
        TestArch::allocate_msi(cpu, vector)
    }
    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context) {
        unsafe { TestArch::switch_context(old, new) }
    }
    fn cpu_id() -> CpuId {
        TestArch::cpu_id()
    }
    fn set_user_tls(_: u64) {}
    fn get_user_tls() -> u64 {
        0
    }
    fn disable_irqs() {}
    fn enable_irqs() {}
    fn halt_once() {
        TestArch::halt_once()
    }
    fn halt_loop() -> ! {
        TestArch::halt_loop()
    }
    fn spin_hint() {}
    fn send_resched_ipi() {
        RESCHED_IPI_COUNT.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn socket_accept_and_getsockname_prefault_with_user_addrlen_no_efault() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let mut arena = vec![0u8; 4096 * 4];
    let page_base = (arena.as_mut_ptr() as usize + 4095) & !4095;
    PREFAULT_MAPPED_PAGE_BASE.store(page_base as u64, Ordering::Release);

    let addr_ptr = (page_base + 0x100) as u64;
    let addrlen_ptr = (page_base + 0x200) as *mut u32;
    unsafe { core::ptr::write_unaligned(addrlen_ptr, 16u32) };

    // Must NOT treat addrlen_ptr (a2/a3) as byte length or accept flags (a3) as pointer.
    assert!(kernel_core::boot::prefault_syscall_args::<PrefaultArch, TestPlatform>(
        SyscallNr::SocketAccept as u64,
        1,
        addr_ptr,
        addrlen_ptr as u64,
        (SOCK_NONBLOCK | SOCK_CLOEXEC) as u64,
        0,
        0,
    ));
    assert!(kernel_core::boot::prefault_syscall_args::<PrefaultArch, TestPlatform>(
        SyscallNr::SocketGetSockName as u64,
        1,
        0,
        addr_ptr,
        addrlen_ptr as u64,
        0,
        0,
    ));

    // Unmapped addrlen_ptr must still fail prefault cleanly (-EFAULT guard).
    let unmapped_ptr = (page_base + 4096) as u64;
    assert!(!kernel_core::boot::prefault_syscall_args::<PrefaultArch, TestPlatform>(
        SyscallNr::SocketAccept as u64,
        1,
        addr_ptr,
        unmapped_ptr,
        0,
        0,
        0,
    ));

    // Out-of-bounds addr_ptr spanning into the unmapped next page must fail prefault cleanly.
    unsafe { core::ptr::write_unaligned(addrlen_ptr, 256u32) };
    let straddling_addr_ptr = (page_base + 4096 - 16) as u64;
    assert!(!kernel_core::boot::prefault_syscall_args::<PrefaultArch, TestPlatform>(
        SyscallNr::SocketGetSockName as u64,
        1,
        1,
        straddling_addr_ptr,
        addrlen_ptr as u64,
        0,
        0,
    ));

    PREFAULT_MAPPED_PAGE_BASE.store(0, Ordering::Release);
}

#[test]
fn fs_list_appends_trailing_slash_only_on_directories() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    assert_eq!(
        sys(SyscallNr::FsMkdir, b"/gitrepo".as_ptr() as u64, 8, 0, 0, 0, 0),
        0
    );
    assert_eq!(
        sys(SyscallNr::FsMkdir, b"/gitrepo/objects".as_ptr() as u64, 16, 0, 0, 0, 0),
        0
    );
    let head = sys(
        SyscallNr::FsOpen,
        b"/gitrepo/HEAD".as_ptr() as u64,
        13,
        (FS_OPEN_CREATE | FS_OPEN_WRITE) as u64,
        0,
        0,
        0,
    );
    assert!(head > 0);
    assert_eq!(sys(SyscallNr::FsClose, head as u64, 0, 0, 0, 0, 0), 0);

    let root_file = sys(
        SyscallNr::FsOpen,
        b"/readme.txt".as_ptr() as u64,
        11,
        (FS_OPEN_CREATE | FS_OPEN_WRITE) as u64,
        0,
        0,
        0,
    );
    assert!(root_file > 0);
    assert_eq!(sys(SyscallNr::FsClose, root_file as u64, 0, 0, 0, 0, 0), 0);

    let mut root_buf = [0u8; 512];
    let root_n = sys(
        SyscallNr::FsList,
        root_buf.as_mut_ptr() as u64,
        root_buf.len() as u64,
        b"/".as_ptr() as u64,
        1,
        0,
        0,
    );
    assert!(root_n > 0);
    let root_str = core::str::from_utf8(&root_buf[..root_n as usize]).unwrap();
    let root_lines: Vec<&str> = root_str.lines().collect();
    assert!(root_lines.contains(&"gitrepo/"), "root_lines={:?}", root_lines);
    assert!(root_lines.contains(&"readme.txt"), "root_lines={:?}", root_lines);
    assert!(!root_lines.contains(&"gitrepo"), "root_lines={:?}", root_lines);
    assert!(!root_lines.contains(&"readme.txt/"), "root_lines={:?}", root_lines);

    let mut sub_buf = [0u8; 512];
    let sub_n = sys(
        SyscallNr::FsList,
        sub_buf.as_mut_ptr() as u64,
        sub_buf.len() as u64,
        b"/gitrepo".as_ptr() as u64,
        8,
        0,
        0,
    );
    assert!(sub_n > 0);
    let sub_str = core::str::from_utf8(&sub_buf[..sub_n as usize]).unwrap();
    let sub_lines: Vec<&str> = sub_str.lines().collect();
    assert!(sub_lines.contains(&"objects/"), "sub_lines={:?}", sub_lines);
    assert!(sub_lines.contains(&"HEAD"), "sub_lines={:?}", sub_lines);
    assert!(!sub_lines.contains(&"objects"), "sub_lines={:?}", sub_lines);
    assert!(!sub_lines.contains(&"HEAD/"), "sub_lines={:?}", sub_lines);
}

#[test]
fn loopback_127_tcp_connect_accept_send_recv_close_and_irq_epoll_wake() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let (slot, tid) = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.find_by_pid(pid).unwrap();
        let tid = sched.task(slot).unwrap().tid;
        assert!(sched.attach_arch_ctx::<TestArch>(slot, None, tid.0 as usize));
        let _ = sched.pick_next(0).unwrap();
        (slot, tid)
    };

    let srv = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(srv > 0);

    let port: u16 = 18080;
    let mut bind_sa = [0u8; 16];
    bind_sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    bind_sa[2..4].copy_from_slice(&port.to_be_bytes());
    bind_sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(
        sys(
            SyscallNr::SocketBind,
            srv as u64,
            bind_sa.as_ptr() as u64,
            bind_sa.len() as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(sys(SyscallNr::SocketListen, srv as u64, 4, 0, 0, 0, 0), 0);

    let cli = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(cli > 0);

    let loopback_host = u32::from_be_bytes([127, 0, 0, 1]) as u64;
    assert_eq!(
        sys(SyscallNr::NetConnect, cli as u64, loopback_host, port as u64, 0, 0, 0),
        0
    );

    let mut peer_sa = [0u8; 16];
    let mut peer_len: u32 = 16;
    let acc = sys(
        SyscallNr::SocketAccept,
        srv as u64,
        peer_sa.as_mut_ptr() as u64,
        &mut peer_len as *mut u32 as u64,
        SOCK_NONBLOCK as u64,
        0,
        0,
    );
    assert!(acc > 0, "loopback accept failed: {acc}");
    assert_eq!(peer_len, 16);
    assert_eq!(&peer_sa[4..8], &[127, 0, 0, 1]);

    // Verify SocketGetSockName returns local 127.0.0.1:18080 on accepted socket.
    let mut local_sa = [0u8; 16];
    let mut local_len: u32 = 16;
    assert_eq!(
        sys(
            SyscallNr::SocketGetSockName,
            acc as u64,
            0,
            local_sa.as_mut_ptr() as u64,
            &mut local_len as *mut u32 as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(&local_sa[2..4], &port.to_be_bytes());
    assert_eq!(&local_sa[4..8], &[127, 0, 0, 1]);

    // Bidirectional loopback payload exchange.
    let req = b"HELLO_LOOPBACK";
    assert_eq!(
        sys(SyscallNr::NetSend, cli as u64, req.as_ptr() as u64, req.len() as u64, 0, 0, 0),
        req.len() as isize
    );
    let mut rx = [0u8; 32];
    let n = sys(SyscallNr::NetRecv, acc as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0);
    assert_eq!(n, req.len() as isize);
    assert_eq!(&rx[..req.len()], req);

    let rsp = b"WORLD_ACK";
    assert_eq!(
        sys(SyscallNr::NetSend, acc as u64, rsp.as_ptr() as u64, rsp.len() as u64, 0, 0, 0),
        rsp.len() as isize
    );
    let n2 = sys(SyscallNr::NetRecv, cli as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0);
    assert_eq!(n2, rsp.len() as isize);
    assert_eq!(&rx[..rsp.len()], rsp);

    // Block task in BlockedEpoll watching `acc` (EPOLLOUT/EPOLLIN) and prove `handle_nic_irq(0)` wakes it.
    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let ep_id = test_epoll_id(CapId(ep as u32)).unwrap();
    let ev = EpollEvent {
        events: EPOLLOUT,
        _pad: 0,
        data: 0x1234,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            acc as u64,
            &ev as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );
    {
        let mut sched = SCHEDULER.lock();
        sched.block_on_epoll(tid, ep_id).unwrap();
        assert!(matches!(sched.task(slot).unwrap().state, TaskState::BlockedEpoll(_)));
    }
    handle_nic_irq(0);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(sched.task(slot).unwrap().state, TaskState::Ready);
    }

    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::NetClose, acc as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::NetClose, cli as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::NetClose, srv as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn net_close_respects_retain_socket_alias_refcount_until_last_cap_closes() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.find_by_pid(pid).unwrap();
        let tid = sched.task(slot).unwrap().tid;
        assert!(sched.attach_arch_ctx::<TestArch>(slot, None, tid.0 as usize));
        let _ = sched.pick_next(0).unwrap();
    }

    let srv = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(srv > 0);
    let port: u16 = 18082;
    let mut bind_sa = [0u8; 16];
    bind_sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    bind_sa[2..4].copy_from_slice(&port.to_be_bytes());
    bind_sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(
        sys(SyscallNr::SocketBind, srv as u64, bind_sa.as_ptr() as u64, bind_sa.len() as u64, 0, 0, 0),
        0
    );
    assert_eq!(sys(SyscallNr::SocketListen, srv as u64, 4, 0, 0, 0, 0), 0);

    let cli = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(cli > 0);
    let loopback_host = u32::from_be_bytes([127, 0, 0, 1]) as u64;
    assert_eq!(
        sys(SyscallNr::NetConnect, cli as u64, loopback_host, port as u64, 0, 0, 0),
        0
    );

    let mut peer_sa = [0u8; 16];
    let mut peer_len: u32 = 16;
    let acc = sys(
        SyscallNr::SocketAccept,
        srv as u64,
        peer_sa.as_mut_ptr() as u64,
        &mut peer_len as *mut u32 as u64,
        SOCK_NONBLOCK as u64,
        0,
        0,
    );
    assert!(acc > 0);

    // Duplicate `acc` (mirrors `TaskSpawnEx` `retain_socket_alias` across sshd -> sshd-session).
    let acc_alias = fcntl_fd(CapId(acc as u32), F_DUPFD_CLOEXEC, 0);
    assert!(acc_alias > 0);
    assert_ne!(acc_alias, acc);

    // Closing parent `acc` via `NetClose` MUST remove only `acc` without closing the socket slot!
    assert_eq!(sys(SyscallNr::NetClose, acc as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        sys(SyscallNr::NetSend, acc as u64, b"x".as_ptr() as u64, 1, 0, 0, 0),
        Errno::BadCap as isize
    );

    // Peer `cli` and retained alias `acc_alias` continue bidirectional TCP exchange cleanly.
    let msg = b"SSHD_SESSION_LIVE";
    assert_eq!(
        sys(SyscallNr::NetSend, cli as u64, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0),
        msg.len() as isize
    );
    let mut rx = [0u8; 32];
    assert_eq!(
        sys(SyscallNr::NetRecv, acc_alias as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0),
        msg.len() as isize
    );
    assert_eq!(&rx[..msg.len()], msg);

    let reply = b"AUTH_OK";
    assert_eq!(
        sys(SyscallNr::NetSend, acc_alias as u64, reply.as_ptr() as u64, reply.len() as u64, 0, 0, 0),
        reply.len() as isize
    );
    assert_eq!(
        sys(SyscallNr::NetRecv, cli as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0),
        reply.len() as isize
    );
    assert_eq!(&rx[..reply.len()], reply);

    // Closing the LAST alias via `NetClose` sends FIN and delivers EOF (0) to `cli`.
    assert_eq!(sys(SyscallNr::NetClose, acc_alias as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        sys(SyscallNr::NetRecv, cli as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0),
        0
    );

    assert_eq!(sys(SyscallNr::NetClose, cli as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::NetClose, srv as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn sync_active_epoll_wait_polls_net_and_wakes_on_loopback_ready() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let slot = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.find_by_pid(pid).unwrap();
        let tid = sched.task(slot).unwrap().tid;
        assert!(sched.attach_arch_ctx::<TestArch>(slot, None, tid.0 as usize));
        assert_eq!(sched.pick_next(0), Some(slot));
        sched.task_mut(slot).unwrap().sync_spawn_depth = 1;
        slot
    };

    let srv = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(srv > 0);
    let port: u16 = 18083;
    let mut bind_sa = [0u8; 16];
    bind_sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    bind_sa[2..4].copy_from_slice(&port.to_be_bytes());
    bind_sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(
        sys(SyscallNr::SocketBind, srv as u64, bind_sa.as_ptr() as u64, bind_sa.len() as u64, 0, 0, 0),
        0
    );
    assert_eq!(sys(SyscallNr::SocketListen, srv as u64, 4, 0, 0, 0, 0), 0);

    let cli = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(cli > 0);
    let loopback_host = u32::from_be_bytes([127, 0, 0, 1]) as u64;
    assert_eq!(
        sys(SyscallNr::NetConnect, cli as u64, loopback_host, port as u64, 0, 0, 0),
        0
    );

    let mut peer_sa = [0u8; 16];
    let mut peer_len: u32 = 16;
    let acc = sys(
        SyscallNr::SocketAccept,
        srv as u64,
        peer_sa.as_mut_ptr() as u64,
        &mut peer_len as *mut u32 as u64,
        SOCK_NONBLOCK as u64,
        0,
        0,
    );
    assert!(acc > 0);

    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let ev = EpollEvent {
        events: EPOLLIN,
        _pad: 0,
        data: 0xCAFE,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            acc as u64,
            &ev as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );

    static HALT_CNT: AtomicU64 = AtomicU64::new(0);
    static CLI_CAP: AtomicU64 = AtomicU64::new(0);
    HALT_CNT.store(0, Ordering::Release);
    CLI_CAP.store(cli as u64, Ordering::Release);

    fn send_on_third_halt() {
        let n = HALT_CNT.fetch_add(1, Ordering::AcqRel) + 1;
        if n == 3 {
            let cap = CLI_CAP.load(Ordering::Acquire);
            let msg = b"SYNC_NET_WAKE";
            assert_eq!(
                sys(SyscallNr::NetSend, cap, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0),
                msg.len() as isize
            );
        }
    }

    *HALT_CB.lock() = Some(send_on_third_halt);
    let mut ready = [EpollEvent::empty(); 2];
    let rc = sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, -1i32 as u64, 0, 0);
    *HALT_CB.lock() = None;

    assert_eq!(rc, 1);
    assert_eq!(ready[0].data, 0xCAFE);
    assert_ne!(ready[0].events & EPOLLIN, 0);
    assert_eq!(HALT_CNT.load(Ordering::Acquire), 3);
    assert_eq!(SCHEDULER.lock().task(slot).unwrap().state, TaskState::Running);

    let mut rx = [0u8; 32];
    assert_eq!(
        sys(SyscallNr::NetRecv, acc as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0),
        13
    );
    assert_eq!(&rx[..13], b"SYNC_NET_WAKE");

    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::NetClose, acc as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::NetClose, cli as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::NetClose, srv as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn nic_irq_and_timer_tick_wake_blocked_epoll_and_avoid_scheduler_deadlock() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let (slot, tid) = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.find_by_pid(pid).unwrap();
        let tid = sched.task(slot).unwrap().tid;
        assert!(sched.attach_arch_ctx::<TestArch>(slot, None, tid.0 as usize));
        let _ = sched.pick_next(0).unwrap();
        assert!(!sched.has_net_or_epoll_waiters());
        (slot, tid)
    };

    let srv = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(srv > 0);
    let port: u16 = 2222;
    let mut bind_sa = [0u8; 16];
    bind_sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    bind_sa[2..4].copy_from_slice(&port.to_be_bytes());
    bind_sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(
        sys(
            SyscallNr::SocketBind,
            srv as u64,
            bind_sa.as_ptr() as u64,
            bind_sa.len() as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(sys(SyscallNr::SocketListen, srv as u64, 4, 0, 0, 0, 0), 0);

    let cli = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(cli > 0);
    let loopback_host = u32::from_be_bytes([127, 0, 0, 1]) as u64;
    assert_eq!(
        sys(SyscallNr::NetConnect, cli as u64, loopback_host, port as u64, 0, 0, 0),
        0
    );

    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let ep_id = test_epoll_id(CapId(ep as u32)).unwrap();
    let ev = EpollEvent {
        events: EPOLLIN,
        _pad: 0,
        data: 0x2222,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            srv as u64,
            &ev as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );

    let vec = 0x45u32;
    assert!(
        kernel_core::IRQ_WAKE_REGISTRY.lock().register(
            vec,
            kernel_core::IrqSourceKind::EthernetNic,
            None,
            None
        )
    );

    // 1. Even if `SCHEDULER` is locked when an EthernetNic IRQ arrives, `on_hardware_irq` must
    // NOT deadlock (`PENDING_NIC_EPOLL_WAKE` defers it), and the next `on_kernel_timer_tick`
    // drains + wakes `BlockedEpoll`.
    {
        let mut sched = SCHEDULER.lock();
        sched.block_on_epoll(tid, ep_id).unwrap();
        assert!(sched.has_net_or_epoll_waiters());
        let rep = kernel_core::on_hardware_irq::<TestPlatform>(vec, 10_000_000);
        assert_eq!(rep.source, Some(kernel_core::IrqSourceKind::EthernetNic));
        assert!(matches!(sched.task(slot).unwrap().state, TaskState::BlockedEpoll(_)));
    }
    MOCK_TICKS.fetch_add(1, Ordering::Relaxed);
    kernel_core::on_kernel_timer_tick::<TestArch>();
    assert_eq!(SCHEDULER.lock().task(slot).unwrap().state, TaskState::Ready);

    // 2. When `SCHEDULER` is free, `on_hardware_irq` immediately wakes `BlockedEpoll`:
    //    - same-CPU target (`0b0001` == `self_cpu = 0`) marks `need_resched(0)` without spurious
    //      peer IPIs;
    //    - peer-CPU target (`0b0010` != `self_cpu = 0`) sends a reschedule IPI to wake CPU 1.
    {
        let mut sched = SCHEDULER.lock();
        let _ = sched.pick_next(0).unwrap();
        sched.block_on_epoll(tid, ep_id).unwrap();
    }
    let ipi_before = RESCHED_IPI_COUNT.load(Ordering::Relaxed);
    let rep2 = kernel_core::on_hardware_irq::<TestPlatform>(vec, 20_000_000);
    assert_eq!(rep2.source, Some(kernel_core::IrqSourceKind::EthernetNic));
    assert_eq!(
        RESCHED_IPI_COUNT.load(Ordering::Relaxed),
        ipi_before,
        "same-CPU NIC IRQ wakeup on CPU 0 must not send spurious peer IPIs"
    );
    {
        let sched = SCHEDULER.lock();
        assert!(sched.need_resched(0));
        assert_eq!(sched.task(slot).unwrap().state, TaskState::Ready);
    }

    let (peer_slot, peer_tid) = {
        let mut sched = SCHEDULER.lock();
        let peer_pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0010, KernelSchedCtx::empty_const())
            .unwrap();
        let pslot = sched.find_by_pid(peer_pid).unwrap();
        let ptid = sched.task(pslot).unwrap().tid;
        assert!(sched.attach_arch_ctx::<TestArch>(pslot, None, ptid.0 as usize));
        let _ = sched.pick_next(1).unwrap();
        sched.block_on_epoll(ptid, ep_id).unwrap();
        (pslot, ptid)
    };
    let _ = peer_tid;
    let ipi_peer_before = RESCHED_IPI_COUNT.load(Ordering::Relaxed);
    let rep3 = kernel_core::on_hardware_irq::<TestPlatform>(vec, 30_000_000);
    assert_eq!(rep3.source, Some(kernel_core::IrqSourceKind::EthernetNic));
    assert!(RESCHED_IPI_COUNT.load(Ordering::Relaxed) > ipi_peer_before);
    assert_eq!(SCHEDULER.lock().task(peer_slot).unwrap().state, TaskState::Ready);

    let _ = kernel_core::IRQ_WAKE_REGISTRY.lock().unregister(vec);
    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::NetClose, cli as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::NetClose, srv as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn irq_nic_wake_uses_try_lock_and_batched_stack_epolls_without_deadlock() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let (slot, tid) = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.find_by_pid(pid).unwrap();
        let tid = sched.task(slot).unwrap().tid;
        assert!(sched.attach_arch_ctx::<TestArch>(slot, None, tid.0 as usize));
        let _ = sched.pick_next(0).unwrap();
        (slot, tid)
    };

    let srv = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(srv > 0);
    let mut bind_sa = [0u8; 16];
    bind_sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    bind_sa[2..4].copy_from_slice(&18085u16.to_be_bytes());
    bind_sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(
        sys(SyscallNr::SocketBind, srv as u64, bind_sa.as_ptr() as u64, 16, 0, 0, 0),
        0
    );
    assert_eq!(sys(SyscallNr::SocketListen, srv as u64, 4, 0, 0, 0, 0), 0);

    // Create 70 (> 64 stack batch capacity) epoll instances watching `srv` to exercise
    // multi-batch zero-heap `[u32; 64]` stack scanning in `wake_matching_epolls_inner`.
    let mut eps = Vec::with_capacity(70);
    let ev = EpollEvent {
        events: EPOLLIN,
        _pad: 0,
        data: 0x70,
    };
    for _ in 0..70 {
        let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
        assert!(ep > 0);
        assert_eq!(
            sys(
                SyscallNr::EpollCtl,
                ep as u64,
                EPOLL_CTL_ADD as u64,
                srv as u64,
                &ev as *const EpollEvent as u64,
                0,
                0
            ),
            0
        );
        eps.push(ep);
    }
    let tail_ep_id = test_epoll_id(CapId(eps[69] as u32)).unwrap();

    // Hold `SCHEDULER.lock()` across `handle_nic_irq(0)` & `KernelIrqWakeSink` calls:
    // MUST return immediately via `try_lock()` without deadlocking!
    {
        let mut sched = SCHEDULER.lock();
        sched.block_on_epoll(tid, tail_ep_id).unwrap();
        assert!(matches!(sched.task(slot).unwrap().state, TaskState::BlockedEpoll(_)));
        handle_nic_irq(0);
        KernelIrqWakeSink.wake_rx_waiters(0);
        KernelIrqWakeSink.wake_tx_waiters(0);
        assert!(matches!(sched.task(slot).unwrap().state, TaskState::BlockedEpoll(_)));
    }

    // Once `SCHEDULER` is free, `handle_nic_irq(0)` wakes the 70th epoll across batch #2!
    handle_nic_irq(0);
    assert_eq!(SCHEDULER.lock().task(slot).unwrap().state, TaskState::Ready);

    for ep in eps {
        assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    }
    assert_eq!(sys(SyscallNr::NetClose, srv as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn epoll_wait_guards_switching_away_across_smp_recheck() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let (slot, tid) = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let pid = sched
            .spawn_task(128, DEFAULT_QUANTUM_TICKS, 0b1111, KernelSchedCtx::empty_const())
            .unwrap();
        let slot = sched.find_by_pid(pid).unwrap();
        let tid = sched.task(slot).unwrap().tid;
        assert!(sched.attach_arch_ctx::<TestArch>(slot, None, tid.0 as usize));
        assert_eq!(sched.pick_next(0), Some(slot));
        (slot, tid)
    };

    let mut pipe = [0u32; 2];
    assert_eq!(sys(SyscallNr::PipeCreate, pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0), 0);
    let [r_cap, w_cap] = pipe;

    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let ep_id = test_epoll_id(CapId(ep as u32)).unwrap();
    let ev = EpollEvent {
        events: EPOLLIN,
        _pad: 0,
        data: 0xDEAD,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            r_cap as u64,
            &ev as *const EpollEvent as u64,
            0,
            0
        ),
        0
    );

    // Verify `switching_away` prevents CPU 1 from picking `tid` if woken before switch completes.
    {
        let mut sched = SCHEDULER.lock();
        sched.block_on_epoll_until(tid, ep_id, None).unwrap();
        sched.task_mut(slot).unwrap().switching_away = true;
        assert_eq!(sched.wake_epoll(ep_id), 1);
        assert_eq!(sched.task(slot).unwrap().state, TaskState::Ready);
        assert!(
            sched.prepare_idle_switch(1).is_none(),
            "peer SMP CPU must NOT steal tid while switching_away == true"
        );
        // Restore running state cleanly before running full EpollWait.
        sched.task_mut(slot).unwrap().switching_away = false;
        assert_eq!(sched.pick_next(0), Some(slot));
    }

    // Also run blocking EpollWait with TIMER_STEP_ON_SWITCH waking via timeout, confirming
    // `switching_away` is cleanly cleared on return.
    TIMER_STEP_ON_SWITCH.store(true, Ordering::Release);
    let mut ready = [EpollEvent::empty(); 1];
    let rc = sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 1, 20, 0, 0);
    TIMER_STEP_ON_SWITCH.store(false, Ordering::Release);
    assert_eq!(rc, 0);
    {
        let sched = SCHEDULER.lock();
        let t = sched.task(slot).unwrap();
        assert!(!t.switching_away);
        assert_eq!(t.state, TaskState::Running);
    }

    // Write + re-check ready path (EpollWait completes immediately and leaves `switching_away == false`).
    assert_eq!(sys(SyscallNr::FsWrite, w_cap as u64, b"OK".as_ptr() as u64, 2, 0, 0, 0), 2);
    let rc2 = sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 1, 20, 0, 0);
    assert_eq!(rc2, 1);
    assert_eq!(ready[0].data, 0xDEAD);
    assert!(!SCHEDULER.lock().task(slot).unwrap().switching_away);

    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, r_cap as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, w_cap as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn unix_recv_and_send_bytes_block_when_empty_or_full_and_wake_on_peer_io() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();
    fn dummy_tramp(_: usize) -> ! {
        loop {
            std::thread::yield_now();
        }
    }

    let mut pair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            SOCK_STREAM as u64,
            0,
            pair.as_mut_ptr() as u64,
            0,
            0,
        ),
        0
    );

    // 1. Non-preemptive mode returns Errno::Again immediately on empty AF_UNIX recv.
    let mut rx = [0u8; 32];
    assert_eq!(
        sys(SyscallNr::NetRecv, pair[0] as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0),
        Errno::Again as isize
    );

    // 2. Preemptive mode: MSG_DONTWAIT still returns Errno::Again without blocking.
    let tid = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let (_pid, tid) = sched
            .spawn_user_task::<TestArch>(None, false, 128, 4, 0xF, None, 0x4000, 0x8000, 0, 0, dummy_tramp)
            .unwrap();
        assert!(sched.pick_next(0).is_some());
        tid
    };
    assert_eq!(
        sys(
            SyscallNr::NetRecv,
            pair[0] as u64,
            rx.as_mut_ptr() as u64,
            rx.len() as u64,
            MSG_DONTWAIT as u64,
            0,
            0,
        ),
        Errno::Again as isize
    );

    // 3. Blocking NetRecv (`unix_recv_bytes`) parks in BlockedIpc, then wakes on peer NetSend (`unix_send_bytes`).
    static PEER_CAP: AtomicU64 = AtomicU64::new(0);
    static BLOCKED_TID: AtomicU64 = AtomicU64::new(0);
    static RX_WAKE_TRIGGERED: AtomicBool = AtomicBool::new(false);
    PEER_CAP.store(pair[1] as u64, Ordering::Release);
    BLOCKED_TID.store(tid.0 as u64, Ordering::Release);
    RX_WAKE_TRIGGERED.store(false, Ordering::Release);

    fn peer_send_during_switch() {
        let t = Tid(BLOCKED_TID.load(Ordering::Acquire) as u32);
        let cap = PEER_CAP.load(Ordering::Acquire);
        let was_blocked = {
            let sched = SCHEDULER.lock();
            sched
                .find_by_tid(t)
                .and_then(|i| sched.task(i))
                .is_some_and(|tcb| matches!(tcb.state, TaskState::BlockedIpc { .. }))
        };
        assert!(was_blocked, "blocking unix_recv_bytes must park task in BlockedIpc");
        RX_WAKE_TRIGGERED.store(true, Ordering::Release);
        let msg = b"IPDL_WAKE";
        assert_eq!(
            sys(SyscallNr::NetSend, cap, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0),
            msg.len() as isize
        );
        let mut sched = SCHEDULER.lock();
        sched.finish_context_switch(0);
        assert!(sched.pick_next(0).is_some());
    }

    *SWITCH_CTX_CB.lock() = Some(peer_send_during_switch);
    let got = sys(SyscallNr::NetRecv, pair[0] as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0);
    *SWITCH_CTX_CB.lock() = None;
    assert!(RX_WAKE_TRIGGERED.load(Ordering::Acquire));
    assert_eq!(got, 9);
    assert_eq!(&rx[..9], b"IPDL_WAKE");

    // 4. Fill peer RX buffer (512 KiB) and verify blocking NetSend (`unix_send_bytes`)
    //    parks in BlockedIpc and wakes when peer drains via NetRecv (`unix_recv_bytes`).
    const MAX_UNIX_BUF: usize = 524_288;
    let chunk = vec![0x5Au8; 65_536];
    let mut filled = 0usize;
    while filled < MAX_UNIX_BUF {
        let s = sys(SyscallNr::NetSend, pair[1] as u64, chunk.as_ptr() as u64, chunk.len() as u64, 0, 0, 0);
        assert_eq!(s, 65_536);
        filled += s as usize;
    }
    assert_eq!(
        sys(
            SyscallNr::NetSend,
            pair[1] as u64,
            b"MORE".as_ptr() as u64,
            4,
            MSG_DONTWAIT as u64,
            0,
            0,
        ),
        Errno::Again as isize
    );

    static RX_CAP: AtomicU64 = AtomicU64::new(0);
    static TX_WAKE_TRIGGERED: AtomicBool = AtomicBool::new(false);
    RX_CAP.store(pair[0] as u64, Ordering::Release);
    TX_WAKE_TRIGGERED.store(false, Ordering::Release);

    fn peer_drain_during_switch() {
        let t = Tid(BLOCKED_TID.load(Ordering::Acquire) as u32);
        let cap = RX_CAP.load(Ordering::Acquire);
        let was_blocked = {
            let sched = SCHEDULER.lock();
            sched
                .find_by_tid(t)
                .and_then(|i| sched.task(i))
                .is_some_and(|tcb| matches!(tcb.state, TaskState::BlockedIpc { .. }))
        };
        assert!(was_blocked, "blocking unix_send_bytes must park task in BlockedIpc");
        TX_WAKE_TRIGGERED.store(true, Ordering::Release);
        let mut drain = vec![0u8; 65_536];
        let mut drained = 0usize;
        while drained < MAX_UNIX_BUF {
            let r = sys(SyscallNr::NetRecv, cap, drain.as_mut_ptr() as u64, drain.len() as u64, 0, 0, 0);
            assert_eq!(r, 65_536);
            drained += r as usize;
        }
        let mut sched = SCHEDULER.lock();
        sched.finish_context_switch(0);
        assert!(sched.pick_next(0).is_some());
    }

    *SWITCH_CTX_CB.lock() = Some(peer_drain_during_switch);
    let sent = sys(SyscallNr::NetSend, pair[1] as u64, b"UNBLOCKED".as_ptr() as u64, 9, 0, 0, 0);
    *SWITCH_CTX_CB.lock() = None;
    assert!(TX_WAKE_TRIGGERED.load(Ordering::Acquire));
    assert_eq!(sent, 9);
    let mut final_rx = [0u8; 16];
    assert_eq!(
        sys(SyscallNr::NetRecv, pair[0] as u64, final_rx.as_mut_ptr() as u64, final_rx.len() as u64, 0, 0, 0),
        9
    );
    assert_eq!(&final_rx[..9], b"UNBLOCKED");

    assert_eq!(sys(SyscallNr::FsClose, pair[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[1] as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn unix_sock_stream_partial_write_when_avail_less_than_len_matches_epollout() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();

    let mut pair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            (SOCK_STREAM | SOCK_NONBLOCK) as u64,
            0,
            pair.as_mut_ptr() as u64,
            0,
            0,
        ),
        0
    );

    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let ev = EpollEvent {
        events: EPOLLOUT,
        _pad: 0,
        data: 0xAA01,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep as u64,
            EPOLL_CTL_ADD as u64,
            pair[1] as u64,
            &ev as *const EpollEvent as u64,
            0,
            0,
        ),
        0
    );

    // Fill peer RX buffer to `524_288 - 100` (leaving `avail = 100` bytes).
    const MAX_UNIX_BUF: usize = 524_288;
    let fill = vec![0x3Cu8; MAX_UNIX_BUF - 100];
    let iov_fill = TestIoVec {
        base: fill.as_ptr() as u64,
        len: fill.len(),
    };
    let msg_fill = SocketMsgDesc {
        iov_ptr: &iov_fill as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: 0,
        rights_count: 0,
        flags: 0,
        _pad: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::SocketSendMsg,
            pair[1] as u64,
            &msg_fill as *const SocketMsgDesc as u64,
            0,
            0,
            0,
            0,
        ),
        (MAX_UNIX_BUF - 100) as isize
    );

    // EPOLLOUT is STILL asserted (`rx_queued_bytes < 524_288`), so writing 1024 bytes MUST
    // perform a partial write of `100` bytes (`Ok(100)`), NEVER `EAGAIN`!
    let mut ready = [EpollEvent::empty(); 1];
    assert_eq!(
        sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 1, 0, 0, 0),
        1
    );
    assert_ne!(ready[0].events & EPOLLOUT, 0);

    let extra = vec![0x7Du8; 1024];
    let partial = sys(
        SyscallNr::NetSend,
        pair[1] as u64,
        extra.as_ptr() as u64,
        extra.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(partial, 100);

    // Now `avail == 0`: EPOLLOUT is cleared and further writes return Errno::Again.
    assert_eq!(
        sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 1, 0, 0, 0),
        0
    );
    assert_eq!(
        sys(
            SyscallNr::NetSend,
            pair[1] as u64,
            extra.as_ptr() as u64,
            extra.len() as u64,
            0,
            0,
            0,
        ),
        Errno::Again as isize
    );

    // Verify all 524,288 bytes (initial fill + 100 partial bytes) arrive cleanly in order.
    let mut out = vec![0u8; MAX_UNIX_BUF];
    let mut got_total = 0usize;
    while got_total < MAX_UNIX_BUF {
        let r = sys(
            SyscallNr::NetRecv,
            pair[0] as u64,
            out[got_total..].as_mut_ptr() as u64,
            (MAX_UNIX_BUF - got_total) as u64,
            0,
            0,
            0,
        );
        assert!(r > 0);
        got_total += r as usize;
    }
    assert!(out[..MAX_UNIX_BUF - 100].iter().all(|&b| b == 0x3C));
    assert!(out[MAX_UNIX_BUF - 100..].iter().all(|&b| b == 0x7D));

    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[1] as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn unix_sock_stream_sendmsg_over_64k_and_512k_succeeds() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();
    fn dummy_tramp(_: usize) -> ! {
        loop {
            std::thread::yield_now();
        }
    }

    let mut pair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            SOCK_STREAM as u64,
            0,
            pair.as_mut_ptr() as u64,
            0,
            0,
        ),
        0
    );

    // 1. Gathered `sendmsg` > 65 KiB (128 KiB = 64 KiB + 64 KiB) succeeds cleanly even non-blocking.
    let a = vec![0x11u8; 65_536];
    let b = vec![0x22u8; 65_536];
    let iovs_128k = [
        TestIoVec { base: a.as_ptr() as u64, len: a.len() },
        TestIoVec { base: b.as_ptr() as u64, len: b.len() },
    ];
    let msg_128k = SocketMsgDesc {
        iov_ptr: iovs_128k.as_ptr() as u64,
        iov_count: iovs_128k.len(),
        rights_caps_ptr: 0,
        rights_count: 0,
        flags: MSG_DONTWAIT,
        _pad: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::SocketSendMsg,
            pair[1] as u64,
            &msg_128k as *const SocketMsgDesc as u64,
            0,
            0,
            0,
            0,
        ),
        131_072
    );
    let mut rx_128k = vec![0u8; 131_072];
    let mut got = 0usize;
    while got < 131_072 {
        let r = sys(
            SyscallNr::NetRecv,
            pair[0] as u64,
            rx_128k[got..].as_mut_ptr() as u64,
            (131_072 - got) as u64,
            0,
            0,
            0,
        );
        assert!(r > 0);
        got += r as usize;
    }
    assert!(rx_128k[..65_536].iter().all(|&x| x == 0x11));
    assert!(rx_128k[65_536..].iter().all(|&x| x == 0x22));

    // 2. Blocking `sendmsg` > 512 KiB (600 KiB) chunks across MAX_UNIX_PAYLOAD_BYTES and wakes cleanly.
    let tid = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let (_pid, tid) = sched
            .spawn_user_task::<TestArch>(None, false, 128, 4, 0xF, None, 0x4000, 0x8000, 0, 0, dummy_tramp)
            .unwrap();
        assert!(sched.pick_next(0).is_some());
        tid
    };

    const TOTAL_600K: usize = 600 * 1024;
    let big_a = vec![0xA1u8; 300 * 1024];
    let big_b = vec![0xB2u8; 300 * 1024];
    let iovs_600k = [
        TestIoVec { base: big_a.as_ptr() as u64, len: big_a.len() },
        TestIoVec { base: big_b.as_ptr() as u64, len: big_b.len() },
    ];
    let msg_600k = SocketMsgDesc {
        iov_ptr: iovs_600k.as_ptr() as u64,
        iov_count: iovs_600k.len(),
        rights_caps_ptr: 0,
        rights_count: 0,
        flags: 0,
        _pad: 0,
    };

    static BIG_RX_CAP: AtomicU64 = AtomicU64::new(0);
    static BIG_TID: AtomicU64 = AtomicU64::new(0);
    static BIG_DRAINED: AtomicU64 = AtomicU64::new(0);
    BIG_RX_CAP.store(pair[0] as u64, Ordering::Release);
    BIG_TID.store(tid.0 as u64, Ordering::Release);
    BIG_DRAINED.store(0, Ordering::Release);

    fn drain_600k_chunk_during_switch() {
        let t = Tid(BIG_TID.load(Ordering::Acquire) as u32);
        let cap = BIG_RX_CAP.load(Ordering::Acquire);
        let was_blocked = {
            let sched = SCHEDULER.lock();
            sched
                .find_by_tid(t)
                .and_then(|i| sched.task(i))
                .is_some_and(|tcb| matches!(tcb.state, TaskState::BlockedIpc { .. }))
        };
        assert!(was_blocked);
        let mut buf = vec![0u8; 65_536];
        loop {
            let r = sys(SyscallNr::NetRecv, cap, buf.as_mut_ptr() as u64, buf.len() as u64, MSG_DONTWAIT as u64, 0, 0);
            if r <= 0 {
                break;
            }
            BIG_DRAINED.fetch_add(r as u64, Ordering::AcqRel);
        }
        let mut sched = SCHEDULER.lock();
        sched.finish_context_switch(0);
        assert!(sched.pick_next(0).is_some());
    }

    *SWITCH_CTX_CB.lock() = Some(drain_600k_chunk_during_switch);
    let sent_600k = sys(
        SyscallNr::SocketSendMsg,
        pair[1] as u64,
        &msg_600k as *const SocketMsgDesc as u64,
        0,
        0,
        0,
        0,
    );
    *SWITCH_CTX_CB.lock() = None;
    assert_eq!(sent_600k, TOTAL_600K as isize);

    let mut rem_buf = vec![0u8; 65_536];
    loop {
        let r = sys(
            SyscallNr::NetRecv,
            pair[0] as u64,
            rem_buf.as_mut_ptr() as u64,
            rem_buf.len() as u64,
            MSG_DONTWAIT as u64,
            0,
            0,
        );
        if r <= 0 {
            break;
        }
        BIG_DRAINED.fetch_add(r as u64, Ordering::AcqRel);
    }
    assert_eq!(BIG_DRAINED.load(Ordering::Acquire), TOTAL_600K as u64);

    assert_eq!(sys(SyscallNr::FsClose, pair[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[1] as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn unix_wait_abort_never_steals_cpu_and_holds_switching_away_atomically() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();

    let mut pair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            SOCK_STREAM as u64,
            0,
            pair.as_mut_ptr() as u64,
            0,
            0,
        ),
        0
    );

    fn dummy_tramp(_arg: usize) -> ! {
        loop {}
    }

    // Case 1: `tid_a` has a valid context, `tid_b` is Ready with `arch_ctx_ptr == 0` ->
    // `prepare_context_switch` returns `None` after `pick_next(0)` touches `tid_b`.
    // `restore_current_running_tid` MUST restore `tid_a` as Running on CPU 0 and
    // return `tid_b` to `Ready` (never leaving `tid_b` in `current_per_cpu[0]`).
    let (tid_a, tid_b) = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let (_pa, ta) = sched
            .spawn_user_task::<TestArch>(None, false, 128, 4, 0x1, None, 0x4000, 0x8000, 0, 0, dummy_tramp)
            .unwrap();
        assert_eq!(sched.pick_next(0).and_then(|i| sched.task(i)).map(|t| t.tid), Some(ta));
        let pb = sched
            .spawn_task(128, 4, 0x1, KernelSchedCtx::empty_const())
            .unwrap();
        let tb = sched.task(sched.find_by_pid(pb).unwrap()).unwrap().tid;
        (ta, tb)
    };

    let mut rx = [0u8; 16];
    let rc1 = sys(SyscallNr::NetRecv, pair[0] as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0);
    assert_eq!(rc1, Errno::Again as isize);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(sched.current_tid(0), Some(tid_a));
        let ta = sched.task(sched.find_by_tid(tid_a).unwrap()).unwrap();
        assert_eq!(ta.state, TaskState::Running);
        assert_eq!(ta.running_on_cpu, Some(0));
        assert!(!ta.switching_away);
        let tb = sched.task(sched.find_by_tid(tid_b).unwrap()).unwrap();
        assert_eq!(tb.state, TaskState::Ready);
        assert_eq!(tb.running_on_cpu, None);
    }

    // Case 2: `tid_a` holds `switching_away == true` atomically across `SCHEDULER.lock()`
    // release when blocking (`prepare_context_switch` -> `execute_plan_registered`), until
    // `finish_context_switch(0)` completes.
    static CHECK_TID: AtomicU64 = AtomicU64::new(0);
    static SAW_ATOMIC_SWITCHING_AWAY: AtomicBool = AtomicBool::new(false);
    static SEND_CAP_AT_SWITCH: AtomicU64 = AtomicU64::new(0);
    CHECK_TID.store(tid_a.0 as u64, Ordering::Release);
    SAW_ATOMIC_SWITCHING_AWAY.store(false, Ordering::Release);
    SEND_CAP_AT_SWITCH.store(pair[1] as u64, Ordering::Release);

    // Mark `tid_b` exited so `tid_a` switches to idle context on CPU 0 (`next_idx: None`).
    {
        let mut sched = SCHEDULER.lock();
        let ib = sched.find_by_tid(tid_b).unwrap();
        sched.task_mut(ib).unwrap().state = TaskState::Exited(0);
    }

    fn verify_switching_away_held_and_wake() {
        let ta = Tid(CHECK_TID.load(Ordering::Acquire) as u32);
        {
            let sched = SCHEDULER.lock();
            let t = sched.task(sched.find_by_tid(ta).unwrap()).unwrap();
            assert!(matches!(t.state, TaskState::BlockedIpc { .. }));
            assert!(
                t.switching_away,
                "switching_away MUST be true before SCHEDULER.lock() is dropped for block_on_ipc"
            );
            assert_eq!(sched.current_tid(0), None);
        }
        SAW_ATOMIC_SWITCHING_AWAY.store(true, Ordering::Release);
        let s = sys(
            SyscallNr::NetSend,
            SEND_CAP_AT_SWITCH.load(Ordering::Acquire),
            b"OK".as_ptr() as u64,
            2,
            0,
            0,
            0,
        );
        assert_eq!(s, 2);
        let mut sched = SCHEDULER.lock();
        sched.finish_context_switch(0);
        assert!(sched.pick_next(0).is_some());
    }

    *SWITCH_CTX_CB.lock() = Some(verify_switching_away_held_and_wake);
    let rc2 = sys(SyscallNr::NetRecv, pair[0] as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0);
    *SWITCH_CTX_CB.lock() = None;
    assert!(SAW_ATOMIC_SWITCHING_AWAY.load(Ordering::Acquire));
    assert_eq!(rc2, 2);
    assert_eq!(&rx[..2], b"OK");

    // Case 3: Current task `tid_0` has `arch_ctx_ptr == 0` while another ready task `tid_c`
    // IS runnable with a valid context -> aborting must keep `current_tid(0) == Some(tid_0)`
    // and never `pick_next` `tid_c`.
    let (tid_0, tid_c) = {
        let mut sched = SCHEDULER.lock();
        let ia = sched.find_by_tid(tid_a).unwrap();
        sched.task_mut(ia).unwrap().state = TaskState::Exited(0);
        sched.finish_context_switch(0);
        let p0 = sched.spawn_task(128, 4, 0x1, KernelSchedCtx::empty_const()).unwrap();
        assert_eq!(sched.pick_next(0).and_then(|i| sched.task(i)).map(|t| t.pid), Some(p0));
        let t0 = sched.task(sched.find_by_pid(p0).unwrap()).unwrap().tid;
        let (_pc, tc) = sched
            .spawn_user_task::<TestArch>(None, false, 128, 4, 0x1, None, 0x4000, 0x8000, 0, 0, dummy_tramp)
            .unwrap();
        (t0, tc)
    };
    let rc3 = sys(SyscallNr::NetRecv, pair[0] as u64, rx.as_mut_ptr() as u64, rx.len() as u64, 0, 0, 0);
    assert_eq!(rc3, Errno::Again as isize);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(sched.current_tid(0), Some(tid_0));
        let t0 = sched.task(sched.find_by_tid(tid_0).unwrap()).unwrap();
        assert_eq!(t0.state, TaskState::Running);
        assert!(!t0.switching_away);
        let tc = sched.task(sched.find_by_tid(tid_c).unwrap()).unwrap();
        assert_eq!(tc.state, TaskState::Ready);
    }

    assert_eq!(sys(SyscallNr::FsClose, pair[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[1] as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn unix_peer_close_suppresses_epollhup_until_rx_drained_and_rearms_et() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();

    let mut pair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            (SOCK_STREAM | SOCK_NONBLOCK) as u64,
            0,
            pair.as_mut_ptr() as u64,
            0,
            0,
        ),
        0
    );

    // Peer writes 393,551 bytes (matching large WB_SOCK tail before close) and closes immediately.
    const TAIL_BYTES: usize = 393_551;
    let payload: Vec<u8> = (0..TAIL_BYTES).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let sent = sys(
        SyscallNr::NetSend,
        pair[1] as u64,
        payload.as_ptr() as u64,
        payload.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(sent, TAIL_BYTES as isize);
    assert_eq!(sys(SyscallNr::FsClose, pair[1] as u64, 0, 0, 0, 0, 0), 0);

    // 1. Level-triggered `EPOLLIN` (simulating `df_sys_ppoll` / NSPR `PR_POLL_READ`).
    let ep_poll = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep_poll > 0);
    let ev_poll = EpollEvent {
        events: EPOLLIN,
        _pad: 0,
        data: 1,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep_poll as u64,
            EPOLL_CTL_ADD as u64,
            pair[0] as u64,
            &ev_poll as *const EpollEvent as u64,
            0,
            0,
        ),
        0
    );

    // 2. Level-triggered `EPOLLIN | EPOLLRDHUP`.
    let ep_rdhup = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep_rdhup > 0);
    let ev_rdhup = EpollEvent {
        events: EPOLLIN | EPOLLRDHUP,
        _pad: 0,
        data: 2,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep_rdhup as u64,
            EPOLL_CTL_ADD as u64,
            pair[0] as u64,
            &ev_rdhup as *const EpollEvent as u64,
            0,
            0,
        ),
        0
    );

    // 3. Edge-triggered `EPOLLIN | EPOLLRDHUP | EPOLLET`.
    let ep_et = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep_et > 0);
    let ev_et = EpollEvent {
        events: EPOLLIN | EPOLLRDHUP | EPOLLET,
        _pad: 0,
        data: 3,
    };
    assert_eq!(
        sys(
            SyscallNr::EpollCtl,
            ep_et as u64,
            EPOLL_CTL_ADD as u64,
            pair[0] as u64,
            &ev_et as *const EpollEvent as u64,
            0,
            0,
        ),
        0
    );

    // While buffered RX remains (`393,551` B):
    // - `EPOLLHUP` MUST be suppressed so `df_sys_ppoll` / NSPR sees ONLY `POLLIN`.
    // - `EPOLLRDHUP` IS reported to callers subscribed to `EPOLLRDHUP`.
    let mut out = [EpollEvent::empty(); 1];
    assert_eq!(
        sys(SyscallNr::EpollWait, ep_poll as u64, out.as_mut_ptr() as u64, 1, 0, 0, 0),
        1
    );
    assert_eq!(out[0].events, EPOLLIN);

    assert_eq!(
        sys(SyscallNr::EpollWait, ep_rdhup as u64, out.as_mut_ptr() as u64, 1, 0, 0, 0),
        1
    );
    assert_eq!(out[0].events, EPOLLIN | EPOLLRDHUP);

    assert_eq!(
        sys(SyscallNr::EpollWait, ep_et as u64, out.as_mut_ptr() as u64, 1, 0, 0, 0),
        1
    );
    assert_eq!(out[0].events, EPOLLIN | EPOLLRDHUP);

    // Drain in 65,536-byte chunks: after every non-final chunk, EPOLLHUP remains 0!
    let mut received = Vec::with_capacity(TAIL_BYTES);
    let mut chunk = vec![0u8; 65_536];
    while received.len() < TAIL_BYTES {
        let r = sys(
            SyscallNr::NetRecv,
            pair[0] as u64,
            chunk.as_mut_ptr() as u64,
            chunk.len() as u64,
            0,
            0,
            0,
        );
        assert!(r > 0);
        received.extend_from_slice(&chunk[..r as usize]);
        if received.len() < TAIL_BYTES {
            assert_eq!(
                sys(SyscallNr::EpollWait, ep_poll as u64, out.as_mut_ptr() as u64, 1, 0, 0, 0),
                1
            );
            assert_eq!(
                out[0].events, EPOLLIN,
                "EPOLLHUP must stay suppressed while {} bytes remain queued",
                TAIL_BYTES - received.len()
            );
            assert_eq!(
                sys(SyscallNr::EpollWait, ep_rdhup as u64, out.as_mut_ptr() as u64, 1, 0, 0, 0),
                1
            );
            assert_eq!(out[0].events, EPOLLIN | EPOLLRDHUP);
        }
    }
    assert_eq!(received, payload);

    // Once `rx_queue` is completely drained:
    // - `ep_poll` immediately sees `EPOLLIN | EPOLLHUP`.
    // - `ep_rdhup` sees `EPOLLIN | EPOLLRDHUP | EPOLLHUP`.
    // - `ep_et` re-armed by final `notify_epoll_unix_ready(sock_id)` fires `EPOLLIN | EPOLLRDHUP | EPOLLHUP`.
    // - Next `NetRecv` returns 0 (EOF).
    assert_eq!(
        sys(SyscallNr::EpollWait, ep_poll as u64, out.as_mut_ptr() as u64, 1, 0, 0, 0),
        1
    );
    assert_eq!(out[0].events, EPOLLIN | EPOLLHUP);

    assert_eq!(
        sys(SyscallNr::EpollWait, ep_rdhup as u64, out.as_mut_ptr() as u64, 1, 0, 0, 0),
        1
    );
    assert_eq!(out[0].events, EPOLLIN | EPOLLRDHUP | EPOLLHUP);

    assert_eq!(
        sys(SyscallNr::EpollWait, ep_et as u64, out.as_mut_ptr() as u64, 1, 0, 0, 0),
        1
    );
    assert_eq!(out[0].events, EPOLLIN | EPOLLRDHUP | EPOLLHUP);

    assert_eq!(
        sys(SyscallNr::NetRecv, pair[0] as u64, chunk.as_mut_ptr() as u64, chunk.len() as u64, 0, 0, 0),
        0
    );

    assert_eq!(sys(SyscallNr::FsClose, ep_poll as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, ep_rdhup as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, ep_et as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[0] as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn unix_socketpair_getsockname_writes_af_unix_family_and_len_two() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();

    let mut pair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            SOCK_STREAM as u64,
            0,
            pair.as_mut_ptr() as u64,
            0,
            0,
        ),
        0
    );

    // Unnamed AF_UNIX socketpair (as used by Node `uv_spawn` / `uv_guess_handle`):
    // getsockname(0) and getpeername(1) MUST populate `sa_family == AF_UNIX` and `*len == 2`.
    for peer in [0u64, 1u64] {
        let mut ss = [0xAAu8; 128];
        let mut len: u32 = ss.len() as u32;
        assert_eq!(
            sys(
                SyscallNr::SocketGetSockName,
                pair[0] as u64,
                peer,
                ss.as_mut_ptr() as u64,
                &mut len as *mut u32 as u64,
                0,
                0,
            ),
            0
        );
        assert_eq!(len, 2);
        assert_eq!(u16::from_le_bytes([ss[0], ss[1]]), AF_UNIX as u16);
    }

    // Truncated caller length (`len == 0`) still returns required length `2`.
    let mut len_zero: u32 = 0;
    assert_eq!(
        sys(
            SyscallNr::SocketGetSockName,
            pair[1] as u64,
            0,
            0,
            &mut len_zero as *mut u32 as u64,
            0,
            0,
        ),
        0
    );
    assert_eq!(len_zero, 2);

    assert_eq!(sys(SyscallNr::FsClose, pair[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[1] as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn unix_close_and_msg_peek_with_unread_scm_rights_unix_socket_never_deadlock() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();

    // Outer transport channel `outer[0] <-> outer[1]`.
    let mut outer = [0u32; 2];
    assert_eq!(
        sys(SyscallNr::SocketPair, AF_UNIX as u64, (SOCK_STREAM | SOCK_NONBLOCK) as u64, 0, outer.as_mut_ptr() as u64, 0, 0),
        0
    );
    // Inner passed socket `inner[0] <-> inner[1]` and second-level chained socket `deep[0] <-> deep[1]`.
    let mut inner = [0u32; 2];
    assert_eq!(
        sys(SyscallNr::SocketPair, AF_UNIX as u64, (SOCK_STREAM | SOCK_NONBLOCK) as u64, 0, inner.as_mut_ptr() as u64, 0, 0),
        0
    );
    let mut deep = [0u32; 2];
    assert_eq!(
        sys(SyscallNr::SocketPair, AF_UNIX as u64, (SOCK_STREAM | SOCK_NONBLOCK) as u64, 0, deep.as_mut_ptr() as u64, 0, 0),
        0
    );
    let mut pipe_pair = [0u32; 2];
    assert_eq!(sys(SyscallNr::PipeCreate, pipe_pair.as_mut_ptr() as u64, 0, 0, 0, 0, 0), 0);

    // Queue `deep[1]` inside `inner[1]`'s unread rx_queue, then close `deep[1]` in caller.
    let deep_payload = *b"DEEP";
    let deep_iov = TestIoVec { base: deep_payload.as_ptr() as u64, len: deep_payload.len() };
    let deep_caps = [deep[1]];
    let deep_msg = SocketMsgDesc {
        iov_ptr: &deep_iov as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: deep_caps.as_ptr() as u64,
        rights_count: 1,
        flags: 0,
        _pad: 0,
    };
    assert_eq!(sys(SyscallNr::SocketSendMsg, inner[0] as u64, &deep_msg as *const _ as u64, 0, 0, 0, 0), 4);
    assert_eq!(sys(SyscallNr::FsClose, deep[1] as u64, 0, 0, 0, 0, 0), 0);

    // Queue `[inner[1], pipe_pair[1]]` inside `outer[0]`'s unread rx_queue, then close caller's refs!
    let outer_payload = *b"PASS";
    let outer_iov = TestIoVec { base: outer_payload.as_ptr() as u64, len: outer_payload.len() };
    let pass_caps = [inner[1], pipe_pair[1]];
    let outer_msg = SocketMsgDesc {
        iov_ptr: &outer_iov as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: pass_caps.as_ptr() as u64,
        rights_count: 2,
        flags: 0,
        _pad: 0,
    };
    assert_eq!(sys(SyscallNr::SocketSendMsg, outer[1] as u64, &outer_msg as *const _ as u64, 0, 0, 0, 0), 4);
    assert_eq!(sys(SyscallNr::FsClose, inner[1] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pipe_pair[1] as u64, 0, 0, 0, 0, 0), 0);

    // 1. `MSG_PEEK` on `outer[0]` MUST NOT deadlock `UNIX_SOCKETS.retain(inner[1])`!
    let mut peek_buf = [0u8; 8];
    let peek_iov = TestIoVec { base: peek_buf.as_mut_ptr() as u64, len: peek_buf.len() };
    let mut peek_caps = [0u32; 2];
    let mut peek_desc = SocketMsgDesc {
        iov_ptr: &peek_iov as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: peek_caps.as_mut_ptr() as u64,
        rights_count: 2,
        flags: MSG_PEEK,
        _pad: 0,
    };
    assert_eq!(
        sys(SyscallNr::SocketRecvMsg, outer[0] as u64, &mut peek_desc as *mut _ as u64, MSG_PEEK as u64, 0, 0, 0),
        4
    );
    assert_eq!(&peek_buf[..4], b"PASS");
    assert_eq!(peek_desc.rights_count, 2);
    assert_eq!(sys(SyscallNr::FsClose, peek_caps[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, peek_caps[1] as u64, 0, 0, 0, 0, 0), 0);

    // `inner[0]` and `deep[0]` MUST still be open (message still queued in `outer[0]`).
    let mut tmp = [0u8; 8];
    assert_eq!(
        sys(SyscallNr::NetRecv, inner[0] as u64, tmp.as_mut_ptr() as u64, tmp.len() as u64, 0, 0, 0),
        Errno::Again as isize
    );
    assert_eq!(
        sys(SyscallNr::NetRecv, deep[0] as u64, tmp.as_mut_ptr() as u64, tmp.len() as u64, 0, 0, 0),
        Errno::Again as isize
    );

    // 2. Closing `outer[0]` with unread `[inner[1] -> deep[1], pipe_pair[1]]` MUST NOT self-deadlock
    //    and MUST cascade-close `inner[1]`, `deep[1]`, and `pipe_pair[1]` cleanly!
    assert_eq!(sys(SyscallNr::FsClose, outer[0] as u64, 0, 0, 0, 0, 0), 0);

    assert_eq!(
        sys(SyscallNr::NetRecv, inner[0] as u64, tmp.as_mut_ptr() as u64, tmp.len() as u64, 0, 0, 0),
        0
    );
    assert_eq!(
        sys(SyscallNr::NetRecv, deep[0] as u64, tmp.as_mut_ptr() as u64, tmp.len() as u64, 0, 0, 0),
        0
    );
    assert_eq!(
        sys(SyscallNr::FsRead, pipe_pair[0] as u64, tmp.as_mut_ptr() as u64, tmp.len() as u64, 0, 0, 0),
        0
    );

    assert_eq!(sys(SyscallNr::FsClose, outer[1] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, inner[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, deep[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pipe_pair[0] as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn sleep_ns_zero_and_epoll_wait_rollback_never_steal_current_cpu_task() {
    let _g = TEST_LOCK.lock();
    clear_ipc_tables_for_test();
    configure_runtime_for_test(0, 0, 0, None);

    let (idx_a, tid_a) = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        sched.set_preemptive_mode(true);
        let _pid_a = sched
            .spawn_task(100, DEFAULT_QUANTUM_TICKS, 1, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_a = sched.pick_next(0).unwrap();
        let tid_a = sched.task(idx_a).unwrap().tid;
        // Peer task B without arch_ctx_ptr forces prepare_context_switch rollback path.
        let _pid_b = sched
            .spawn_task(200, DEFAULT_QUANTUM_TICKS, 1, KernelSchedCtx::empty_const())
            .unwrap();
        (idx_a, tid_a)
    };

    // SleepNs(0) in preemptive mode MUST NOT call bare pick_next(0) or steal current_per_cpu[0].
    assert_eq!(sys(SyscallNr::SleepNs, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::SleepNs, 5_000_000, 0, 0, 0, 0, 0), 0);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(sched.current_task(0), Some(idx_a));
        assert_eq!(sched.current_tid(0), Some(tid_a));
        let t = sched.task(idx_a).unwrap();
        assert_eq!(t.state, TaskState::Running);
        assert!(!t.switching_away);
        assert!(!t.woken_while_switching);
    }

    // EpollWait with timeout_ms=1 (single local halt tick) when prepare_context_switch rolls back
    // must restore tid_a as Running on cpu 0 with switching_away=false.
    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let mut ev = runtime_abi::syscall::EpollEvent {
        events: 0,
        _pad: 0,
        data: 0,
    };
    let rc = sys(
        SyscallNr::EpollWait,
        ep as u64,
        &mut ev as *mut _ as u64,
        1,
        1,
        0,
        0,
    );
    assert_eq!(rc, 0);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(sched.current_task(0), Some(idx_a));
        assert_eq!(sched.current_tid(0), Some(tid_a));
        let t = sched.task(idx_a).unwrap();
        assert_eq!(t.state, TaskState::Running);
        assert!(!t.switching_away);
        assert!(!t.woken_while_switching);
    }

    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    SCHEDULER
        .lock()
        .reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    clear_runtime_test_pointers();
}

#[test]
fn scm_rights_inet_socket_keeps_slot_alive_after_sender_close_and_rolls_back_on_error() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let mut pair = [0u32; 2];
    assert_eq!(
        sys(
            SyscallNr::SocketPair,
            AF_UNIX as u64,
            SOCK_STREAM as u64,
            0,
            pair.as_mut_ptr() as u64,
            0,
            0,
        ),
        0
    );

    let inet = sys(
        SyscallNr::NetSocket,
        AF_INET as u64,
        (SOCK_STREAM | SOCK_NONBLOCK) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(inet > 0);

    // 1. Error rollback (`[inet, 0xDEAD_BEEF]`): must fail BadCap without closing `inet`'s slot!
    let bad_caps = [inet as u32, 0xDEAD_BEEF];
    let bad_msg = SocketMsgDesc {
        iov_ptr: 0,
        iov_count: 0,
        rights_caps_ptr: bad_caps.as_ptr() as u64,
        rights_count: 2,
        flags: 0,
        _pad: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::SocketSendMsg,
            pair[0] as u64,
            &bad_msg as *const SocketMsgDesc as u64,
            0,
            0,
            0,
            0,
        ),
        Errno::BadCap as isize
    );
    let mut name_buf = [0u8; 16];
    let mut name_len = 16u32;
    assert_eq!(
        sys(
            SyscallNr::SocketGetSockName,
            inet as u64,
            0,
            name_buf.as_mut_ptr() as u64,
            &mut name_len as *mut u32 as u64,
            0,
            0,
        ),
        0
    );

    // 2. Valid SCM_RIGHTS send of `inet`, then sender IMMEDIATELY closes `inet` before recv!
    let mut tx_b = [0x41u8];
    let iov_tx = TestIoVec {
        base: tx_b.as_mut_ptr() as u64,
        len: 1,
    };
    let good_caps = [inet as u32];
    let tx_msg = SocketMsgDesc {
        iov_ptr: &iov_tx as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: good_caps.as_ptr() as u64,
        rights_count: 1,
        flags: 0,
        _pad: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::SocketSendMsg,
            pair[0] as u64,
            &tx_msg as *const SocketMsgDesc as u64,
            0,
            0,
            0,
            0,
        ),
        1
    );
    assert_eq!(sys(SyscallNr::FsClose, inet as u64, 0, 0, 0, 0, 0), 0);

    // Receiver dequeues `inet_rx`: retained socket slot MUST still be open and usable!
    let mut rx_b = [0u8; 1];
    let iov_rx = TestIoVec {
        base: rx_b.as_mut_ptr() as u64,
        len: 1,
    };
    let mut rx_caps = [0u32; 2];
    let mut rx_msg = SocketMsgDesc {
        iov_ptr: &iov_rx as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: rx_caps.as_mut_ptr() as u64,
        rights_count: 2,
        flags: 0,
        _pad: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::SocketRecvMsg,
            pair[1] as u64,
            &mut rx_msg as *mut SocketMsgDesc as u64,
            0,
            0,
            0,
            0,
        ),
        1
    );
    assert_eq!(rx_msg.rights_count, 1);
    let inet_rx = rx_caps[0];
    name_len = 16;
    assert_eq!(
        sys(
            SyscallNr::SocketGetSockName,
            inet_rx as u64,
            0,
            name_buf.as_mut_ptr() as u64,
            &mut name_len as *mut u32 as u64,
            0,
            0,
        ),
        0
    );

    assert_eq!(sys(SyscallNr::FsClose, inet_rx as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pair[1] as u64, 0, 0, 0, 0, 0), 0);
}
