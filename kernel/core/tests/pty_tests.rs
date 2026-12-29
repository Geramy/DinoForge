//! Integration tests for the kernel PTY subsystem (`/dev/ptmx`, `/dev/pts/<N>`,
//! `SyscallNr::FsIoctl = 132`, canonical/raw line discipline, `ISIG`, `TIOCSWINSZ`,
//! `epoll`, and `TaskSpawnEx` `STDIO_KIND_PTY` inheritance).

extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sandbox::SandboxContext;
use kernel_core::sched::{CoreTopology, DEFAULT_QUANTUM_TICKS, KernelSchedCtx, Scheduler, TaskState};
use kernel_core::state::{
    PIPES, SCHEDULER, clear_runtime_test_pointers, configure_runtime_for_test, register_preempt_ops,
};
use kernel_core::syscall::ipc::{clear_ipc_tables_for_test, test_set_active_pid};
use kernel_core::syscall::pty::{
    ECHO, ECHOCTL, ECHOE, ECHOK, FIONREAD, ICANON, ICRNL, ISIG, ONLCR, OPOST, PTY_TABLE,
    TCGETS, TCSETS, TIOCGPTLCK, TIOCGPTN, TIOCGWINSZ, TIOCSCTTY, TIOCSPGRP, TIOCSPTLCK,
    TIOCSWINSZ, Termios, Winsize,
};
use kernel_core::syscall::sec_perm::test_set_sandbox;
use kernel_core::syscall::syscall_dispatch;
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{
    EPOLL_CTL_ADD, EPOLLHUP, EPOLLIN, EpollEvent, Errno, FS_OPEN_CREATE, FS_OPEN_READ,
    FS_OPEN_WRITE, FileStat, STDIO_KIND_PTY, SpawnExDesc, StdioSlotDesc, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static MOCK_TICKS: AtomicU64 = AtomicU64::new(100);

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
        0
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
        MOCK_TICKS.fetch_add(1, Ordering::Relaxed);
    }
    fn halt_loop() -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn spin_hint() {}
}

struct TestInfo;
impl PlatformInfo for TestInfo {
    const MACHINE_ID: &'static str = "test-pty";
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
}

impl TestPlatform {
    fn new(sectors: usize) -> Self {
        Self {
            blk: MemBlk::new(sectors),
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
        clear_runtime_test_pointers();
        clear_ipc_tables_for_test();
        *PIPES.lock() = kernel_core::pipe::PipeTable::new();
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
        test_set_active_pid(1);
        test_set_sandbox(SandboxContext::unrestricted_root(), "");
        register_preempt_ops::<TestArch>();
        Self {
            _arena,
            _alloc,
            _plat,
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        clear_ipc_tables_for_test();
        clear_runtime_test_pointers();
    }
}

#[inline]
fn sys(nr: SyscallNr, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    syscall_dispatch::<TestArch, TestPlatform>(nr as u64, a0, a1, a2, a3, a4, a5)
}

fn build_test_elf64(entry: u64) -> Vec<u8> {
    let mut img = vec![0u8; 512];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2;
    img[5] = 1;
    img[6] = 1;
    img[16..18].copy_from_slice(&2u16.to_le_bytes());
    img[18..20].copy_from_slice(&62u16.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&entry.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&1u16.to_le_bytes());

    let p = 64;
    img[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    img[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    img[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());
    img[p + 16..p + 24].copy_from_slice(&0x40_0000u64.to_le_bytes());
    img[p + 24..p + 32].copy_from_slice(&0x40_0000u64.to_le_bytes());
    img[p + 32..p + 40].copy_from_slice(&512u64.to_le_bytes());
    img[p + 40..p + 48].copy_from_slice(&4096u64.to_le_bytes());
    img[p + 48..p + 56].copy_from_slice(&4096u64.to_le_bytes());
    img
}

#[test]
fn ptmx_gptn_lock_and_pts_open_lifecycle() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let ptmx = "/dev/ptmx";
    let m0 = sys(
        SyscallNr::FsOpen,
        ptmx.as_ptr() as u64,
        ptmx.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE,
        0,
        0,
        0,
    );
    assert!(m0 > 0, "expected valid ptmx cap, got {m0}");

    // fstat on ptmx & stat("/dev/ptmx") report CHR (kind=5).
    let mut st = FileStat {
        size_bytes: 99,
        crc32c: 99,
        kind: 0,
    };
    assert_eq!(sys(SyscallNr::FsStat, m0 as u64, 0, (&mut st as *mut FileStat) as u64, 0, 0, 0), 0);
    assert_eq!(st.kind, 5);
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            ptmx.as_ptr() as u64,
            ptmx.len() as u64,
            (&mut st as *mut FileStat) as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(st.kind, 5);

    let mut ptn: u32 = u32::MAX;
    assert_eq!(
        sys(SyscallNr::FsIoctl, m0 as u64, TIOCGPTN as u64, (&mut ptn as *mut u32) as u64, 0, 0, 0),
        0
    );
    assert_eq!(ptn, 0);

    // Slave starts locked: TIOCGPTLCK == 1 and open("/dev/pts/0") MUST return Perm.
    let mut locked: u32 = 0;
    assert_eq!(
        sys(SyscallNr::FsIoctl, m0 as u64, TIOCGPTLCK as u64, (&mut locked as *mut u32) as u64, 0, 0, 0),
        0
    );
    assert_eq!(locked, 1);

    let pts0 = "/dev/pts/0";
    assert_eq!(
        sys(
            SyscallNr::FsOpen,
            pts0.as_ptr() as u64,
            pts0.len() as u64,
            FS_OPEN_READ | FS_OPEN_WRITE,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );

    // Unlock via TIOCSPTLCK(0) and open /dev/pts/0 cleanly.
    let unlock: i32 = 0;
    assert_eq!(
        sys(SyscallNr::FsIoctl, m0 as u64, TIOCSPTLCK as u64, (&unlock as *const i32) as u64, 0, 0, 0),
        0
    );
    let s0 = sys(
        SyscallNr::FsOpen,
        pts0.as_ptr() as u64,
        pts0.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE,
        0,
        0,
        0
    );
    assert!(s0 > 0);
    assert_eq!(sys(SyscallNr::FsStat, s0 as u64, 0, (&mut st as *mut FileStat) as u64, 0, 0, 0), 0);
    assert_eq!(st.kind, 5);

    // Nonexistent /dev/pts/9 -> NoEnt; second /dev/ptmx allocates pts 1.
    let pts9 = "/dev/pts/9";
    assert_eq!(
        sys(
            SyscallNr::FsOpen,
            pts9.as_ptr() as u64,
            pts9.len() as u64,
            FS_OPEN_READ | FS_OPEN_WRITE,
            0,
            0,
            0
        ),
        Errno::NoEnt as isize
    );
    let m1 = sys(
        SyscallNr::FsOpen,
        ptmx.as_ptr() as u64,
        ptmx.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE,
        0,
        0,
        0,
    );
    assert!(m1 > 0);
    assert_eq!(
        sys(SyscallNr::FsIoctl, m1 as u64, TIOCGPTN as u64, (&mut ptn as *mut u32) as u64, 0, 0, 0),
        0
    );
    assert_eq!(ptn, 1);

    // Non-PTY cap rejects FsIoctl with Inval; invalid cap -> BadCap.
    let mut pipe = [0u32; 2];
    assert_eq!(sys(SyscallNr::PipeCreate, pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        sys(SyscallNr::FsIoctl, pipe[0] as u64, TIOCGWINSZ as u64, 0, 0, 0, 0),
        Errno::Inval as isize
    );
    assert_eq!(
        sys(SyscallNr::FsIoctl, 0xDEAD_BEEFu64, TIOCGWINSZ as u64, 0, 0, 0, 0),
        Errno::BadCap as isize
    );

    assert_eq!(sys(SyscallNr::FsClose, pipe[0] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, pipe[1] as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, m1 as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, s0 as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, m0 as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(PTY_TABLE.lock().active_count(), 0);
}

#[test]
fn pty_canonical_echo_onlcr_erase_eof_and_raw_mode_roundtrip() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let ptmx = "/dev/ptmx";
    let m = sys(SyscallNr::FsOpen, ptmx.as_ptr() as u64, ptmx.len() as u64, FS_OPEN_READ | FS_OPEN_WRITE, 0, 0, 0);
    assert!(m > 0);
    let unlock: i32 = 0;
    assert_eq!(sys(SyscallNr::FsIoctl, m as u64, TIOCSPTLCK as u64, (&unlock as *const i32) as u64, 0, 0, 0), 0);
    let pts0 = "/dev/pts/0";
    let s = sys(SyscallNr::FsOpen, pts0.as_ptr() as u64, pts0.len() as u64, FS_OPEN_READ | FS_OPEN_WRITE, 0, 0, 0);
    assert!(s > 0);

    // Master writes partial line with VERASE (DEL=0x7F): not yet visible to canonical slave read!
    let part = b"ab\x7fc";
    assert_eq!(sys(SyscallNr::FsWrite, m as u64, part.as_ptr() as u64, part.len() as u64, 0, 0, 0), 4);
    let mut sbuf = [0u8; 64];
    assert_eq!(
        sys(SyscallNr::FsRead, s as u64, sbuf.as_mut_ptr() as u64, sbuf.len() as u64, 0, 0, 0),
        Errno::Again as isize
    );

    // Complete line with CR -> ICRNL maps \r -> \n, ECHOE emits \x08 \x08, ONLCR echoes \r\n.
    assert_eq!(sys(SyscallNr::FsWrite, m as u64, b"\r".as_ptr() as u64, 1, 0, 0, 0), 1);

    let mut mbuf = [0u8; 64];
    let mn = sys(SyscallNr::FsRead, m as u64, mbuf.as_mut_ptr() as u64, mbuf.len() as u64, 0, 0, 0);
    assert!(mn > 0);
    assert_eq!(&mbuf[..mn as usize], b"ab\x08 \x08c\r\n");

    let sn = sys(SyscallNr::FsRead, s as u64, sbuf.as_mut_ptr() as u64, sbuf.len() as u64, 0, 0, 0);
    assert_eq!(sn, 3);
    assert_eq!(&sbuf[..3], b"ac\n");

    // Slave output converts \n -> \r\n (OPOST | ONLCR).
    let sout = b"hello\nworld\n";
    assert_eq!(sys(SyscallNr::FsWrite, s as u64, sout.as_ptr() as u64, sout.len() as u64, 0, 0, 0), sout.len() as isize);
    let mn2 = sys(SyscallNr::FsRead, m as u64, mbuf.as_mut_ptr() as u64, mbuf.len() as u64, 0, 0, 0);
    assert_eq!(&mbuf[..mn2 as usize], b"hello\r\nworld\r\n");

    // ^D (VEOF = 0x04) produces single 0 EOF read in ICANON mode, then Again.
    assert_eq!(sys(SyscallNr::FsWrite, m as u64, b"\x04".as_ptr() as u64, 1, 0, 0, 0), 1);
    assert_eq!(sys(SyscallNr::FsRead, s as u64, sbuf.as_mut_ptr() as u64, sbuf.len() as u64, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsRead, s as u64, sbuf.as_mut_ptr() as u64, sbuf.len() as u64, 0, 0, 0), Errno::Again as isize);

    // Switch to raw mode (`cfmakeraw` flags): zero echo, zero ^C signal kill, zero \r->\n!
    let mut tio = Termios::default_pty();
    assert_eq!(sys(SyscallNr::FsIoctl, s as u64, TCGETS as u64, (&mut tio as *mut Termios) as u64, 0, 0, 0), 0);
    assert_ne!(tio.c_lflag & (ICANON | ECHO | ISIG | ECHOE | ECHOK | ECHOCTL), 0);
    assert_ne!(tio.c_iflag & ICRNL, 0);
    assert_ne!(tio.c_oflag & (OPOST | ONLCR), 0);

    tio.c_iflag &= !ICRNL;
    tio.c_oflag &= !(OPOST | ONLCR);
    tio.c_lflag &= !(ICANON | ECHO | ISIG);
    assert_eq!(sys(SyscallNr::FsIoctl, s as u64, TCSETS as u64, (&tio as *const Termios) as u64, 0, 0, 0), 0);

    let raw_in = b"\x03\x04\r";
    assert_eq!(sys(SyscallNr::FsWrite, m as u64, raw_in.as_ptr() as u64, raw_in.len() as u64, 0, 0, 0), 3);
    assert_eq!(
        sys(SyscallNr::FsRead, m as u64, mbuf.as_mut_ptr() as u64, mbuf.len() as u64, 0, 0, 0),
        Errno::Again as isize
    );
    let rsn = sys(SyscallNr::FsRead, s as u64, sbuf.as_mut_ptr() as u64, sbuf.len() as u64, 0, 0, 0);
    assert_eq!(rsn, 3);
    assert_eq!(&sbuf[..3], raw_in);

    assert_eq!(sys(SyscallNr::FsClose, s as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, m as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn pty_isig_ctrl_c_winsize_sigwinch_and_task_spawn_ex_stdio_pty() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    assert_eq!(sys(SyscallNr::FsMkdir, b"/bin".as_ptr() as u64, 4, 0, 0, 0, 0), 0);
    let elf_bytes = build_test_elf64(0x40_0080);
    let sh_path = "/bin/sh";
    let fd = sys(
        SyscallNr::FsOpen,
        sh_path.as_ptr() as u64,
        sh_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(fd > 0);
    assert_eq!(sys(SyscallNr::FsWrite, fd as u64, elf_bytes.as_ptr() as u64, elf_bytes.len() as u64, 0, 0, 0), elf_bytes.len() as isize);
    assert_eq!(sys(SyscallNr::FsClose, fd as u64, 0, 0, 0, 0, 0), 0);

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

    let ptmx = "/dev/ptmx";
    let m = sys(SyscallNr::FsOpen, ptmx.as_ptr() as u64, ptmx.len() as u64, FS_OPEN_READ | FS_OPEN_WRITE, 0, 0, 0);
    assert!(m > 0);
    let unlock: i32 = 0;
    assert_eq!(sys(SyscallNr::FsIoctl, m as u64, TIOCSPTLCK as u64, (&unlock as *const i32) as u64, 0, 0, 0), 0);
    let pts0 = "/dev/pts/0";
    let s = sys(SyscallNr::FsOpen, pts0.as_ptr() as u64, pts0.len() as u64, FS_OPEN_READ | FS_OPEN_WRITE, 0, 0, 0);
    assert!(s > 0);

    // Spawn child shell with stdin/stdout/stderr redirected to PTY slave.
    let desc = SpawnExDesc {
        path_ptr: sh_path.as_ptr() as u64,
        path_len: sh_path.len() as u64,
        argv_ptr: 0,
        argv_len: 0,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: s as u32,
        stdout_h: s as u32,
        stderr_h: s as u32,
    };
    let child_pid_rc = sys(SyscallNr::TaskSpawnEx, (&desc as *const SpawnExDesc) as u64, 0, 0, 0, 0, 0);
    assert!(child_pid_rc >= 2);
    let child_pid = child_pid_rc as u32;
    assert_ne!(child_pid, parent_pid);

    // Parent closes its own `s` ref — child's inherited stdio PTY caps keep slave alive!
    assert_eq!(sys(SyscallNr::FsClose, s as u64, 0, 0, 0, 0, 0), 0);

    // Switch CPU 0 to child and verify TaskGetStdio -> STDIO_KIND_PTY + TIOCSCTTY/TIOCSPGRP.
    {
        let mut sched = SCHEDULER.lock();
        sched.yield_current();
        let slot = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(slot).unwrap().pid.0, child_pid);
    }
    let mut slots = [StdioSlotDesc::empty(); 3];
    assert_eq!(
        sys(
            SyscallNr::TaskGetStdio,
            slots.as_mut_ptr() as u64,
            core::mem::size_of::<[StdioSlotDesc; 3]>() as u64,
            0,
            0,
            0,
            0
        ),
        0
    );
    for slot in &slots {
        assert_eq!(slot.kind, STDIO_KIND_PTY);
        assert_ne!(slot.cap_id, 0);
    }
    assert_eq!(sys(SyscallNr::FsIoctl, slots[0].cap_id as u64, TIOCSCTTY as u64, 0, 0, 0, 0), 0);
    assert_eq!(
        sys(SyscallNr::FsIoctl, slots[0].cap_id as u64, TIOCSPGRP as u64, (&child_pid as *const u32) as u64, 0, 0, 0),
        0
    );

    // Child writes prompt to PTY stdout.
    assert_eq!(sys(SyscallNr::FsWrite, slots[1].cap_id as u64, b"$ ".as_ptr() as u64, 2, 0, 0, 0), 2);

    // Switch back to parent (`sshd` / VS Code host).
    {
        let mut sched = SCHEDULER.lock();
        sched.yield_current();
        let slot = sched.pick_next(0).unwrap();
        assert_eq!(sched.task(slot).unwrap().pid.0, parent_pid);
    }

    // Verify TIOCGWINSZ default 24x80 -> TIOCSWINSZ(48x160) updates size + records SIGWINCH WITHOUT killing child!
    let mut ws = Winsize::default_pty();
    assert_eq!(sys(SyscallNr::FsIoctl, m as u64, TIOCGWINSZ as u64, (&mut ws as *mut Winsize) as u64, 0, 0, 0), 0);
    assert_eq!((ws.ws_row, ws.ws_col), (24, 80));

    let new_ws = Winsize {
        ws_row: 48,
        ws_col: 160,
        ws_xpixel: 1280,
        ws_ypixel: 768,
    };
    assert_eq!(sys(SyscallNr::FsIoctl, m as u64, TIOCSWINSZ as u64, (&new_ws as *const Winsize) as u64, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsIoctl, m as u64, TIOCGWINSZ as u64, (&mut ws as *mut Winsize) as u64, 0, 0, 0), 0);
    assert_eq!(ws, new_ws);
    let child_state = {
        let sched = SCHEDULER.lock();
        sched
            .find_by_pid(kernel_core::sched::Pid(child_pid))
            .and_then(|i| sched.task(i).map(|t| t.state))
    };
    assert!(
        !matches!(child_state, Some(TaskState::Exited(_))),
        "SIGWINCH must NOT kill the foreground process!"
    );

    // Master reads child's prompt "$ ".
    let mut mbuf = [0u8; 32];
    let mn = sys(SyscallNr::FsRead, m as u64, mbuf.as_mut_ptr() as u64, mbuf.len() as u64, 0, 0, 0);
    assert_eq!(&mbuf[..mn as usize], b"$ ");

    // Master sends Ctrl+C (`0x03`, VINTR) with ISIG enabled -> echoes `^C\r\n` and terminates `child_pid` with `-2` (SIGINT)!
    assert_eq!(sys(SyscallNr::FsWrite, m as u64, b"\x03".as_ptr() as u64, 1, 0, 0, 0), 1);
    assert_eq!(sys(SyscallNr::TaskWait, child_pid as u64, 0, 0, 0, 0, 0), -2);

    let mn_sig = sys(SyscallNr::FsRead, m as u64, mbuf.as_mut_ptr() as u64, mbuf.len() as u64, 0, 0, 0);
    assert_eq!(&mbuf[..mn_sig as usize], b"^C\r\n");

    // Once child exited, all slave refs are 0 -> master read hits EOF (0)!
    assert_eq!(sys(SyscallNr::FsRead, m as u64, mbuf.as_mut_ptr() as u64, mbuf.len() as u64, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, m as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(PTY_TABLE.lock().active_count(), 0);
}

#[test]
fn pty_epoll_readiness_fionread_and_hup_on_peer_close() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = Harness::new();

    let ptmx = "/dev/ptmx";
    let m = sys(SyscallNr::FsOpen, ptmx.as_ptr() as u64, ptmx.len() as u64, FS_OPEN_READ | FS_OPEN_WRITE, 0, 0, 0);
    assert!(m > 0);
    let unlock: i32 = 0;
    assert_eq!(sys(SyscallNr::FsIoctl, m as u64, TIOCSPTLCK as u64, (&unlock as *const i32) as u64, 0, 0, 0), 0);
    let pts0 = "/dev/pts/0";
    let s = sys(SyscallNr::FsOpen, pts0.as_ptr() as u64, pts0.len() as u64, FS_OPEN_READ | FS_OPEN_WRITE, 0, 0, 0);
    assert!(s > 0);

    let ep = sys(SyscallNr::EpollCreate, 0, 0, 0, 0, 0, 0);
    assert!(ep > 0);
    let ev = EpollEvent {
        events: EPOLLIN,
        _pad: 0,
        data: 0x55AA,
    };
    assert_eq!(
        sys(SyscallNr::EpollCtl, ep as u64, EPOLL_CTL_ADD as u64, m as u64, (&ev as *const EpollEvent) as u64, 0, 0),
        0
    );

    let mut ready = [EpollEvent::empty(); 2];
    assert_eq!(sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, 0, 0, 0), 0);

    // Slave writes "ping\n" -> master sees EPOLLIN and FIONREAD == 6 ("ping\r\n").
    assert_eq!(sys(SyscallNr::FsWrite, s as u64, b"ping\n".as_ptr() as u64, 5, 0, 0, 0), 5);
    assert_eq!(sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, 0, 0, 0), 1);
    assert_eq!(ready[0].data, 0x55AA);
    assert_ne!(ready[0].events & EPOLLIN, 0);
    assert_eq!(ready[0].events & EPOLLHUP, 0);

    let mut fion: u32 = 0;
    assert_eq!(sys(SyscallNr::FsIoctl, m as u64, FIONREAD as u64, (&mut fion as *mut u32) as u64, 0, 0, 0), 0);
    assert_eq!(fion, 6);

    let mut mbuf = [0u8; 16];
    assert_eq!(sys(SyscallNr::FsRead, m as u64, mbuf.as_mut_ptr() as u64, mbuf.len() as u64, 0, 0, 0), 6);
    assert_eq!(&mbuf[..6], b"ping\r\n");
    assert_eq!(sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, 0, 0, 0), 0);

    // Slave closes -> master sees EPOLLHUP immediately!
    assert_eq!(sys(SyscallNr::FsClose, s as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::EpollWait, ep as u64, ready.as_mut_ptr() as u64, 2, 0, 0, 0), 1);
    assert_ne!(ready[0].events & EPOLLHUP, 0);

    assert_eq!(sys(SyscallNr::FsClose, ep as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, m as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(PTY_TABLE.lock().active_count(), 0);
}
