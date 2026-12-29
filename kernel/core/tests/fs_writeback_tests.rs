//! Regression tests for immediate `fstat(fd)` after `open(O_WRONLY | O_CREAT)` and
//! bounded kernel writeback buffering eliminating `handle_fs_write` CoW amplification.

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sandbox::SandboxContext;
use kernel_core::sched::CoreTopology;
use kernel_core::state::{
    SCHEDULER, clear_runtime_test_pointers, configure_runtime_for_test,
    test_syscall_state_unlocked,
};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::ipc::{clear_ipc_tables_for_test, test_set_active_pid};
use kernel_core::syscall::sec_perm::test_set_sandbox;
use kernel_core::syscall::syscall_dispatch;
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{
    FS_MODE_VALID, FS_OPEN_CREATE, FS_OPEN_READ, FS_OPEN_TRUNC, FS_OPEN_WRITE, FileStat, PROT_R,
    SEEK_CUR, SEEK_END, SEEK_SET, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: SpinLock<()> = SpinLock::new(());
static WRITE_SECTOR_CALLS: AtomicUsize = AtomicUsize::new(0);
static FLUSH_CALLS: AtomicUsize = AtomicUsize::new(0);
static IO_CALLBACKS: AtomicUsize = AtomicUsize::new(0);
static SYSCALL_LOCK_HELD_IN_IO: AtomicBool = AtomicBool::new(false);
static CHECK_SYSCALL_LOCK_IN_IO: AtomicBool = AtomicBool::new(false);

fn record_io_callback() {
    IO_CALLBACKS.fetch_add(1, Ordering::Relaxed);
    if CHECK_SYSCALL_LOCK_IN_IO.load(Ordering::Relaxed) && !test_syscall_state_unlocked() {
        SYSCALL_LOCK_HELD_IN_IO.store(true, Ordering::Relaxed);
    }
}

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

struct MockInfo;
impl PlatformInfo for MockInfo {
    const MACHINE_ID: &'static str = "test-machine";
    const TARGET_CPU: &'static str = "test-cpu";
    const NUM_CORES: usize = 1;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 1;
    const USER_CORES_MASK: u64 = 1;
    const ALLOW_EXCLUSIVE_PINNING: bool = false;
    const REBAR_SPARSE_APERTURE: bool = false;
    const VIRTUAL_MMIO_BRIDGE: bool = false;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct CountingMemBlk {
    sectors: Vec<[u8; 512]>,
}

impl CountingMemBlk {
    fn new(num_sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; num_sectors],
        }
    }
}

impl BlockDevice for CountingMemBlk {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        self.sectors.len() as u64
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        record_io_callback();
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        buf[..512].copy_from_slice(&self.sectors[idx]);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        record_io_callback();
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        WRITE_SECTOR_CALLS.fetch_add(1, Ordering::Relaxed);
        self.sectors[idx].copy_from_slice(&buf[..512]);
        Ok(())
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        record_io_callback();
        if !buf.len().is_multiple_of(512) {
            return Err(HalError::InvalidAlignment);
        }
        let n = buf.len() / 512;
        let start = lba as usize;
        if start + n > self.sectors.len() {
            return Err(HalError::InvalidAlignment);
        }
        for i in 0..n {
            buf[i * 512..(i + 1) * 512].copy_from_slice(&self.sectors[start + i]);
        }
        Ok(())
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        record_io_callback();
        if !buf.len().is_multiple_of(512) {
            return Err(HalError::InvalidAlignment);
        }
        let n = buf.len() / 512;
        let start = lba as usize;
        if start + n > self.sectors.len() {
            return Err(HalError::InvalidAlignment);
        }
        WRITE_SECTOR_CALLS.fetch_add(n, Ordering::Relaxed);
        for i in 0..n {
            self.sectors[start + i].copy_from_slice(&buf[i * 512..(i + 1) * 512]);
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), HalError> {
        record_io_callback();
        FLUSH_CALLS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

struct MockPlatform {
    blk: CountingMemBlk,
}

impl MockPlatform {
    fn new(sectors: usize) -> Self {
        Self {
            blk: CountingMemBlk::new(sectors),
        }
    }
}

impl PlatformDevices for MockPlatform {
    type Info = MockInfo;
    type BootBlock = CountingMemBlk;

    fn init(_boot_info: &BootInfo) -> Self {
        Self::new(4096)
    }
    fn write_console(&mut self, _s: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.blk)
    }
}

fn sys(nr: SyscallNr, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    syscall_dispatch::<MockArch, MockPlatform>(nr as u64, a0, a1, a2, a3, a4, a5)
}

struct Harness {
    _arena: Box<[u8]>,
    _alloc: Box<BitmapFrameAllocator>,
    _plat: Box<MockPlatform>,
}

impl Harness {
    fn new() -> Self {
        Self::with_sectors(4096)
    }

    fn with_sectors(sectors: usize) -> Self {
        clear_ipc_tables_for_test();
        WRITE_SECTOR_CALLS.store(0, Ordering::Relaxed);
        FLUSH_CALLS.store(0, Ordering::Relaxed);
        IO_CALLBACKS.store(0, Ordering::Relaxed);
        SYSCALL_LOCK_HELD_IN_IO.store(false, Ordering::Relaxed);
        CHECK_SYSCALL_LOCK_IN_IO.store(false, Ordering::Relaxed);
        let arena = vec![0u8; 64 * 4096].into_boxed_slice();
        let hhdm = (arena.as_ptr() as u64 + 4095) & !4095;
        let regions = [MemoryRegion {
            base: 4096,
            len: 48 * 4096,
            kind: MemoryKind::Usable,
            _pad: 0,
        }];
        let mut alloc =
            Box::new(unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() });
        let mut plat = Box::new(MockPlatform::new(sectors));
        let fs = DinoFs::format(&mut plat.blk, 2).unwrap();
        let devs_ptr = (&mut *plat as *mut MockPlatform) as usize;
        let alloc_ptr = (&mut *alloc as *mut BitmapFrameAllocator) as usize;
        SCHEDULER
            .lock()
            .reset_with_topology(CoreTopology::new_for_cores(1, 1, 0, true));
        configure_runtime_for_test(devs_ptr, alloc_ptr, hhdm, Some(fs));
        test_set_active_pid(1);
        test_set_sandbox(SandboxContext::unrestricted_root(), "");
        Self {
            _arena: arena,
            _alloc: alloc,
            _plat: plat,
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        clear_runtime_test_pointers();
        clear_ipc_tables_for_test();
    }
}

#[test]
fn fstat_succeeds_immediately_after_open_wronly_creat_and_trunc() {
    let _guard = TEST_LOCK.lock();
    let _h = Harness::new();

    // 1. open('/tmp/f1', O_WRONLY | O_CREAT | O_TRUNC) -> immediate fstat(fd)
    let p1 = b"/tmp/f1";
    let fd1 = sys(
        SyscallNr::FsOpen,
        p1.as_ptr() as u64,
        p1.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_CREATE | FS_OPEN_TRUNC,
        0,
        0,
        0,
    );
    assert!(fd1 > 0, "open O_WRONLY|O_CREAT|O_TRUNC failed: {fd1}");

    let mut st = FileStat {
        size_bytes: 999,
        crc32c: 999,
        kind: 999,
    };
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd1 as u64,
            0,
            &mut st as *mut FileStat as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(st.kind, 1);
    assert_eq!(st.size_bytes, 0);

    // Path-based stat on the newly created empty file also succeeds immediately.
    let mut st_path = FileStat {
        size_bytes: 999,
        crc32c: 999,
        kind: 999,
    };
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            p1.as_ptr() as u64,
            p1.len() as u64,
            &mut st_path as *mut FileStat as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(st_path.kind, 1);
    assert_eq!(st_path.size_bytes, 0);

    // Write payload, check immediate fstat before close, then close and verify persistence.
    let payload = b"node-fstat-ok";
    assert_eq!(
        sys(
            SyscallNr::FsWrite,
            fd1 as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
            0,
            0,
            0
        ),
        payload.len() as isize
    );
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd1 as u64,
            0,
            &mut st as *mut FileStat as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(st.kind, 1);
    assert_eq!(st.size_bytes, payload.len() as u64);
    assert_eq!(sys(SyscallNr::FsClose, fd1 as u64, 0, 0, 0, 0, 0), 0);

    let fd_ro = sys(
        SyscallNr::FsOpen,
        p1.as_ptr() as u64,
        p1.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd_ro > 0);
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd_ro as u64,
            0,
            &mut st as *mut FileStat as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(st.size_bytes, payload.len() as u64);
    let mut rbuf = [0u8; 32];
    let n = sys(
        SyscallNr::FsRead,
        fd_ro as u64,
        rbuf.as_mut_ptr() as u64,
        rbuf.len() as u64,
        u64::MAX,
        0,
        0,
    );
    assert_eq!(n, payload.len() as isize);
    assert_eq!(&rbuf[..payload.len()], payload);
    assert_eq!(sys(SyscallNr::FsClose, fd_ro as u64, 0, 0, 0, 0, 0), 0);

    // 2. Even if devices_ptr == 0 (no backing block dev), open(O_WRONLY|O_CREAT) + fstat succeeds.
    let mut mem_blk = CountingMemBlk::new(4096);
    let mem_fs = DinoFs::format(&mut mem_blk, 2).unwrap();
    configure_runtime_for_test(0, _h._alloc.as_ref() as *const _ as usize, 0, Some(mem_fs));
    let p2 = b"/tmp/f_mem_only";
    let fd2 = sys(
        SyscallNr::FsOpen,
        p2.as_ptr() as u64,
        p2.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(fd2 > 0);
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd2 as u64,
            0,
            &mut st as *mut FileStat as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(st.kind, 1);
    assert_eq!(st.size_bytes, 0);
    assert_eq!(sys(SyscallNr::FsClose, fd2 as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn small_sequential_500_byte_writes_avoid_cow_amplification() {
    let _guard = TEST_LOCK.lock();
    let _h = Harness::new();

    let path = b"/tmp/seq_500.bin";
    let fd = sys(
        SyscallNr::FsOpen,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_CREATE | FS_OPEN_TRUNC,
        0,
        0,
        0,
    );
    assert!(fd > 0);

    let flushes_after_open = FLUSH_CALLS.load(Ordering::Relaxed);
    let sectors_after_open = WRITE_SECTOR_CALLS.load(Ordering::Relaxed);

    for i in 0..500usize {
        let byte = [(i & 0xFF) as u8];
        let w = sys(
            SyscallNr::FsWrite,
            fd as u64,
            byte.as_ptr() as u64,
            1,
            0,
            0,
            0,
        );
        assert_eq!(w, 1);
    }

    // Zero disk flushes or sector rewrites during the 500x 1-byte writes!
    assert_eq!(
        FLUSH_CALLS.load(Ordering::Relaxed),
        flushes_after_open,
        "500x 1B writes must not trigger per-write DinoFS CoW flushes"
    );
    assert_eq!(
        WRITE_SECTOR_CALLS.load(Ordering::Relaxed),
        sectors_after_open,
        "500x 1B writes must not trigger per-write sector rewrites"
    );

    let mut st = FileStat {
        size_bytes: 0,
        crc32c: 0,
        kind: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd as u64,
            0,
            &mut st as *mut FileStat as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(st.size_bytes, 500);
    assert_eq!(
        sys(SyscallNr::FsSeek, fd as u64, 0, SEEK_CUR as u64, 0, 0, 0),
        500
    );
    assert_eq!(
        sys(SyscallNr::FsSeek, fd as u64, 0, SEEK_END as u64, 0, 0, 0),
        500
    );

    assert_eq!(sys(SyscallNr::FsClose, fd as u64, 0, 0, 0, 0, 0), 0);

    // Single CoW commit happens on close (2 barrier flushes, vs 1000 previously).
    let flushes_after_close = FLUSH_CALLS.load(Ordering::Relaxed);
    assert!(
        flushes_after_close > flushes_after_open && flushes_after_close <= flushes_after_open + 4,
        "unexpected close flush delta: before={flushes_after_open} after={flushes_after_close}"
    );

    // Re-open read-only and verify all 500 bytes persisted faithfully to DinoFS.
    let fd_ro = sys(
        SyscallNr::FsOpen,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd_ro > 0);
    let mut got = [0u8; 500];
    let n = sys(
        SyscallNr::FsRead,
        fd_ro as u64,
        got.as_mut_ptr() as u64,
        got.len() as u64,
        u64::MAX,
        0,
        0,
    );
    assert_eq!(n, 500);
    for (idx, &b) in got.iter().enumerate() {
        assert_eq!(b, (idx & 0xFF) as u8, "mismatch at byte {idx}");
    }
    assert_eq!(sys(SyscallNr::FsClose, fd_ro as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn writeback_cache_coherency_across_pread_truncate_rename_unlink_and_lru_eviction() {
    let _guard = TEST_LOCK.lock();
    let _h = Harness::new();

    // 1. pread / truncate / O_TRUNC coherency on buffered writes
    let path = b"/tmp/coherent.dat";
    let fd = sys(
        SyscallNr::FsOpen,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(fd > 0);
    let msg = b"ABCDEFGHIJ";
    assert_eq!(
        sys(
            SyscallNr::FsWrite,
            fd as u64,
            msg.as_ptr() as u64,
            msg.len() as u64,
            0,
            0,
            0
        ),
        10
    );
    // pread at offset 4 before close reads uncommitted buffered bytes
    let mut slice = [0u8; 4];
    assert_eq!(
        sys(
            SyscallNr::FsRead,
            fd as u64,
            slice.as_mut_ptr() as u64,
            4,
            4,
            0,
            0
        ),
        4
    );
    assert_eq!(&slice, b"EFGH");

    // Truncate to 6 bytes and check fstat + seek + read
    assert_eq!(sys(SyscallNr::FsTruncate, fd as u64, 6, 0, 0, 0, 0), 0);
    let mut st = FileStat {
        size_bytes: 0,
        crc32c: 0,
        kind: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd as u64,
            0,
            &mut st as *mut FileStat as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(st.size_bytes, 6);
    assert_eq!(sys(SyscallNr::FsSeek, fd as u64, 0, SEEK_SET as u64, 0, 0, 0), 0);
    let mut out6 = [0u8; 10];
    assert_eq!(
        sys(
            SyscallNr::FsRead,
            fd as u64,
            out6.as_mut_ptr() as u64,
            out6.len() as u64,
            u64::MAX,
            0,
            0
        ),
        6
    );
    assert_eq!(&out6[..6], b"ABCDEF");

    // Rename while still buffered -> flushes dirty buffer before rename so new path has exact data
    let dst = b"/tmp/coherent_renamed.dat";
    assert_eq!(
        sys(
            SyscallNr::FsRename,
            path.as_ptr() as u64,
            path.len() as u64,
            dst.as_ptr() as u64,
            dst.len() as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(sys(SyscallNr::FsClose, fd as u64, 0, 0, 0, 0, 0), 0);

    let fd_r = sys(
        SyscallNr::FsOpen,
        dst.as_ptr() as u64,
        dst.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd_r > 0);
    let mut rbuf = [0u8; 16];
    assert_eq!(
        sys(
            SyscallNr::FsRead,
            fd_r as u64,
            rbuf.as_mut_ptr() as u64,
            rbuf.len() as u64,
            u64::MAX,
            0,
            0
        ),
        6
    );
    assert_eq!(&rbuf[..6], b"ABCDEF");
    assert_eq!(sys(SyscallNr::FsClose, fd_r as u64, 0, 0, 0, 0, 0), 0);

    // Re-open with O_TRUNC -> immediate fstat reports size 0 without disk roundtrip
    let fd_tr = sys(
        SyscallNr::FsOpen,
        dst.as_ptr() as u64,
        dst.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_TRUNC,
        0,
        0,
        0,
    );
    assert!(fd_tr > 0);
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd_tr as u64,
            0,
            &mut st as *mut FileStat as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(st.size_bytes, 0);
    assert_eq!(sys(SyscallNr::FsClose, fd_tr as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        sys(SyscallNr::FsUnlink, dst.as_ptr() as u64, dst.len() as u64, 0, 0, 0, 0),
        0
    );

    // 2. Bounded LRU eviction across 40 concurrently open dirty files (> WRITE_CACHE_MAX_FILES = 32)
    let mut open_fds = Vec::new();
    for idx in 0..40u8 {
        let fname = format!("/tmp/lru_{idx}.txt");
        let f = sys(
            SyscallNr::FsOpen,
            fname.as_ptr() as u64,
            fname.len() as u64,
            FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
            0,
            0,
            0,
        );
        assert!(f > 0, "open failed for {fname}: {f}");
        let val = [b'A' + (idx % 26); 8];
        assert_eq!(
            sys(SyscallNr::FsWrite, f as u64, val.as_ptr() as u64, 8, 0, 0, 0),
            8
        );
        open_fds.push((f, idx));
    }
    for (f, idx) in open_fds {
        assert_eq!(sys(SyscallNr::FsSeek, f as u64, 0, SEEK_SET as u64, 0, 0, 0), 0);
        let mut check = [0u8; 8];
        assert_eq!(
            sys(SyscallNr::FsRead, f as u64, check.as_mut_ptr() as u64, 8, u64::MAX, 0, 0),
            8
        );
        assert_eq!(check, [b'A' + (idx % 26); 8]);
        assert_eq!(sys(SyscallNr::FsClose, f as u64, 0, 0, 0, 0, 0), 0);
    }
}

#[test]
fn fs_open_mode_and_chmod_fchmod_preserve_0600_mode() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();

    // 1. Default open without FS_MODE_VALID leaves st.kind == 1 and mode_out == 0o755.
    let def_path = b"/tmp/default_mode";
    let fd_def = sys(
        SyscallNr::FsOpen,
        def_path.as_ptr() as u64,
        def_path.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(fd_def > 0);
    let mut st = FileStat {
        size_bytes: 0,
        crc32c: 0,
        kind: 0,
    };
    let mut mode_out = 0u32;
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd_def as u64,
            0,
            &mut st as *mut FileStat as u64,
            &mut mode_out as *mut u32 as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(st.kind, 1);
    assert_eq!(mode_out, 0o755);
    assert_eq!(sys(SyscallNr::FsClose, fd_def as u64, 0, 0, 0, 0, 0), 0);

    // 2. sshd-style O_WRONLY|O_CREAT with explicit 0o600 mode persists immediately across write/close/reopen.
    let key_path = b"/tmp/ssh_host_ed25519_key";
    let fd_key = sys(
        SyscallNr::FsOpen,
        key_path.as_ptr() as u64,
        key_path.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_CREATE,
        FS_MODE_VALID | 0o600,
        0,
        0,
    );
    assert!(fd_key > 0);
    assert_eq!(
        sys(
            SyscallNr::FsWrite,
            fd_key as u64,
            b"PRIVATE_KEY".as_ptr() as u64,
            11,
            0,
            0,
            0
        ),
        11
    );
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd_key as u64,
            0,
            &mut st as *mut FileStat as u64,
            &mut mode_out as *mut u32 as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(st.kind & 0xFFFF, 1);
    assert_ne!(st.kind >> 16, 0);
    assert_eq!((st.kind >> 16) & 0o7777, 0o600);
    assert_eq!(mode_out, 0o600);
    assert_eq!(sys(SyscallNr::FsClose, fd_key as u64, 0, 0, 0, 0, 0), 0);

    // Path stat after close (after dirty writeback flush) still reports 0o600!
    mode_out = 0;
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            key_path.as_ptr() as u64,
            key_path.len() as u64,
            &mut st as *mut FileStat as u64,
            &mut mode_out as *mut u32 as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(st.size_bytes, 11);
    assert_eq!((st.kind >> 16) & 0o7777, 0o600);
    assert_eq!(mode_out, 0o600);

    // 3. FsChmod by path updates mode to 0o640; fchmod (a1 == 0) updates open CapId even to 0o000.
    assert_eq!(
        sys(
            SyscallNr::FsChmod,
            key_path.as_ptr() as u64,
            key_path.len() as u64,
            0o640,
            0,
            0,
            0
        ),
        0
    );
    let fd_ro = sys(
        SyscallNr::FsOpen,
        key_path.as_ptr() as u64,
        key_path.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd_ro > 0);
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd_ro as u64,
            0,
            &mut st as *mut FileStat as u64,
            &mut mode_out as *mut u32 as u64,
            0,
            0
        ),
        0
    );
    assert_eq!(mode_out, 0o640);
    assert_eq!((st.kind >> 16) & 0o7777, 0o640);

    assert_eq!(sys(SyscallNr::FsChmod, fd_ro as u64, 0, 0o000, 0, 0, 0), 0);
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            fd_ro as u64,
            0,
            &mut st as *mut FileStat as u64,
            &mut mode_out as *mut u32 as u64,
            0,
            0
        ),
        0
    );
    assert_ne!(st.kind >> 16, 0, "explicit 0o000 must set bit 31 sentinel");
    assert_eq!((st.kind >> 16) & 0o7777, 0o000);
    assert_eq!(mode_out, 0o000);
    assert_eq!(sys(SyscallNr::FsClose, fd_ro as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn uncached_large_file_writes_are_o_chunk_and_never_hold_syscall_state_lock() {
    let _g = TEST_LOCK.lock();
    // 16 MiB backing store (32768 * 512B sectors) to hold a >9 MiB uncached file.
    let _h = Harness::with_sectors(32768);
    CHECK_SYSCALL_LOCK_IN_IO.store(true, Ordering::Release);

    let path = b"/tmp/scriptCache-large.bin";
    let fd = sys(
        SyscallNr::FsOpen,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_READ | FS_OPEN_CREATE | FS_OPEN_TRUNC,
        FS_MODE_VALID | 0o644,
        0,
        0,
    );
    assert!(fd > 0, "open large file failed: {fd}");

    // Exceed WRITE_CACHE_MAX_FILE_BYTES (8 MiB) in 1 MiB chunks -> transitions smoothly to direct
    // DinoFs incremental extent writes without holding SYSCALL_STATE.lock().
    let initial_mib = 9usize;
    let chunk_sz = 1024 * 1024;
    let mut expected = Vec::with_capacity(initial_mib * chunk_sz + 8 * 16384);
    for m in 0..initial_mib {
        let mut chunk = vec![0u8; chunk_sz];
        for (i, b) in chunk.iter_mut().enumerate() {
            *b = ((m * 31 + i) & 0xFF) as u8;
        }
        expected.extend_from_slice(&chunk);
        assert_eq!(
            sys(
                SyscallNr::FsWrite,
                fd as u64,
                chunk.as_ptr() as u64,
                chunk.len() as u64,
                0,
                0,
                0
            ),
            chunk.len() as isize
        );
    }

    assert!(
        !SYSCALL_LOCK_HELD_IN_IO.load(Ordering::Acquire),
        "SYSCALL_STATE.lock() was held during large file FsWrite!"
    );

    // Measure incremental writes once >8 MiB (past cache): 8x 16 KiB sequential appends +
    // 2x 512 B mid-file updates must write O(chunk) sectors, NOT 10 * 9 MiB full-file rewrites!
    WRITE_SECTOR_CALLS.store(0, Ordering::Release);
    IO_CALLBACKS.store(0, Ordering::Release);

    for step in 0..8usize {
        let mut append_buf = vec![0u8; 16 * 1024];
        for (i, b) in append_buf.iter_mut().enumerate() {
            *b = ((step * 73 + i + 5) & 0xFF) as u8;
        }
        expected.extend_from_slice(&append_buf);
        assert_eq!(
            sys(
                SyscallNr::FsWrite,
                fd as u64,
                append_buf.as_ptr() as u64,
                append_buf.len() as u64,
                0,
                0,
                0
            ),
            append_buf.len() as isize
        );
    }

    let patch_offsets = [128 * 1024usize, 5 * 1024 * 1024 + 123];
    for (pidx, &poff) in patch_offsets.iter().enumerate() {
        let patch = vec![0xA0 + pidx as u8; 512];
        expected[poff..poff + patch.len()].copy_from_slice(&patch);
        assert_eq!(
            sys(
                SyscallNr::FsSeek,
                fd as u64,
                poff as u64,
                SEEK_SET as u64,
                0,
                0,
                0
            ),
            poff as isize
        );
        assert_eq!(
            sys(
                SyscallNr::FsWrite,
                fd as u64,
                patch.as_ptr() as u64,
                patch.len() as u64,
                0,
                0,
                0
            ),
            patch.len() as isize
        );
    }

    let inc_sectors = WRITE_SECTOR_CALLS.load(Ordering::Acquire);
    let io_cbs = IO_CALLBACKS.load(Ordering::Acquire);
    assert!(io_cbs > 0, "expected block I/O callbacks for >8 MiB writes");
    assert!(
        inc_sectors < 6000,
        "10 incremental writes on 9+ MiB file wrote {inc_sectors} sectors — O(N^2) rewrite regression!"
    );
    assert!(
        !SYSCALL_LOCK_HELD_IN_IO.load(Ordering::Acquire),
        "SYSCALL_STATE.lock() was held during incremental FsWrite / FsSeek!"
    );

    // Verify full 9+ MiB contents read back intact via FsRead without holding SYSCALL_STATE.lock().
    assert_eq!(
        sys(SyscallNr::FsSeek, fd as u64, 0, SEEK_SET as u64, 0, 0, 0),
        0
    );
    let mut read_back = vec![0u8; expected.len()];
    let mut off = 0usize;
    while off < expected.len() {
        let want = (expected.len() - off).min(2 * 1024 * 1024);
        let got = sys(
            SyscallNr::FsRead,
            fd as u64,
            read_back[off..].as_mut_ptr() as u64,
            want as u64,
            0,
            0,
            0,
        );
        assert!(got > 0, "FsRead failed at off={off}: {got}");
        off += got as usize;
    }
    assert_eq!(read_back, expected);
    assert_eq!(sys(SyscallNr::FsClose, fd as u64, 0, 0, 0, 0, 0), 0);
    assert!(
        !SYSCALL_LOCK_HELD_IN_IO.load(Ordering::Acquire),
        "SYSCALL_STATE.lock() was held during FsRead or FsClose!"
    );
    CHECK_SYSCALL_LOCK_IN_IO.store(false, Ordering::Release);
}

#[test]
fn fs_read_cache_hit_releases_write_cache_before_advancing_cursor_no_abba() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();

    // Seed two dirty cached files so FsRead hits FILE_WRITE_CACHE while VmoMapFile/FsWrite/FsStat
    // concurrently exercise SYSCALL_STATE + FILE_WRITE_CACHE.
    let path_a = b"/tmp/cache_read_cursor_a";
    let fd_a = sys(
        SyscallNr::FsOpen,
        path_a.as_ptr() as u64,
        path_a.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_READ | FS_OPEN_CREATE | FS_OPEN_TRUNC,
        FS_MODE_VALID | 0o644,
        0,
        0,
    );
    assert!(fd_a > 0);
    let payload_a = vec![0x5Au8; 8192];
    assert_eq!(
        sys(
            SyscallNr::FsWrite,
            fd_a as u64,
            payload_a.as_ptr() as u64,
            payload_a.len() as u64,
            0,
            0,
            0
        ),
        payload_a.len() as isize
    );

    let path_b = b"/tmp/cache_vmo_map_b";
    let fd_b = sys(
        SyscallNr::FsOpen,
        path_b.as_ptr() as u64,
        path_b.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_READ | FS_OPEN_CREATE | FS_OPEN_TRUNC,
        FS_MODE_VALID | 0o644,
        0,
        0,
    );
    assert!(fd_b > 0);
    let payload_b = vec![0x3Cu8; 8192];
    assert_eq!(
        sys(
            SyscallNr::FsWrite,
            fd_b as u64,
            payload_b.as_ptr() as u64,
            payload_b.len() as u64,
            0,
            0,
            0
        ),
        payload_b.len() as isize
    );

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let b1 = std::sync::Arc::clone(&barrier);
    let t1 = std::thread::spawn(move || {
        let mut rbuf = [0u8; 4096];
        b1.wait();
        for _ in 0..500 {
            assert_eq!(
                sys(SyscallNr::FsSeek, fd_a as u64, 0, SEEK_SET as u64, 0, 0, 0),
                0
            );
            // Cursor-based read (a3 == u64::MAX) hitting FILE_WRITE_CACHE -> advance_read_cursor().
            let got = sys(
                SyscallNr::FsRead,
                fd_a as u64,
                rbuf.as_mut_ptr() as u64,
                rbuf.len() as u64,
                u64::MAX,
                0,
                0,
            );
            assert_eq!(got, 4096);
            assert_eq!(rbuf[0], 0x5A);
        }
    });

    let b2 = std::sync::Arc::clone(&barrier);
    let t2 = std::thread::spawn(move || {
        b2.wait();
        for i in 0..500u64 {
            let va = sys(
                SyscallNr::VmoMapFile,
                fd_b as u64,
                0,
                8192,
                PROT_R as u64,
                0,
                0,
            );
            assert!(va > 0, "VmoMapFile failed at iter {i}: {va}");
            assert_eq!(sys(SyscallNr::VmoUnmap, va as u64, 8192, 0, 0, 0, 0), 0);
            let byte = [(i & 0xFF) as u8; 1];
            assert_eq!(
                sys(SyscallNr::FsSeek, fd_b as u64, 0, SEEK_SET as u64, 0, 0, 0),
                0
            );
            assert_eq!(
                sys(
                    SyscallNr::FsWrite,
                    fd_b as u64,
                    byte.as_ptr() as u64,
                    1,
                    0,
                    0,
                    0
                ),
                1
            );
        }
    });

    t1.join().expect("reader thread panicked");
    t2.join().expect("mapper/writer thread panicked");
    assert_eq!(sys(SyscallNr::FsClose, fd_a as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, fd_b as u64, 0, 0, 0, 0, 0), 0);
}
