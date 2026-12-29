//! Integration tests for `SyscallNr::FsFlock` (`128`), `SyscallNr::FsLink` (`129`),
//! and atomic `FS_OPEN_CREATE | FS_OPEN_EXCL` (`Errno::Exist`) in `kernel-core`.

extern crate alloc;

use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sandbox::{ConsentPolicy, SandboxContext};
use kernel_core::sched::{CoreTopology, KernelSchedCtx};
use kernel_core::state::{
    SCHEDULER, clear_runtime_test_pointers, configure_runtime_for_test,
};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::fs::{LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN};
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
    Errno, FS_OPEN_CREATE, FS_OPEN_EXCL, FS_OPEN_READ, FS_OPEN_WRITE, FileStat, SEEK_SET,
    SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: SpinLock<()> = SpinLock::new(());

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
        Self::new(2048)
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
        clear_ipc_tables_for_test();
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
        let mut plat = Box::new(MockPlatform::new(4096));
        let fs = DinoFs::format(&mut plat.blk, 2).unwrap();
        SCHEDULER
            .lock()
            .reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        {
            let mut sched = SCHEDULER.lock();
            let _ = sched.spawn_task(100, 4, 1, KernelSchedCtx::empty_const());
            let _ = sched.pick_next(0);
        }
        configure_runtime_for_test(
            (&mut *plat as *mut MockPlatform) as usize,
            (&mut *alloc as *mut BitmapFrameAllocator) as usize,
            hhdm,
            Some(fs),
        );
        test_set_active_pid(1);
        test_set_sandbox(SandboxContext::unrestricted_root(), "root");
        Self {
            _arena: arena,
            _alloc: alloc,
            _plat: plat,
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        clear_ipc_tables_for_test();
        SCHEDULER
            .lock()
            .reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        clear_runtime_test_pointers();
    }
}

#[test]
fn fs_flock_syscall_lock_ex_sh_nb_un_and_close_release() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();

    let path = b"/git_lock.lck";
    let fd1 = sys(
        SyscallNr::FsOpen,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    let fd2 = sys(
        SyscallNr::FsOpen,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE,
        0,
        0,
        0,
    );
    assert!(fd1 > 0 && fd2 > 0 && fd1 != fd2);

    // 1. Exclusive lock on fd1 blocks conflicting LOCK_SH | LOCK_NB and LOCK_EX | LOCK_NB on fd2
    assert_eq!(
        sys(SyscallNr::FsFlock, fd1 as u64, (LOCK_EX | LOCK_NB) as u64, 0, 0, 0, 0),
        0
    );
    assert_eq!(
        sys(SyscallNr::FsFlock, fd2 as u64, (LOCK_SH | LOCK_NB) as u64, 0, 0, 0, 0),
        Errno::Again as isize
    );
    assert_eq!(
        sys(SyscallNr::FsFlock, fd2 as u64, (LOCK_EX | LOCK_NB) as u64, 0, 0, 0, 0),
        Errno::Again as isize
    );

    // 2. Unlock fd1 -> multiple LOCK_SH readers coexist cleanly
    assert_eq!(sys(SyscallNr::FsFlock, fd1 as u64, LOCK_UN as u64, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsFlock, fd1 as u64, LOCK_SH as u64, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsFlock, fd2 as u64, LOCK_SH as u64, 0, 0, 0, 0), 0);

    // 3. Upgrade attempt while fd1 holds LOCK_SH fails with Again until fd1 closes
    assert_eq!(
        sys(SyscallNr::FsFlock, fd2 as u64, (LOCK_EX | LOCK_NB) as u64, 0, 0, 0, 0),
        Errno::Again as isize
    );
    assert_eq!(sys(SyscallNr::FsClose, fd1 as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        sys(SyscallNr::FsFlock, fd2 as u64, (LOCK_EX | LOCK_NB) as u64, 0, 0, 0, 0),
        0
    );

    // 4. Invalid ops & bad caps & sandbox enforcement
    assert_eq!(
        sys(SyscallNr::FsFlock, fd2 as u64, 0, 0, 0, 0, 0),
        Errno::Inval as isize
    );
    assert_eq!(
        sys(SyscallNr::FsFlock, fd2 as u64, 0x100, 0, 0, 0, 0),
        Errno::Inval as isize
    );
    assert_eq!(
        sys(SyscallNr::FsFlock, 0xFFFF_FFFF, LOCK_EX as u64, 0, 0, 0, 0),
        Errno::BadCap as isize
    );

    let mut restricted = SandboxContext::for_service(77, "other/", 0, false);
    restricted.consent_policy = ConsentPolicy::Denied;
    test_set_sandbox(restricted, "other");
    assert_eq!(
        sys(SyscallNr::FsFlock, fd2 as u64, LOCK_UN as u64, 0, 0, 0, 0),
        Errno::Perm as isize
    );
    test_set_sandbox(SandboxContext::unrestricted_root(), "root");

    assert_eq!(sys(SyscallNr::FsClose, fd2 as u64, 0, 0, 0, 0, 0), 0);
}

#[test]
fn fs_link_syscall_hardlink_nlink_shared_inode_and_error_cases() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();

    let dir = b"/repo";
    assert_eq!(
        sys(SyscallNr::FsMkdir, dir.as_ptr() as u64, dir.len() as u64, 0, 0, 0, 0),
        0
    );
    let src = b"/repo/blob.dat";
    let dst = b"/repo/blob.hard";
    let fd_src = sys(
        SyscallNr::FsOpen,
        src.as_ptr() as u64,
        src.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(fd_src > 0);
    let payload = b"git-object-v42";
    assert_eq!(
        sys(
            SyscallNr::FsWrite,
            fd_src as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
            0,
            0,
            0,
        ),
        payload.len() as isize
    );
    assert_eq!(sys(SyscallNr::FsClose, fd_src as u64, 0, 0, 0, 0, 0), 0);

    // 1. Create hard link `/repo/blob.dat` -> `/repo/blob.hard`
    assert_eq!(
        sys(
            SyscallNr::FsLink,
            src.as_ptr() as u64,
            src.len() as u64,
            dst.as_ptr() as u64,
            dst.len() as u64,
            0,
            0,
        ),
        0
    );

    // Read via hard link and verify shared inode mutation across both names!
    let fd_dst = sys(
        SyscallNr::FsOpen,
        dst.as_ptr() as u64,
        dst.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE,
        0,
        0,
        0,
    );
    assert!(fd_dst > 0);
    let mut rbuf = [0u8; 32];
    let n = sys(
        SyscallNr::FsRead,
        fd_dst as u64,
        rbuf.as_mut_ptr() as u64,
        rbuf.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(n, payload.len() as isize);
    assert_eq!(&rbuf[..payload.len()], payload);

    // Overwrite via `dst`, seek/read back via `src` -> must reflect shared inode update!
    let updated = b"git-shared-v99";
    assert_eq!(
        sys(SyscallNr::FsSeek, fd_dst as u64, 0, SEEK_SET as u64, 0, 0, 0),
        0
    );
    assert_eq!(
        sys(
            SyscallNr::FsWrite,
            fd_dst as u64,
            updated.as_ptr() as u64,
            updated.len() as u64,
            0,
            0,
            0,
        ),
        updated.len() as isize
    );
    assert_eq!(sys(SyscallNr::FsClose, fd_dst as u64, 0, 0, 0, 0, 0), 0);

    let fd_src2 = sys(
        SyscallNr::FsOpen,
        src.as_ptr() as u64,
        src.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd_src2 > 0);
    let n2 = sys(
        SyscallNr::FsRead,
        fd_src2 as u64,
        rbuf.as_mut_ptr() as u64,
        rbuf.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(n2, updated.len() as isize);
    assert_eq!(&rbuf[..updated.len()], updated);
    assert_eq!(sys(SyscallNr::FsClose, fd_src2 as u64, 0, 0, 0, 0, 0), 0);

    // 2. Verify nlink & inode_id directly on DinoFs (`stat_file_ex` / `nlink`) + unlink behavior
    {
        let mut blk = MemBlk::new(2048);
        let mut fs = DinoFs::format(&mut blk, 2).unwrap();
        fs.mkdir(&mut blk, "repo").unwrap();
        fs.write_file(&mut blk, "repo/a", b"abc", 0).unwrap();
        fs.link(&mut blk, "repo/a", "repo/b").unwrap();
        assert_eq!(fs.nlink("repo/a"), Some(2));
        assert_eq!(fs.nlink("repo/b"), Some(2));
        let ex_a = fs.stat_file_ex("repo/a").unwrap();
        let ex_b = fs.stat_file_ex("repo/b").unwrap();
        assert_eq!(ex_a.3, 2);
        assert_eq!(ex_a.4, ex_b.4);
        fs.unlink(&mut blk, "repo/a").unwrap();
        assert_eq!(fs.nlink("repo/b"), Some(1));
    }

    // 3. Unlink `src` via syscall -> `dst` remains intact!
    assert_eq!(
        sys(SyscallNr::FsUnlink, src.as_ptr() as u64, src.len() as u64, 0, 0, 0, 0),
        0
    );
    let mut stat_out = FileStat {
        size_bytes: 0,
        crc32c: 0,
        kind: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::FsStat,
            dst.as_ptr() as u64,
            dst.len() as u64,
            &mut stat_out as *mut FileStat as u64,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(stat_out.size_bytes, updated.len() as u64);

    // 4. Error cases: EEXIST (same path & existing path), EISDIR (directory source), ENOENT, EPERM
    assert_eq!(
        sys(
            SyscallNr::FsLink,
            dst.as_ptr() as u64,
            dst.len() as u64,
            dst.as_ptr() as u64,
            dst.len() as u64,
            0,
            0,
        ),
        Errno::Exist as isize
    );
    let dir_link = b"/repo/dir_link";
    assert_eq!(
        sys(
            SyscallNr::FsLink,
            dir.as_ptr() as u64,
            dir.len() as u64,
            dir_link.as_ptr() as u64,
            dir_link.len() as u64,
            0,
            0,
        ),
        Errno::IsDir as isize
    );
    let missing = b"/repo/missing";
    let new_link = b"/repo/new_link";
    assert_eq!(
        sys(
            SyscallNr::FsLink,
            missing.as_ptr() as u64,
            missing.len() as u64,
            new_link.as_ptr() as u64,
            new_link.len() as u64,
            0,
            0,
        ),
        Errno::NoEnt as isize
    );

    let mut ro_sandbox = SandboxContext::for_service(78, "readonly/", 0, false);
    ro_sandbox.add_path_prefix("repo/");
    ro_sandbox.consent_policy = ConsentPolicy::Denied;
    test_set_sandbox(ro_sandbox, "ro");
    // `repo/` was only readable via `for_service` unless writable; verify denied write returns Perm!
    let forbidden = b"/forbidden/link";
    assert_eq!(
        sys(
            SyscallNr::FsLink,
            dst.as_ptr() as u64,
            dst.len() as u64,
            forbidden.as_ptr() as u64,
            forbidden.len() as u64,
            0,
            0,
        ),
        Errno::Perm as isize
    );
}

#[test]
fn fs_open_excl_is_atomic_and_returns_eexist() {
    let _g = TEST_LOCK.lock();
    let _h = Harness::new();

    let lock_path = b"/index.lock";
    // First O_CREAT | O_EXCL atomically creates and commits 0-byte `/index.lock`
    let fd1 = sys(
        SyscallNr::FsOpen,
        lock_path.as_ptr() as u64,
        lock_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE | FS_OPEN_EXCL,
        0,
        0,
        0,
    );
    assert!(fd1 > 0, "first atomic O_CREAT|O_EXCL must succeed, got {fd1}");

    // Competing O_CREAT | O_EXCL BEFORE any write or close MUST immediately return Errno::Exist (-17)
    let fd_dup = sys(
        SyscallNr::FsOpen,
        lock_path.as_ptr() as u64,
        lock_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE | FS_OPEN_EXCL,
        0,
        0,
        0,
    );
    assert_eq!(fd_dup, Errno::Exist as isize);

    // Without FS_OPEN_EXCL, opening existing file succeeds
    let fd_plain = sys(
        SyscallNr::FsOpen,
        lock_path.as_ptr() as u64,
        lock_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(fd_plain > 0);
    assert_eq!(sys(SyscallNr::FsClose, fd1 as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, fd_plain as u64, 0, 0, 0, 0, 0), 0);

    // Unlink -> O_CREAT | O_EXCL succeeds again
    assert_eq!(
        sys(
            SyscallNr::FsUnlink,
            lock_path.as_ptr() as u64,
            lock_path.len() as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let fd_recreated = sys(
        SyscallNr::FsOpen,
        lock_path.as_ptr() as u64,
        lock_path.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE | FS_OPEN_EXCL,
        0,
        0,
        0,
    );
    assert!(fd_recreated > 0);
    assert_eq!(sys(SyscallNr::FsClose, fd_recreated as u64, 0, 0, 0, 0, 0), 0);
}
