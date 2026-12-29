//! Extracted self-hosting syscall integration test (`Test 4` from former `src/tests.rs`).

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicIsize, AtomicU64, Ordering};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::pipe::PipeTable;
use kernel_core::sched::{CoreTopology, KernelSchedCtx};
use kernel_core::state::{
    clear_runtime_test_pointers, configure_runtime_for_test, test_find_demand_vma,
};
use kernel_core::sync::SpinLock;
use kernel_core::user_elf::{EM_X86_64, PT_LOAD};
use kernel_core::{
    FaultHandlerConfig, PIPES, SCHEDULER, active_fault_handler, complete_user_thread,
    record_child_exit, syscall_dispatch,
};
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{
    Errno, FS_OPEN_CREATE, FS_OPEN_READ, FS_OPEN_WRITE, FileStat, PROT_R, PROT_W, PROT_X,
    SEEK_CUR, SEEK_END, SEEK_SET, SpawnExDesc, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static MOCK_TICKS: AtomicU64 = AtomicU64::new(0);
static MOCK_ENTER_EXIT_CODE: AtomicIsize = AtomicIsize::new(0);
static MOCK_PT_STORAGE: SpinLock<Vec<(u64, PhysAddr)>> = SpinLock::new(Vec::new());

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
        va: VirtAddr,
        pa: PhysAddr,
        _flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let mut tbl = MOCK_PT_STORAGE.lock();
        if tbl.iter().any(|(v, _)| *v == va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        tbl.push((va.as_u64(), pa));
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let mut tbl = MOCK_PT_STORAGE.lock();
        let pos = tbl
            .iter()
            .position(|(v, _)| *v == va.as_u64())
            .ok_or(HalError::NotMapped)?;
        Ok(tbl.remove(pos).1)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        MOCK_PT_STORAGE
            .lock()
            .iter()
            .find(|(v, _)| *v == va.as_u64())
            .map(|(_, pa)| *pa)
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
        MOCK_ENTER_EXIT_CODE.load(Ordering::Relaxed)
    }
    fn exit_userspace(_exit_code: isize) -> ! {
        loop {}
    }
    fn timer_ticks() -> u64 {
        MOCK_TICKS.load(Ordering::Relaxed)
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
    fn halt_once() {
        MOCK_TICKS.fetch_add(1, Ordering::Relaxed);
    }
    fn halt_loop() -> ! {
        loop {}
    }
    fn spin_hint() {}
}

struct MockInfo;
impl PlatformInfo for MockInfo {
    const MACHINE_ID: &'static str = "test-machine";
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
    const VPP_ENABLED: bool = true;
    const PROTOCOL_STUDIO_ENABLED: bool = true;
    const LOOM_ENABLED: bool = true;
}

struct MemRwBlockDev {
    sectors: Vec<[u8; 512]>,
}

impl MemRwBlockDev {
    fn new(num_sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; num_sectors],
        }
    }
}

impl BlockDevice for MemRwBlockDev {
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
    blk: MemRwBlockDev,
}

impl MockPlatform {
    fn new_for_test() -> Self {
        Self {
            blk: MemRwBlockDev::new(2048),
        }
    }
}

impl PlatformDevices for MockPlatform {
    type Info = MockInfo;
    type BootBlock = MemRwBlockDev;

    fn init(_boot_info: &BootInfo) -> Self {
        Self::new_for_test()
    }
    fn write_console(&mut self, _s: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.blk)
    }
}


fn build_minimal_x86_64_elf(entry: u64) -> Vec<u8> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Ehdr {
        e_ident: [u8; 16],
        e_type: u16,
        e_machine: u16,
        e_version: u32,
        e_entry: u64,
        e_phoff: u64,
        e_shoff: u64,
        e_flags: u32,
        e_ehsize: u16,
        e_phentsize: u16,
        e_phnum: u16,
        e_shentsize: u16,
        e_shnum: u16,
        e_shstrndx: u16,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Phdr {
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_paddr: u64,
        p_filesz: u64,
        p_memsz: u64,
        p_align: u64,
    }
    let ehdr_sz = core::mem::size_of::<Ehdr>();
    let phdr_sz = core::mem::size_of::<Phdr>();
    let payload = [0x90u8; 16];
    let mut out = vec![0u8; ehdr_sz + phdr_sz + payload.len()];
    let mut ident = [0u8; 16];
    ident[0..4].copy_from_slice(b"\x7fELF");
    ident[4] = 2;
    ident[5] = 1;
    let ehdr = Ehdr {
        e_ident: ident,
        e_type: 2,
        e_machine: EM_X86_64,
        e_version: 1,
        e_entry: entry,
        e_phoff: ehdr_sz as u64,
        e_shoff: 0,
        e_flags: 0,
        e_ehsize: ehdr_sz as u16,
        e_phentsize: phdr_sz as u16,
        e_phnum: 1,
        e_shentsize: 0,
        e_shnum: 0,
        e_shstrndx: 0,
    };
    let phdr = Phdr {
        p_type: PT_LOAD,
        p_flags: 5, // PF_R | PF_X
        p_offset: (ehdr_sz + phdr_sz) as u64,
        p_vaddr: entry,
        p_paddr: 0,
        p_filesz: payload.len() as u64,
        p_memsz: payload.len() as u64,
        p_align: 4096,
    };
    unsafe {
        core::ptr::write_unaligned(out.as_mut_ptr() as *mut Ehdr, ehdr);
        core::ptr::write_unaligned(out.as_mut_ptr().add(ehdr_sz) as *mut Phdr, phdr);
    }
    out[ehdr_sz + phdr_sz..].copy_from_slice(&payload);
    out
}

#[test]
fn self_hosting_syscalls_seek_truncate_cwd_pipes_threads_spawn_ex_vmo_map_file_and_fault_handler() {
    MOCK_TICKS.store(1, Ordering::Relaxed);
    MOCK_ENTER_EXIT_CODE.store(42, Ordering::Relaxed);
    MOCK_PT_STORAGE.lock().clear();

    #[repr(align(4096))]
    struct Arena([u8; 128 * 4096]);
    let mut arena = alloc::boxed::Box::new(Arena([0u8; 128 * 4096]));
    let hhdm = arena.0.as_mut_ptr() as u64;
    let regions = [MemoryRegion {
        base: 4096,
        len: 120 * 4096,
        kind: MemoryKind::Usable,
        _pad: 0,
    }];
    let mut frame_alloc = unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() };
    let mut plat = MockPlatform::new_for_test();
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();

    // Seed an executable binary for TaskSpawnEx testing
    let elf_bin = build_minimal_x86_64_elf(0x0040_0000);
    fs.mkdir(&mut plat.blk, "bin").unwrap();
    fs.write_file(&mut plat.blk, "bin/hello", &elf_bin, 0)
        .unwrap();

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(4, 0b0001, 0b1110, true));
        let _ = sched.spawn_task(100, 4, 0xF, KernelSchedCtx::empty_const());
        let _ = sched.pick_next(0);
    }
    {
        *PIPES.lock() = PipeTable::new();
    }
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut frame_alloc as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    // 1. FsGetCwd (defaults to "/") + FsMkdir + FsChdir (relative, "..", error cases)
    let mut cwd_buf = [0u8; 64];
    let n = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsGetCwd as u64,
        cwd_buf.as_mut_ptr() as u64,
        cwd_buf.len() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(n, 1);
    assert_eq!(&cwd_buf[..1], b"/");

    let work_dir = b"work";
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsMkdir as u64,
            work_dir.as_ptr() as u64,
            work_dir.len() as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let sub_dir = b"/work/sub";
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsMkdir as u64,
            sub_dir.as_ptr() as u64,
            sub_dir.len() as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsChdir as u64,
            work_dir.as_ptr() as u64,
            work_dir.len() as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let n2 = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsGetCwd as u64,
        cwd_buf.as_mut_ptr() as u64,
        cwd_buf.len() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(&cwd_buf[..n2 as usize], b"/work");

    // Relative chdir into "sub" -> "/work/sub", then ".." -> "/work"
    let sub_rel = b"./sub";
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsChdir as u64,
            sub_rel.as_ptr() as u64,
            sub_rel.len() as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let n3 = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsGetCwd as u64,
        cwd_buf.as_mut_ptr() as u64,
        cwd_buf.len() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(&cwd_buf[..n3 as usize], b"/work/sub");

    let dotdot = b"..";
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsChdir as u64,
            dotdot.as_ptr() as u64,
            dotdot.len() as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let n4 = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsGetCwd as u64,
        cwd_buf.as_mut_ptr() as u64,
        cwd_buf.len() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(&cwd_buf[..n4 as usize], b"/work");

    // Nonexistent directory -> NoEnt
    let missing = b"does_not_exist";
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsChdir as u64,
            missing.as_ptr() as u64,
            missing.len() as u64,
            0,
            0,
            0,
            0,
        ),
        Errno::NoEnt as isize
    );

    // 2. FsOpen (relative to CWD "/work") + FsWrite + FsSeek (SET/CUR/END) + FsRead + FsTruncate
    let rel_file = b"notes.txt";
    let fh = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        rel_file.as_ptr() as u64,
        rel_file.len() as u64,
        FS_OPEN_READ | FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(fh >= 0);

    let msg = b"0123456789ABCDEF";
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsWrite as u64,
            fh as u64,
            msg.as_ptr() as u64,
            msg.len() as u64,
            0,
            0,
            0,
        ),
        16
    );
    // SEEK_CUR with delta 0 reports current cursor (16)
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsSeek as u64,
            fh as u64,
            0,
            SEEK_CUR as u64,
            0,
            0,
            0,
        ),
        16
    );
    // SEEK_SET to 4, overwrite 4 bytes with "DINO" -> "0123DINO89ABCDEF"
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsSeek as u64,
            fh as u64,
            4,
            SEEK_SET as u64,
            0,
            0,
            0,
        ),
        4
    );
    let patch = b"DINO";
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsWrite as u64,
            fh as u64,
            patch.as_ptr() as u64,
            patch.len() as u64,
            0,
            0,
            0,
        ),
        4
    );
    // SEEK_END with -6 -> offset 10 ("ABCDEF")
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsSeek as u64,
            fh as u64,
            (-6i64) as u64,
            SEEK_END as u64,
            0,
            0,
            0,
        ),
        10
    );
    let mut rbuf = [0u8; 16];
    let got = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsRead as u64,
        fh as u64,
        rbuf.as_mut_ptr() as u64,
        6,
        0,
        0,
        0,
    );
    assert_eq!(got, 6);
    assert_eq!(&rbuf[..6], b"ABCDEF");

    // Negative seek underflow -> Inval
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsSeek as u64,
            fh as u64,
            (-1i64) as u64,
            SEEK_SET as u64,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );

    // FsTruncate to 8 bytes ("0123DINO") -> verified via FsStat & FsRead
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsTruncate as u64,
            fh as u64,
            8,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let mut st_out = FileStat {
        size_bytes: 0,
        crc32c: 0,
        kind: 0,
    };
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsStat as u64,
            rel_file.as_ptr() as u64,
            rel_file.len() as u64,
            &mut st_out as *mut FileStat as u64,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(st_out.size_bytes, 8);
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsSeek as u64,
            fh as u64,
            0,
            SEEK_SET as u64,
            0,
            0,
            0,
        ),
        0
    );
    let got2 = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsRead as u64,
        fh as u64,
        rbuf.as_mut_ptr() as u64,
        16,
        0,
        0,
        0,
    );
    assert_eq!(got2, 8);
    assert_eq!(&rbuf[..8], b"0123DINO");

    // 3. VmoMapFile (file-backed DemandVma + mapped backing pages + W^X rejection + VmoUnmap)
    // W | X MUST be rejected with Errno::Perm
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::VmoMapFile as u64,
            fh as u64,
            0,
            4096,
            (PROT_R | PROT_W | PROT_X) as u64,
            0,
            0,
        ),
        Errno::Perm as isize
    );
    let free_before_map = frame_alloc.free_frames();
    let mapped_va = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fh as u64,
        0,
        4096,
        PROT_R as u64,
        0,
        0,
    );
    assert!(mapped_va > 0);
    assert_eq!(frame_alloc.free_frames(), free_before_map - 1);
    {
        let vma = test_find_demand_vma(mapped_va as u64)
            .expect("VmoMapFile must register a DemandVma");
        assert_eq!(vma.flags, PROT_R);
        assert_eq!(vma.file_size, 8);
    }
    // Verify mapped physical frame contains exact file bytes + zero tail
    let pa = MockPt
        .translate(VirtAddr::new(mapped_va as u64))
        .expect("VmoMapFile page must be mapped")
        .as_u64() as usize;
    assert_eq!(&arena.0[pa..pa + 8], b"0123DINO");
    assert!(arena.0[pa + 8..pa + 4096].iter().all(|&b| b == 0));

    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            mapped_va as u64,
            4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(frame_alloc.free_frames(), free_before_map);
    assert!(test_find_demand_vma(mapped_va as u64).is_none());
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            fh as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );

    // 4. PipeCreate + FsWrite + FsRead round-trip + FsClose EOF
    let mut pipe_fds = [0u32; 2];
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::PipeCreate as u64,
            pipe_fds.as_mut_ptr() as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let [pipe_r, pipe_w] = pipe_fds;
    assert_ne!(pipe_r, 0);
    assert_ne!(pipe_w, 0);
    // Pipes are not seekable -> Inval
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsSeek as u64,
            pipe_r as u64,
            0,
            SEEK_SET as u64,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );
    let pmsg = b"clang->lld-pipe-stream";
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsWrite as u64,
            pipe_w as u64,
            pmsg.as_ptr() as u64,
            pmsg.len() as u64,
            0,
            0,
            0,
        ),
        pmsg.len() as isize
    );
    let mut pbuf = [0u8; 64];
    let pgot = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsRead as u64,
        pipe_r as u64,
        pbuf.as_mut_ptr() as u64,
        pbuf.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(pgot, pmsg.len() as isize);
    assert_eq!(&pbuf[..pmsg.len()], pmsg);

    // 5. TaskSpawnEx + TaskWait (passing redirected pipe handles + argv + envp)
    let bin_path = b"/bin/hello";
    let argv = b"hello --version";
    let envp = b"PATH=/bin\0HOME=/";
    let desc = SpawnExDesc {
        path_ptr: bin_path.as_ptr() as u64,
        path_len: bin_path.len() as u64,
        argv_ptr: argv.as_ptr() as u64,
        argv_len: argv.len() as u64,
        envp_ptr: envp.as_ptr() as u64,
        envp_len: envp.len() as u64,
        stdin_h: pipe_r,
        stdout_h: pipe_w,
        stderr_h: 0,
    };
    let child_pid = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::TaskSpawnEx as u64,
        &desc as *const SpawnExDesc as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_pid >= 2);
    // TaskWait returns child's exact exit code (42) and reaps it
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::TaskWait as u64,
            child_pid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        42
    );
    // Second TaskWait on reaped PID returns NoEnt
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::TaskWait as u64,
            child_pid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        Errno::NoEnt as isize
    );
    // TaskWait(0) reaps any exited child
    assert!(record_child_exit(99, 7));
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::TaskWait as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        ),
        7
    );

    // Close write end -> pipe read returns EOF (0), then close read end -> pipe reclaimed
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            pipe_w as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsRead as u64,
            pipe_r as u64,
            pbuf.as_mut_ptr() as u64,
            pbuf.len() as u64,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            pipe_r as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(PIPES.lock().active_count(), 0);

    // 6. ThreadCreate + ThreadJoin
    // Kernel-half entry_pc rejected with Inval
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::ThreadCreate as u64,
            0xFFFF_8000_0000_1000,
            0x0000_0000_0080_0000,
            0,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );
    let tid = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::ThreadCreate as u64,
        0x0040_1234,
        0x0080_0000,
        0x0090_0000,
        0xDEAD_BEEF,
        0,
        0,
    );
    assert!(tid > 0);
    // While running, ThreadJoin returns Again
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::ThreadJoin as u64,
            tid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        Errno::Again as isize
    );
    // Complete thread with exit value 77 -> ThreadJoin returns 77 and reaps!
    assert!(complete_user_thread(tid as u32, 77));
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::ThreadJoin as u64,
            tid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        77
    );
    // Joining already-joined TID returns NoEnt
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::ThreadJoin as u64,
            tid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        Errno::NoEnt as isize
    );

    // 7. FaultHandlerRegister
    assert_eq!(active_fault_handler(), None);
    // Kernel-half handler rejected with Inval
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FaultHandlerRegister as u64,
            0xFFFF_8000_0000_0000,
            0,
            0,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );
    // Register trampoline -> previous is 0
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FaultHandlerRegister as u64,
            0x0040_5000,
            0x0070_0000,
            0x3,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        active_fault_handler(),
        Some(FaultHandlerConfig {
            handler_va: 0x0040_5000,
            alt_stack_top: 0x0070_0000,
            fault_mask: 0x3,
        })
    );
    // Replace trampoline -> returns previous handler_va
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FaultHandlerRegister as u64,
            0x0040_6000,
            0,
            0,
            0,
            0,
            0,
        ),
        0x0040_5000
    );
    // Unregister with 0 -> returns previous handler_va and clears
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FaultHandlerRegister as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        ),
        0x0040_6000
    );
    assert_eq!(active_fault_handler(), None);

    // Clean up global pointers before stack locals drop
    clear_runtime_test_pointers();
    MOCK_ENTER_EXIT_CODE.store(0, Ordering::Relaxed);
}
