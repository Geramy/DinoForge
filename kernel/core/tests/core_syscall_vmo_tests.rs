//! Extracted scheduler timer & core syscall integration test (`Test 2` from former `src/tests.rs`).

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sandbox::SandboxContext;
use kernel_core::sched::{CoreTopology, KernelSchedCtx};
use kernel_core::state::{
    clear_runtime_test_pointers, configure_runtime_for_test, test_consent_pending_count,
    test_init_rocjitsu_accel, test_reclaim_all_dma_staging, test_reset_consent_queue,
    test_sandbox_for, test_set_topology, test_topo_counts,
};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::sec_perm::test_set_sandbox;
use kernel_core::{
    SCHEDULER, issue_consent_approval_token, on_kernel_timer_tick, syscall_dispatch,
    timer_hook_ticks,
};
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{
    CapId, CoreLeaseRequest, DeviceId, Errno, InputEventAbi, PERM_KIND_DEVICE, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static MOCK_TICKS: AtomicU64 = AtomicU64::new(0);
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
        0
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
    last_input_poll_ns: u64,
    emit_hw_btn: bool,
}

impl MockPlatform {
    fn new_for_test() -> Self {
        Self {
            blk: MemRwBlockDev::new(2048),
            last_input_poll_ns: 0,
            emit_hw_btn: false,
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
    fn poll_input_event(&mut self, now_ns: u64) -> Option<InputEventAbi> {
        // Must execute with SYSCALL_STATE released (acquiring it here verifies zero stall/deadlock).
        let _ = test_consent_pending_count();
        self.last_input_poll_ns = now_ns;
        if self.emit_hw_btn {
            self.emit_hw_btn = false;
            Some(InputEventAbi {
                kind: 10,
                a: 2,
                b: 1,
                _pad: 0,
            })
        } else {
            None
        }
    }
}


#[test]
fn timer_hook_drives_global_scheduler_and_syscalls_work_end_to_end() {
    MOCK_TICKS.store(10, Ordering::Relaxed);
    MOCK_PT_STORAGE.lock().clear();

    // Backing RAM arena for real BitmapFrameAllocator (128 pages = 512 KiB)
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
    let fs = DinoFs::format(&mut plat.blk, 2).unwrap();

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(4, 0b0001, 0b1110, true));
        let _ = sched.spawn_task(100, 4, 0xF, KernelSchedCtx::empty_const());
        let _ = sched.pick_next(0);
    }
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut frame_alloc as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );
    test_set_topology(CoreTopology::new_for_cores(4, 0b0001, 0b1110, true));
    test_init_rocjitsu_accel(hhdm);
    test_reset_consent_queue();

    // 1. Timer hook drives SCHEDULER.on_timer_tick()
    let before_hook = timer_hook_ticks();
    MOCK_TICKS.store(15, Ordering::Relaxed);
    on_kernel_timer_tick::<MockArch>();
    assert_eq!(timer_hook_ticks(), before_hook + 1);

    // 2. TaskYield & SleepNs
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::TaskYield as u64,
            0,
            0,
            0,
            0,
            0,
            0
        ),
        0
    );
    let ticks_before_sleep = MOCK_TICKS.load(Ordering::Relaxed);
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::SleepNs as u64,
            20_000_000,
            0,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert!(MOCK_TICKS.load(Ordering::Relaxed) >= ticks_before_sleep + 2);

    // 3. CoreLeaseAcquire + CoreLeaseRelease releases core in CoreTopology
    let req = CoreLeaseRequest {
        core_id: 2,
        core_class: 1,
        exclusive_nohz: 1,
        _reserved: 0,
    };
    let lease_cap = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::CoreLeaseAcquire as u64,
        &req as *const _ as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(lease_cap >= 0);
    assert_eq!(
        test_topo_counts().unwrap(),
        (1, 2, 1)
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::CoreLeaseRelease as u64,
            lease_cap as u64,
            0,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(
        test_topo_counts().unwrap(),
        (1, 3, 0)
    );
    // Double release fails with BadCap
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::CoreLeaseRelease as u64,
            lease_cap as u64,
            0,
            0,
            0,
            0,
            0
        ),
        Errno::BadCap as isize
    );

    // 4. FutexWait (mismatch -> EAGAIN, match -> blocks in SCHEDULER) + FutexWake (wakes 1)
    let futex_word = AtomicU32::new(42);
    let futex_addr = &futex_word as *const AtomicU32 as u64;
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FutexWait as u64,
            futex_addr,
            99,
            0,
            0,
            0,
            0
        ),
        Errno::Again as isize
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FutexWait as u64,
            futex_addr,
            42,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FutexWake as u64,
            futex_addr,
            1,
            0,
            0,
            0,
            0
        ),
        1
    );

    // 5. VmoCreate + VmoPinDma + VmoMap + VmoUnmap frees physical frames (zero leak!)
    let free_before = frame_alloc.free_frames();
    let vmo_cap = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::VmoCreate as u64,
        8192,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(vmo_cap >= 0);
    assert_eq!(frame_alloc.free_frames(), free_before - 2);
    let pinned_pa = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::VmoPinDma as u64,
        vmo_cap as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(pinned_pa > 0);
    let va = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        vmo_cap as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(va > 0);
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va as u64,
            8192,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(
        frame_alloc.free_frames(),
        free_before,
        "VmoUnmap MUST reclaim all unmapped physical frames back to FrameAllocator"
    );

    // 6. ChannelCreate + ChannelSend + ChannelRecv + IPC wakeup
    let mut peer_cap_raw = 0u32;
    let chan_cap = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::ChannelCreate as u64,
        &mut peer_cap_raw as *mut u32 as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(chan_cap >= 0 && peer_cap_raw != 0);
    let payload = b"ipc-hello";
    let sent_caps = [CapId(vmo_cap as u32)];
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::ChannelSend as u64,
            chan_cap as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
            sent_caps.as_ptr() as u64,
            1,
            0
        ),
        payload.len() as isize
    );
    let mut rx_buf = [0u8; 32];
    let mut rx_caps = [0u32; 4];
    let mut rx_cap_count = 0u32;
    let got = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::ChannelRecv as u64,
        peer_cap_raw as u64,
        rx_buf.as_mut_ptr() as u64,
        rx_buf.len() as u64,
        rx_caps.as_mut_ptr() as u64,
        rx_caps.len() as u64,
        &mut rx_cap_count as *mut u32 as u64,
    );
    assert_eq!(got, payload.len() as isize);
    assert_eq!(&rx_buf[..payload.len()], payload);
    assert_eq!(rx_cap_count, 1);
    assert_eq!(rx_caps[0], vmo_cap as u32);

    // 7. AccelCreateQueue allocates distinct queue IDs
    let q0 = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::AccelCreateQueue as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    let q1 = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::AccelCreateQueue as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(q0, 0);
    assert_eq!(q1, 1);

    // 8. Sandbox enforcement: FsList, FsSnapshot, SecLockVault, PermRevokeApp, and PermRequest consent queue
    let mut app_ctx =
        SandboxContext::parse_manifest(r#"allow_paths = ["apps/demo/"]"#, 1000, |_| None);
    app_ctx.allow_net = false;
    test_set_sandbox(app_ctx, "demo");

    let mut list_buf = [0u8; 256];
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsList as u64,
            list_buf.as_mut_ptr() as u64,
            list_buf.len() as u64,
            0,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );
    let snap = b"evil-snap";
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsSnapshot as u64,
            snap.as_ptr() as u64,
            snap.len() as u64,
            0,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::SecLockVault as u64,
            1000,
            0,
            0,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );
    let app_id = b"demo";
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::PermRevokeApp as u64,
            app_id.as_ptr() as u64,
            app_id.len() as u64,
            0,
            0,
            0,
            0
        ),
        Errno::Perm as isize
    );

    // PermRequest without pre-existing grant or approval token MUST queue Pending (EAGAIN), NEVER silently grant!
    let r_pending = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::PermRequest as u64,
        app_id.as_ptr() as u64,
        app_id.len() as u64,
        PERM_KIND_DEVICE as u64,
        1,
        0,
        0,
    );
    assert_eq!(r_pending, Errno::Again as isize);
    assert_eq!(test_consent_pending_count(), 1);
    assert!(!test_sandbox_for(1).allows_device(DeviceId(1)));

    // Explicit single-use user-approval token succeeds and activates the grant!
    let tok = issue_consent_approval_token("demo", PERM_KIND_DEVICE, 1, "").unwrap();
    let r_approved = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::PermRequest as u64,
        app_id.as_ptr() as u64,
        app_id.len() as u64,
        PERM_KIND_DEVICE as u64,
        1,
        0,
        tok,
    );
    assert_eq!(r_approved, 1);
    assert!(test_sandbox_for(1).allows_device(DeviceId(1)));

    // Clean up global pointers before stack locals drop
    // 9. InputPoll passes A::now_ns() to PlatformDevices::poll_input_event with SYSCALL_STATE released
    plat.emit_hw_btn = true;
    MOCK_TICKS.store(123, Ordering::Relaxed);
    let mut ev_out = InputEventAbi {
        kind: 0,
        a: 0,
        b: 0,
        _pad: 0,
    };
    let rc_in = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::InputPoll as u64,
        &mut ev_out as *mut InputEventAbi as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(rc_in, 1);
    assert_eq!(ev_out.kind, 10);
    assert_eq!(ev_out.a, 2);
    assert_eq!(ev_out.b, 1);
    assert_eq!(plat.last_input_poll_ns, MockArch::now_ns());

    test_reclaim_all_dma_staging(4096);
    clear_runtime_test_pointers();

    // Verify virtual `/proc/bootdiag` and `/proc/bootlog` remain readable even when DinoFS is unmounted.
    test_set_sandbox(SandboxContext::unrestricted_root(), "init");
    kernel_hal::boot_log::reset_for_test();
    kernel_hal::boot_log::append_diag(b"[bootdiag] dinofs ok=false pre_pop=false\n");
    kernel_hal::boot_log::append_kernel(b"[kernel] unmounted diag test\n");
    let diag_path = b"/proc/bootdiag";
    let cap_ro = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        diag_path.as_ptr() as u64,
        diag_path.len() as u64,
        runtime_abi::syscall::FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(cap_ro > 0, "open /proc/bootdiag must succeed when DinoFS unmounted");
    let mut out = [0u8; 128];
    let n = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsRead as u64,
        cap_ro as u64,
        out.as_mut_ptr() as u64,
        out.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(
        core::str::from_utf8(&out[..n as usize]).unwrap(),
        "[bootdiag] dinofs ok=false pre_pop=false\n"
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            cap_ro as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    // Writing to /proc/bootdiag must be rejected with EPERM.
    let cap_wr = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        diag_path.as_ptr() as u64,
        diag_path.len() as u64,
        runtime_abi::syscall::FS_OPEN_WRITE,
        0,
        0,
        0,
    );
    assert_eq!(cap_wr, Errno::Perm as isize);
}
