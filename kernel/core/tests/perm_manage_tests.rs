//! Integration tests for live `PermManage` (134) & `PermListGrants` (135) syscalls.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sandbox::SandboxContext;
use kernel_core::sched::{CoreTopology, KernelSchedCtx};
use kernel_core::state::{
    clear_runtime_test_pointers, configure_runtime_for_test,
    test_consent_pending_count, test_reset_consent_queue, test_sandbox_for,
};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::sec_perm::{test_register_process_sandbox, test_set_sandbox};
use kernel_core::{SCHEDULER, syscall_dispatch};
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::elf_sig::TrustTier;
use runtime_abi::syscall::{
    DeviceId, Errno, PERM_KIND_AUDIO, PERM_KIND_CAMERA, PERM_KIND_DEVICE, PERM_KIND_LISTEN,
    PERM_KIND_NET, PERM_KIND_PATH, PERM_OP_ALLOW, PERM_OP_DENY, PERM_OP_REMOVE_DENY,
    PERM_OP_REVOKE, PermGrantOpAbi, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static PT_STORE: SpinLock<Vec<(u64, PhysAddr)>> = SpinLock::new(Vec::new());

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
    fn map(&mut self, va: VirtAddr, pa: PhysAddr, _: PageFlags, _: PageSize, _: &mut impl FrameAllocator) -> Result<(), HalError> {
        PT_STORE.lock().push((va.as_u64(), pa));
        Ok(())
    }
    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let mut t = PT_STORE.lock();
        let i = t.iter().position(|(v, _)| *v == va.as_u64()).ok_or(HalError::NotMapped)?;
        Ok(t.remove(i).1)
    }
    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        PT_STORE.lock().iter().find(|(v, _)| *v == va.as_u64()).map(|(_, p)| *p)
    }
    fn clone_kernel_half(&self, _: &mut impl FrameAllocator) -> Result<Self, HalError> { Ok(Self) }
    fn activate(&self) {}
    fn flush_page_local(_: VirtAddr) {}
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
        VmRegions { hhdm_base: 0, vmalloc_base: 0, mmio_base: 0, kernel_base: Self::KERNEL_BASE }
    }
    fn active_page_table() -> Self::PageTable { MockPt }
    fn clear_lower_half(_: &mut Self::PageTable) {}
    fn init_traps_and_timer(_: u32) -> TimerInfo {
        TimerInfo { irq_chip_name: "m", timer_name: "m", tick_hz: 100, ticks_per_ms: 1 }
    }
    fn init_syscalls(_: SyscallHandler) {}
    unsafe fn enter_userspace(_: u64, _: u64) -> isize { 0 }
    fn exit_userspace(_: isize) -> ! { loop {} }
    fn timer_ticks() -> u64 { 10 }
    fn allocate_msi(_: CpuId, vector: u8) -> MsiConfig {
        MsiConfig { address: 0xFEE0_0000, data: vector as u32 }
    }
    unsafe fn switch_context(_: *mut Self::Context, _: *const Self::Context) {}
    fn cpu_id() -> CpuId { CpuId(0) }
    fn disable_irqs() {}
    fn enable_irqs() {}
    fn halt_once() {}
    fn halt_loop() -> ! { loop {} }
    fn spin_hint() {}
}

struct MockInfo;
impl PlatformInfo for MockInfo {
    const MACHINE_ID: &'static str = "perm-test";
    const TARGET_CPU: &'static str = "test";
    const NUM_CORES: usize = 2;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 0b01;
    const USER_CORES_MASK: u64 = 0b10;
    const ALLOW_EXCLUSIVE_PINNING: bool = true;
    const REBAR_SPARSE_APERTURE: bool = true;
    const VIRTUAL_MMIO_BRIDGE: bool = true;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = true;
    const PROTOCOL_STUDIO_ENABLED: bool = true;
    const LOOM_ENABLED: bool = true;
}

struct MemBlk { sectors: Vec<[u8; 512]> }
impl BlockDevice for MemBlk {
    fn sector_size(&self) -> u32 { 512 }
    fn sector_count(&self) -> u64 { self.sectors.len() as u64 }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let i = lba as usize;
        if i >= self.sectors.len() || buf.len() < 512 { return Err(HalError::InvalidAlignment); }
        buf[..512].copy_from_slice(&self.sectors[i]);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let i = lba as usize;
        if i >= self.sectors.len() || buf.len() < 512 { return Err(HalError::InvalidAlignment); }
        self.sectors[i].copy_from_slice(&buf[..512]);
        Ok(())
    }
}

struct MockPlatform { blk: MemBlk }
impl PlatformDevices for MockPlatform {
    type Info = MockInfo;
    type BootBlock = MemBlk;
    fn init(_: &BootInfo) -> Self { Self { blk: MemBlk { sectors: vec![[0u8; 512]; 2048] } } }
    fn write_console(&mut self, _: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> { Some(&mut self.blk) }
}

fn make_op(op: u32, kind: u32, app: &str, arg0: u64, spec: &str) -> PermGrantOpAbi {
    let mut abi = PermGrantOpAbi::empty();
    abi.op = op;
    abi.perm_kind = kind;
    let al = app.len().min(abi.app_id.len());
    abi.app_id_len = al as u32;
    abi.app_id[..al].copy_from_slice(&app.as_bytes()[..al]);
    abi.arg0 = arg0;
    let sl = spec.len().min(abi.spec.len());
    abi.spec_len = sl as u32;
    abi.spec[..sl].copy_from_slice(&spec.as_bytes()[..sl]);
    abi
}

fn sys(nr: SyscallNr, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    syscall_dispatch::<MockArch, MockPlatform>(nr as u64, a0, a1, a2, a3, a4, a5)
}

#[test]
fn perm_manage_and_list_grants_update_db_and_live_sandbox_honestly() {
    #[repr(align(4096))]
    struct Arena([u8; 64 * 4096]);
    let mut arena = alloc::boxed::Box::new(Arena([0u8; 64 * 4096]));
    let regions = [MemoryRegion { base: 4096, len: 60 * 4096, kind: MemoryKind::Usable, _pad: 0 }];
    let hhdm = arena.0.as_mut_ptr() as u64;
    let mut frame_alloc = unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() };
    let mut plat = MockPlatform { blk: MemBlk { sectors: vec![[0u8; 512]; 2048] } };
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.mkdir(&mut plat.blk, "data").unwrap();
    fs.mkdir(&mut plat.blk, "data/services").unwrap();
    fs.mkdir(&mut plat.blk, "data/services/userd").unwrap();
    fs.write_file(&mut plat.blk, "data/services/userd/grants.db", b"!deny:firefox:camera\nfirefox:net\n", 0).unwrap();

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(2, 0b01, 0b10, true));
        let _ = sched.spawn_task(100, 4, 0b11, KernelSchedCtx::empty_const());
        let _ = sched.pick_next(0);
    }
    test_reset_consent_queue();
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut frame_alloc as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let mut ff_ctx = SandboxContext::unlocked_dev_sandbox(1000);
    ff_ctx.bind_verified_identity(TrustTier::Tier3VerifiedApp, [1u8; 32], Some("firefox"));
    ff_ctx.allow_net = true;
    test_register_process_sandbox(77, ff_ctx, "firefox");
    test_set_sandbox(ff_ctx, "firefox");

    // 1. Untrusted Tier-3 app cannot call PermManage or PermListGrants!
    let mut list_buf = [0u8; 2048];
    let bad_allow = make_op(PERM_OP_ALLOW, PERM_KIND_AUDIO, "firefox", 0, "");
    assert_eq!(sys(SyscallNr::PermManage, &bad_allow as *const _ as u64, 0, 0, 0, 0, 0), Errno::Perm as isize);
    assert_eq!(sys(SyscallNr::PermListGrants, list_buf.as_mut_ptr() as u64, list_buf.len() as u64, 0, 0, 0, 0), Errno::Perm as isize);

    // 2. Switch to trusted sessiond (service_id = 2) -> list live grants.db.
    test_set_sandbox(SandboxContext::for_service(2, "data/services/sessiond/", 0, false), "sessiond");
    let n = sys(SyscallNr::PermListGrants, list_buf.as_mut_ptr() as u64, list_buf.len() as u64, 0, 0, 0, 0);
    assert!(n > 0);
    let listed = core::str::from_utf8(&list_buf[..n as usize]).unwrap();
    assert!(listed.contains("!deny:firefox:camera"));
    assert!(listed.contains("firefox:net"));

    // 3. Explicit ALLOW for PATH, DEVICE, AUDIO, LISTEN:8080 -> updates grants.db & live PID 77 sandbox!
    for op in [
        make_op(PERM_OP_ALLOW, PERM_KIND_PATH, "firefox", 0, "users/admin/"),
        make_op(PERM_OP_ALLOW, PERM_KIND_DEVICE, "firefox", 2, ""),
        make_op(PERM_OP_ALLOW, PERM_KIND_AUDIO, "firefox", 0, ""),
        make_op(PERM_OP_ALLOW, PERM_KIND_LISTEN, "firefox", 8080, ""),
    ] {
        assert_eq!(sys(SyscallNr::PermManage, &op as *const _ as u64, 0, 0, 0, 0, 0), 0);
    }
    let sb77 = test_sandbox_for(77);
    assert!(sb77.allows_path("users/admin/notes.txt", false));
    assert!(sb77.allows_device(DeviceId(2)));

    // 4. REVOKE firefox:net + firefox:path:users/admin/ -> immediately strips live sandbox & grants.db!
    for op in [
        make_op(PERM_OP_REVOKE, PERM_KIND_NET, "firefox", 0, ""),
        make_op(PERM_OP_REVOKE, PERM_KIND_PATH, "firefox", 0, "users/admin/"),
    ] {
        assert_eq!(sys(SyscallNr::PermManage, &op as *const _ as u64, 0, 0, 0, 0, 0), 0);
    }
    let sb77 = test_sandbox_for(77);
    assert!(!sb77.allows_net());
    assert!(!sb77.allows_path("users/admin/notes.txt", false));

    // 5. REMOVE_DENY deletes `!deny:firefox:camera` WITHOUT silently auto-approving!
    let rem = make_op(PERM_OP_REMOVE_DENY, PERM_KIND_CAMERA, "firefox", 0, "");
    assert_eq!(sys(SyscallNr::PermManage, &rem as *const _ as u64, 0, 0, 0, 0, 0), 0);
    let n2 = sys(SyscallNr::PermListGrants, list_buf.as_mut_ptr() as u64, list_buf.len() as u64, 0, 0, 0, 0);
    let listed2 = core::str::from_utf8(&list_buf[..n2 as usize]).unwrap();
    assert!(!listed2.contains("!deny:firefox:camera"));
    assert!(!listed2.lines().any(|l| l == "firefox:camera"));
    assert!(listed2.contains("firefox:audio"));
    assert!(listed2.contains("firefox:listen:8080"));

    // Next PermRequest from firefox for CAMERA must prompt honestly (Again + queue=1)!
    test_set_sandbox(ff_ctx, "firefox");
    let req_cam = sys(
        SyscallNr::PermRequest,
        b"firefox".as_ptr() as u64,
        7,
        PERM_KIND_CAMERA as u64,
        0,
        0,
        0,
    );
    assert_eq!(req_cam, Errno::Again as isize);
    assert_eq!(test_consent_pending_count(), 1);

    // 6. DENY firefox:dev:2 writes `!deny:firefox:dev:2` AND revokes device 2 from live PID 77!
    test_set_sandbox(SandboxContext::for_service(2, "data/services/sessiond/", 0, false), "sessiond");
    let deny_dev = make_op(PERM_OP_DENY, PERM_KIND_DEVICE, "firefox", 2, "");
    assert_eq!(sys(SyscallNr::PermManage, &deny_dev as *const _ as u64, 0, 0, 0, 0, 0), 0);
    assert!(!test_sandbox_for(77).allows_device(DeviceId(2)));
    let n3 = sys(SyscallNr::PermListGrants, list_buf.as_mut_ptr() as u64, list_buf.len() as u64, 0, 0, 0, 0);
    let listed3 = core::str::from_utf8(&list_buf[..n3 as usize]).unwrap();
    assert!(listed3.contains("!deny:firefox:dev:2"));

    // 7. PermCheck distinguishes Denied (Errno::Perm = -1), Pending (0), and Approved (1)!
    assert_eq!(
        sys(
            SyscallNr::PermCheck,
            b"firefox".as_ptr() as u64,
            7,
            PERM_KIND_DEVICE as u64,
            2,
            0,
            0
        ),
        Errno::Perm as isize
    );
    assert_eq!(
        sys(
            SyscallNr::PermCheck,
            b"firefox".as_ptr() as u64,
            7,
            PERM_KIND_CAMERA as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(
        sys(
            SyscallNr::PermCheck,
            b"firefox".as_ptr() as u64,
            7,
            PERM_KIND_AUDIO as u64,
            0,
            0,
            0
        ),
        1
    );

    clear_runtime_test_pointers();
}
