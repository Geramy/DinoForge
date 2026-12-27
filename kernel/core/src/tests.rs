//! Kernel core integration tests covering IRQ wakeups, scheduler, syscalls, DMA reclamation,
//! VPP burst runtime, and persistent sockets.

use crate::cap::CapTable;
use crate::mm::frame::BitmapFrameAllocator;
use crate::sandbox::{PendingConsentQueue, SandboxContext};
use crate::sched::{CoreTopology, KernelSchedCtx, TaskState};
use crate::state::{DMA_STAGING_SLOTS, SYSCALL_STATE};
use crate::sync::SpinLock;
use crate::{
    IRQ_WAKE_REGISTRY, IrqSourceKind, KernelCoherentDma, SCHEDULER, issue_consent_approval_token,
    on_hardware_irq_with_nic, on_kernel_timer_tick, pump_live_vpp_burst_on_nic, syscall_dispatch,
    timer_hook_ticks,
};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use kernel_net::eth_arp::{ArpTable, ETH_TYPE_IPV4, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_UDP, Ipv4Header};
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::offload_compiler::FlexibleOffloadFabric;
use kernel_net::sockets::{MAX_SOCKETS, SocketTable};
use kernel_net::tcp_udp::build_udp;
use kernel_net::vpp::{VppRouteTable, build_test_udp_packet};
use runtime_abi::syscall::{
    CapId, CoreLeaseRequest, DeviceId, DmaReportAbi, Errno, PERM_KIND_DEVICE, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static GLOBAL_TEST_LOCK: SpinLock<()> = SpinLock::new(());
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

struct LoopbackTestNic {
    mac: [u8; 6],
    rx_queue: Vec<Vec<u8>>,
    tx_queue: Vec<Vec<u8>>,
}

impl LoopbackTestNic {
    fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            rx_queue: Vec::new(),
            tx_queue: Vec::new(),
        }
    }
}

impl NetDevice for LoopbackTestNic {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }
    fn offloads(&self) -> NicOffloads {
        NicOffloads::NONE
    }
    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        self.tx_queue.push(frame.to_vec());
        Ok(())
    }
    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        if self.rx_queue.is_empty() {
            return Ok(None);
        }
        let pkt = self.rx_queue.remove(0);
        let n = pkt.len().min(out.len());
        out[..n].copy_from_slice(&pkt[..n]);
        Ok(Some(n))
    }
}

#[test]
fn irq_wake_registry_nic_rx_wakes_listening_port_and_device_vectors() {
    let _guard = GLOBAL_TEST_LOCK.lock();

    // Reset global scheduler, IRQ registry, and sockets cleanly.
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(4, 0b0001, 0b1110, true));
    }
    {
        let mut st = SYSCALL_STATE.lock();
        st.sockets = SocketTable::new();
        st.socket_cap_slots = [None; MAX_SOCKETS];
        st.arp_table = ArpTable::new();
    }

    const ETH_VEC: u32 = 0x51;
    const WIFI_VEC: u32 = 0x52;
    const USB4_VEC: u32 = 0x53;
    const TUNNEL_VEC: u32 = 0x54;
    {
        let mut reg = IRQ_WAKE_REGISTRY.lock();
        assert!(reg.register(ETH_VEC, IrqSourceKind::EthernetNic, None, None));
        assert!(reg.register(WIFI_VEC, IrqSourceKind::WifiNic, None, None));
        assert!(reg.register(USB4_VEC, IrqSourceKind::Usb4Nhi, None, None));
        assert!(reg.register(TUNNEL_VEC, IrqSourceKind::TunneledPcie, None, None));
    }

    let local_ip = [10, 0, 2, 15];
    let remote_ip = [10, 0, 2, 99];
    let sock_idx = SYSCALL_STATE
        .lock()
        .sockets
        .alloc_udp(local_ip, 443, remote_ip, 50000)
        .unwrap();

    // Spawn 4 tasks blocked on: (a) UDP port 443, (b) Wi-Fi RX vector, (c) USB4 NHI, (d) tunneled PCIe MSI-X
    let (t_port, t_wifi, t_usb4, t_tunnel) = {
        let mut sched = SCHEDULER.lock();
        let p1 = sched
            .spawn_task(100, 4, 0b0010, KernelSchedCtx::empty_const())
            .unwrap();
        let p2 = sched
            .spawn_task(100, 4, 0b0100, KernelSchedCtx::empty_const())
            .unwrap();
        let p3 = sched
            .spawn_task(100, 4, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let p4 = sched
            .spawn_task(100, 4, 0b1000, KernelSchedCtx::empty_const())
            .unwrap();
        let t1 = sched.task(sched.find_by_pid(p1).unwrap()).unwrap().tid;
        let t2 = sched.task(sched.find_by_pid(p2).unwrap()).unwrap().tid;
        let t3 = sched.task(sched.find_by_pid(p3).unwrap()).unwrap().tid;
        let t4 = sched.task(sched.find_by_pid(p4).unwrap()).unwrap().tid;
        sched.block_on_net_port(t1, 443).unwrap();
        sched.block_on_irq(t2, WIFI_VEC).unwrap();
        sched.block_on_irq(t3, USB4_VEC).unwrap();
        sched.block_on_irq(t4, TUNNEL_VEC).unwrap();
        (t1, t2, t3, t4)
    };

    // Build a real Ethernet + IPv4 + UDP frame destined for local_ip:443
    let mut frame = [0u8; 128];
    let eth_len = EthHeader::write(
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01],
        ETH_TYPE_IPV4,
        &mut frame,
    )
    .unwrap();
    let udp_len = build_udp(
        remote_ip,
        local_ip,
        50000,
        443,
        b"HELLO_PORT_443",
        &mut frame[eth_len + 20..],
    )
    .unwrap();
    let ip_len = Ipv4Header::write(
        remote_ip,
        local_ip,
        IP_PROTO_UDP,
        udp_len,
        &mut frame[eth_len..],
    )
    .unwrap();
    let mut nic = LoopbackTestNic::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    nic.rx_queue
        .push(frame[..eth_len + ip_len + udp_len].to_vec());

    // 1. Fire Ethernet NIC RX IRQ -> drains SocketTable::drive_nic AND wakes port 443 waiter!
    let rep_eth = on_hardware_irq_with_nic(ETH_VEC, Some(&mut nic), local_ip, 1_000_000);
    assert_eq!(rep_eth.source, Some(IrqSourceKind::EthernetNic));
    assert_eq!(rep_eth.rx_frames_drained, 1);
    assert_eq!(rep_eth.net_port_tasks_woken, 1);

    let mut rx_payload = [0u8; 32];
    let rx_n = SYSCALL_STATE
        .lock()
        .sockets
        .get_mut(sock_idx)
        .unwrap()
        .pop_rx(&mut rx_payload);
    assert_eq!(&rx_payload[..rx_n], b"HELLO_PORT_443");

    // 2. Fire Wi-Fi, USB4 NHI, and Tunneled PCIe MSI-X interrupts
    let rep_wifi = on_hardware_irq_with_nic::<LoopbackTestNic>(WIFI_VEC, None, local_ip, 2_000_000);
    let rep_usb4 = on_hardware_irq_with_nic::<LoopbackTestNic>(USB4_VEC, None, local_ip, 3_000_000);
    let rep_tun =
        on_hardware_irq_with_nic::<LoopbackTestNic>(TUNNEL_VEC, None, local_ip, 4_000_000);
    assert_eq!(rep_wifi.irq_tasks_woken, 1);
    assert_eq!(rep_usb4.irq_tasks_woken, 1);
    assert_eq!(rep_tun.irq_tasks_woken, 1);

    {
        let sched = SCHEDULER.lock();
        for tid in [t_port, t_wifi, t_usb4, t_tunnel] {
            assert_eq!(
                sched.task(sched.find_by_tid(tid).unwrap()).unwrap().state,
                TaskState::Ready
            );
        }
    }
}

#[test]
fn timer_hook_drives_global_scheduler_and_syscalls_work_end_to_end() {
    let _guard = GLOBAL_TEST_LOCK.lock();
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
    {
        let mut st = SYSCALL_STATE.lock();
        st.devices_ptr = (&mut plat as *mut MockPlatform) as usize;
        st.alloc_ptr = (&mut frame_alloc as *mut BitmapFrameAllocator) as usize;
        st.hhdm_offset = hhdm;
        st.caps = CapTable::new();
        st.topo = Some(CoreTopology::new_for_cores(4, 0b0001, 0b1110, true));
        st.dinofs = Some(fs);
        st.accel = Some(drv_accel_rocjitsu::new_strix_halo_engine::<KernelCoherentDma>());
        st.amd_gpu_hw = None;
        st.accel_queues_mask = 0;
        st.active_sandbox = SandboxContext::unrestricted_root();
        st.consent_queue = PendingConsentQueue::new();
        st.reclaimed_frames_total = 0;
        st.dma_staging_bufs = [None; DMA_STAGING_SLOTS];
        st.dma_staging_next = 0;
    }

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
        SYSCALL_STATE.lock().topo.as_ref().unwrap().count_by_role(),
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
        SYSCALL_STATE.lock().topo.as_ref().unwrap().count_by_role(),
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
    SYSCALL_STATE.lock().active_sandbox = app_ctx;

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
    assert_eq!(SYSCALL_STATE.lock().consent_queue.pending_count(), 1);
    assert!(!SYSCALL_STATE.lock().active_sandbox.allows_device(DeviceId(1)));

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
    assert!(SYSCALL_STATE.lock().active_sandbox.allows_device(DeviceId(1)));

    // Clean up global pointers before stack locals drop
    {
        let mut st = SYSCALL_STATE.lock();
        st.reclaim_all_dma_staging(4096);
        st.devices_ptr = 0;
        st.alloc_ptr = 0;
        st.active_sandbox = SandboxContext::unrestricted_root();
    }
}

#[test]
fn dma_file_to_gpu_multipage_zero_leak_and_live_vpp_burst_and_persistent_udp_socket() {
    let _guard = GLOBAL_TEST_LOCK.lock();
    MOCK_TICKS.store(1, Ordering::Relaxed);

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

    // Write a 9000-byte (3-page) file — previously truncated at 4096B and leaked 1 frame/call!
    let mut big_file = vec![0u8; 9000];
    for (i, b) in big_file.iter_mut().enumerate() {
        *b = ((i * 17) ^ 0x5A) as u8;
    }
    fs.write_file(&mut plat.blk, "big.bin", &big_file, 0)
        .unwrap();

    let mut accel = drv_accel_rocjitsu::new_strix_halo_engine::<KernelCoherentDma>();
    accel.hw.set_hhdm_offset(hhdm);

    {
        let mut st = SYSCALL_STATE.lock();
        st.devices_ptr = (&mut plat as *mut MockPlatform) as usize;
        st.alloc_ptr = (&mut frame_alloc as *mut BitmapFrameAllocator) as usize;
        st.hhdm_offset = hhdm;
        st.caps = CapTable::new();
        st.dinofs = Some(fs);
        st.accel = Some(accel);
        st.amd_gpu_hw = None;
        st.active_sandbox = SandboxContext::unrestricted_root();
        st.reclaimed_frames_total = 0;
        st.dma_staging_bufs = [None; DMA_STAGING_SLOTS];
        st.dma_staging_next = 0;
        st.sockets = SocketTable::new();
        st.socket_cap_slots = [None; MAX_SOCKETS];
        st.net_status.ipv4 = [10, 0, 2, 15];
        st.vpp_routes = VppRouteTable::new();
        st.vpp_routes.add_route(0x0A14_0000, 16, 2);
        st.offload_fabric = FlexibleOffloadFabric::new();
    }

    let free_start = frame_alloc.free_frames();
    let path = b"big.bin";
    // Run 6 transfers (> DMA_STAGING_SLOTS=4) to verify multi-page copy AND ring reclamation!
    for _ in 0..6 {
        let mut rep = DmaReportAbi {
            gpu_iova: 0,
            bytes: 0,
            path_kind: 0,
            crc32c: 0,
        };
        let rc = syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::DmaFileToGpu as u64,
            path.as_ptr() as u64,
            path.len() as u64,
            &mut rep as *mut DmaReportAbi as u64,
            0,
            0,
            0,
        );
        assert_eq!(rc, 0);
        assert_eq!(
            rep.bytes, 9000,
            "multi-page file must NOT be truncated at 4 KiB"
        );
    }
    // Only at most DMA_STAGING_SLOTS * 3 frames remain live; older slots were reclaimed!
    assert_eq!(
        frame_alloc.free_frames(),
        free_start - DMA_STAGING_SLOTS * 3
    );
    SYSCALL_STATE.lock().reclaim_all_dma_staging(4096);
    assert_eq!(frame_alloc.free_frames(), free_start);

    // Exercise persistent UDP socket syscalls (NetSocket -> NetConnect -> NetClose) backed by SocketTable
    let sock_cap = syscall_dispatch::<MockArch, MockPlatform>(
        SyscallNr::NetSocket as u64,
        IP_PROTO_UDP as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(sock_cap >= 0);
    assert_eq!(SYSCALL_STATE.lock().sockets.active_count(), 1);
    let dst_ip_be = u32::from_be_bytes([10, 0, 2, 2]) as u64;
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::NetConnect as u64,
            sock_cap as u64,
            dst_ip_be,
            53,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(
        syscall_dispatch::<MockArch, MockPlatform>(
            SyscallNr::NetClose as u64,
            sock_cap as u64,
            0,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(SYSCALL_STATE.lock().sockets.active_count(), 0);

    // Exercise live VPP burst over retained VppRouteTable + FlexibleOffloadFabric
    let mut nic = LoopbackTestNic::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    let mut game_payload = [0u8; 10];
    game_payload[0] = 0xFE;
    game_payload[1] = 1;
    game_payload[2..4].copy_from_slice(&12u16.to_le_bytes());
    game_payload[4..6].copy_from_slice(&64u16.to_le_bytes());
    game_payload[6..10].copy_from_slice(&7u32.to_le_bytes());
    let pkt = build_test_udp_packet([10, 20, 1, 5], 7777, &game_payload);
    nic.rx_queue.push(pkt.as_slice().to_vec());
    let vpp_res = pump_live_vpp_burst_on_nic(&mut nic, 10_000);
    assert_eq!(vpp_res.total_packets, 1);
    assert_eq!(vpp_res.routed_pool, 1);
    assert_eq!(vpp_res.tx_forwarded, 1);
    assert_eq!(nic.tx_queue.len(), 1);

    {
        let mut st = SYSCALL_STATE.lock();
        st.devices_ptr = 0;
        st.alloc_ptr = 0;
    }
}
