//! Kernel core integration tests covering IRQ wakeups, scheduler, syscalls, DMA reclamation,
//! VPP burst runtime, and persistent sockets.

use crate::cap::CapTable;
use crate::demand_elf::{
    DEMAND_PAGE_SIZE, DemandAddressSpace, DemandVma, map_demand_fault_page,
    parse_elf64_to_demand_vmas, resolve_demand_page_fault,
};
use crate::mm::frame::BitmapFrameAllocator;
use crate::pipe::{MAX_PIPES, PIPE_CAPACITY, PipeError, PipeTable};
use crate::sandbox::{PendingConsentQueue, SandboxContext};
use crate::sched::{CoreTopology, KernelSchedCtx, TaskState};
use crate::state::{DMA_STAGING_SLOTS, MAX_CHILD_PROCS, MAX_USER_THREADS, SYSCALL_STATE};
use crate::sync::SpinLock;
use crate::user_elf::{EM_X86_64, PT_LOAD, PT_TLS, USER_VA_MAX};
use crate::{
    FaultHandlerConfig, IRQ_WAKE_REGISTRY, IrqSourceKind, KernelCoherentDma, PIPES, SCHEDULER,
    active_fault_handler, complete_user_thread, issue_consent_approval_token,
    on_hardware_irq_with_nic, on_kernel_timer_tick, pump_live_vpp_burst_on_nic, record_child_exit,
    syscall_dispatch, timer_hook_ticks,
};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicIsize, AtomicU32, AtomicU64, Ordering};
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
    CapId, CoreLeaseRequest, DeviceId, DmaReportAbi, Errno, FS_OPEN_CREATE, FS_OPEN_READ,
    FS_OPEN_WRITE, FileStat, PERM_KIND_DEVICE, PROT_R, PROT_W, PROT_X, SEEK_CUR, SEEK_END,
    SEEK_SET, SpawnExDesc, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static GLOBAL_TEST_LOCK: SpinLock<()> = SpinLock::new(());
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
    let _guard = GLOBAL_TEST_LOCK.lock();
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
    {
        let mut st = SYSCALL_STATE.lock();
        st.devices_ptr = (&mut plat as *mut MockPlatform) as usize;
        st.alloc_ptr = (&mut frame_alloc as *mut BitmapFrameAllocator) as usize;
        st.hhdm_offset = hhdm;
        st.caps = CapTable::new();
        st.dinofs = Some(fs);
        st.active_sandbox = SandboxContext::unrestricted_root();
        st.next_user_mmap_va = 0x1000_0000;
        st.cwd = [0u8; 64];
        st.cwd[0] = b'/';
        st.cwd_len = 1;
        st.demand_aspace = DemandAddressSpace::new();
        st.fault_handler = None;
        st.child_procs = [None; MAX_CHILD_PROCS];
        st.next_child_pid = 2;
        st.threads = [None; MAX_USER_THREADS];
    }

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
        let st = SYSCALL_STATE.lock();
        let vma = st
            .demand_aspace
            .find_vma(mapped_va as u64)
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
    assert!(
        SYSCALL_STATE
            .lock()
            .demand_aspace
            .find_vma(mapped_va as u64)
            .is_none()
    );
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
    {
        let mut st = SYSCALL_STATE.lock();
        st.devices_ptr = 0;
        st.alloc_ptr = 0;
        st.cwd = [0u8; 64];
        st.cwd[0] = b'/';
        st.cwd_len = 1;
        MOCK_ENTER_EXIT_CODE.store(0, Ordering::Relaxed);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TestElf64Ehdr {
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
struct TestElf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

fn build_elf_headers_only(machine: u16, entry: u64, phdrs: &[TestElf64Phdr]) -> Vec<u8> {
    let ehdr_size = core::mem::size_of::<TestElf64Ehdr>();
    let phdr_size = core::mem::size_of::<TestElf64Phdr>();
    let mut out = vec![0u8; ehdr_size + phdrs.len() * phdr_size];
    let mut e_ident = [0u8; 16];
    e_ident[0..4].copy_from_slice(b"\x7fELF");
    e_ident[4] = 2;
    e_ident[5] = 1;
    let ehdr = TestElf64Ehdr {
        e_ident,
        e_type: 2,
        e_machine: machine,
        e_version: 1,
        e_entry: entry,
        e_phoff: ehdr_size as u64,
        e_shoff: 0,
        e_flags: 0,
        e_ehsize: ehdr_size as u16,
        e_phentsize: phdr_size as u16,
        e_phnum: phdrs.len() as u16,
        e_shentsize: 0,
        e_shnum: 0,
        e_shstrndx: 0,
    };
    unsafe {
        core::ptr::write_unaligned(out.as_mut_ptr() as *mut TestElf64Ehdr, ehdr);
        for (i, &ph) in phdrs.iter().enumerate() {
            core::ptr::write_unaligned(
                out.as_mut_ptr().add(ehdr_size + i * phdr_size) as *mut TestElf64Phdr,
                ph,
            );
        }
    }
    out
}

#[test]
fn demand_elf_parses_headers_only_and_faults_text_and_bss_on_demand() {
    const PF_X: u32 = 1;
    const PF_W: u32 = 2;
    const PF_R: u32 = 4;

    let ph_text = TestElf64Phdr {
        p_type: PT_LOAD,
        p_flags: PF_R | PF_X,
        p_offset: 0x1000,
        p_vaddr: 0x0040_0000,
        p_paddr: 0,
        p_filesz: 16 * 4096,
        p_memsz: 16 * 4096,
        p_align: 4096,
    };
    let ph_data_bss = TestElf64Phdr {
        p_type: PT_LOAD,
        p_flags: PF_R | PF_W,
        p_offset: 0x1_1000,
        p_vaddr: 0x0060_0000,
        p_paddr: 0,
        p_filesz: 4096 + 1024,
        p_memsz: 3 * 4096,
        p_align: 4096,
    };
    let ph_tls = TestElf64Phdr {
        p_type: PT_TLS,
        p_flags: PF_R,
        p_offset: 0x1_1000,
        p_vaddr: 0x0060_0000,
        p_paddr: 0,
        p_filesz: 64,
        p_memsz: 128,
        p_align: 16,
    };

    let hdr_bytes = build_elf_headers_only(EM_X86_64, 0x0040_0080, &[ph_text, ph_data_bss, ph_tls]);
    let mut plan = parse_elf64_to_demand_vmas(&hdr_bytes, 77).expect("header-only ELF must parse");

    assert_eq!(plan.entry_va, 0x0040_0080);
    assert_eq!(plan.machine, EM_X86_64);
    assert_eq!(plan.load_segment_count, 2);
    assert_eq!(plan.address_space.vma_count(), 2);
    assert_eq!(plan.address_space.total_mapped_bytes, 19 * DEMAND_PAGE_SIZE);
    assert_eq!(plan.address_space.demand_pages_faulted, 0);
    assert_eq!(plan.address_space.demand_bytes_saved, 19 * DEMAND_PAGE_SIZE);
    assert!(plan.tls_template.is_some());

    let mut read_calls = Vec::<(u32, u64, usize)>::new();
    let make_byte = |off: u64| ((off.wrapping_mul(13) ^ 0xA5) & 0xFF) as u8;

    // 1. Fault a single .text (RX) page at 0x0040_2123 (page 0x0040_2000)
    let text_page = resolve_demand_page_fault(
        &mut plan.address_space,
        0x0040_2123,
        false,
        |file_id, file_off, dst| {
            read_calls.push((file_id, file_off, dst.len()));
            for (i, b) in dst.iter_mut().enumerate() {
                *b = make_byte(file_off + i as u64);
            }
            Ok(dst.len())
        },
    )
    .expect(".text read/exec fault must succeed");

    assert_eq!(text_page.page_va, 0x0040_2000);
    assert_eq!(text_page.flags, PROT_R | PROT_X);
    assert!(text_page.page_flags.readable);
    assert!(!text_page.page_flags.writable);
    assert!(text_page.page_flags.executable);
    assert!(text_page.page_flags.user);
    assert_eq!(text_page.bytes_read_from_file, 4096);
    assert_eq!(text_page.bytes_zero_filled, 0);
    assert_eq!(read_calls.len(), 1);
    assert_eq!(read_calls[0], (77, 0x3000, 4096));
    assert_eq!(text_page.frame_data[0], make_byte(0x3000));
    assert_eq!(text_page.frame_data[4095], make_byte(0x3FFF));
    assert_eq!(plan.address_space.demand_pages_faulted, 1);
    assert_eq!(plan.address_space.demand_bytes_saved, 18 * DEMAND_PAGE_SIZE);

    // 2. Mixed .data + .bss boundary page (first 1024B from file, trailing 3072B zero-filled)
    let mixed_page = resolve_demand_page_fault(
        &mut plan.address_space,
        0x0060_1500,
        true,
        |file_id, file_off, dst| {
            read_calls.push((file_id, file_off, dst.len()));
            dst.fill(0xCC);
            Ok(dst.len())
        },
    )
    .expect(".data/.bss write fault must succeed");

    assert_eq!(mixed_page.page_va, 0x0060_1000);
    assert_eq!(mixed_page.flags, PROT_R | PROT_W);
    assert!(mixed_page.page_flags.writable && !mixed_page.page_flags.executable);
    assert_eq!(mixed_page.bytes_read_from_file, 1024);
    assert_eq!(mixed_page.bytes_zero_filled, 3072);
    assert!(mixed_page.frame_data[..1024].iter().all(|&b| b == 0xCC));
    assert!(mixed_page.frame_data[1024..].iter().all(|&b| b == 0x00));
    assert_eq!(read_calls.len(), 2);
    assert_eq!(read_calls[1], (77, 0x1_2000, 1024));

    // 3. Pure .bss page -> zero-filled WITHOUT calling read_page_fn!
    let bss_page = resolve_demand_page_fault(
        &mut plan.address_space,
        0x0060_2FFF,
        true,
        |_file_id, _file_off, _dst| {
            panic!("pure .bss page fault must not read from backing file");
        },
    )
    .expect("pure .bss write fault must succeed");

    assert_eq!(bss_page.page_va, 0x0060_2000);
    assert_eq!(bss_page.bytes_read_from_file, 0);
    assert_eq!(bss_page.bytes_zero_filled, 4096);
    assert!(bss_page.frame_data.iter().all(|&b| b == 0));
    assert_eq!(plan.address_space.demand_pages_faulted, 3);
    assert_eq!(plan.address_space.demand_bytes_saved, 16 * DEMAND_PAGE_SIZE);
}

#[test]
fn demand_elf_enforces_strict_wx_and_rejects_text_writes_and_unmapped_faults() {
    const PF_X: u32 = 1;
    const PF_W: u32 = 2;
    const PF_R: u32 = 4;

    // 1. W^X violation in ELF64 PT_LOAD (PF_W | PF_X) -> rejected with Errno::Perm!
    let evil_wx_ph = TestElf64Phdr {
        p_type: PT_LOAD,
        p_flags: PF_R | PF_W | PF_X,
        p_offset: 0x1000,
        p_vaddr: 0x0040_0000,
        p_paddr: 0,
        p_filesz: 4096,
        p_memsz: 4096,
        p_align: 4096,
    };
    let evil_elf = build_elf_headers_only(EM_X86_64, 0x0040_0000, &[evil_wx_ph]);
    assert_eq!(
        parse_elf64_to_demand_vmas(&evil_elf, 1).unwrap_err(),
        Errno::Perm as i64
    );

    // 2. Direct DemandAddressSpace::add_vma rejects W | X
    let mut aspace = DemandAddressSpace::new();
    let wx_vma = DemandVma::new_aligned(
        0x0040_0000,
        0x0040_1000,
        0,
        4096,
        4096,
        PROT_R | PROT_W | PROT_X,
        1,
    );
    assert_eq!(aspace.add_vma(wx_vma), Err(Errno::Perm as i64));

    // 3. Valid RX .text VMA -> writing to it MUST be rejected with Errno::Perm!
    let rx_vma = DemandVma::new_aligned(
        0x0040_0000,
        0x0040_2000,
        0,
        8192,
        8192,
        PROT_R | PROT_X,
        1,
    );
    aspace.add_vma(rx_vma).unwrap();

    // Overlapping VMA rejected with Errno::Busy
    let overlap_vma = DemandVma::new_aligned(
        0x0040_1000,
        0x0040_3000,
        0,
        4096,
        4096,
        PROT_R | PROT_W,
        2,
    );
    assert_eq!(aspace.add_vma(overlap_vma), Err(Errno::Busy as i64));

    // Write fault on .text (RX) -> Errno::Perm, telemetry unchanged!
    assert_eq!(
        resolve_demand_page_fault(&mut aspace, 0x0040_0010, true, |_, _, _| Ok(0)),
        Err(Errno::Perm as i64)
    );
    assert_eq!(aspace.demand_pages_faulted, 0);

    // Unmapped VA fault -> Errno::Fault!
    assert_eq!(
        resolve_demand_page_fault(&mut aspace, 0x0090_0000, false, |_, _, _| Ok(0)),
        Err(Errno::Fault as i64)
    );

    // Out-of-bounds kernel VA -> Errno::Inval
    let kernel_vma = DemandVma::new_aligned(
        USER_VA_MAX,
        USER_VA_MAX + 4096,
        0,
        4096,
        4096,
        PROT_R,
        3,
    );
    assert_eq!(aspace.add_vma(kernel_vma), Err(Errno::Inval as i64));
}

#[test]
fn map_demand_fault_page_installs_into_page_table_with_exact_payload() {
    let _guard = GLOBAL_TEST_LOCK.lock();
    MOCK_PT_STORAGE.lock().clear();

    #[repr(align(4096))]
    struct Arena([u8; 8 * 4096]);
    let mut arena = alloc::boxed::Box::new(Arena([0u8; 8 * 4096]));
    let hhdm = arena.0.as_mut_ptr() as u64;
    let regions = [MemoryRegion {
        base: 4096,
        len: 6 * 4096,
        kind: MemoryKind::Usable,
        _pad: 0,
    }];
    let mut alloc = unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() };

    let mut aspace = DemandAddressSpace::new();
    aspace
        .add_vma(DemandVma::new_aligned(
            0x0080_0000,
            0x0080_1000,
            0,
            16,
            4096,
            PROT_R | PROT_W,
            5,
        ))
        .unwrap();

    let faulted = resolve_demand_page_fault(&mut aspace, 0x0080_0004, true, |_, _, dst| {
        dst.copy_from_slice(b"DINOFORGE_DEMAND");
        Ok(16)
    })
    .unwrap();

    let mut pt = MockPt;
    let pa = map_demand_fault_page::<MockArch, _>(&mut pt, &mut alloc, hhdm, &faulted).unwrap();
    assert_eq!(pt.translate(VirtAddr::new(0x0080_0000)), Some(pa));
    let off = pa.as_u64() as usize;
    assert_eq!(&arena.0[off..off + 16], b"DINOFORGE_DEMAND");
    assert!(arena.0[off + 16..off + 4096].iter().all(|&b| b == 0));
}

#[test]
fn pipe_table_ring_wraparound_eof_broken_pipe_and_capacity() {
    let mut tbl = alloc::boxed::Box::new(PipeTable::new());
    let p = tbl.create_pipe().unwrap();
    assert_eq!(tbl.active_count(), 1);

    let mut out = [0u8; 4096];
    assert_eq!(tbl.read(p, &mut out[..16]), Err(PipeError::WouldBlock));

    // Write 3000B, read 2000B, write 3096B -> forces ring wraparound across 4096B boundary!
    let chunk_a = vec![0x11u8; 3000];
    assert_eq!(tbl.write(p, &chunk_a), Ok(3000));
    assert_eq!(tbl.available_bytes(p), 3000);

    assert_eq!(tbl.read(p, &mut out[..2000]), Ok(2000));
    assert!(out[..2000].iter().all(|&b| b == 0x11));
    assert_eq!(tbl.available_bytes(p), 1000);

    let chunk_b = vec![0x22u8; 3096];
    assert_eq!(tbl.write(p, &chunk_b), Ok(3096));
    assert_eq!(tbl.available_bytes(p), PIPE_CAPACITY);
    assert_eq!(tbl.write(p, b"x"), Err(PipeError::WouldBlock));

    // Close write end -> drains all remaining bytes then returns EOF (0)
    tbl.close_write(p).unwrap();
    assert_eq!(tbl.read(p, &mut out), Ok(PIPE_CAPACITY));
    assert!(out[..1000].iter().all(|&b| b == 0x11));
    assert!(out[1000..].iter().all(|&b| b == 0x22));
    assert_eq!(tbl.read(p, &mut out), Ok(0));

    // Close read end -> reclaims slot and bumps generation
    tbl.close_read(p).unwrap();
    assert_eq!(tbl.active_count(), 0);
    assert_eq!(tbl.read(p, &mut out), Err(PipeError::InvalidPipe));

    let p2 = tbl.create_pipe().unwrap();
    assert_ne!(p, p2);
    tbl.close_read(p2).unwrap();
    assert_eq!(tbl.write(p2, b"boom"), Err(PipeError::BrokenPipe));
    tbl.close_write(p2).unwrap();

    // Enforce MAX_PIPES = 16 limit
    let mut ids = Vec::new();
    for _ in 0..MAX_PIPES {
        ids.push(tbl.create_pipe().unwrap());
    }
    assert_eq!(tbl.create_pipe(), Err(PipeError::TableFull));
    for id in ids {
        tbl.close_read(id).unwrap();
        tbl.close_write(id).unwrap();
    }
    assert_eq!(tbl.active_count(), 0);
}
