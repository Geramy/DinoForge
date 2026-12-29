//! Integration tests for live zero-copy VirtIO-Net (`VirtioNetZeroCopyChannel`),
//! `KernelZcIrqWakeSink` Soonest-Release Core Targeting, TX COW-pin + COW fault split,
//! Header-Data Split RX page-flip + 5-tuple VPP consent gate, and MSI-X `on_hardware_irq` wakeup.

extern crate alloc;

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use drv_virtio_net::device::{QUEUE_SIZE as VNET_QUEUE_SIZE, VirtqAvail, VirtqDesc, VirtqUsed, VirtqUsedElem};
use drv_virtio_net::{
    VIRTIO_NET_ZC_RING_LEN, VirtioNetFlowConsent, VirtioNetVppFlowRule, VirtioNetZcError,
    VirtioNetZeroCopyChannel, virtio_net_zc_required_iova_bytes,
};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::net_runtime::{
    KernelZcIommu, KernelZcIrqWakeSink, clear_zc_net_for_test, has_zc_net_channel,
    init_zc_virtio_net_detached, install_zc_virtio_net, register_net_poll_ops, test_seed_net_arp,
    try_handle_tx_cow_fault, zc_authorize_dma_for_test, zc_channel_stats,
    zc_inject_rx_frame_for_test, zc_mark_tx_done_for_test, zc_poll_rx_hds_page_flip,
    zc_reclaim_tx_completions, zc_register_vpp_flow, zc_submit_tx_cow_pin,
};
use kernel_driver_kit::pci_crtp::VirtQueueMem;
use kernel_driver_kit::zc_dma_crtp::IovaDomainConfig;
use kernel_core::sandbox::SandboxContext;
use kernel_core::sched::{CoreTopology, DEFAULT_QUANTUM_TICKS, KernelSchedCtx, Scheduler, TaskState};
use kernel_core::state::{
    IRQ_WAKE_REGISTRY, IrqSourceKind, SCHEDULER, clear_runtime_test_pointers,
    configure_runtime_for_test, on_hardware_irq, register_preempt_ops,
};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::ipc::{clear_ipc_tables_for_test, test_epoll_id, test_set_active_pid};
use kernel_core::syscall::sec_perm::test_set_sandbox;
use kernel_core::syscall::syscall_dispatch;
use kernel_dino_fs::DinoFs;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, ZC_USER_RO_FLAGS, ZC_USER_RW_FLAGS, ZcDmaError, ZcIrqWakeSink, ZcTxFlags,
};
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use kernel_net::nic::NicOffloads;
use runtime_abi::syscall::{AF_INET, CapId, EPOLL_CTL_ADD, EPOLLIN, SOCK_DGRAM, SyscallNr};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static MOCK_TICKS: AtomicU64 = AtomicU64::new(100);
static RESCHED_IPI_COUNT: AtomicU64 = AtomicU64::new(0);
static MOCK_NIC_QUEUE: SpinLock<Vec<Vec<u8>>> = SpinLock::new(Vec::new());
static MOCK_NIC_TX: SpinLock<Vec<Vec<u8>>> = SpinLock::new(Vec::new());
static TEST_PT_MAP: SpinLock<BTreeMap<u64, (PhysAddr, PageFlags)>> = SpinLock::new(BTreeMap::new());
static TIMER_STEP_ON_SWITCH: AtomicBool = AtomicBool::new(false);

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
impl TestPt {
    fn flags_of(&self, va: VirtAddr) -> Option<PageFlags> {
        TEST_PT_MAP.lock().get(&(va.as_u64() & !0xFFF)).map(|e| e.1)
    }
}

impl PageTable for TestPt {
    const LEVELS: usize = 4;

    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let pva = va.as_u64() & !0xFFF;
        let mut map = TEST_PT_MAP.lock();
        if map.contains_key(&pva) {
            return Err(HalError::AlreadyMapped);
        }
        map.insert(pva, (pa, flags));
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let pva = va.as_u64() & !0xFFF;
        TEST_PT_MAP
            .lock()
            .remove(&pva)
            .map(|e| e.0)
            .ok_or(HalError::NotMapped)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let pva = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        TEST_PT_MAP
            .lock()
            .get(&pva)
            .map(|e| PhysAddr::new(e.0.as_u64() + off))
    }

    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self)
    }

    fn activate(&self) {}
    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}

    fn protect_page(
        &mut self,
        va: VirtAddr,
        flags: PageFlags,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let pva = va.as_u64() & !0xFFF;
        let mut map = TEST_PT_MAP.lock();
        let entry = map.get_mut(&pva).ok_or(HalError::NotMapped)?;
        entry.1 = flags;
        Ok(())
    }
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
        if TIMER_STEP_ON_SWITCH.load(Ordering::Acquire) {
            MOCK_TICKS.fetch_add(1, Ordering::Relaxed);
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
        MOCK_TICKS.fetch_add(1, Ordering::Relaxed);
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

struct TestInfo;
impl PlatformInfo for TestInfo {
    const MACHINE_ID: &'static str = "test-zc-net";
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
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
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
    hhdm: u64,
    alloc: Box<BitmapFrameAllocator>,
    _plat: Box<TestPlatform>,
}

impl Harness {
    fn new() -> Self {
        MOCK_NIC_QUEUE.lock().clear();
        MOCK_NIC_TX.lock().clear();
        TEST_PT_MAP.lock().clear();
        RESCHED_IPI_COUNT.store(0, Ordering::Release);
        clear_zc_net_for_test();
        clear_runtime_test_pointers();
        clear_ipc_tables_for_test();
        let topo = CoreTopology::new_for_cores(4, 0b0001, 0b1111, true);
        *SCHEDULER.lock() = Scheduler::new(topo);

        let (_arena, hhdm) = Arena::new_aligned(512);
        let regions = [MemoryRegion {
            base: 4096,
            len: 512 * 4096,
            kind: MemoryKind::Usable,
            _pad: 0,
        }];
        let mut alloc = Box::new(unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() });
        let mut _plat = Box::new(TestPlatform::new(4096));
        let fs = DinoFs::format(&mut _plat.blk, 2).unwrap();

        let dev_ptr = (&mut *_plat as *mut TestPlatform) as usize;
        let alloc_ptr = (&mut *alloc as *mut BitmapFrameAllocator) as usize;
        configure_runtime_for_test(dev_ptr, alloc_ptr, hhdm, Some(fs));
        test_seed_net_arp(
            [10, 0, 2, 15],
            [10, 0, 2, 2],
            _plat.mac,
            [10, 0, 2, 2],
            [0x52, 0x54, 0x00, 0x99, 0x88, 0x77],
        );
        test_set_active_pid(1);
        test_set_sandbox(SandboxContext::unrestricted_root(), "");
        register_preempt_ops::<TestArch>();
        register_net_poll_ops::<TestArch, TestPlatform>();
        Self {
            _arena,
            hhdm,
            alloc,
            _plat,
        }
    }
}

fn build_ipv4_tcp_frame(dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total = 14 + 20 + 20 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    pkt[14] = 0x45;
    let ip_len = (20 + 20 + payload.len()) as u16;
    pkt[16..18].copy_from_slice(&ip_len.to_be_bytes());
    pkt[23] = 6; // TCP
    pkt[26..30].copy_from_slice(&[10, 0, 2, 2]);
    pkt[30..34].copy_from_slice(&dst_ip);
    pkt[34..36].copy_from_slice(&443u16.to_be_bytes());
    pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
    pkt[46] = 0x50;
    pkt[54..].copy_from_slice(payload);
    pkt
}

#[test]
fn zc_virtio_net_tx_cow_pin_fault_split_and_reclaim() {
    let _g = TEST_LOCK.lock().unwrap();
    let mut h = Harness::new();

    let owner_pid = {
        let mut sched = SCHEDULER.lock();
        sched
            .spawn_task(5, DEFAULT_QUANTUM_TICKS, 0b1111, KernelSchedCtx::empty())
            .unwrap()
    };

    init_zc_virtio_net_detached(
        owner_pid.0,
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        NicOffloads::CSUM_RX.union(NicOffloads::CSUM_TX),
        h.hhdm,
        &mut h.alloc,
        IommuBackendKind::AmdVi,
    )
    .unwrap();
    assert!(has_zc_net_channel());

    // Cross-process IOMMU isolation check.
    assert_eq!(
        zc_authorize_dma_for_test(9999, 1, 0x0010_0000, 64, true),
        Err(VirtioNetZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );

    // Map two user 4K pages: one will incur a concurrent write COW split, the other remains unsplit.
    let mut pt = TestPt;
    let tx_va_split = VirtAddr::new(0x7000_1000);
    let tx_pa_split = h.alloc.alloc_frame().unwrap();
    let tx_va_clean = VirtAddr::new(0x7000_2000);
    let tx_pa_clean = h.alloc.alloc_frame().unwrap();
    pt.map(tx_va_split, tx_pa_split, ZC_USER_RW_FLAGS, PageSize::Base, &mut *h.alloc)
        .unwrap();
    pt.map(tx_va_clean, tx_pa_clean, ZC_USER_RW_FLAGS, PageSize::Base, &mut *h.alloc)
        .unwrap();

    let payload = build_ipv4_tcp_frame([10, 0, 2, 2], 443, b"ZERO-COPY-TX-PAYLOAD");
    unsafe {
        core::ptr::copy_nonoverlapping(
            payload.as_ptr(),
            (h.hhdm + tx_pa_split.as_u64()) as *mut u8,
            payload.len(),
        );
        core::ptr::copy_nonoverlapping(
            payload.as_ptr(),
            (h.hhdm + tx_pa_clean.as_u64()) as *mut u8,
            payload.len(),
        );
    }

    let sub1 = zc_submit_tx_cow_pin::<TestArch>(
        owner_pid.0,
        tx_va_split,
        0,
        payload.len(),
        ZcTxFlags {
            csum_ip: true,
            csum_l4: true,
            ..ZcTxFlags::default()
        },
    )
    .unwrap();
    assert_eq!(sub1.bytes_copied, 0);
    assert_eq!(pt.flags_of(tx_va_split), Some(ZC_USER_RO_FLAGS));

    let sub2 = zc_submit_tx_cow_pin::<TestArch>(
        owner_pid.0,
        tx_va_clean,
        0,
        payload.len(),
        ZcTxFlags::default(),
    )
    .unwrap();
    assert_eq!(sub2.bytes_copied, 0);
    assert_eq!(pt.flags_of(tx_va_clean), Some(ZC_USER_RO_FLAGS));

    // Concurrent user write to tx_va_split allocates a private copy while DMA keeps tx_pa_split.
    let cow = try_handle_tx_cow_fault::<TestArch>(owner_pid.0, tx_va_split.as_u64())
        .expect("COW fault resolution expected for pinned TX page");
    assert_ne!(cow.new_writable_pa, tx_pa_split);
    assert_eq!(pt.translate(tx_va_split), Some(cow.new_writable_pa));
    assert_eq!(pt.flags_of(tx_va_split), Some(ZC_USER_RW_FLAGS));

    // Non-pinned page must NOT trigger ZC COW fault resolution.
    assert!(try_handle_tx_cow_fault::<TestArch>(owner_pid.0, 0x7009_9000).is_none());

    // Complete TX descriptors & reclaim: split page freed, clean page restored RW.
    assert_eq!(zc_mark_tx_done_for_test(2), 2);
    let summary = zc_reclaim_tx_completions::<TestArch>().unwrap();
    assert_eq!(summary.completed_count, 2);
    assert_eq!(summary.freed_cow_pages, 1);
    assert_eq!(summary.restored_rw_pages, 1);
    assert_eq!(pt.flags_of(tx_va_clean), Some(ZC_USER_RW_FLAGS));
}

#[test]
fn zc_virtio_net_rx_hds_vpp_consent_and_msix_targeted_irq_wakeup() {
    let _g = TEST_LOCK.lock().unwrap();
    let mut h = Harness::new();

    let (owner_pid, tx_pid, ep_pid, tx_tid, ep_tid) = {
        let mut sched = SCHEDULER.lock();
        sched.set_preemptive_mode(true);
        let owner = sched
            .spawn_task(6, DEFAULT_QUANTUM_TICKS, 0b1111, KernelSchedCtx::empty())
            .unwrap();
        let t1 = sched
            .spawn_task(5, DEFAULT_QUANTUM_TICKS, 0b0010, KernelSchedCtx::empty())
            .unwrap();
        let t2 = sched
            .spawn_task(4, DEFAULT_QUANTUM_TICKS, 0b0001, KernelSchedCtx::empty())
            .unwrap();
        let tx_tid = sched.task(sched.find_by_pid(t1).unwrap()).unwrap().tid;
        let ep_tid = sched.task(sched.find_by_pid(t2).unwrap()).unwrap().tid;
        (owner, t1, t2, tx_tid, ep_tid)
    };

    init_zc_virtio_net_detached(
        owner_pid.0,
        [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC],
        NicOffloads::CSUM_RX.union(NicOffloads::CSUM_TX),
        h.hhdm,
        &mut h.alloc,
        IommuBackendKind::ArmSmmuV3,
    )
    .unwrap();

    // Create socket + epoll fd and block tx_tid (BlockedNetTx) and ep_tid (BlockedEpoll).
    let sock_cap = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::NetSocket as u64,
        AF_INET as u64,
        SOCK_DGRAM as u64,
        0,
        0,
        0,
        0,
    );
    assert!(sock_cap > 0);
    let ep_cap = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::EpollCreate as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(ep_cap > 0);
    let mut ev = runtime_abi::syscall::EpollEvent {
        events: EPOLLIN,
        _pad: 0,
        data: 0xDEAD_BEEF,
    };
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::EpollCtl as u64,
            ep_cap as u64,
            EPOLL_CTL_ADD as u64,
            sock_cap as u64,
            &mut ev as *mut _ as u64,
            0,
            0,
        ),
        0
    );
    let ep_id = test_epoll_id(CapId(ep_cap as u32)).unwrap();

    {
        let mut sched = SCHEDULER.lock();
        sched.block_on_net_tx(tx_tid, 0).unwrap();
        sched.block_on_epoll(ep_tid, ep_id).unwrap();
    }

    // PendingConsentQueue check: Pending VPP flow rule must be rejected until Approved.
    let rule = VirtioNetVppFlowRule {
        rule_id: 42,
        dst_ip: [10, 0, 2, 15],
        dst_port: 8443,
        proto: 6,
        target_queue: 3,
        owner_pid: owner_pid.0,
    };
    assert_eq!(
        zc_register_vpp_flow(rule, VirtioNetFlowConsent::Pending),
        Err(VirtioNetZcError::ConsentRequired)
    );
    zc_register_vpp_flow(rule, VirtioNetFlowConsent::Approved { consent_epoch: 1 }).unwrap();

    // Verify Soonest-Release Core Targeting returns a valid core for owner_pid.
    assert!(KernelZcIrqWakeSink.select_soonest_release_core(0, owner_pid.0).is_some());

    // Submit one TX buffer & mark both RX frame + TX completion ready before firing MSI-X IRQ.
    let mut pt = TestPt;
    let tx_va = VirtAddr::new(0x7100_1000);
    let tx_pa = h.alloc.alloc_frame().unwrap();
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut *h.alloc)
        .unwrap();
    let tx_pkt = build_ipv4_tcp_frame([10, 0, 2, 2], 443, b"TX-FOR-IRQ");
    unsafe {
        core::ptr::copy_nonoverlapping(
            tx_pkt.as_ptr(),
            (h.hhdm + tx_pa.as_u64()) as *mut u8,
            tx_pkt.len(),
        );
    }
    let _ = zc_submit_tx_cow_pin::<TestArch>(owner_pid.0, tx_va, 0, tx_pkt.len(), ZcTxFlags::default())
        .unwrap();
    assert_eq!(zc_mark_tx_done_for_test(1), 1);

    let rx_frame = build_ipv4_tcp_frame([10, 0, 2, 15], 8443, b"RX-HDS-ZERO-COPY-FRAME");
    assert!(zc_inject_rx_frame_for_test(&rx_frame, false));

    // Register MSI-X vector 48 as EthernetNic and invoke `on_hardware_irq`.
    assert!(IRQ_WAKE_REGISTRY.lock().register(
        48,
        IrqSourceKind::EthernetNic,
        None,
        Some(MsiConfig {
            address: 0xFEE0_0000,
            data: 48,
        }),
    ));
    let report = on_hardware_irq::<TestPlatform>(48, 1_000_000);
    assert_eq!(report.source, Some(IrqSourceKind::EthernetNic));
    assert!(RESCHED_IPI_COUNT.load(Ordering::Acquire) >= 1);

    // Both BlockedNetTx and BlockedEpoll must be Ready without any busy-spin!
    {
        let sched = SCHEDULER.lock();
        let tx_idx = sched.find_by_pid(tx_pid).unwrap();
        let ep_idx = sched.find_by_pid(ep_pid).unwrap();
        assert_eq!(sched.task(tx_idx).unwrap().state, TaskState::Ready);
        assert_eq!(sched.task(ep_idx).unwrap().state, TaskState::Ready);
    }

    // Drain zero-copy RX HDS page-flip onto user socket VA -> 0 bytes copied!
    let rx_va = VirtAddr::new(0x7100_8000);
    let comp = zc_poll_rx_hds_page_flip::<TestArch>(owner_pid.0, rx_va, ZC_USER_RW_FLAGS)
        .unwrap()
        .expect("RX HDS page-flip completion expected");
    assert_eq!(comp.dma.bytes_copied, 0);
    assert!(comp.used_vpp_fallback);
    assert_eq!(comp.routed_queue_id, 3);
    assert_eq!(pt.translate(rx_va), Some(comp.dma.phys_addr));

    let (stats, vpp_steered, _, _) = zc_channel_stats().unwrap();
    assert!(stats.rx_page_flips >= 1);
    assert!(vpp_steered >= 1);
}

#[test]
fn zc_virtio_net_exclusive_live_vq_irq_cursor_sync_and_no_spurious_wakeup() {
    let _g = TEST_LOCK.lock().unwrap();
    let mut h = Harness::new();

    let (owner_pid, rx_pid, tx_pid, rx_tid, tx_tid) = {
        let mut sched = SCHEDULER.lock();
        let owner = sched
            .spawn_task(6, DEFAULT_QUANTUM_TICKS, 0b1111, KernelSchedCtx::empty())
            .unwrap();
        let r = sched
            .spawn_task(5, DEFAULT_QUANTUM_TICKS, 0b1111, KernelSchedCtx::empty())
            .unwrap();
        let t = sched
            .spawn_task(4, DEFAULT_QUANTUM_TICKS, 0b1111, KernelSchedCtx::empty())
            .unwrap();
        let r_tid = sched.task(sched.find_by_pid(r).unwrap()).unwrap().tid;
        let t_tid = sched.task(sched.find_by_pid(t).unwrap()).unwrap().tid;
        (owner, r, t, r_tid, t_tid)
    };

    let mut rx_desc: Vec<VirtqDesc> = (0..VNET_QUEUE_SIZE as usize)
        .map(|_| VirtqDesc { addr: 0, len: 0, flags: 0, next: 0 })
        .collect();
    let mut rx_avail = vec![VirtqAvail { flags: 0, idx: 0, ring: [0; VNET_QUEUE_SIZE as usize] }];
    let mut rx_used = vec![
        VirtqUsed {
            flags: 0,
            idx: 0,
            ring: core::array::from_fn(|_| VirtqUsedElem { id: 0, len: 0 }),
        },
    ];
    let mut rx_notify = vec![0xFFFFu16; 32];

    let mut tx_desc: Vec<VirtqDesc> = (0..VNET_QUEUE_SIZE as usize)
        .map(|_| VirtqDesc { addr: 0, len: 0, flags: 0, next: 0 })
        .collect();
    let mut tx_avail = vec![VirtqAvail { flags: 0, idx: 0, ring: [0; VNET_QUEUE_SIZE as usize] }];
    let mut tx_used = vec![
        VirtqUsed {
            flags: 0,
            idx: 0,
            ring: core::array::from_fn(|_| VirtqUsedElem { id: 0, len: 0 }),
        },
    ];
    let mut tx_notify = vec![0xFFFFu16; 32];
    let mut isr = [0u8; 4];

    let mut iommu = KernelZcIommu::new(IommuBackendKind::AmdVi);
    let domain = IovaDomainConfig {
        domain_id: 1,
        owner_pid: owner_pid.0,
        iova_base: 0x0010_0000,
        iova_window_bytes: virtio_net_zc_required_iova_bytes(VIRTIO_NET_ZC_RING_LEN),
        backend: IommuBackendKind::AmdVi,
    };
    let mut zc_ch = VirtioNetZeroCopyChannel::init(
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        NicOffloads::CSUM_TX,
        domain,
        h.hhdm,
        &mut *h.alloc,
        &mut iommu,
        4,
    )
    .unwrap();
    zc_ch.attach_virtqueues(
        VirtQueueMem {
            desc_virt: rx_desc.as_mut_ptr() as u64,
            avail_virt: rx_avail.as_mut_ptr() as u64,
            used_virt: rx_used.as_mut_ptr() as u64,
            notify_virt: rx_notify.as_mut_ptr() as u64,
        },
        VirtQueueMem {
            desc_virt: tx_desc.as_mut_ptr() as u64,
            avail_virt: tx_avail.as_mut_ptr() as u64,
            used_virt: tx_used.as_mut_ptr() as u64,
            notify_virt: tx_notify.as_mut_ptr() as u64,
        },
        Some(isr.as_mut_ptr() as u64),
    );
    assert!(zc_ch.has_live_virtqueues());
    zc_ch.enable_interrupts();
    install_zc_virtio_net(zc_ch, iommu);

    assert!(IRQ_WAKE_REGISTRY.lock().register(
        49,
        IrqSourceKind::EthernetNic,
        None,
        Some(MsiConfig {
            address: 0xFEE0_0000,
            data: 49,
        }),
    ));

    // Spurious IRQ when neither used.idx has advanced must NOT falsely wake waiters (`handled_hw = true`).
    {
        let mut sched = SCHEDULER.lock();
        sched.block_on_net_rx(rx_tid, 0).unwrap();
        sched.block_on_net_tx(tx_tid, 0).unwrap();
    }
    let _ = on_hardware_irq::<TestPlatform>(49, 1_000_000);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(
            sched.task(sched.find_by_pid(rx_pid).unwrap()).unwrap().state,
            TaskState::BlockedNetRx(0)
        );
        assert_eq!(
            sched.task(sched.find_by_pid(tx_pid).unwrap()).unwrap().state,
            TaskState::BlockedNetTx(0)
        );
    }

    // Submit a live TX COW-pin and verify TX avail.idx & 2-desc chain publish cleanly.
    let mut pt = TestPt;
    let tx_va = VirtAddr::new(0x7500_1000);
    let tx_pa = h.alloc.alloc_frame().unwrap();
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut *h.alloc)
        .unwrap();
    let pkt = build_ipv4_tcp_frame([10, 0, 2, 2], 443, b"LIVE-VQ-NO-ALIAS");
    unsafe {
        core::ptr::copy_nonoverlapping(pkt.as_ptr(), (h.hhdm + tx_pa.as_u64()) as *mut u8, pkt.len());
    }
    let sub = zc_submit_tx_cow_pin::<TestArch>(owner_pid.0, tx_va, 0, pkt.len(), ZcTxFlags::default())
        .unwrap();
    assert_eq!(tx_avail[0].idx, 1);
    assert_eq!(tx_desc[1].addr, sub.slot_iova);
    assert_eq!(tx_notify[0], 1);

    // Advance live `rx_used.idx` and `tx_used.idx` without synthetic pending_irq -> wakes both!
    unsafe {
        core::ptr::write_volatile(&mut rx_used[0].idx, 1);
        core::ptr::write_volatile(&mut tx_used[0].idx, 1);
    }
    let _ = on_hardware_irq::<TestPlatform>(49, 2_000_000);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(
            sched.task(sched.find_by_pid(rx_pid).unwrap()).unwrap().state,
            TaskState::Ready
        );
        assert_eq!(
            sched.task(sched.find_by_pid(tx_pid).unwrap()).unwrap().state,
            TaskState::Ready
        );
    }

    // Re-arm and fire another IRQ without advancing `used.idx`: must stay blocked (no desynced stale IRQ).
    {
        let mut sched = SCHEDULER.lock();
        sched.block_on_net_rx(rx_tid, 0).unwrap();
        sched.block_on_net_tx(tx_tid, 0).unwrap();
    }
    let _ = on_hardware_irq::<TestPlatform>(49, 3_000_000);
    {
        let sched = SCHEDULER.lock();
        assert_eq!(
            sched.task(sched.find_by_pid(rx_pid).unwrap()).unwrap().state,
            TaskState::BlockedNetRx(0)
        );
        assert_eq!(
            sched.task(sched.find_by_pid(tx_pid).unwrap()).unwrap().state,
            TaskState::BlockedNetTx(0)
        );
    }
}
