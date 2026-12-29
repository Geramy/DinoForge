//! Extracted DMA multi-page reclamation, UDP socket, and live VPP burst test (`Test 3` from former `src/tests.rs`).

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::state::{
    TEST_DMA_STAGING_SLOTS, clear_runtime_test_pointers, configure_runtime_for_test,
    test_active_socket_count, test_init_rocjitsu_accel, test_reclaim_all_dma_staging,
    test_reset_net_for_irq, test_seed_vpp_route,
};
use kernel_core::sync::SpinLock;
use kernel_core::{pump_live_vpp_burst_on_nic, syscall_dispatch};
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use kernel_net::ipv4_icmp::IP_PROTO_UDP;
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::vpp::build_test_udp_packet;
use runtime_abi::syscall::{DmaReportAbi, SyscallNr};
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
fn dma_file_to_gpu_multipage_zero_leak_and_live_vpp_burst_and_persistent_udp_socket() {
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

    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut frame_alloc as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );
    test_init_rocjitsu_accel(hhdm);
    test_reset_net_for_irq([10, 0, 2, 15]);
    test_seed_vpp_route(0x0A14_0000, 16, 2);

    let free_start = frame_alloc.free_frames();
    let path = b"big.bin";
    // Run 6 transfers (> TEST_DMA_STAGING_SLOTS=4) to verify multi-page copy AND ring reclamation!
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
    // Only at most TEST_DMA_STAGING_SLOTS * 3 frames remain live; older slots were reclaimed!
    assert_eq!(
        frame_alloc.free_frames(),
        free_start - TEST_DMA_STAGING_SLOTS * 3
    );
    test_reclaim_all_dma_staging(4096);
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
    assert_eq!(test_active_socket_count(), 1);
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
    assert_eq!(test_active_socket_count(), 0);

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

    clear_runtime_test_pointers();
}
