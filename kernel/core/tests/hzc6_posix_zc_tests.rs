//! End-to-end integration tests for `dinoforgeos-hzc.6` Part B:
//! - `SyscallNr::FsSendFile = 136` (`DF_SYS_SENDFILE`) across file->file (`ZeroCopyBlockChannel`
//!   RX page-flip -> TX COW-pin) and file->TCP loopback socket + unaligned fallback + `ofs_ptr` semantics
//! - Lifted `4 MiB` I/O chunk limits (`FsRead`, `FsWrite`, `NetSend`, `NetRecv`) & `pread64` cursor behavior

extern crate alloc;

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use drv_nvme::{NvmeZcQueueConfig, NvmeZcRxDesc, NvmeZcTxDesc};
use drv_virtio_blk::{VIRTIO_BLK_S_OK, VirtioBlkZcConfig, VirtioBlkZcRxDesc};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::net_runtime::{clear_zc_net_for_test, zc_net_io_chunk_limit};
use kernel_core::sched::{CoreTopology, Scheduler};
use kernel_core::state::{
    SCHEDULER, clear_runtime_test_pointers, configure_runtime_for_test, register_preempt_ops,
    test_seed_fs_file,
};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::fs::{
    ZC_BLK_RUNTIME, ZC_FS_MAX_IO_CHUNK, clear_write_cache_for_test, fs_io_chunk_limit,
    init_nvme_zc_channel, init_virtio_blk_zc_channel, on_storage_zc_irq, register_zc_arch_ops,
    reset_zc_blk_runtime_for_test, zc_blk_stats,
};
use kernel_core::syscall::ipc::{clear_ipc_tables_for_test, test_set_active_pid};
use kernel_core::syscall::syscall_dispatch;
use kernel_dino_fs::{BLOCK_SIZE, DinoFs, SECTORS_PER_BLOCK};
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, ZcIrqStatus, ZeroCopyBlockChannel,
};
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{
    AF_INET, Errno, FS_OPEN_CREATE, FS_OPEN_READ, FS_OPEN_WRITE, SEEK_SET, SOCK_NONBLOCK,
    SOCK_STREAM, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static MOCK_TICKS: AtomicU64 = AtomicU64::new(100);
static DISK_SECTORS: SpinLock<Vec<[u8; 512]>> = SpinLock::new(Vec::new());
static SHARED_PT: SpinLock<BTreeMap<u64, (PhysAddr, PageFlags)>> = SpinLock::new(BTreeMap::new());

#[derive(Clone, Copy)]
struct TestCtx {
    _regs: [u64; 4],
}
impl TaskContext for TestCtx {
    fn empty() -> Self {
        Self { _regs: [0; 4] }
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
        Self { _regs: [0; 4] }
    }
}

struct SharedPt;
impl PageTable for SharedPt {
    const LEVELS: usize = 4;
    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        _: PageSize,
        _: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        SHARED_PT.lock().insert(va.as_u64() & !0xFFF, (pa, flags));
        Ok(())
    }
    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        Ok(SHARED_PT
            .lock()
            .remove(&(va.as_u64() & !0xFFF))
            .map(|(pa, _)| pa)
            .unwrap_or(PhysAddr::new(0)))
    }
    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let base = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        SHARED_PT
            .lock()
            .get(&base)
            .map(|(pa, _)| PhysAddr::new(pa.as_u64() + off))
    }
    fn protect_page(
        &mut self,
        va: VirtAddr,
        new_flags: PageFlags,
        _: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let mut map = SHARED_PT.lock();
        let entry = map.get_mut(&(va.as_u64() & !0xFFF)).ok_or(HalError::NotMapped)?;
        entry.1 = new_flags;
        Ok(())
    }
    fn clone_kernel_half(&self, _: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self)
    }
    fn activate(&self) {}
    fn flush_page_local(_: VirtAddr) {}
    fn flush_all_local() {}
}

struct TestArch;
impl Arch for TestArch {
    type PageTable = SharedPt;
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
        SharedPt
    }
    fn clear_lower_half(_: &mut Self::PageTable) {}
    fn init_traps_and_timer(_: u32) -> TimerInfo {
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
        MOCK_TICKS.fetch_add(1, Ordering::Relaxed)
    }
    fn allocate_msi(_: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0xFEE0_0000,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(_: *mut Self::Context, _: *const Self::Context) {}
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
        std::thread::yield_now();
    }
    fn halt_loop() -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn spin_hint() {
        std::thread::yield_now();
    }
}

struct TestInfo;
impl PlatformInfo for TestInfo {
    const MACHINE_ID: &'static str = "test-hzc6";
    const TARGET_CPU: &'static str = "test-cpu";
    const NUM_CORES: usize = 2;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 0b01;
    const USER_CORES_MASK: u64 = 0b11;
    const ALLOW_EXCLUSIVE_PINNING: bool = true;
    const REBAR_SPARSE_APERTURE: bool = true;
    const VIRTUAL_MMIO_BRIDGE: bool = true;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct SharedDiskBlock;
impl BlockDevice for SharedDiskBlock {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        DISK_SECTORS.lock().len() as u64
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let secs = DISK_SECTORS.lock();
        let idx = lba as usize;
        if idx >= secs.len() || buf.len() < 512 {
            return Err(HalError::Unsupported);
        }
        buf[..512].copy_from_slice(&secs[idx]);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let mut secs = DISK_SECTORS.lock();
        let idx = lba as usize;
        if idx >= secs.len() || buf.len() < 512 {
            return Err(HalError::Unsupported);
        }
        secs[idx].copy_from_slice(&buf[..512]);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), HalError> {
        Ok(())
    }
}

struct TestPlatform {
    blk: SharedDiskBlock,
}
impl PlatformDevices for TestPlatform {
    type Info = TestInfo;
    type BootBlock = SharedDiskBlock;
    fn init(_: &BootInfo) -> Self {
        Self { blk: SharedDiskBlock }
    }
    fn write_console(&mut self, _: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.blk)
    }
}

struct Harness {
    hhdm: u64,
    _arena: Box<[u8]>,
    _alloc: Box<BitmapFrameAllocator>,
    _plat: Box<TestPlatform>,
}

impl Harness {
    fn new() -> Self {
        SHARED_PT.lock().clear();
        *DISK_SECTORS.lock() = vec![[0u8; 512]; 4096];
        clear_write_cache_for_test();
        clear_zc_net_for_test();
        clear_runtime_test_pointers();
        clear_ipc_tables_for_test();
        reset_zc_blk_runtime_for_test();
        let topo = CoreTopology::new_for_cores(2, 0b01, 0b11, true);
        *SCHEDULER.lock() = Scheduler::new(topo);

        let _arena = vec![0u8; 516 * 4096].into_boxed_slice();
        let hhdm = ((_arena.as_ptr() as u64) + 4095) & !4095;
        let regions = [MemoryRegion {
            base: 4096,
            len: 512 * 4096,
            kind: MemoryKind::Usable,
            _pad: 0,
        }];
        let mut _alloc =
            Box::new(unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() });
        let boot_info: BootInfo = unsafe { core::mem::zeroed() };
        let mut _plat = Box::new(TestPlatform::init(&boot_info));
        let fs = DinoFs::format(&mut _plat.blk, 2).unwrap();
        let dev_ptr = (&mut *_plat as *mut TestPlatform) as usize;
        let alloc_ptr = (&mut *_alloc as *mut BitmapFrameAllocator) as usize;
        configure_runtime_for_test(dev_ptr, alloc_ptr, hhdm, Some(fs));
        test_set_active_pid(1);
        register_preempt_ops::<TestArch>();
        register_zc_arch_ops::<TestArch>();
        SCHEDULER.lock().set_preemptive_mode(true);
        Self {
            hhdm,
            _arena,
            _alloc,
            _plat,
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        SCHEDULER.lock().set_preemptive_mode(false);
        clear_write_cache_for_test();
        clear_zc_net_for_test();
        reset_zc_blk_runtime_for_test();
        clear_ipc_tables_for_test();
        clear_runtime_test_pointers();
        SHARED_PT.lock().clear();
    }
}

fn sys(nr: SyscallNr, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    syscall_dispatch::<TestArch, TestPlatform>(nr as u64, a0, a1, a2, a3, a4, a5)
}

fn copy_disk_lba_into_dma(lba: u64, sector_count: usize, dst_virt: u64) {
    let secs = DISK_SECTORS.lock();
    for s in 0..sector_count {
        let src = &secs[(lba as usize) + s];
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), (dst_virt as *mut u8).add(s * 512), 512);
        }
    }
}

fn write_dma_into_disk_lba(lba: u64, sector_count: usize, src_virt: u64) {
    let mut secs = DISK_SECTORS.lock();
    for s in 0..sector_count {
        let dst = &mut secs[(lba as usize) + s];
        unsafe {
            core::ptr::copy_nonoverlapping((src_virt as *const u8).add(s * 512), dst.as_mut_ptr(), 512);
        }
    }
}

#[test]
fn test_hzc6_zc_sendfile_file_to_file_and_offset_semantics() {
    let _g = TEST_LOCK.lock().unwrap();
    let mut h = Harness::new();

    let payload: Vec<u8> = (0..(2 * BLOCK_SIZE)).map(|i| ((i * 17 + 5) & 0xFF) as u8).collect();
    test_seed_fs_file(&mut h._plat.blk, "/bin/sf_src", &payload).unwrap();
    test_seed_fs_file(&mut h._plat.blk, "/tmp/sf_dir/keep", b"x").unwrap();

    let nvme_cfg = NvmeZcQueueConfig::detached(1, 0, 4096);
    let domain = IovaDomainConfig {
        domain_id: 1,
        owner_pid: 0,
        iova_base: 0x1000_0000,
        iova_window_bytes: 0x4_0000,
        backend: IommuBackendKind::AmdVi,
    };
    init_nvme_zc_channel(nvme_cfg, domain, h.hhdm, &mut *h._alloc, true, true).unwrap();

    let hhdm = h.hhdm;
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let nvme_dev = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            let mut rx_fired = false;
            let mut tx_fired = false;
            if let Some(mut rt) = ZC_BLK_RUNTIME.try_lock()
                && let Some(ref mut ch) = rt.nvme
            {
                let cap = ch.ring_capacity();
                let (tx_ring_virt, rx_ring_virt) = ch.inner.ring_virts();
                for slot in 0..cap {
                    let rx_desc = unsafe {
                        let ring =
                            core::slice::from_raw_parts_mut(rx_ring_virt as *mut NvmeZcRxDesc, cap);
                        &mut ring[slot]
                    };
                    if rx_desc.cmd.cdw10 != 0 && !rx_desc.done {
                        let pa = ch.inner.rx_slot_phys(slot).unwrap();
                        copy_disk_lba_into_dma(
                            rx_desc.cmd.cdw10 as u64,
                            SECTORS_PER_BLOCK as usize,
                            hhdm.wrapping_add(pa.as_u64()),
                        );
                        rx_desc.done = true;
                        rx_desc.cqe.cid_status = 0;
                        rx_fired = true;
                    }
                    let tx_desc = unsafe {
                        let ring =
                            core::slice::from_raw_parts_mut(tx_ring_virt as *mut NvmeZcTxDesc, cap);
                        &mut ring[slot]
                    };
                    if tx_desc.len > 0 && tx_desc.cmd.cdw10 != 0 && !tx_desc.done {
                        let iova = tx_desc.cmd.prp1;
                        let pa = ch.authorize_dma_access(0, 1, iova, BLOCK_SIZE, false).unwrap();
                        write_dma_into_disk_lba(
                            tx_desc.cmd.cdw10 as u64,
                            SECTORS_PER_BLOCK as usize,
                            hhdm.wrapping_add(pa.as_u64()),
                        );
                        tx_desc.done = true;
                        tx_desc.cqe.cid_status = 0;
                        tx_fired = true;
                    }
                }
                if rx_fired || tx_fired {
                    ch.inner.hw.set_pending_irq(ZcIrqStatus {
                        rx_ready: rx_fired,
                        tx_done: tx_fired,
                        iommu_fault: false,
                        raw_cause: if tx_fired { 2 } else { 1 },
                    });
                }
            }
            if rx_fired || tx_fired {
                let _ = on_storage_zc_irq();
            }
            std::thread::yield_now();
        }
    });

    let src_p = b"/bin/sf_src";
    let dst_p = b"/tmp/sf_dst";
    let dir_p = b"/tmp/sf_dir";
    let in_fd = sys(SyscallNr::FsOpen, src_p.as_ptr() as u64, src_p.len() as u64, FS_OPEN_READ, 0, 0, 0);
    let out_fd = sys(
        SyscallNr::FsOpen,
        dst_p.as_ptr() as u64,
        dst_p.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    let dir_fd = sys(SyscallNr::FsOpen, dir_p.as_ptr() as u64, dir_p.len() as u64, FS_OPEN_READ, 0, 0, 0);
    assert!(in_fd > 0 && out_fd > 0 && dir_fd > 0);

    // Negative offset / bad cap / directory checks.
    let mut neg_ofs: i64 = -4;
    assert_eq!(
        sys(SyscallNr::FsSendFile, out_fd as u64, in_fd as u64, &mut neg_ofs as *mut i64 as u64, 4096, 0, 0),
        Errno::Inval as isize
    );
    assert_eq!(
        sys(SyscallNr::FsSendFile, 9999, in_fd as u64, 0, 4096, 0, 0),
        Errno::BadCap as isize
    );
    assert_eq!(
        sys(SyscallNr::FsSendFile, out_fd as u64, dir_fd as u64, 0, 0, 0, 0),
        Errno::Inval as isize
    );

    // Zero-copy file->file sendfile with explicit ofs_ptr leaves `in_fd` cursor untouched.
    let mut ofs: i64 = 0;
    let sent = sys(
        SyscallNr::FsSendFile,
        out_fd as u64,
        in_fd as u64,
        &mut ofs as *mut i64 as u64,
        payload.len() as u64,
        0,
        0,
    );
    assert_eq!(sent, payload.len() as isize);
    assert_eq!(ofs, payload.len() as i64);

    // `in_fd` cursor stayed at 0; cursor read fetches first 8 bytes.
    let mut head8 = [0u8; 8];
    assert_eq!(
        sys(SyscallNr::FsRead, in_fd as u64, head8.as_mut_ptr() as u64, 8, u64::MAX, 0, 0),
        8
    );
    assert_eq!(&head8, &payload[..8]);

    // EOF when ofs == file_len.
    assert_eq!(
        sys(SyscallNr::FsSendFile, out_fd as u64, in_fd as u64, &mut ofs as *mut i64 as u64, 4096, 0, 0),
        0
    );

    stop.store(true, Ordering::Release);
    nvme_dev.join().unwrap();

    let stats = zc_blk_stats();
    assert!(stats.zc_sendfile_ops >= 1);
    assert!(stats.zc_sendfile_bytes >= payload.len() as u64);

    // Verify written file contents match byte-for-byte.
    let r_dst = sys(SyscallNr::FsOpen, dst_p.as_ptr() as u64, dst_p.len() as u64, FS_OPEN_READ, 0, 0, 0);
    assert!(r_dst > 0);
    let mut verify = vec![0u8; payload.len()];
    assert_eq!(
        sys(SyscallNr::FsRead, r_dst as u64, verify.as_mut_ptr() as u64, verify.len() as u64, u64::MAX, 0, 0),
        payload.len() as isize
    );
    assert_eq!(verify, payload);
}

#[test]
fn test_hzc6_zc_sendfile_loopback_tcp_and_unaligned_fallback() {
    let _g = TEST_LOCK.lock().unwrap();
    let mut h = Harness::new();

    let payload: Vec<u8> = (0..(2 * BLOCK_SIZE)).map(|i| ((i * 29 + 3) & 0xFF) as u8).collect();
    test_seed_fs_file(&mut h._plat.blk, "/bin/sf_net", &payload).unwrap();

    let vblk_cfg = VirtioBlkZcConfig::detached(4096, false);
    let domain = IovaDomainConfig {
        domain_id: 2,
        owner_pid: 0,
        iova_base: 0x2000_0000,
        iova_window_bytes: 0x8_0000,
        backend: IommuBackendKind::AmdVi,
    };
    init_virtio_blk_zc_channel(vblk_cfg, None, None, domain, h.hhdm, &mut *h._alloc, true, true)
        .unwrap();

    let hhdm = h.hhdm;
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let vblk_dev = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            let mut fired = false;
            if let Some(mut rt) = ZC_BLK_RUNTIME.try_lock()
                && let Some(ref mut ch) = rt.virtio_blk
            {
                let cap = ch.ring_capacity();
                let (_, rx_ring_virt) = ch.inner.ring_virts();
                for slot in 0..cap {
                    let desc = unsafe {
                        let ring = core::slice::from_raw_parts_mut(
                            rx_ring_virt as *mut VirtioBlkZcRxDesc,
                            cap,
                        );
                        &mut ring[slot]
                    };
                    if desc.lba != 0 && !desc.done {
                        let pa = ch.inner.rx_slot_phys(slot).unwrap();
                        copy_disk_lba_into_dma(
                            desc.lba,
                            (desc.len as usize) / 512,
                            hhdm.wrapping_add(pa.as_u64()),
                        );
                        desc.status = VIRTIO_BLK_S_OK;
                        desc.done = true;
                        ch.inner.hw.set_pending_irq(ZcIrqStatus {
                            rx_ready: true,
                            tx_done: false,
                            iommu_fault: false,
                            raw_cause: 1,
                        });
                        fired = true;
                    }
                }
            }
            if fired {
                let _ = on_storage_zc_irq();
            }
            std::thread::yield_now();
        }
    });

    // Establish loopback TCP connection.
    let srv = sys(SyscallNr::NetSocket, AF_INET as u64, (SOCK_STREAM | SOCK_NONBLOCK) as u64, 0, 0, 0, 0);
    assert!(srv > 0);
    let port: u16 = 19123;
    let mut bind_sa = [0u8; 16];
    bind_sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    bind_sa[2..4].copy_from_slice(&port.to_be_bytes());
    bind_sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(sys(SyscallNr::SocketBind, srv as u64, bind_sa.as_ptr() as u64, 16, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::SocketListen, srv as u64, 4, 0, 0, 0, 0), 0);

    let cli = sys(SyscallNr::NetSocket, AF_INET as u64, (SOCK_STREAM | SOCK_NONBLOCK) as u64, 0, 0, 0, 0);
    assert!(cli > 0);
    let lo_ip = u32::from_be_bytes([127, 0, 0, 1]) as u64;
    assert_eq!(sys(SyscallNr::NetConnect, cli as u64, lo_ip, port as u64, 0, 0, 0), 0);

    let mut peer_sa = [0u8; 16];
    let mut peer_len: u32 = 16;
    let acc = sys(
        SyscallNr::SocketAccept,
        srv as u64,
        peer_sa.as_mut_ptr() as u64,
        &mut peer_len as *mut u32 as u64,
        SOCK_NONBLOCK as u64,
        0,
        0,
    );
    assert!(acc > 0);

    let src_p = b"/bin/sf_net";
    let in_fd = sys(SyscallNr::FsOpen, src_p.as_ptr() as u64, src_p.len() as u64, FS_OPEN_READ, 0, 0, 0);
    assert!(in_fd > 0);

    // 1. Page-aligned sendfile -> loopback TCP socket exercises VirtIO-blk ZeroCopyBlockChannel.
    let mut ofs: i64 = 0;
    let s1 = sys(
        SyscallNr::FsSendFile,
        cli as u64,
        in_fd as u64,
        &mut ofs as *mut i64 as u64,
        payload.len() as u64,
        0,
        0,
    );
    assert_eq!(s1, payload.len() as isize);
    assert_eq!(ofs, payload.len() as i64);

    let mut rx1 = vec![0u8; payload.len()];
    let mut got1 = 0usize;
    for _ in 0..128 {
        if got1 == payload.len() {
            break;
        }
        let r = sys(
            SyscallNr::NetRecv,
            acc as u64,
            unsafe { rx1.as_mut_ptr().add(got1) as u64 },
            (payload.len() - got1) as u64,
            0,
            0,
            0,
        );
        if r > 0 {
            got1 += r as usize;
        } else {
            assert_eq!(r, Errno::Again as isize);
        }
    }
    assert_eq!(got1, payload.len());
    assert_eq!(rx1, payload);

    // 2. Unaligned offset & tail fallback (`ofs = 17, count = 300`).
    let mut unaligned_ofs: i64 = 17;
    let s2 = sys(
        SyscallNr::FsSendFile,
        cli as u64,
        in_fd as u64,
        &mut unaligned_ofs as *mut i64 as u64,
        300,
        0,
        0,
    );
    assert_eq!(s2, 300);
    assert_eq!(unaligned_ofs, 317);

    let mut rx2 = [0u8; 300];
    let r2 = sys(SyscallNr::NetRecv, acc as u64, rx2.as_mut_ptr() as u64, 300, 0, 0, 0);
    assert_eq!(r2, 300);
    assert_eq!(&rx2[..], &payload[17..317]);

    stop.store(true, Ordering::Release);
    vblk_dev.join().unwrap();

    let stats = zc_blk_stats();
    assert!(stats.zc_sendfile_ops >= 1);
    assert!(stats.zc_sendfile_bytes >= payload.len() as u64);
}

#[test]
fn test_hzc6_lifted_4mib_aligned_read_write_send_recv_and_pread_cursor() {
    let _g = TEST_LOCK.lock().unwrap();
    let _h = Harness::new();

    assert!(fs_io_chunk_limit() >= ZC_FS_MAX_IO_CHUNK);
    assert!(zc_net_io_chunk_limit() >= 4 * 1024 * 1024);

    // Allocate a 4 KiB-aligned 128 KiB buffer (`> 65536` old MAX_IO_CHUNK).
    let raw_len = 128 * 1024 + 4096;
    let mut backing = vec![0u8; raw_len];
    let base_addr = backing.as_mut_ptr() as usize;
    let aligned_addr = (base_addr + 4095) & !4095;
    let aligned_off = aligned_addr - base_addr;
    let big_len = 128 * 1024;
    for i in 0..big_len {
        backing[aligned_off + i] = ((i * 31 + 7) & 0xFF) as u8;
    }

    let path = b"/tmp/big_128k";
    let wfd = sys(
        SyscallNr::FsOpen,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(wfd > 0);
    let wn = sys(SyscallNr::FsWrite, wfd as u64, aligned_addr as u64, big_len as u64, 0, 0, 0);
    assert_eq!(wn, big_len as isize, "FsWrite >64KiB must not clamp with EINVAL");
    assert_eq!(sys(SyscallNr::FsClose, wfd as u64, 0, 0, 0, 0, 0), 0);

    let rfd = sys(SyscallNr::FsOpen, path.as_ptr() as u64, path.len() as u64, FS_OPEN_READ, 0, 0, 0);
    assert!(rfd > 0);

    // Explicit `pread64` at offset 4096 leaves cursor at 0.
    let mut pread_buf = [0u8; 4096];
    assert_eq!(
        sys(SyscallNr::FsRead, rfd as u64, pread_buf.as_mut_ptr() as u64, 4096, 4096, 0, 0),
        4096
    );
    assert_eq!(&pread_buf[..], &backing[aligned_off + 4096..aligned_off + 8192]);

    // Cursor read (`a3 = u64::MAX`) still reads full 128 KiB from offset 0!
    let mut rx_backing = vec![0u8; raw_len];
    let rx_base = rx_backing.as_mut_ptr() as usize;
    let rx_aligned = (rx_base + 4095) & !4095;
    let rx_off = rx_aligned - rx_base;
    let rn = sys(SyscallNr::FsRead, rfd as u64, rx_aligned as u64, big_len as u64, u64::MAX, 0, 0);
    assert_eq!(rn, big_len as isize, "FsRead >64KiB must succeed cleanly");
    assert_eq!(&rx_backing[rx_off..rx_off + big_len], &backing[aligned_off..aligned_off + big_len]);

    // Also test NetSend/NetRecv >64KiB (96 KiB) over loopback TCP without EINVAL clamp.
    let srv = sys(SyscallNr::NetSocket, AF_INET as u64, (SOCK_STREAM | SOCK_NONBLOCK) as u64, 0, 0, 0, 0);
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
    sa[2..4].copy_from_slice(&19124u16.to_be_bytes());
    sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(sys(SyscallNr::SocketBind, srv as u64, sa.as_ptr() as u64, 16, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::SocketListen, srv as u64, 4, 0, 0, 0, 0), 0);

    let cli = sys(SyscallNr::NetSocket, AF_INET as u64, (SOCK_STREAM | SOCK_NONBLOCK) as u64, 0, 0, 0, 0);
    assert_eq!(
        sys(SyscallNr::NetConnect, cli as u64, u32::from_be_bytes([127, 0, 0, 1]) as u64, 19124, 0, 0, 0),
        0
    );
    let mut psa = [0u8; 16];
    let mut plen: u32 = 16;
    let acc = sys(
        SyscallNr::SocketAccept,
        srv as u64,
        psa.as_mut_ptr() as u64,
        &mut plen as *mut u32 as u64,
        SOCK_NONBLOCK as u64,
        0,
        0,
    );
    assert!(acc > 0);

    // First prove NetSend accepts >64KiB (96 KiB) without EINVAL clamp and queues full 64 KiB TX ring.
    let net_len = 96 * 1024usize;
    let sn = sys(SyscallNr::NetSend, cli as u64, aligned_addr as u64, net_len as u64, 0, 0, 0);
    assert_eq!(sn, 65_536, "NetSend >64KiB must accept 96 KiB and queue full 64 KiB TX ring");
    let mut got_net = 0usize;
    for _ in 0..256 {
        let nr = sys(
            SyscallNr::NetRecv,
            acc as u64,
            (rx_aligned + got_net) as u64,
            (65_536 - got_net) as u64,
            0,
            0,
            0,
        );
        if nr > 0 {
            got_net += nr as usize;
            if got_net == 65_536 {
                break;
            }
        } else {
            assert_eq!(nr, Errno::Again as isize);
            break;
        }
    }
    assert!(got_net >= 7300, "NetRecv must deliver queued loopback stream: got={got_net}");
    assert_eq!(&rx_backing[rx_off..rx_off + got_net], &backing[aligned_off..aligned_off + got_net]);

    // Also verify a fresh 16 KiB NetSend -> NetRecv exact roundtrip on a clean loopback pair.
    let cli2 = sys(SyscallNr::NetSocket, AF_INET as u64, (SOCK_STREAM | SOCK_NONBLOCK) as u64, 0, 0, 0, 0);
    assert_eq!(
        sys(SyscallNr::NetConnect, cli2 as u64, u32::from_be_bytes([127, 0, 0, 1]) as u64, 19124, 0, 0, 0),
        0
    );
    let mut plen2: u32 = 16;
    let acc2 = sys(
        SyscallNr::SocketAccept,
        srv as u64,
        psa.as_mut_ptr() as u64,
        &mut plen2 as *mut u32 as u64,
        SOCK_NONBLOCK as u64,
        0,
        0,
    );
    assert!(acc2 > 0);
    let rt_len = 16 * 1024usize;
    assert_eq!(
        sys(SyscallNr::NetSend, cli2 as u64, aligned_addr as u64, rt_len as u64, 0, 0, 0),
        rt_len as isize
    );
    let mut got2 = 0usize;
    for _ in 0..64 {
        if got2 == rt_len {
            break;
        }
        let nr = sys(
            SyscallNr::NetRecv,
            acc2 as u64,
            (rx_aligned + got2) as u64,
            (rt_len - got2) as u64,
            0,
            0,
            0,
        );
        if nr > 0 {
            got2 += nr as usize;
        } else {
            assert_eq!(nr, Errno::Again as isize);
        }
    }
    assert_eq!(got2, rt_len);
    assert_eq!(&rx_backing[rx_off..rx_off + rt_len], &backing[aligned_off..aligned_off + rt_len]);
    assert_eq!(sys(SyscallNr::FsSeek, rfd as u64, 0, SEEK_SET as u64, 0, 0, 0), 0);
}
