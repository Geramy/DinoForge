//! Integration tests for `dinoforgeos-hzc.4` live zero-copy storage runtime (`ZC_BLK_RUNTIME`):
//! - `VirtioBlkZeroCopyChannel` + `VmoMapFile` & demand-fault RX page-flip (0 bounce copies)
//! - In-place 4-class FBE decryption + inline CRC32C (`DinoCrc32cStream`) + Class-4/tail fallback
//! - `NvmeZeroCopyChannel` page-aligned `FsWrite` TX COW-pin + concurrent COW split + `FsRead`
//! - `KernelZcIrqWakeSink` completion IRQ wakeup (`on_storage_zc_irq`) without busy-spin

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::collections::BTreeMap;
use std::sync::Mutex;

use drv_nvme::{NvmeZcQueueConfig, NvmeZcRxDesc, NvmeZcTxDesc};
use drv_virtio_blk::{VIRTIO_BLK_S_OK, VirtioBlkZcConfig, VirtioBlkZcRxDesc};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sched::{CoreTopology, Scheduler};
use kernel_core::state::{
    SCHEDULER, UserFaultResolution, clear_runtime_test_pointers, configure_runtime_for_test,
    handle_user_page_fault, register_preempt_ops, test_seed_fs_file,
};
use kernel_core::syscall::fs::{
    ZC_BLK_RUNTIME, ZcBlkRuntime, init_nvme_zc_channel, init_virtio_blk_zc_channel,
    on_storage_zc_irq, register_zc_arch_ops, reset_zc_blk_runtime_for_test, zc_blk_stats,
};
use kernel_core::syscall::ipc::{clear_ipc_tables_for_test, test_set_active_pid};
use kernel_core::syscall::syscall_dispatch;
use kernel_dino_fs::{
    BLOCK_SIZE, DinoFs, SECTORS_PER_BLOCK, clear_fbe_cipher, set_fbe_cipher,
};
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, ZcIrqStatus, ZeroCopyBlockChannel,
};
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{
    FS_OPEN_CREATE, FS_OPEN_READ, FS_OPEN_WRITE, PROT_R, PROT_W, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: Mutex<()> = Mutex::new(());
static MOCK_TICKS: AtomicU64 = AtomicU64::new(500);
static SHARED_PT: Mutex<BTreeMap<u64, (PhysAddr, PageFlags)>> = Mutex::new(BTreeMap::new());
static DISK_SECTORS: Mutex<Vec<[u8; 512]>> = Mutex::new(Vec::new());

fn mock_xor_fbe(class: u8, owner_id: u16, nonce: u64, buf: &mut [u8]) -> Result<(), HalError> {
    if class == 0 {
        return Ok(());
    }
    let key = (class as u8) ^ (owner_id as u8) ^ (nonce as u8) ^ 0xA5;
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= key.wrapping_add((i & 0xFF) as u8);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct TestCtx {
    _sp: u64,
}
impl TaskContext for TestCtx {
    fn empty() -> Self {
        Self { _sp: 0 }
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, sp: u64) -> Self {
        Self { _sp: sp }
    }
}

#[derive(Default)]
struct SharedTestPt;
impl PageTable for SharedTestPt {
    const LEVELS: usize = 4;
    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        _: PageSize,
        _: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        SHARED_PT.lock().unwrap().insert(va.as_u64() & !0xFFF, (pa, flags));
        Ok(())
    }
    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        Ok(SHARED_PT
            .lock()
            .unwrap()
            .remove(&(va.as_u64() & !0xFFF))
            .map(|(pa, _)| pa)
            .unwrap_or(PhysAddr::new(0)))
    }
    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let base = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        SHARED_PT
            .lock()
            .unwrap()
            .get(&base)
            .map(|(pa, _)| PhysAddr::new(pa.as_u64() + off))
    }
    fn protect_page(
        &mut self,
        va: VirtAddr,
        new_flags: PageFlags,
        _: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let mut map = SHARED_PT.lock().unwrap();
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
    type PageTable = SharedTestPt;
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
        SharedTestPt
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
    const MACHINE_ID: &'static str = "test-zc-blk";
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

struct SharedDiskBlk;
impl BlockDevice for SharedDiskBlk {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        DISK_SECTORS.lock().unwrap().len() as u64
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let secs = DISK_SECTORS.lock().unwrap();
        let idx = lba as usize;
        if idx >= secs.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        buf[..512].copy_from_slice(&secs[idx]);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let mut secs = DISK_SECTORS.lock().unwrap();
        let idx = lba as usize;
        if idx >= secs.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        secs[idx].copy_from_slice(&buf[..512]);
        Ok(())
    }
}

struct TestPlatform {
    blk: SharedDiskBlk,
}
impl PlatformDevices for TestPlatform {
    type Info = TestInfo;
    type BootBlock = SharedDiskBlk;
    fn init(_: &BootInfo) -> Self {
        Self { blk: SharedDiskBlk }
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
        SHARED_PT.lock().unwrap().clear();
        *DISK_SECTORS.lock().unwrap() = vec![[0u8; 512]; 4096];
        clear_runtime_test_pointers();
        clear_ipc_tables_for_test();
        reset_zc_blk_runtime_for_test();
        clear_fbe_cipher();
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
        clear_fbe_cipher();
        reset_zc_blk_runtime_for_test();
        clear_ipc_tables_for_test();
        clear_runtime_test_pointers();
        SHARED_PT.lock().unwrap().clear();
    }
}

fn copy_disk_lba_into_dma(lba: u64, sector_count: usize, dst_virt: u64) {
    let secs = DISK_SECTORS.lock().unwrap();
    for s in 0..sector_count {
        let src = &secs[(lba as usize) + s];
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), (dst_virt as *mut u8).add(s * 512), 512);
        }
    }
}

#[test]
fn test_zc_virtio_blk_vmo_map_file_and_demand_fault_fbe_crc32c() {
    let _g = TEST_LOCK.lock().unwrap();
    let mut h = Harness::new();
    set_fbe_cipher(mock_xor_fbe);

    let plain_payload = vec![0x3Cu8; BLOCK_SIZE];
    test_seed_fs_file(&mut h._plat.blk, "/bin/zc_plain", &plain_payload).unwrap();

    let cfg_payload: Vec<u8> = (0..(2 * BLOCK_SIZE)).map(|i| ((i * 7 + 13) & 0xFF) as u8).collect();
    test_seed_fs_file(&mut h._plat.blk, "/config/zc_cfg", &cfg_payload).unwrap();

    let vault_payload = b"top-secret-vault-data";
    test_seed_fs_file(&mut h._plat.blk, "/users/alice/vault/sec", vault_payload).unwrap();

    let vblk_cfg = VirtioBlkZcConfig::detached(4096, false);
    let domain = IovaDomainConfig {
        domain_id: 2,
        owner_pid: 0,
        iova_base: 0x2000_0000,
        iova_window_bytes: 0x8_0000,
        backend: IommuBackendKind::AmdVi,
    };
    init_virtio_blk_zc_channel(
        vblk_cfg,
        None,
        None,
        domain,
        h.hhdm,
        &mut *h._alloc,
        true,
        true,
    )
    .unwrap();

    // Spawn device completion responder thread simulating VirtIO-blk hardware DMA + IRQ wakeup.
    let stop_dev = std::sync::Arc::new(AtomicBool::new(false));
    let stop_clone = stop_dev.clone();
    let hhdm = h.hhdm;
    let dev_thread = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Acquire) {
            let mut completed = false;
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
                        let slot_pa = ch.inner.rx_slot_phys(slot).unwrap();
                        let dst_virt = hhdm.wrapping_add(slot_pa.as_u64());
                        copy_disk_lba_into_dma(desc.lba, (desc.len as usize) / 512, dst_virt);
                        desc.status = VIRTIO_BLK_S_OK;
                        desc.done = true;
                        ch.inner.hw.set_pending_irq(ZcIrqStatus {
                            rx_ready: true,
                            tx_done: false,
                            iommu_fault: false,
                            raw_cause: 1,
                        });
                        completed = true;
                    }
                }
            }
            if completed {
                let _ = on_storage_zc_irq();
            }
            std::thread::yield_now();
        }
    });

    // 1. Single-page VmoMapFile (`pages == 1`) flips DMA physical page directly into PTE (0 copies).
    let p1 = b"/bin/zc_plain";
    let fd1 = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsOpen as u64,
        p1.as_ptr() as u64,
        p1.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd1 > 0);
    let va1 = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd1 as u64,
        0,
        BLOCK_SIZE as u64,
        PROT_R as u64,
        0x1000_0000,
        0,
    );
    assert_eq!(va1, 0x1000_0000);
    let pa1 = SharedTestPt.translate(VirtAddr::new(0x1000_0000)).unwrap();
    let mapped1 = unsafe {
        core::slice::from_raw_parts(hhdm.wrapping_add(pa1.as_u64()) as *const u8, BLOCK_SIZE)
    };
    assert_eq!(mapped1, plain_payload.as_slice());

    // 2. Multi-page FBE-encrypted `VmoMapFile` demand-faults page 1 via zero-copy DMA + in-place decrypt.
    let p2 = b"/config/zc_cfg";
    let fd2 = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsOpen as u64,
        p2.as_ptr() as u64,
        p2.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd2 > 0);
    let va2 = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd2 as u64,
        0,
        (2 * BLOCK_SIZE) as u64,
        PROT_R as u64,
        0x2000_0000,
        0,
    );
    assert_eq!(va2, 0x2000_0000);
    assert!(SharedTestPt.translate(VirtAddr::new(0x2000_1000)).is_none());
    let fault_res =
        handle_user_page_fault::<TestArch, TestPlatform>(0x2000_1020, 0x4000, false, false, false);
    assert_eq!(fault_res, UserFaultResolution::DemandMapped);
    let pa2 = SharedTestPt.translate(VirtAddr::new(0x2000_1000)).unwrap();
    let mapped2 = unsafe {
        core::slice::from_raw_parts(hhdm.wrapping_add(pa2.as_u64()) as *const u8, BLOCK_SIZE)
    };
    assert_eq!(mapped2, &cfg_payload[BLOCK_SIZE..]);

    // 3. Class-4 vault falls back cleanly to DinoFs authenticated read_file_range.
    let p3 = b"/users/alice/vault/sec";
    let fd3 = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsOpen as u64,
        p3.as_ptr() as u64,
        p3.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd3 > 0);
    let mut vault_out = [0u8; 64];
    let n3 = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsRead as u64,
        fd3 as u64,
        vault_out.as_mut_ptr() as u64,
        vault_out.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(n3, vault_payload.len() as isize);
    assert_eq!(&vault_out[..vault_payload.len()], vault_payload);

    stop_dev.store(true, Ordering::Release);
    dev_thread.join().unwrap();

    let stats = zc_blk_stats();
    assert!(stats.zc_vmo_reads >= 2);
    assert!(stats.zc_crc_checks >= 2);
}

#[test]
fn test_zc_nvme_fs_write_cow_pin_concurrent_fault_and_fs_read_irq_wake() {
    let _g = TEST_LOCK.lock().unwrap();
    let mut h = Harness::new();

    let nvme_cfg = NvmeZcQueueConfig::detached(1, 0, 4096);
    let domain = IovaDomainConfig {
        domain_id: 1,
        owner_pid: 0,
        iova_base: 0x1000_0000,
        iova_window_bytes: 0x4_0000,
        backend: IommuBackendKind::AmdVi,
    };
    init_nvme_zc_channel(nvme_cfg, domain, h.hhdm, &mut *h._alloc, true, true).unwrap();

    // Map a 4 KiB RW user buffer at real host-accessible `buf_va` holding `[0x5A; 4096]` for zero-copy FsWrite.
    let user_pa = h._alloc.alloc_frame().unwrap();
    let cow_pa = h._alloc.alloc_frame().unwrap();
    let buf_va = h.hhdm.wrapping_add(user_pa.as_u64());
    let rw_flags = PageFlags {
        readable: true,
        writable: true,
        executable: false,
        user: true,
        global: false,
        mem_type: kernel_hal::MemoryType::NormalWriteBack,
    };
    let mmap_ret = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::MmapAnon as u64,
        buf_va,
        BLOCK_SIZE as u64,
        (PROT_R | PROT_W) as u64,
        0x10, // MAP_FIXED
        0,
        0,
    );
    assert_eq!(mmap_ret, buf_va as isize);
    SharedTestPt
        .map(VirtAddr::new(buf_va), user_pa, rw_flags, PageSize::Base, &mut *h._alloc)
        .unwrap();
    unsafe {
        core::ptr::write_bytes(buf_va as *mut u8, 0x5A, BLOCK_SIZE);
    }

    struct SingleFrameAlloc(Option<PhysAddr>);
    impl FrameAllocator for SingleFrameAlloc {
        fn alloc_frame(&mut self) -> Option<PhysAddr> {
            self.0.take()
        }
        fn alloc_contiguous(&mut self, _: usize) -> Option<PhysAddr> {
            None
        }
        fn dealloc_frame(&mut self, _: PhysAddr) {}
    }
    let mut cow_alloc = SingleFrameAlloc(Some(cow_pa));

    // Create `/tmp/zc_nvme.bin` and stage FsWrite on a worker thread.
    let wpath = b"/tmp/zc_nvme.bin";
    let wfd = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsOpen as u64,
        wpath.as_ptr() as u64,
        wpath.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(wfd > 0);

    let saw_ro_pin = std::sync::Arc::new(AtomicBool::new(false));
    let saw_ro_clone = saw_ro_pin.clone();
    let cow_done = std::sync::Arc::new(AtomicBool::new(false));
    let cow_done_clone = cow_done.clone();
    let stop_nvme = std::sync::Arc::new(AtomicBool::new(false));
    let stop_clone = stop_nvme.clone();

    let writer = std::thread::spawn(move || {
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::FsWrite as u64,
            wfd as u64,
            buf_va,
            BLOCK_SIZE as u64,
            0,
            0,
            0,
        )
    });

    // Wait until `submit_write_vmo_cow_pin` marks `buf_va` read-only (`writable == false`), then
    // simulate concurrent user write fault while NVMe TX DMA is still in flight!
    let start = std::time::Instant::now();
    while !saw_ro_clone.load(Ordering::Acquire) {
        assert!(start.elapsed() < std::time::Duration::from_secs(3));
        let pt_entry = SHARED_PT.lock().unwrap().get(&buf_va).copied();
        if let Some((_, fl)) = pt_entry
            && !fl.writable
        {
            saw_ro_clone.store(true, Ordering::Release);
            let cow_res = ZC_BLK_RUNTIME.lock().nvme.as_mut().unwrap().handle_write_cow_fault(
                0,
                VirtAddr::new(buf_va),
                rw_flags,
                h.hhdm,
                &mut SharedTestPt,
                &mut cow_alloc,
            );
            assert!(cow_res.is_ok(), "concurrent COW write fault must split page");
            let new_pa = SharedTestPt.translate(VirtAddr::new(buf_va)).unwrap();
            assert_ne!(new_pa, user_pa);
            unsafe {
                core::ptr::write_bytes(
                    h.hhdm.wrapping_add(new_pa.as_u64()) as *mut u8,
                    0xEE,
                    BLOCK_SIZE,
                );
            }
            cow_done_clone.store(true, Ordering::Release);
        }
        std::thread::yield_now();
    }

    // Complete the NVMe TX descriptor using IOMMU translation of `buf_iova` (`user_pa`, untouched `[0x5A]`)!
    let hhdm = h.hhdm;
    let nvme_dev = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Acquire) {
            let mut fired = false;
            if let Some(mut rt) = ZC_BLK_RUNTIME.try_lock() {
                let ZcBlkRuntime { ref mut nvme, .. } = *rt;
                if let Some(ch) = nvme.as_mut() {
                    let cap = ch.ring_capacity();
                    let (tx_ring_virt, _) = ch.inner.ring_virts();
                    for slot in 0..cap {
                        let desc = unsafe {
                            let ring = core::slice::from_raw_parts_mut(
                                tx_ring_virt as *mut NvmeZcTxDesc,
                                cap,
                            );
                            &mut ring[slot]
                        };
                        if desc.len > 0 && desc.cmd.cdw10 != 0 && !desc.done && cow_done.load(Ordering::Acquire) {
                            let lba = desc.cmd.cdw10 as u64;
                            let iova = desc.cmd.prp1;
                            let pa = ch
                                .authorize_dma_access(0, 1, iova, BLOCK_SIZE, false)
                                .unwrap();
                            assert!(
                                ch.authorize_dma_access(0, 1, iova, BLOCK_SIZE, true).is_err(),
                                "TX COW-pin IOMMU mapping must reject DMA writes"
                            );
                            let src = unsafe {
                                core::slice::from_raw_parts(
                                    hhdm.wrapping_add(pa.as_u64()) as *const u8,
                                    BLOCK_SIZE,
                                )
                            };
                            let mut secs = DISK_SECTORS.lock().unwrap();
                            for s in 0..(SECTORS_PER_BLOCK as usize) {
                                secs[(lba as usize) + s].copy_from_slice(&src[s * 512..(s + 1) * 512]);
                            }
                            desc.done = true;
                            desc.cqe.cid_status = 0;
                            ch.inner.hw.set_pending_irq(ZcIrqStatus {
                                rx_ready: false,
                                tx_done: true,
                                iommu_fault: false,
                                raw_cause: 2,
                            });
                            fired = true;
                        }
                    }
                }
            }
            if fired {
                let _ = on_storage_zc_irq();
            }
            std::thread::yield_now();
        }
    });

    let written = writer.join().unwrap();
    stop_nvme.store(true, Ordering::Release);
    nvme_dev.join().unwrap();
    assert_eq!(written, BLOCK_SIZE as isize);

    // User's private COW-split page retains `[0xEE]`, while DinoFS persisted exact `[0x5A]` cleanly!
    let private_pa = SharedTestPt.translate(VirtAddr::new(buf_va)).unwrap();
    let private_slice = unsafe {
        core::slice::from_raw_parts(hhdm.wrapping_add(private_pa.as_u64()) as *const u8, BLOCK_SIZE)
    };
    assert!(private_slice.iter().all(|&b| b == 0xEE));

    let rfd = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsOpen as u64,
        wpath.as_ptr() as u64,
        wpath.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(rfd > 0);
    // Complete NVMe RX for page-aligned FsRead back into `buf_va`.
    let stop_rx = std::sync::Arc::new(AtomicBool::new(false));
    let stop_rx_clone = stop_rx.clone();
    let rx_dev = std::thread::spawn(move || {
        while !stop_rx_clone.load(Ordering::Acquire) {
            let mut fired = false;
            if let Some(mut rt) = ZC_BLK_RUNTIME.try_lock()
                && let Some(ref mut ch) = rt.nvme
            {
                let cap = ch.ring_capacity();
                let (_, rx_ring_virt) = ch.inner.ring_virts();
                for slot in 0..cap {
                    let desc = unsafe {
                        let ring = core::slice::from_raw_parts_mut(
                            rx_ring_virt as *mut NvmeZcRxDesc,
                            cap,
                        );
                        &mut ring[slot]
                    };
                    if desc.cmd.cdw10 != 0 && !desc.done {
                        let slot_pa = ch.inner.rx_slot_phys(slot).unwrap();
                        let lba = desc.cmd.cdw10 as u64;
                        copy_disk_lba_into_dma(
                            lba,
                            SECTORS_PER_BLOCK as usize,
                            hhdm.wrapping_add(slot_pa.as_u64()),
                        );
                        desc.done = true;
                        desc.cqe.cid_status = 0;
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

    let read_n = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsRead as u64,
        rfd as u64,
        buf_va,
        BLOCK_SIZE as u64,
        0,
        0,
        0,
    );
    stop_rx.store(true, Ordering::Release);
    rx_dev.join().unwrap();

    assert_eq!(read_n, BLOCK_SIZE as isize);
    let read_pa = SharedTestPt.translate(VirtAddr::new(buf_va)).unwrap();
    let read_slice = unsafe {
        core::slice::from_raw_parts(hhdm.wrapping_add(read_pa.as_u64()) as *const u8, BLOCK_SIZE)
    };
    assert!(read_slice.iter().all(|&b| b == 0x5A));

    let stats = zc_blk_stats();
    assert_eq!(stats.zc_fs_writes, 1);
    assert_eq!(stats.zc_fs_reads, 1);
    assert!(stats.zc_wake_tx >= 1);
    assert!(stats.zc_wake_rx >= 1);
}

#[test]
fn zc_fs_read_skips_page_flip_for_shared_ro_mapped_vmo_and_unwritable_vas() {
    let _g = TEST_LOCK.lock().unwrap();
    let mut h = Harness::new();

    let payload = vec![0x3Cu8; BLOCK_SIZE];
    let wpath = b"/ro_guard.bin";
    let wfd = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsOpen as u64,
        wpath.as_ptr() as u64,
        wpath.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_CREATE,
        0,
        0,
        0,
    );
    assert!(wfd > 0);
    let wn = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsWrite as u64,
        wfd as u64,
        payload.as_ptr() as u64,
        payload.len() as u64,
        0,
        0,
        0,
    );
    assert_eq!(wn, BLOCK_SIZE as isize);
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(SyscallNr::FsClose as u64, wfd as u64, 0, 0, 0, 0, 0),
        0
    );

    let rfd = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsOpen as u64,
        wpath.as_ptr() as u64,
        wpath.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(rfd > 0);

    // 1) Mapped VMO (`VmoCreate` + `VmoMap` -> in `mapped_vmos` / `va_to_vmo`): ZC read MUST decline page-flip.
    let vmo_cap = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::VmoCreate as u64,
        BLOCK_SIZE as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(vmo_cap > 0);
    let vmo_va = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::VmoMap as u64,
        vmo_cap as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(vmo_va > 0);
    let vmo_pa_before = SharedTestPt.translate(VirtAddr::new(vmo_va as u64)).unwrap();

    // 2) Read-only `VmoMapFile` (`PROT_R`, `shared_ro`): ZC read MUST decline page-flip.
    let ro_va = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::VmoMapFile as u64,
        rfd as u64,
        0,
        BLOCK_SIZE as u64,
        PROT_R as u64,
        0,
        0,
    );
    assert!(ro_va > 0);
    assert_eq!(
        handle_user_page_fault::<TestArch, TestPlatform>(
            ro_va as u64,
            ro_va as u64,
            false,
            false,
            false,
        ),
        UserFaultResolution::DemandMapped
    );
    let ro_pa_before = SharedTestPt.translate(VirtAddr::new(ro_va as u64)).unwrap();

    let nvme_cfg = NvmeZcQueueConfig::detached(1, 0, 4096);
    let domain = IovaDomainConfig {
        domain_id: 1,
        owner_pid: 0,
        iova_base: 0x1000_0000,
        iova_window_bytes: 0x4_0000,
        backend: IommuBackendKind::AmdVi,
    };
    init_nvme_zc_channel(nvme_cfg, domain, h.hhdm, &mut *h._alloc, true, true).unwrap();

    // Call `try_zc_fs_read_mapped_io` directly against VmoMap, PROT_R shared_ro, and unmapped VA:
    let alloc_ptr = (&mut *h._alloc as *mut BitmapFrameAllocator) as usize;
    assert_eq!(
        kernel_core::syscall::fs::try_zc_fs_read_mapped_io(
            "ro_guard.bin",
            0,
            vmo_va as u64,
            BLOCK_SIZE,
            alloc_ptr,
        ),
        None
    );
    assert_eq!(
        kernel_core::syscall::fs::try_zc_fs_read_mapped_io(
            "ro_guard.bin",
            0,
            ro_va as u64,
            BLOCK_SIZE,
            alloc_ptr,
        ),
        None
    );
    assert_eq!(
        kernel_core::syscall::fs::try_zc_fs_read_mapped_io(
            "ro_guard.bin",
            0,
            0x2000_0000,
            BLOCK_SIZE,
            alloc_ptr,
        ),
        None
    );

    assert_eq!(
        SharedTestPt.translate(VirtAddr::new(vmo_va as u64)).unwrap(),
        vmo_pa_before
    );
    assert_eq!(
        SharedTestPt.translate(VirtAddr::new(ro_va as u64)).unwrap(),
        ro_pa_before
    );
    assert_eq!(zc_blk_stats().zc_fs_reads, 0);

    // Confirm original `shared_ro` page bytes were NOT zeroed by RX pool recycling.
    let ro_slice = unsafe {
        core::slice::from_raw_parts(
            h.hhdm.wrapping_add(ro_pa_before.as_u64()) as *const u8,
            BLOCK_SIZE,
        )
    };
    assert!(ro_slice.iter().all(|&b| b == 0x3C));
}

#[test]
fn zc_read_never_acquires_scheduler_or_blocks_under_held_syscall_state_lock() {
    let _g = TEST_LOCK.lock().unwrap();
    let mut h = Harness::new();

    let payload = vec![0x7Au8; BLOCK_SIZE];
    test_seed_fs_file(&mut h._plat.blk, "/bin/zc_lock_guard", &payload).unwrap();

    let nvme_cfg = NvmeZcQueueConfig::detached(1, 0, 4096);
    let domain = IovaDomainConfig {
        domain_id: 3,
        owner_pid: 0,
        iova_base: 0x3000_0000,
        iova_window_bytes: 0x4_0000,
        backend: IommuBackendKind::AmdVi,
    };
    init_nvme_zc_channel(nvme_cfg, domain, h.hhdm, &mut *h._alloc, true, true).unwrap();

    // Hold BOTH SCHEDULER and SYSCALL_STATE locks (canonical order) on this thread while no device
    // completion thread is running. If wait_for_zc_ipc attempted SCHEDULER.lock() or
    // execute_switch_plan while SYSCALL_STATE is locked, this would self-deadlock immediately.
    let _sched = SCHEDULER.lock();
    let res = kernel_core::syscall::fs::test_zc_read_page_from_plan_for_arch::<TestArch>(
        "/bin/zc_lock_guard",
        0x4000_0000,
        &mut *h._alloc,
        true,
    )
    .unwrap();
    assert_eq!(
        res, None,
        "held SYSCALL_STATE lock must force non-blocking fallback instead of SCHEDULER lock inversion"
    );
}

#[test]
fn zc_demand_fault_dedups_shared_ro_winner_and_preserves_already_mapped_old_pa() {
    let _g = TEST_LOCK.lock().unwrap();
    let mut h = Harness::new();

    let payload = vec![0xA7u8; 2 * BLOCK_SIZE];
    test_seed_fs_file(&mut h._plat.blk, "/bin/zc_ro_dedup", &payload).unwrap();

    let vblk_cfg = VirtioBlkZcConfig::detached(4096, false);
    let domain = IovaDomainConfig {
        domain_id: 4,
        owner_pid: 0,
        iova_base: 0x4000_0000,
        iova_window_bytes: 0x8_0000,
        backend: IommuBackendKind::AmdVi,
    };
    init_virtio_blk_zc_channel(
        vblk_cfg,
        None,
        None,
        domain,
        h.hhdm,
        &mut *h._alloc,
        true,
        true,
    )
    .unwrap();

    let fd = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::FsOpen as u64,
        "/bin/zc_ro_dedup".as_ptr() as u64,
        "/bin/zc_ro_dedup".len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd > 0);
    let va_ro = syscall_dispatch::<TestArch, TestPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd as u64,
        0,
        (2 * BLOCK_SIZE) as u64,
        PROT_R as u64,
        0x5000_0000,
        0,
    );
    assert_eq!(va_ro, 0x5000_0000);

    // Part 1: AlreadyMapped PTE (`old_pa`) MUST NEVER be overwritten, zeroed, recycled, or freed!
    let old_pa = h._alloc.alloc_frame().unwrap();
    unsafe {
        core::ptr::write_bytes(h.hhdm.wrapping_add(old_pa.as_u64()) as *mut u8, 0x5C, BLOCK_SIZE);
    }
    let ro_flags = PageFlags {
        readable: true,
        writable: false,
        executable: false,
        user: true,
        global: false,
        mem_type: kernel_hal::MemoryType::NormalWriteBack,
    };
    SharedTestPt
        .map(VirtAddr::new(0x5000_0000), old_pa, ro_flags, PageSize::Base, &mut *h._alloc)
        .unwrap();
    let free_before_already = h._alloc.free_frames();
    let already_res = kernel_core::syscall::fs::test_zc_read_page_from_plan_for_arch::<TestArch>(
        "/bin/zc_ro_dedup",
        0x5000_0000,
        &mut *h._alloc,
        false,
    )
    .unwrap();
    assert_eq!(already_res, None);
    assert_eq!(SharedTestPt.translate(VirtAddr::new(0x5000_0000)), Some(old_pa));
    let old_slice = unsafe {
        core::slice::from_raw_parts(h.hhdm.wrapping_add(old_pa.as_u64()) as *const u8, BLOCK_SIZE)
    };
    assert!(
        old_slice.iter().all(|&b| b == 0x5C),
        "AlreadyMapped old_pa must NOT be zeroed/recycled into RX pool"
    );
    assert_eq!(h._alloc.free_frames(), free_before_already);

    // Part 2: Concurrent shared_ro_vmos winner while SYSCALL_STATE is dropped during ZC DMA (`actual_pa != pa`).
    let winner_pa = h._alloc.alloc_frame().unwrap();
    unsafe {
        core::ptr::write_bytes(h.hhdm.wrapping_add(winner_pa.as_u64()) as *mut u8, 0xA7, BLOCK_SIZE);
    }
    let stop_dev = std::sync::Arc::new(AtomicBool::new(false));
    let stop_clone = stop_dev.clone();
    let hhdm = h.hhdm;
    let injected_winner = std::sync::Arc::new(AtomicBool::new(false));
    let injected_clone = injected_winner.clone();

    let dev_thread = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Acquire) {
            let mut completed = false;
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
                        if !injected_clone.swap(true, Ordering::AcqRel) {
                            // Insert winner_pa AFTER demand.rs dropped SYSCALL_STATE!
                            let (pa_out, ins) = kernel_core::state::test_shared_ro_insert_or_retain(
                                "bin/zc_ro_dedup",
                                BLOCK_SIZE as u64,
                                winner_pa,
                            );
                            assert_eq!((pa_out, ins), (winner_pa, true));
                        }
                        let slot_pa = ch.inner.rx_slot_phys(slot).unwrap();
                        let dst_virt = hhdm.wrapping_add(slot_pa.as_u64());
                        copy_disk_lba_into_dma(desc.lba, (desc.len as usize) / 512, dst_virt);
                        desc.status = VIRTIO_BLK_S_OK;
                        desc.done = true;
                        ch.inner.hw.set_pending_irq(ZcIrqStatus {
                            rx_ready: true,
                            tx_done: false,
                            iommu_fault: false,
                            raw_cause: 1,
                        });
                        completed = true;
                    }
                }
            }
            if completed {
                let _ = on_storage_zc_irq();
            }
            std::thread::yield_now();
        }
    });

    // Fault page 1 (`0x5000_1000`, file offset 4096): must dedup to `winner_pa` and free losing ZC `pa`!
    let fault_res = handle_user_page_fault::<TestArch, TestPlatform>(
        0x5000_1010,
        0x4000,
        false,
        false,
        false,
    );
    stop_dev.store(true, Ordering::Release);
    dev_thread.join().unwrap();
    assert_eq!(fault_res, UserFaultResolution::DemandMapped);
    assert!(injected_winner.load(Ordering::Acquire));
    assert_eq!(
        SharedTestPt.translate(VirtAddr::new(0x5000_1000)),
        Some(winner_pa),
        "demand fault must unmap losing ZC frame and remap shared_ro winner_pa"
    );

    // Sibling retain must drop 2 -> 1 cleanly (Some(winner_pa) only on final unmap).
    assert_eq!(
        kernel_core::state::test_shared_ro_release("bin/zc_ro_dedup", BLOCK_SIZE as u64),
        None
    );
    assert_eq!(
        syscall_dispatch::<TestArch, TestPlatform>(
            SyscallNr::VmoUnmap as u64,
            0x5000_0000,
            (2 * BLOCK_SIZE) as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );
    // Final release via unmap freed `winner_pa`, so test_shared_ro_release returns None.
    assert_eq!(
        kernel_core::state::test_shared_ro_release("bin/zc_ro_dedup", BLOCK_SIZE as u64),
        None
    );
}
