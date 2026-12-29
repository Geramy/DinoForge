use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_nvme::{
    NVME_NVM_READ, NVME_NVM_WRITE, NVME_PSDT_PRP, NVME_PSDT_SGL_CONTIG, NVME_REG_INTMC,
    NVME_REG_INTMS, NVME_ZC_RING_LEN, NvmeCqe, NvmeTransferMode, NvmeZcError, NvmeZcQueueConfig,
    NvmeZcRxDesc, NvmeZcTxDesc, NvmeZeroCopyChannel,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZC_USER_RO_FLAGS,
    ZC_USER_RW_FLAGS, ZcChannelState, ZcDmaError, ZcIrqStatus, ZcIrqWakeSink, ZcTransportMode,
    ZeroCopyBlockChannel, stage_block_extent_run,
};
use kernel_hal::{
    BlockDevice, DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageSize, PageTable,
    PhysAddr, VirtAddr, crc32c_sw,
};

struct CoherentDma;
impl DmaCoherency for CoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_va: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_va: VirtAddr, _len: usize) {}
}

#[repr(align(4096))]
#[allow(dead_code)]
struct AlignedPage([u8; 4096]);

struct TestAlloc {
    base: u64,
    cap: usize,
    free: Vec<PhysAddr>,
    next: usize,
    deallocs: usize,
}

impl TestAlloc {
    fn new(pages: &mut [AlignedPage]) -> Self {
        Self {
            base: pages.as_mut_ptr() as u64,
            cap: pages.len(),
            free: Vec::new(),
            next: 0,
            deallocs: 0,
        }
    }
}

impl FrameAllocator for TestAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if let Some(pa) = self.free.pop() {
            return Some(pa);
        }
        if self.next >= self.cap {
            return None;
        }
        let pa = PhysAddr::new(self.base + (self.next as u64) * 4096);
        self.next += 1;
        Some(pa)
    }

    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if count == 0 || self.next + count > self.cap {
            return None;
        }
        let pa = PhysAddr::new(self.base + (self.next as u64) * 4096);
        self.next += count;
        Some(pa)
    }

    fn dealloc_frame(&mut self, frame: PhysAddr) {
        self.deallocs += 1;
        self.free.push(frame);
    }
}

#[derive(Clone, Copy)]
struct Pte {
    pa: PhysAddr,
    flags: PageFlags,
}

struct TestPageTable {
    map: std::collections::BTreeMap<u64, Pte>,
}

impl TestPageTable {
    fn new() -> Self {
        Self {
            map: std::collections::BTreeMap::new(),
        }
    }

    fn flags_of(&self, va: VirtAddr) -> Option<PageFlags> {
        self.map.get(&va.as_u64()).map(|e| e.flags)
    }
}

impl PageTable for TestPageTable {
    const LEVELS: usize = 4;

    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        if self.map.contains_key(&va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        self.map.insert(va.as_u64(), Pte { pa, flags });
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        self.map
            .remove(&va.as_u64())
            .map(|e| e.pa)
            .ok_or(HalError::NotMapped)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let pva = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        self.map.get(&pva).map(|e| PhysAddr::new(e.pa.as_u64() + off))
    }

    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self {
            map: self.map.clone(),
        })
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
        let e = self.map.get_mut(&va.as_u64()).ok_or(HalError::NotMapped)?;
        e.flags = flags;
        Ok(())
    }
}

struct TestIommu {
    entries: std::collections::BTreeMap<(u32, u64), (PhysAddr, bool)>,
    flushes: usize,
}

impl TestIommu {
    fn new() -> Self {
        Self {
            entries: std::collections::BTreeMap::new(),
            flushes: 0,
        }
    }

    fn translate(&self, domain_id: u32, iova: u64, write: bool) -> Result<PhysAddr, HalError> {
        let Some(&(pa, writable)) = self.entries.get(&(domain_id, iova & !0xFFF)) else {
            return Err(HalError::NotMapped);
        };
        if write && !writable {
            return Err(HalError::Unsupported);
        }
        Ok(PhysAddr::new(pa.as_u64() + (iova & 0xFFF)))
    }
}

impl Iommu for TestIommu {
    fn map_dma(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        for p in 0..(len / ZC_PAGE_SIZE) {
            let off = (p * ZC_PAGE_SIZE) as u64;
            self.entries
                .insert((domain_id, iova + off), (PhysAddr::new(pa.as_u64() + off), writable));
        }
        Ok(())
    }

    fn unmap_dma(&mut self, domain_id: u32, iova: u64, len: usize) -> Result<(), HalError> {
        for p in 0..(len / ZC_PAGE_SIZE) {
            self.entries
                .remove(&(domain_id, iova + (p * ZC_PAGE_SIZE) as u64));
        }
        Ok(())
    }

    fn flush_iotlb(&mut self, _domain_id: u32) {
        self.flushes += 1;
    }
}

struct MockMsixSink {
    target_core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl MockMsixSink {
    fn new(target_core: u32) -> Self {
        Self {
            target_core,
            rx_wakes: AtomicUsize::new(0),
            tx_wakes: AtomicUsize::new(0),
            last_core: AtomicU32::new(u32::MAX),
            last_rx: AtomicU16::new(0),
            last_tx: AtomicU16::new(0),
        }
    }
}

impl IrqWakeSink for MockMsixSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }
    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for MockMsixSink {
    fn select_soonest_release_core(&self, _channel_id: usize, _owner_pid: u32) -> Option<u32> {
        Some(self.target_core)
    }

    fn on_zc_completion(&self, hint: WakeTargetHint) {
        self.last_core
            .store(hint.soonest_release_core.unwrap_or(u32::MAX), Ordering::Release);
        self.last_rx.store(hint.rx_completed, Ordering::Release);
        self.last_tx.store(hint.tx_completed, Ordering::Release);
        if hint.rx_completed > 0 {
            self.wake_rx_waiters(hint.channel_id);
        }
        if hint.tx_completed > 0 {
            self.wake_tx_waiters(hint.channel_id);
        }
    }
}

fn domain_cfg(domain_id: u32, owner_pid: u32) -> IovaDomainConfig {
    IovaDomainConfig {
        domain_id,
        owner_pid,
        iova_base: 0x2000_0000 + (domain_id as u64) * 0x10_0000,
        iova_window_bytes: ((NVME_ZC_RING_LEN * 2 + 2) * ZC_PAGE_SIZE) as u64,
        backend: IommuBackendKind::AmdVi,
    }
}

#[test]
fn nvme_zero_copy_read_page_flip_prp_sgl_and_inline_crc32c() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let dom = domain_cfg(1, 7001);
    let cfg = NvmeZcQueueConfig::detached(1, 3, 2048);
    let mut chan = NvmeZeroCopyChannel::<CoherentDma, TestIommu>::init(
        cfg,
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    // 1) PRP read (slot 0, LBA 128, 8 sectors = 4 KiB) straight into VmoMapFile VA.
    chan.stage_read_lba(0, 128, 8).unwrap();
    let rx_iova_0 = chan.inner.rx_slot_iova(0);
    let orig_pa_0 = iommu.translate(dom.domain_id, rx_iova_0, true).unwrap();

    let mut page_data_0 = [0u8; 4096];
    page_data_0[..24].copy_from_slice(b"NVME-PRP-VMO-PAGE-FLIP!!");
    let crc_0 = crc32c_sw(&page_data_0);

    unsafe {
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring =
            core::slice::from_raw_parts_mut(rx_ring_virt as *mut NvmeZcRxDesc, NVME_ZC_RING_LEN);
        assert_eq!(rx_ring[0].cmd.opcode(), NVME_NVM_READ);
        assert_eq!(rx_ring[0].cmd.psdt(), (NVME_PSDT_PRP >> 14) as u8);
        assert_eq!(rx_ring[0].cmd.prp1, rx_iova_0);
        assert_eq!(rx_ring[0].cmd.cdw10, 128);
        assert_eq!(rx_ring[0].cmd.cdw12, 7);

        core::ptr::copy_nonoverlapping(page_data_0.as_ptr(), orig_pa_0.as_u64() as *mut u8, 4096);
        rx_ring[0].cqe = NvmeCqe {
            dw0: 0,
            dw1: 0,
            sq_head_id: 1,
            cid_status: (1 << 16) | rx_ring[0].cmd.cid() as u32,
        };
        rx_ring[0].done = true;
    }

    let user_va_0 = VirtAddr::new(0x6000_0000);
    let res0 = chan
        .complete_read_to_vmo_page_sw_crc(
            7001,
            user_va_0,
            ZC_USER_RW_FLAGS,
            0,
            Some(crc_0),
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap()
        .expect("NVMe PRP read must complete");

    assert_eq!(res0.dma.bytes_copied, 0);
    assert_eq!(res0.dma.phys_addr, orig_pa_0);
    assert_eq!(res0.lba, 128);
    assert_eq!(res0.sector_count, 8);
    assert_eq!(res0.crc32c, crc_0);
    assert!(!res0.hw_crc_used);
    assert_eq!(pt.translate(user_va_0), Some(orig_pa_0));
    assert_ne!(chan.inner.rx_slot_phys(0).unwrap(), orig_pa_0);

    // 2) SGL read (slot 1, LBA 256) with hardware-offloaded inline CRC32C hook & mismatch check!
    chan.inner.hw.set_transfer_mode(NvmeTransferMode::Sgl);
    chan.stage_read_lba(1, 256, 8).unwrap();
    let rx_iova_1 = chan.inner.rx_slot_iova(1);
    let orig_pa_1 = iommu.translate(dom.domain_id, rx_iova_1, true).unwrap();
    let mut page_data_1 = [0x5Au8; 4096];
    page_data_1[0..12].copy_from_slice(b"NVME-SGL-DMA");
    let crc_1 = crc32c_sw(&page_data_1);

    unsafe {
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring =
            core::slice::from_raw_parts_mut(rx_ring_virt as *mut NvmeZcRxDesc, NVME_ZC_RING_LEN);
        assert_eq!(rx_ring[1].cmd.psdt(), (NVME_PSDT_SGL_CONTIG >> 14) as u8);
        assert_eq!(rx_ring[1].cmd.prp1, rx_iova_1);
        assert_eq!(rx_ring[1].cmd.prp2 as u32, 4096);

        core::ptr::copy_nonoverlapping(page_data_1.as_ptr(), orig_pa_1.as_u64() as *mut u8, 4096);
        rx_ring[1].hw_crc32c = crc_1 ^ 0xDEAD_BEEF; // Corrupt HW CRC to verify mismatch detection!
        rx_ring[1].has_hw_crc = true;
        rx_ring[1].cqe = NvmeCqe {
            dw0: 0,
            dw1: 0,
            sq_head_id: 2,
            cid_status: (1 << 16) | rx_ring[1].cmd.cid() as u32,
        };
        rx_ring[1].done = true;
    }

    let user_va_1 = VirtAddr::new(0x6000_1000);
    let err = chan
        .complete_read_to_vmo_page_sw_crc(
            7001,
            user_va_1,
            ZC_USER_RW_FLAGS,
            0,
            Some(crc_1),
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap_err();
    assert_eq!(
        err,
        NvmeZcError::CrcMismatch {
            expected: crc_1,
            actual: crc_1 ^ 0xDEAD_BEEF
        }
    );
    assert_eq!(chan.crc_checks(), 2);
}

#[test]
fn nvme_write_cow_pin_concurrent_mutation_and_msix_wake_without_spin() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let dom = domain_cfg(2, 7002);
    let mut chan = NvmeZeroCopyChannel::<CoherentDma, TestIommu>::init(
        NvmeZcQueueConfig::detached(2, 5, 4096),
        dom,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();

    let sink = MockMsixSink::new(6);
    chan.enable_interrupts();

    let user_va = VirtAddr::new(0x7000_0000);
    let user_pa = alloc.alloc_frame().unwrap();
    let orig = b"NVME-WRITE-COW-PIN-IMMUTABLE-DMA";
    unsafe {
        core::ptr::copy_nonoverlapping(orig.as_ptr(), user_pa.as_u64() as *mut u8, orig.len());
    }
    pt.map(user_va, user_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .submit_write_vmo_cow_pin(
            7002,
            64,
            user_va,
            0,
            512,
            0,
            crc32c_sw,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub.dma.bytes_copied, 0);
    assert_eq!(pt.flags_of(user_va), Some(ZC_USER_RO_FLAGS));
    assert_eq!(
        iommu.translate(dom.domain_id, sub.dma.slot_iova, true),
        Err(HalError::Unsupported)
    );

    // Concurrent userspace mutation while NVMe DMA is in-flight!
    let cow = chan
        .handle_write_cow_fault(7002, user_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, user_pa);
    unsafe {
        core::ptr::copy_nonoverlapping(
            b"USER-OVERWROTE-AFTER-PWRITE-CALL".as_ptr(),
            cow.new_writable_pa.as_u64() as *mut u8,
            32,
        );
    }

    // NVMe SQE still points to `sub.dma.slot_iova -> user_pa` with original payload!
    let dma_pa = iommu
        .translate(dom.domain_id, sub.dma.slot_iova, false)
        .unwrap();
    assert_eq!(dma_pa, user_pa);
    let dma_bytes = unsafe { core::slice::from_raw_parts(dma_pa.as_u64() as *const u8, orig.len()) };
    assert_eq!(dma_bytes, orig);

    // Simulate NVMe CQE completion + per-SQ MSI-X IRQ firing -> Soonest-Release Core Targeting!
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring =
            core::slice::from_raw_parts_mut(tx_ring_virt as *mut NvmeZcTxDesc, NVME_ZC_RING_LEN);
        assert_eq!(tx_ring[sub.dma.slot_idx].cmd.opcode(), NVME_NVM_WRITE);
        assert_eq!(tx_ring[sub.dma.slot_idx].cmd.cdw10, 64);
        tx_ring[sub.dma.slot_idx].cqe = NvmeCqe {
            dw0: 0,
            dw1: 0,
            sq_head_id: 1,
            cid_status: (1 << 16) | tx_ring[sub.dma.slot_idx].cmd.cid() as u32,
        };
        tx_ring[sub.dma.slot_idx].done = true;
    }
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 1 << 5,
    });
    let (irq_st, core_hint) = chan.on_msix_irq_targeted(&sink, 2);
    assert!(irq_st.tx_done);
    assert_eq!(core_hint, Some(6));
    assert_eq!(sink.last_core.load(Ordering::Acquire), 6);
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    let deallocs_before = alloc.deallocs;
    let summary = chan
        .reclaim_write_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(summary.completed_count, 1);
    assert_eq!(summary.freed_cow_pages, 1);
    assert_eq!(alloc.deallocs, deallocs_before + 1);
}

#[test]
fn nvme_iommu_isolation_and_live_mmio_vs_detached_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    #[repr(align(4096))]
    struct MmioBar([u8; 8192]);
    let mut mmio_bar = MmioBar([0; 8192]);
    let mmio_base = mmio_bar.0.as_mut_ptr() as u64;

    let dom = domain_cfg(3, 8001);
    let mut chan = NvmeZeroCopyChannel::<CoherentDma, TestIommu>::init(
        NvmeZcQueueConfig::detached(2, 4, 1024),
        dom,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();

    // IOMMU isolation checks.
    assert_eq!(
        chan.authorize_dma_access(9999, dom.domain_id, chan.inner.rx_slot_iova(0), 512, true),
        Err(NvmeZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    assert_eq!(
        chan.authorize_dma_access(8001, 99, chan.inner.rx_slot_iova(0), 512, true),
        Err(NvmeZcError::Dma(ZcDmaError::DomainMismatch))
    );
    assert_eq!(
        chan.authorize_dma_access(8001, dom.domain_id, 0x1000, 512, false),
        Err(NvmeZcError::Dma(ZcDmaError::IovaOutOfDomain))
    );

    // Transition DetachedActive -> LiveBound and verify real NVMe MMIO register writes!
    assert_eq!(chan.state(), ZcChannelState::DetachedActive);
    chan.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(chan.state(), ZcChannelState::LiveBound);
    assert_eq!(
        chan.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    let mmio = MmioRegion::new(mmio_base);
    // `bind_live_mmio` must NOT ring `SQ_TDBL` before real SQEs are staged (prevents
    // executing zeroed SQ slots `SC=0x0B` and corrupting CQ phase).
    assert_eq!(mmio.read32(chan.inner.hw.sq_doorbell_offset()), 0);

    // Enable/disable MSI-X vector 4 via NVME_REG_INTMC / NVME_REG_INTMS.
    chan.enable_interrupts();
    assert_eq!(mmio.read32(NVME_REG_INTMC), 1u32 << 4);
    chan.disable_interrupts();
    assert_eq!(mmio.read32(NVME_REG_INTMS), 1u32 << 4);

    // Submit a write -> cannot detach while TX COW pin is in flight.
    let uva = VirtAddr::new(0x7000_2000);
    let upa = alloc.alloc_frame().unwrap();
    pt.map(uva, upa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub = chan
        .submit_write_vmo_cow_pin(
            8001,
            10,
            uva,
            0,
            512,
            0,
            crc32c_sw,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(
        chan.detach_to_mock(),
        Err(NvmeZcError::Dma(ZcDmaError::InFlightTransactionsActive))
    );

    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring =
            core::slice::from_raw_parts_mut(tx_ring_virt as *mut NvmeZcTxDesc, NVME_ZC_RING_LEN);
        tx_ring[sub.dma.slot_idx].cqe = NvmeCqe {
            dw0: 0,
            dw1: 0,
            sq_head_id: 1,
            cid_status: (1 << 16) | tx_ring[sub.dma.slot_idx].cmd.cid() as u32,
        };
        tx_ring[sub.dma.slot_idx].done = true;
    }
    chan.reclaim_write_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();

    chan.detach_to_mock().unwrap();
    assert_eq!(chan.state(), ZcChannelState::DetachedActive);
    chan.quiesce().unwrap();
    assert_eq!(chan.state(), ZcChannelState::Quiesced);
    assert_eq!(chan.inner.hw.bind_count(), 1);
    assert_eq!(chan.inner.hw.detach_count(), 1);
}

struct NvmeRamDisk {
    sectors: Vec<[u8; 512]>,
}

impl NvmeRamDisk {
    fn new_blocks(blocks: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; blocks * (kernel_dino_fs::SECTORS_PER_BLOCK as usize)],
        }
    }
}

impl BlockDevice for NvmeRamDisk {
    fn sector_size(&self) -> u32 {
        512
    }

    fn sector_count(&self) -> u64 {
        self.sectors.len() as u64
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::OutOfMemory);
        }
        buf[..512].copy_from_slice(&self.sectors[idx]);
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::OutOfMemory);
        }
        self.sectors[idx].copy_from_slice(&buf[..512]);
        Ok(())
    }
}

struct DinoFsExtentIo;

impl DinoFsExtentIo {
    #[allow(clippy::too_many_arguments)]
    fn read_verify_extent_nvme<W: ZcIrqWakeSink, PT: PageTable, FA: FrameAllocator>(
        fs: &kernel_dino_fs::DinoFs,
        dev: &NvmeRamDisk,
        chan: &mut NvmeZeroCopyChannel<CoherentDma, TestIommu>,
        plan: &kernel_dino_fs::DinoExtentPlan,
        caller_pid: u32,
        vmo_base_va: VirtAddr,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut TestIommu,
        wake: &W,
    ) -> u64 {
        let (start_lba, run_blocks) = plan.logical_run_lba(0).unwrap();
        let staged = stage_block_extent_run(chan, 0, start_lba, run_blocks).unwrap();
        assert_eq!(staged, run_blocks as usize);

        for blk in 0..(run_blocks as usize) {
            let rx_iova = chan.inner.rx_slot_iova(blk);
            let rx_pa = iommu
                .translate(chan.inner.domain().domain_id, rx_iova, true)
                .unwrap();
            let lba = start_lba + (blk as u64) * kernel_dino_fs::SECTORS_PER_BLOCK;
            for sec in 0..(kernel_dino_fs::SECTORS_PER_BLOCK as usize) {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        dev.sectors[lba as usize + sec].as_ptr(),
                        (rx_pa.as_u64() + (sec * 512) as u64) as *mut u8,
                        512,
                    );
                }
            }
            unsafe {
                let (_, rx_ring_virt) = chan.inner.ring_virts();
                let rx_ring =
                    core::slice::from_raw_parts_mut(rx_ring_virt as *mut NvmeZcRxDesc, NVME_ZC_RING_LEN);
                rx_ring[blk].cqe = NvmeCqe {
                    dw0: 0,
                    dw1: 0,
                    sq_head_id: blk as u32,
                    cid_status: (1 << 16) | rx_ring[blk].cmd.cid() as u32,
                };
                rx_ring[blk].csum_good = true;
                rx_ring[blk].done = true;
            }
        }

        chan.enable_interrupts();
        let (_st, core_hint) = ZeroCopyBlockChannel::on_irq_targeted(chan, wake, 0);
        assert!(core_hint.is_some());

        let mut crc_stream = kernel_dino_fs::DinoCrc32cStream::new();
        let mut remaining = plan.size_bytes as usize;
        let mut bytes_copied = 0u64;
        for blk in 0..(run_blocks as usize) {
            let va = VirtAddr::new(vmo_base_va.as_u64() + (blk * ZC_PAGE_SIZE) as u64);
            let comp = ZeroCopyBlockChannel::complete_read_to_vmo_page(
                chan,
                caller_pid,
                va,
                ZC_USER_RW_FLAGS,
                0,
                None,
                crc32c_sw,
                pt,
                alloc,
                iommu,
            )
            .unwrap()
            .expect("NVMe extent block must complete");
            bytes_copied += comp.dma.bytes_copied as u64;
            let take = remaining.min(ZC_PAGE_SIZE);
            let slice =
                unsafe { core::slice::from_raw_parts(comp.dma.phys_addr.as_u64() as *const u8, take) };
            crc_stream.update(slice);
            remaining -= take;
        }
        fs.mark_verified_if_crc_matches(plan, crc_stream.finalize())
            .unwrap();
        bytes_copied
    }
}

#[test]
fn nvme_dinofs_file_extent_plan_zero_copy_read_and_crc32c_stream_verify() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let mut dev = NvmeRamDisk::new_blocks(kernel_dino_fs::FIRST_DATA_BLOCK as usize + 16);
    let mut fs = kernel_dino_fs::DinoFs::format(&mut dev, 2).unwrap();
    let mut file_data = vec![0u8; 3 * kernel_dino_fs::BLOCK_SIZE - 77];
    for (i, b) in file_data.iter_mut().enumerate() {
        *b = ((i * 31) ^ 0xA3) as u8;
    }
    fs.write_file(&mut dev, "nvme_kernel_image", &file_data, 0)
        .unwrap();
    let plan = fs.file_extent_plan("nvme_kernel_image").unwrap();
    assert!(!fs.is_plan_verified(&plan));
    assert_eq!(plan.total_blocks(), 3);

    let dom = domain_cfg(90, 9001);
    let mut chan = NvmeZeroCopyChannel::<CoherentDma, TestIommu>::init(
        NvmeZcQueueConfig::detached(1, 0, dev.sector_count()),
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();
    let sink = MockMsixSink::new(2);

    let copied = DinoFsExtentIo::read_verify_extent_nvme(
        &fs,
        &dev,
        &mut chan,
        &plan,
        9001,
        VirtAddr::new(0x0000_7900_0000),
        &mut pt,
        &mut alloc,
        &mut iommu,
        &sink,
    );
    assert_eq!(copied, 0);
    assert!(fs.is_plan_verified(&plan));
    assert_eq!(chan.stats().bytes_copied_fast_path, 0);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);

    // Also exercise ZeroCopyBlockChannel write COW-pin + reclaim through trait.
    let sub = ZeroCopyBlockChannel::submit_write_vmo_cow_pin(
        &mut chan,
        9001,
        plan.logical_to_physical_lba(0).unwrap(),
        VirtAddr::new(0x0000_7900_0000),
        0,
        512,
        0,
        crc32c_sw,
        &mut pt,
        &mut alloc,
        &mut iommu,
    )
    .unwrap();
    assert_eq!(sub.dma.bytes_copied, 0);
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring =
            core::slice::from_raw_parts_mut(tx_ring_virt as *mut NvmeZcTxDesc, NVME_ZC_RING_LEN);
        tx_ring[sub.dma.slot_idx].cqe = NvmeCqe {
            dw0: 0,
            dw1: 0,
            sq_head_id: 1,
            cid_status: (1 << 16) | tx_ring[sub.dma.slot_idx].cmd.cid() as u32,
        };
        tx_ring[sub.dma.slot_idx].done = true;
    }
    let summary = ZeroCopyBlockChannel::reclaim_write_completions(
        &mut chan,
        ZC_USER_RW_FLAGS,
        &mut pt,
        &mut alloc,
        &mut iommu,
    )
    .unwrap();
    assert_eq!(summary.completed_count, 1);
}

#[test]
fn nvme_zc_init_and_bind_never_poison_shared_sq_doorbell() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();

    #[repr(align(4096))]
    struct MmioBar([u8; 8192]);
    let mut mmio_bar = MmioBar([0; 8192]);
    let mmio_base = mmio_bar.0.as_mut_ptr() as u64;
    let mmio = MmioRegion::new(mmio_base);
    // Simulate active `NvmeHw.io_q` having already submitted 2 commands on SQ1 (`SQ1_TDBL == 2`).
    let sq1_tdbl_off = 0x1000 + (2 * 1) * 4;
    mmio.write32(sq1_tdbl_off, 2);

    let cfg = NvmeZcQueueConfig {
        mode: ZcTransportMode::LiveMmio { mmio_base },
        stride: 4,
        nsid: 1,
        sq_id: 1,
        cq_id: 1,
        msix_vector: 0,
        sector_size: 512,
        sector_count: 4096,
        transfer_mode: NvmeTransferMode::Prp,
    };

    let mut chan = NvmeZeroCopyChannel::<CoherentDma, TestIommu>::init(
        cfg,
        domain_cfg(4, 9001),
        0,
        &mut alloc,
        &mut iommu,
        8,
    )
    .unwrap();
    // `init` in LiveMmio mode must NOT overwrite `SQ1_TDBL` with `ring_len - 1 = 15`.
    assert_eq!(mmio.read32(sq1_tdbl_off), 2);

    chan.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(mmio.read32(sq1_tdbl_off), 2);

    // Explicit `stage_read_lba` DOES program a real SQE and ring `SQ1_TDBL`.
    chan.stage_read_lba(0, 8, 1).unwrap();
    assert_eq!(mmio.read32(sq1_tdbl_off), 1);
}
