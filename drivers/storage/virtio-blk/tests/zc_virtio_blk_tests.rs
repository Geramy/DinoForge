use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_virtio_blk::{
    QUEUE_SIZE, VIRTIO_BLK_S_OK, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT, VIRTQ_AVAIL_F_NO_INTERRUPT,
    VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE, VIRTIO_BLK_ZC_RING_LEN, VirtioBlkReqHeader,
    VirtioBlkZcConfig, VirtioBlkZcError, VirtioBlkZcRxDesc, VirtioBlkZcTxDesc,
    VirtioBlkZeroCopyChannel, VirtqAvail, VirtqDesc, VirtqUsed, virtio_zc_required_iova_bytes,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::pci_crtp::VirtQueueMem;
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
}

impl TestIommu {
    fn new() -> Self {
        Self {
            entries: std::collections::BTreeMap::new(),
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

    fn flush_iotlb(&mut self, _domain_id: u32) {}
}

struct MockVirtioWakeSink {
    target_core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl MockVirtioWakeSink {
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

impl IrqWakeSink for MockVirtioWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }
    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for MockVirtioWakeSink {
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

fn virtio_domain(domain_id: u32, owner_pid: u32) -> IovaDomainConfig {
    IovaDomainConfig {
        domain_id,
        owner_pid,
        iova_base: 0x3000_0000 + (domain_id as u64) * 0x10_0000,
        iova_window_bytes: virtio_zc_required_iova_bytes(VIRTIO_BLK_ZC_RING_LEN),
        backend: IommuBackendKind::ArmSmmuV3,
    }
}

#[test]
fn virtio_blk_zero_copy_read_page_flip_vq_chain_and_inline_crc32c() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let mut desc = vec![0u8; 4096];
    let mut avail = vec![0u8; 4096];
    let mut used = vec![0u8; 4096];
    let mut notify = vec![0u8; 64];
    let mut isr = [1u8; 16];

    let dom = virtio_domain(11, 6001);
    let mut chan = VirtioBlkZeroCopyChannel::<CoherentDma, TestIommu>::init(
        VirtioBlkZcConfig::detached(4096, false),
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    chan.attach_virtqueue(
        VirtQueueMem {
            desc_virt: desc.as_mut_ptr() as u64,
            avail_virt: avail.as_mut_ptr() as u64,
            used_virt: used.as_mut_ptr() as u64,
            notify_virt: notify.as_mut_ptr() as u64,
        },
        Some(isr.as_mut_ptr() as u64),
    );

    // Stage zero-copy read at LBA 32 (8 sectors = 4 KiB).
    chan.stage_read_lba(0, 32, 8).unwrap();
    let rx_iova_0 = chan.inner.rx_slot_iova(0);
    let rx_pa_0 = iommu.translate(dom.domain_id, rx_iova_0, true).unwrap();

    // Verify real 3-descriptor VirtIO chain points straight to `rx_iova_0` with zero bounce copy!
    unsafe {
        let descs = core::slice::from_raw_parts(desc.as_ptr() as *const VirtqDesc, QUEUE_SIZE as usize);
        let avail_ref = &*(avail.as_ptr() as *const VirtqAvail);
        assert_eq!(avail_ref.idx, 1);
        let head = avail_ref.ring[0] as usize;
        assert_eq!(descs[head].flags, VIRTQ_DESC_F_NEXT);
        let hdr_pa = iommu.translate(dom.domain_id, descs[head].addr, false).unwrap();
        let hdr = core::ptr::read_volatile(hdr_pa.as_u64() as *const VirtioBlkReqHeader);
        assert_eq!(hdr.req_type, VIRTIO_BLK_T_IN);
        assert_eq!(hdr.sector, 32);

        let d_data = descs[head].next as usize;
        assert_eq!(descs[d_data].addr, rx_iova_0);
        assert_eq!(descs[d_data].len, 4096);
        assert_eq!(descs[d_data].flags, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);
    }

    let mut payload = [0u8; 4096];
    payload[..28].copy_from_slice(b"VIRTIO-BLK-ZERO-COPY-READ!!!");
    let expected_crc = crc32c_sw(&payload);

    unsafe {
        core::ptr::copy_nonoverlapping(payload.as_ptr(), rx_pa_0.as_u64() as *mut u8, 4096);
        let used_ref = &mut *(used.as_mut_ptr() as *mut VirtqUsed);
        used_ref.idx = 1;
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(
            rx_ring_virt as *mut VirtioBlkZcRxDesc,
            VIRTIO_BLK_ZC_RING_LEN,
        );
        rx_ring[0].status = VIRTIO_BLK_S_OK;
        rx_ring[0].done = true;
    }

    let user_va = VirtAddr::new(0x5000_0000);
    let comp = chan
        .complete_read_to_vmo_page_sw_crc(
            6001,
            user_va,
            ZC_USER_RW_FLAGS,
            0,
            Some(expected_crc),
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap()
        .expect("read completion must be returned");

    assert_eq!(comp.dma.bytes_copied, 0);
    assert_eq!(comp.dma.phys_addr, rx_pa_0);
    assert_eq!(comp.lba, 32);
    assert_eq!(comp.sector_count, 8);
    assert_eq!(comp.crc32c, expected_crc);
    assert_eq!(pt.translate(user_va), Some(rx_pa_0));
    assert_ne!(chan.inner.rx_slot_phys(0).unwrap(), rx_pa_0);

    // Mismatched CRC32C on slot 1 must return CrcMismatch.
    chan.stage_read_lba(1, 40, 8).unwrap();
    unsafe {
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(
            rx_ring_virt as *mut VirtioBlkZcRxDesc,
            VIRTIO_BLK_ZC_RING_LEN,
        );
        rx_ring[1].status = VIRTIO_BLK_S_OK;
        rx_ring[1].done = true;
    }
    let bad = chan.complete_read_to_vmo_page_sw_crc(
        6001,
        VirtAddr::new(0x5000_1000),
        ZC_USER_RW_FLAGS,
        0,
        Some(0x1234_5678),
        &mut pt,
        &mut alloc,
        &mut iommu,
    );
    assert!(matches!(bad, Err(VirtioBlkZcError::CrcMismatch { .. })));
}

#[test]
fn virtio_blk_write_cow_pin_mutation_safety_ro_guard_and_irq_wake() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    // Verify read-only VirtIO-blk rejects writes.
    let ro_dom = virtio_domain(12, 6002);
    let mut ro_chan = VirtioBlkZeroCopyChannel::<CoherentDma, TestIommu>::init(
        VirtioBlkZcConfig::detached(1024, true),
        ro_dom,
        0,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();
    let ro_va = VirtAddr::new(0x5001_0000);
    let ro_pa = alloc.alloc_frame().unwrap();
    pt.map(ro_va, ro_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    assert_eq!(
        ro_chan.submit_write_vmo_cow_pin(
            6002,
            0,
            ro_va,
            0,
            512,
            0,
            crc32c_sw,
            &mut pt,
            &mut alloc,
            &mut iommu
        ),
        Err(VirtioBlkZcError::ReadOnlyDevice)
    );

    // Writable VirtIO-blk channel with attached split virtqueue.
    let mut desc = vec![0u8; 4096];
    let mut avail = vec![0u8; 4096];
    let mut used = vec![0u8; 4096];
    let mut notify = vec![0u8; 64];
    let mut isr = [1u8; 16];

    let dom = virtio_domain(13, 6003);
    let mut chan = VirtioBlkZeroCopyChannel::<CoherentDma, TestIommu>::init(
        VirtioBlkZcConfig::detached(2048, false),
        dom,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    chan.attach_virtqueue(
        VirtQueueMem {
            desc_virt: desc.as_mut_ptr() as u64,
            avail_virt: avail.as_mut_ptr() as u64,
            used_virt: used.as_mut_ptr() as u64,
            notify_virt: notify.as_mut_ptr() as u64,
        },
        Some(isr.as_mut_ptr() as u64),
    );

    let sink = MockVirtioWakeSink::new(3);
    chan.enable_interrupts();
    unsafe {
        let avail_ref = &*(avail.as_ptr() as *const VirtqAvail);
        assert_eq!(avail_ref.flags & VIRTQ_AVAIL_F_NO_INTERRUPT, 0);
    }

    let user_va = VirtAddr::new(0x5002_0000);
    let user_pa = alloc.alloc_frame().unwrap();
    let msg = b"VIRTIO-OUT-COW-PINNED-PAYLOAD!!";
    unsafe {
        core::ptr::copy_nonoverlapping(msg.as_ptr(), user_pa.as_u64() as *mut u8, msg.len());
    }
    pt.map(user_va, user_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .submit_write_vmo_cow_pin(
            6003,
            88,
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

    // Verify VirtIO TX descriptor chain points directly to `sub.dma.slot_iova` (`VIRTIO_BLK_T_OUT`).
    unsafe {
        let descs = core::slice::from_raw_parts(desc.as_ptr() as *const VirtqDesc, QUEUE_SIZE as usize);
        let d_data = descs[0].next as usize;
        assert_eq!(descs[d_data].addr, sub.dma.slot_iova);
        assert_eq!(descs[d_data].len, 512);
        assert_eq!(descs[d_data].flags, VIRTQ_DESC_F_NEXT);
        let hdr_pa = iommu.translate(dom.domain_id, descs[0].addr, false).unwrap();
        let hdr = core::ptr::read_volatile(hdr_pa.as_u64() as *const VirtioBlkReqHeader);
        assert_eq!(hdr.req_type, VIRTIO_BLK_T_OUT);
        assert_eq!(hdr.sector, 88);
    }

    // Concurrent user mutation while TX is in flight -> COW split!
    let cow = chan
        .handle_write_cow_fault(6003, user_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    unsafe {
        core::ptr::copy_nonoverlapping(
            b"MUTATED-CONCURRENTLY-BY-USERAPP".as_ptr(),
            cow.new_writable_pa.as_u64() as *mut u8,
            31,
        );
    }
    let dma_pa = iommu
        .translate(dom.domain_id, sub.dma.slot_iova, false)
        .unwrap();
    let dma_slice = unsafe { core::slice::from_raw_parts(dma_pa.as_u64() as *const u8, msg.len()) };
    assert_eq!(dma_slice, msg);

    // Complete VirtIO TX and fire IRQ -> targeted wakeup without busy-spin.
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(
            tx_ring_virt as *mut VirtioBlkZcTxDesc,
            VIRTIO_BLK_ZC_RING_LEN,
        );
        tx_ring[sub.dma.slot_idx].status = VIRTIO_BLK_S_OK;
        tx_ring[sub.dma.slot_idx].done = true;
    }
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 0,
    });
    let (st, core_hint) = chan.on_virtio_irq_targeted(&sink, 4);
    assert!(st.tx_done);
    assert_ne!(st.raw_cause & 1, 0);
    assert_eq!(core_hint, Some(3));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    let sum = chan
        .reclaim_write_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sum.completed_count, 1);
    assert_eq!(sum.freed_cow_pages, 1);
}

#[test]
fn virtio_blk_iommu_isolation_and_live_vs_detached_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();

    let mut notify_mmio = [0u8; 64];
    let mmio_base = notify_mmio.as_mut_ptr() as u64;

    let dom = virtio_domain(14, 6004);
    let mut chan = VirtioBlkZeroCopyChannel::<CoherentDma, TestIommu>::init(
        VirtioBlkZcConfig::detached(1024, false),
        dom,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();

    // IOMMU isolation rejections.
    assert_eq!(
        chan.authorize_dma_access(9999, dom.domain_id, chan.inner.rx_slot_iova(0), 512, true),
        Err(VirtioBlkZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    assert_eq!(
        chan.authorize_dma_access(6004, 77, chan.inner.rx_slot_iova(0), 512, true),
        Err(VirtioBlkZcError::Dma(ZcDmaError::DomainMismatch))
    );
    assert_eq!(
        chan.authorize_dma_access(6004, dom.domain_id, 0x1000, 512, false),
        Err(VirtioBlkZcError::Dma(ZcDmaError::IovaOutOfDomain))
    );

    assert_eq!(chan.state(), ZcChannelState::DetachedActive);
    chan.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(chan.state(), ZcChannelState::LiveBound);
    assert_eq!(
        chan.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    chan.detach_to_mock().unwrap();
    assert_eq!(chan.state(), ZcChannelState::DetachedActive);
    chan.quiesce().unwrap();
    assert_eq!(chan.state(), ZcChannelState::Quiesced);
}

struct VirtioRamDisk {
    sectors: Vec<[u8; 512]>,
}

impl VirtioRamDisk {
    fn new_blocks(blocks: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; blocks * (kernel_dino_fs::SECTORS_PER_BLOCK as usize)],
        }
    }
}

impl BlockDevice for VirtioRamDisk {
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
    fn read_verify_extent_virtio<W: ZcIrqWakeSink, PT: PageTable, FA: FrameAllocator>(
        fs: &kernel_dino_fs::DinoFs,
        dev: &VirtioRamDisk,
        chan: &mut VirtioBlkZeroCopyChannel<CoherentDma, TestIommu>,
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
                let rx_ring = core::slice::from_raw_parts_mut(
                    rx_ring_virt as *mut VirtioBlkZcRxDesc,
                    VIRTIO_BLK_ZC_RING_LEN,
                );
                rx_ring[blk].status = VIRTIO_BLK_S_OK;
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
            .expect("VirtIO-blk extent block must complete");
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
fn virtio_blk_dinofs_file_extent_plan_zero_copy_read_and_crc32c_stream_verify() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 128];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let mut dev = VirtioRamDisk::new_blocks(kernel_dino_fs::FIRST_DATA_BLOCK as usize + 16);
    let mut fs = kernel_dino_fs::DinoFs::format(&mut dev, 2).unwrap();
    let mut file_data = vec![0u8; 3 * kernel_dino_fs::BLOCK_SIZE - 91];
    for (i, b) in file_data.iter_mut().enumerate() {
        *b = ((i * 23) ^ 0x3C) as u8;
    }
    fs.write_file(&mut dev, "virtio_kernel_image", &file_data, 0)
        .unwrap();
    let plan = fs.file_extent_plan("virtio_kernel_image").unwrap();
    assert!(!fs.is_plan_verified(&plan));
    assert_eq!(plan.total_blocks(), 3);

    let dom = virtio_domain(91, 9101);
    let mut chan = VirtioBlkZeroCopyChannel::<CoherentDma, TestIommu>::init(
        VirtioBlkZcConfig::detached(dev.sector_count(), false),
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();
    let sink = MockVirtioWakeSink::new(3);

    let copied = DinoFsExtentIo::read_verify_extent_virtio(
        &fs,
        &dev,
        &mut chan,
        &plan,
        9101,
        VirtAddr::new(0x0000_7A00_0000),
        &mut pt,
        &mut alloc,
        &mut iommu,
        &sink,
    );
    assert_eq!(copied, 0);
    assert!(fs.is_plan_verified(&plan));
    assert_eq!(chan.stats().bytes_copied_fast_path, 0);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);

    let sub = ZeroCopyBlockChannel::submit_write_vmo_cow_pin(
        &mut chan,
        9101,
        plan.logical_to_physical_lba(0).unwrap(),
        VirtAddr::new(0x0000_7A00_0000),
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
        let tx_ring = core::slice::from_raw_parts_mut(
            tx_ring_virt as *mut VirtioBlkZcTxDesc,
            VIRTIO_BLK_ZC_RING_LEN,
        );
        tx_ring[sub.dma.slot_idx].status = VIRTIO_BLK_S_OK;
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
fn virtio_blk_single_doorbell_order_and_live_hw_ack_irq_without_pending() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut pt = TestPageTable::new();
    let mut iommu = TestIommu::new();

    let mut descs = vec![
        VirtqDesc {
            addr: 0,
            len: 0,
            flags: 0,
            next: 0,
        };
        QUEUE_SIZE as usize
    ];
    let mut avail = vec![VirtqAvail {
        flags: 0,
        idx: 0,
        ring: [0; QUEUE_SIZE as usize],
    }];
    let mut used = vec![VirtqUsed {
        flags: 0,
        idx: 0,
        ring: core::array::from_fn(|_| drv_virtio_blk::VirtqUsedElem { id: 0, len: 0 }),
    }];
    let mut notify = vec![0xFFFFu16; 32];
    let mut isr = [0u8; 4];

    let dom = virtio_domain(92, 9201);
    let mut chan = VirtioBlkZeroCopyChannel::<CoherentDma, TestIommu>::init(
        VirtioBlkZcConfig::detached(4096, false),
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    chan.attach_virtqueue(
        VirtQueueMem {
            desc_virt: descs.as_mut_ptr() as u64,
            avail_virt: avail.as_mut_ptr() as u64,
            used_virt: used.as_mut_ptr() as u64,
            notify_virt: notify.as_mut_ptr() as u64,
        },
        Some(isr.as_mut_ptr() as u64),
    );
    chan.bind_live_mmio(notify.as_mut_ptr() as u64).unwrap();
    assert_eq!(
        notify[0], 0xFFFF,
        "bind_live_mmio RX pool replenishment must not kick empty VirtIO-blk descriptors"
    );

    // `hw_ring_tx_doorbell` inside `inner.submit_tx_cow_pin` must not fire prematurely before `post_vq_chain`.
    let pre_va = VirtAddr::new(0x7B00_1000);
    let pre_pa = alloc.alloc_frame().unwrap();
    pt.map(pre_va, pre_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let _ = chan
        .inner
        .submit_tx_cow_pin(9201, pre_va, 0, 512, Default::default(), 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(
        notify[0], 0xFFFF,
        "hw_ring_tx_doorbell must not notify before post_vq_chain publishes 3-desc chain"
    );
    assert_eq!(avail[0].idx, 0);

    // `stage_read_lba` posts the 3-desc chain, increments avail.idx once, and rings queue 0 once.
    chan.stage_read_lba(0, 4, 1).unwrap();
    assert_eq!(avail[0].idx, 1);
    assert_eq!(notify[0], 0);

    // Clear notify sentinel and complete `submit_write_vmo_cow_pin` -> publishes chain + notifies once.
    notify[0] = 0xFFFF;
    let tx_va = VirtAddr::new(0x7B00_2000);
    let tx_pa = alloc.alloc_frame().unwrap();
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub = chan
        .submit_write_vmo_cow_pin(9201, 8, tx_va, 0, 512, 0, crc32c_sw, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sub.dma.bytes_copied, 0);
    assert_eq!(avail[0].idx, 2);
    assert_eq!(notify[0], 0);

    // Live hardware IRQ: advance `used.idx` WITHOUT `set_pending_irq` -> hw_ack_irq must report rx_ready & tx_done!
    let sink = MockVirtioWakeSink::new(1);
    chan.enable_interrupts();
    unsafe {
        core::ptr::write_volatile(&mut used[0].idx, 2);
    }
    let (st1, core_hint) = chan.on_virtio_irq_targeted(&sink, 0);
    assert!(st1.rx_ready && st1.tx_done, "live used.idx advance must set rx_ready & tx_done");
    assert_eq!(core_hint, Some(1));
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    // Second IRQ with unchanged `used.idx` must not fabricate completions.
    let (st2, _) = chan.on_virtio_irq_targeted(&sink, 0);
    assert!(!st2.rx_ready && !st2.tx_done);
}
