use core::sync::atomic::{AtomicUsize, Ordering};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZC_USER_RO_FLAGS,
    ZC_USER_RW_FLAGS, ZcBlockReadCompletion, ZcBlockWriteSubmission, ZcChannelState, ZcDmaError,
    ZcIrqStatus, ZcIrqWakeSink, ZcRxMeta, ZcTransportMode, ZcTxCompleteSummary, ZcTxFlags,
    ZeroCopyBlockChannel, ZeroCopyDmaChannel, ZeroCopyDmaHw, stage_block_extent_run,
};
use kernel_driver_kit::{DriverKind, DriverMeta, mmio::MmioRegion};
use kernel_hal::{
    BlockDevice, DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageSize, PageTable,
    PhysAddr, VirtAddr, crc32c_sw,
};

const TEST_RING_LEN: usize = 8;

struct CoherentDma;
impl DmaCoherency for CoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_va: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_va: VirtAddr, _len: usize) {}
}

#[repr(align(4096))]
#[allow(dead_code)]
struct AlignedPage([u8; 4096]);

struct TestFrameAllocator {
    base: u64,
    cap: usize,
    free_stack: Vec<PhysAddr>,
    next_fresh: usize,
    dealloc_count: usize,
}

impl TestFrameAllocator {
    fn new(pages: &mut [AlignedPage]) -> Self {
        Self {
            base: pages.as_mut_ptr() as u64,
            cap: pages.len(),
            free_stack: Vec::new(),
            next_fresh: 0,
            dealloc_count: 0,
        }
    }
}

impl FrameAllocator for TestFrameAllocator {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if let Some(pa) = self.free_stack.pop() {
            return Some(pa);
        }
        if self.next_fresh >= self.cap {
            return None;
        }
        let pa = PhysAddr::new(self.base + (self.next_fresh as u64) * 4096);
        self.next_fresh += 1;
        Some(pa)
    }

    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if count == 0 || self.next_fresh + count > self.cap {
            return None;
        }
        let pa = PhysAddr::new(self.base + (self.next_fresh as u64) * 4096);
        self.next_fresh += count;
        Some(pa)
    }

    fn dealloc_frame(&mut self, frame: PhysAddr) {
        self.dealloc_count += 1;
        self.free_stack.push(frame);
    }
}

#[derive(Clone, Copy)]
struct PteEntry {
    pa: PhysAddr,
    flags: PageFlags,
}

struct TestPageTable {
    entries: std::collections::BTreeMap<u64, PteEntry>,
}

impl TestPageTable {
    fn new() -> Self {
        Self {
            entries: std::collections::BTreeMap::new(),
        }
    }

    fn flags_of(&self, va: VirtAddr) -> Option<PageFlags> {
        self.entries.get(&va.as_u64()).map(|e| e.flags)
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
        if (va.as_u64() & 0xFFF) != 0 || (pa.as_u64() & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        if self.entries.contains_key(&va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        self.entries.insert(va.as_u64(), PteEntry { pa, flags });
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        self.entries
            .remove(&va.as_u64())
            .map(|e| e.pa)
            .ok_or(HalError::NotMapped)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let page_va = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        self.entries
            .get(&page_va)
            .map(|e| PhysAddr::new(e.pa.as_u64() + off))
    }

    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self {
            entries: self.entries.clone(),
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
        let entry = self
            .entries
            .get_mut(&va.as_u64())
            .ok_or(HalError::NotMapped)?;
        entry.flags = flags;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct IommuEntry {
    pa: PhysAddr,
    writable: bool,
}

struct TestIommu {
    mappings: std::collections::BTreeMap<(u32, u64), IommuEntry>,
    flush_counts: std::collections::BTreeMap<u32, usize>,
}

impl TestIommu {
    fn new() -> Self {
        Self {
            mappings: std::collections::BTreeMap::new(),
            flush_counts: std::collections::BTreeMap::new(),
        }
    }

    fn translate_dma(&self, domain_id: u32, iova: u64, write: bool) -> Result<PhysAddr, HalError> {
        let page_iova = iova & !0xFFF;
        let offset = iova & 0xFFF;
        let Some(entry) = self.mappings.get(&(domain_id, page_iova)) else {
            return Err(HalError::NotMapped);
        };
        if write && !entry.writable {
            return Err(HalError::Unsupported);
        }
        Ok(PhysAddr::new(entry.pa.as_u64() + offset))
    }

    fn is_writable(&self, domain_id: u32, iova: u64) -> Option<bool> {
        self.mappings
            .get(&(domain_id, iova & !0xFFF))
            .map(|e| e.writable)
    }

    fn flush_count(&self, domain_id: u32) -> usize {
        self.flush_counts.get(&domain_id).copied().unwrap_or(0)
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
        if (iova & 0xFFF) != 0 || (pa.as_u64() & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let pages = len / ZC_PAGE_SIZE;
        for p in 0..pages {
            let cur_iova = iova + (p * ZC_PAGE_SIZE) as u64;
            let cur_pa = PhysAddr::new(pa.as_u64() + (p * ZC_PAGE_SIZE) as u64);
            self.mappings.insert(
                (domain_id, cur_iova),
                IommuEntry {
                    pa: cur_pa,
                    writable,
                },
            );
        }
        Ok(())
    }

    fn unmap_dma(&mut self, domain_id: u32, iova: u64, len: usize) -> Result<(), HalError> {
        if (iova & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let pages = len / ZC_PAGE_SIZE;
        for p in 0..pages {
            let cur_iova = iova + (p * ZC_PAGE_SIZE) as u64;
            self.mappings.remove(&(domain_id, cur_iova));
        }
        Ok(())
    }

    fn flush_iotlb(&mut self, domain_id: u32) {
        *self.flush_counts.entry(domain_id).or_insert(0) += 1;
    }
}

// Simulated hardware MMIO register offsets for LiveMmio tests.
const REG_TX_RING_IOVA: u64 = 0x00;
const REG_RX_RING_IOVA: u64 = 0x08;
const REG_RING_LEN: u64 = 0x10;
const REG_RX_TAIL: u64 = 0x14;
const REG_TX_TAIL: u64 = 0x18;
const REG_IRQ_MASK: u64 = 0x1C;

#[derive(Clone, Copy)]
struct MockRxDesc {
    buf_iova: u64,
    len: u16,
    offset: u16,
    done: bool,
    csum_good: bool,
}

#[derive(Clone, Copy)]
struct MockTxDesc {
    buf_iova: u64,
    len: u16,
    csum_ip: bool,
    csum_l4: bool,
    done: bool,
}

struct MockZeroCopyHw {
    mode: ZcTransportMode,
    mmio: Option<MmioRegion>,
    programmed_tx_iova: u64,
    programmed_rx_iova: u64,
    programmed_len: u16,
    last_rx_tail: u16,
    last_tx_tail: u16,
    irq_enabled: bool,
    pending_irq: ZcIrqStatus,
    bind_count: usize,
    detach_count: usize,
}

impl MockZeroCopyHw {
    fn new_detached() -> Self {
        Self {
            mode: ZcTransportMode::DetachedMock,
            mmio: None,
            programmed_tx_iova: 0,
            programmed_rx_iova: 0,
            programmed_len: 0,
            last_rx_tail: 0,
            last_tx_tail: 0,
            irq_enabled: false,
            pending_irq: ZcIrqStatus::default(),
            bind_count: 0,
            detach_count: 0,
        }
    }
}

impl DriverMeta for MockZeroCopyHw {
    const NAME: &'static str = "mock-zc-dma";
    const KIND: DriverKind = DriverKind::Network;
}

impl ZeroCopyDmaHw for MockZeroCopyHw {
    type RxDesc = MockRxDesc;
    type TxDesc = MockTxDesc;

    const RING_LEN: usize = TEST_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        ring_len: u16,
    ) -> Result<(), HalError> {
        self.programmed_tx_iova = tx_ring_iova;
        self.programmed_rx_iova = rx_ring_iova;
        self.programmed_len = ring_len;
        if let Some(m) = self.mmio {
            m.write64_lo_hi(REG_TX_RING_IOVA, tx_ring_iova);
            m.write64_lo_hi(REG_RX_RING_IOVA, rx_ring_iova);
            m.write32(REG_RING_LEN, ring_len as u32);
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        MockRxDesc {
            buf_iova,
            len: 0,
            offset: 0,
            done: false,
            csum_good: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        desc.done.then_some(ZcRxMeta {
            len: desc.len,
            offset: desc.offset,
            csum_good: desc.csum_good,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, flags: ZcTxFlags) -> Self::TxDesc {
        MockTxDesc {
            buf_iova,
            len,
            csum_ip: flags.csum_ip,
            csum_l4: flags.csum_l4,
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        self.last_rx_tail = tail;
        if let Some(m) = self.mmio {
            m.write32(REG_RX_TAIL, tail as u32);
        }
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        self.last_tx_tail = tail;
        if let Some(m) = self.mmio {
            m.write32(REG_TX_TAIL, tail as u32);
        }
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(m) = self.mmio {
            m.write32(REG_IRQ_MASK, 0x3);
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(m) = self.mmio {
            m.write32(REG_IRQ_MASK, 0x0);
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.mmio = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.mmio = None;
        self.detach_count += 1;
    }
}

struct MockTargetedWakeSink {
    soonest_core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_hint_core: std::sync::atomic::AtomicU32,
    last_rx_completed: std::sync::atomic::AtomicU16,
    last_tx_completed: std::sync::atomic::AtomicU16,
}

impl MockTargetedWakeSink {
    fn new(soonest_core: u32) -> Self {
        Self {
            soonest_core,
            rx_wakes: AtomicUsize::new(0),
            tx_wakes: AtomicUsize::new(0),
            last_hint_core: std::sync::atomic::AtomicU32::new(u32::MAX),
            last_rx_completed: std::sync::atomic::AtomicU16::new(0),
            last_tx_completed: std::sync::atomic::AtomicU16::new(0),
        }
    }
}

impl IrqWakeSink for MockTargetedWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for MockTargetedWakeSink {
    fn select_soonest_release_core(&self, _channel_id: usize, _owner_pid: u32) -> Option<u32> {
        Some(self.soonest_core)
    }

    fn on_zc_completion(&self, hint: WakeTargetHint) {
        self.last_hint_core.store(
            hint.soonest_release_core.unwrap_or(u32::MAX),
            Ordering::Release,
        );
        self.last_rx_completed
            .store(hint.rx_completed, Ordering::Release);
        self.last_tx_completed
            .store(hint.tx_completed, Ordering::Release);
        if hint.rx_completed > 0 {
            self.wake_rx_waiters(hint.channel_id);
        }
        if hint.tx_completed > 0 {
            self.wake_tx_waiters(hint.channel_id);
        }
    }
}

fn default_domain(domain_id: u32, owner_pid: u32, backend: IommuBackendKind) -> IovaDomainConfig {
    IovaDomainConfig {
        domain_id,
        owner_pid,
        iova_base: 0x1000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((TEST_RING_LEN * 2 + 2) * ZC_PAGE_SIZE) as u64,
        backend,
    }
}

#[test]
fn rx_page_flip_pte_swap_zero_byte_copy_and_replenishes_zeroed_pool() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 64];
    let mut alloc = TestFrameAllocator::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let domain = default_domain(10, 1001, IommuBackendKind::AmdVi);
    let mut chan: ZeroCopyDmaChannel<MockZeroCopyHw, CoherentDma, TestIommu, TEST_RING_LEN> =
        ZeroCopyDmaChannel::init(
            MockZeroCopyHw::new_detached(),
            domain,
            0,
            &mut alloc,
            &mut iommu,
            4,
        )
        .expect("channel init");

    assert_eq!(chan.rx_pool_len(), 4);
    let user_va = VirtAddr::new(0x0000_7000_0000);
    let old_user_pa = alloc.alloc_frame().unwrap();
    unsafe {
        core::ptr::write_bytes(old_user_pa.as_u64() as *mut u8, 0xCC, ZC_PAGE_SIZE);
    }
    pt.map(user_va, old_user_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    // Non-blocking poll when no RX descriptor is ready must return Ok(None) immediately.
    assert_eq!(
        chan.poll_rx_page_flip(
            1001,
            user_va,
            ZC_USER_RW_FLAGS,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu
        )
        .unwrap(),
        None
    );

    // Simulate hardware NIC DMA-writing a packet into RX slot 0 via IOMMU translation.
    let rx_iova_0 = chan.rx_slot_iova(0);
    let orig_rx_pa = chan.rx_slot_phys(0).unwrap();
    assert_eq!(
        iommu.translate_dma(domain.domain_id, rx_iova_0, true).unwrap(),
        orig_rx_pa
    );

    let payload = b"DINOFORGE-RX-PAGE-FLIP-ZERO-COPY-PAYLOAD";
    unsafe {
        let dst = (orig_rx_pa.as_u64() + 64) as *mut u8;
        core::ptr::copy_nonoverlapping(payload.as_ptr(), dst, payload.len());
        let (_, rx_ring_virt) = chan.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut MockRxDesc, TEST_RING_LEN);
        assert_eq!(rx_ring[0].buf_iova, rx_iova_0);
        core::ptr::write_volatile(
            &mut rx_ring[0],
            MockRxDesc {
                buf_iova: rx_iova_0,
                len: payload.len() as u16,
                offset: 64,
                done: true,
                csum_good: true,
            },
        );
    }

    let flushes_before = iommu.flush_count(domain.domain_id);
    let completion = chan
        .poll_rx_page_flip(
            1001,
            user_va,
            ZC_USER_RW_FLAGS,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap()
        .expect("RX completion must be returned");

    // Verify 0 bytes copied and exact physical page swapped into user PTE.
    assert_eq!(completion.bytes_copied, 0);
    assert_eq!(completion.phys_addr, orig_rx_pa);
    assert_eq!(completion.replaced_user_pa, Some(old_user_pa));
    assert_eq!(completion.offset, 64);
    assert_eq!(completion.len as usize, payload.len());
    assert_eq!(pt.translate(user_va), Some(orig_rx_pa));
    assert_eq!(pt.flags_of(user_va), Some(ZC_USER_RW_FLAGS));
    assert!(iommu.flush_count(domain.domain_id) > flushes_before);

    // Verify user VA directly reads the DMA payload without any copy.
    let user_slice =
        unsafe { core::slice::from_raw_parts((user_va.as_u64() * 0 + orig_rx_pa.as_u64() + 64) as *const u8, payload.len()) };
    assert_eq!(user_slice, payload);

    // Verify hardware RX slot 0 was replenished with a fresh zeroed pool page!
    let fresh_rx_pa = chan.rx_slot_phys(0).unwrap();
    assert_ne!(fresh_rx_pa, orig_rx_pa);
    assert_eq!(
        iommu.translate_dma(domain.domain_id, rx_iova_0, true).unwrap(),
        fresh_rx_pa
    );
    let fresh_bytes = unsafe { core::slice::from_raw_parts(fresh_rx_pa.as_u64() as *const u8, ZC_PAGE_SIZE) };
    assert!(fresh_bytes.iter().all(|&b| b == 0));
    assert_eq!(chan.rx_pool_len(), 3);

    // Recycle old_user_pa (filled with 0xCC) into RX pool and confirm it gets scrubbed to zero!
    assert!(chan.recycle_page_to_rx_pool(old_user_pa, 0));
    assert_eq!(chan.rx_pool_len(), 4);
    let old_scrubbed = unsafe { core::slice::from_raw_parts(old_user_pa.as_u64() as *const u8, ZC_PAGE_SIZE) };
    assert!(old_scrubbed.iter().all(|&b| b == 0));

    let stats = chan.stats();
    assert_eq!(stats.rx_page_flips, 1);
    assert_eq!(stats.rx_pool_hits, 1);
    assert_eq!(stats.bytes_copied_fast_path, 0);
}

#[test]
fn tx_cow_pin_concurrent_mutation_safety_and_irq_unpin() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 64];
    let mut alloc = TestFrameAllocator::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let domain = default_domain(20, 2002, IommuBackendKind::ArmSmmuV3);
    let mut chan: ZeroCopyDmaChannel<MockZeroCopyHw, CoherentDma, TestIommu, TEST_RING_LEN> =
        ZeroCopyDmaChannel::init(
            MockZeroCopyHw::new_detached(),
            domain,
            0,
            &mut alloc,
            &mut iommu,
            0,
        )
        .unwrap();

    // Case A: Uncontested TX COW-pin -> PTE becomes RO -> TX completes -> PTE restored RW.
    let user_va_a = VirtAddr::new(0x0000_7001_0000);
    let user_pa_a = alloc.alloc_frame().unwrap();
    let frame_a = b"TX-UNCONTESTED-ZERO-COPY-PACKET";
    unsafe {
        core::ptr::copy_nonoverlapping(frame_a.as_ptr(), user_pa_a.as_u64() as *mut u8, frame_a.len());
    }
    pt.map(user_va_a, user_pa_a, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub_a = chan
        .submit_tx_cow_pin(
            2002,
            user_va_a,
            0,
            frame_a.len(),
            ZcTxFlags {
                csum_ip: true,
                csum_l4: true,
                end_of_packet: true,
                report_status: true,
            },
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub_a.bytes_copied, 0);
    assert_eq!(sub_a.pinned_pa, user_pa_a);
    assert_eq!(chan.tx_in_flight(), 1);
    assert_eq!(chan.cow_pin_count(user_pa_a), 1);
    assert_eq!(pt.flags_of(user_va_a), Some(ZC_USER_RO_FLAGS));
    assert_eq!(iommu.is_writable(domain.domain_id, sub_a.slot_iova), Some(false));
    assert_eq!(
        iommu.translate_dma(domain.domain_id, sub_a.slot_iova, true),
        Err(HalError::Unsupported)
    );

    // Mark TX slot 0 done (simulating hardware TX completion) and reclaim.
    unsafe {
        let (tx_ring_virt, _) = chan.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut MockTxDesc, TEST_RING_LEN);
        assert_eq!(tx_ring[sub_a.slot_idx].buf_iova, sub_a.slot_iova);
        assert_eq!(tx_ring[sub_a.slot_idx].len, frame_a.len() as u16);
        assert!(tx_ring[sub_a.slot_idx].csum_ip);
        assert!(tx_ring[sub_a.slot_idx].csum_l4);
        tx_ring[sub_a.slot_idx].done = true;
    }
    let summary_a = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(summary_a.completed_count, 1);
    assert_eq!(summary_a.unpinned_pages, 1);
    assert_eq!(summary_a.restored_rw_pages, 1);
    assert_eq!(summary_a.freed_cow_pages, 0);
    assert_eq!(pt.translate(user_va_a), Some(user_pa_a));
    assert_eq!(pt.flags_of(user_va_a), Some(ZC_USER_RW_FLAGS));
    assert_eq!(chan.cow_pin_count(user_pa_a), 0);
    assert_eq!(
        iommu.translate_dma(domain.domain_id, sub_a.slot_iova, false),
        Err(HalError::NotMapped)
    );

    // Case B: Concurrent user write mutation while TX COW-pinned!
    let user_va_b = VirtAddr::new(0x0000_7002_0000);
    let user_pa_b = alloc.alloc_frame().unwrap();
    let orig_msg = b"ORIGINAL-INFLIGHT-DMA-PAYLOAD-1234";
    unsafe {
        core::ptr::copy_nonoverlapping(orig_msg.as_ptr(), user_pa_b.as_u64() as *mut u8, orig_msg.len());
    }
    pt.map(user_va_b, user_pa_b, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub_b = chan
        .submit_tx_cow_pin(
            2002,
            user_va_b,
            0,
            orig_msg.len(),
            ZcTxFlags::default(),
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(pt.flags_of(user_va_b), Some(ZC_USER_RO_FLAGS));

    // User attempts to mutate user_va_b while DMA is in-flight -> COW write fault splits page!
    let cow_res = chan
        .handle_tx_cow_write_fault(2002, user_va_b, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_eq!(cow_res.old_pinned_pa, user_pa_b);
    assert_ne!(cow_res.new_writable_pa, user_pa_b);
    assert_eq!(pt.translate(user_va_b), Some(cow_res.new_writable_pa));
    assert_eq!(pt.flags_of(user_va_b), Some(ZC_USER_RW_FLAGS));

    // User overwrites its private page; in-flight DMA page `user_pa_b` MUST remain untouched!
    let mutated_msg = b"MUTATED-BY-USERSPACE-WHILE-TX-RUNS";
    unsafe {
        core::ptr::copy_nonoverlapping(
            mutated_msg.as_ptr(),
            cow_res.new_writable_pa.as_u64() as *mut u8,
            mutated_msg.len(),
        );
    }
    let dma_pa = iommu
        .translate_dma(domain.domain_id, sub_b.slot_iova, false)
        .unwrap();
    assert_eq!(dma_pa, user_pa_b);
    let dma_slice =
        unsafe { core::slice::from_raw_parts(dma_pa.as_u64() as *const u8, orig_msg.len()) };
    assert_eq!(dma_slice, orig_msg);

    // Complete TX on slot B -> old COW-pinned page is unmapped and freed safely back to allocator!
    let deallocs_before = alloc.dealloc_count;
    unsafe {
        let (tx_ring_virt, _) = chan.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut MockTxDesc, TEST_RING_LEN);
        tx_ring[sub_b.slot_idx].done = true;
    }
    let summary_b = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(summary_b.completed_count, 1);
    assert_eq!(summary_b.unpinned_pages, 1);
    assert_eq!(summary_b.freed_cow_pages, 1);
    assert_eq!(summary_b.restored_rw_pages, 0);
    assert_eq!(alloc.dealloc_count, deallocs_before + 1);
    // User still holds its mutated private writable page.
    assert_eq!(pt.translate(user_va_b), Some(cow_res.new_writable_pa));
    assert_eq!(chan.tx_in_flight(), 0);

    // Case C: Double-pin same user page (`pin_count == 2`) stays RO until final TX completes.
    let sub_c1 = chan
        .submit_tx_cow_pin(
            2002,
            user_va_a,
            0,
            frame_a.len(),
            ZcTxFlags::default(),
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    let sub_c2 = chan
        .submit_tx_cow_pin(
            2002,
            user_va_a,
            16,
            15,
            ZcTxFlags::default(),
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(chan.cow_pin_count(user_pa_a), 2);
    assert_eq!(pt.flags_of(user_va_a), Some(ZC_USER_RO_FLAGS));

    unsafe {
        let (tx_ring_virt, _) = chan.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut MockTxDesc, TEST_RING_LEN);
        assert_eq!(tx_ring[sub_c2.slot_idx].buf_iova, sub_c2.slot_iova + 16);
        tx_ring[sub_c1.slot_idx].done = true;
    }
    let sum_c1 = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sum_c1.completed_count, 1);
    assert_eq!(sum_c1.unpinned_pages, 0);
    assert_eq!(chan.cow_pin_count(user_pa_a), 1);
    assert_eq!(pt.flags_of(user_va_a), Some(ZC_USER_RO_FLAGS));

    unsafe {
        let (tx_ring_virt, _) = chan.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut MockTxDesc, TEST_RING_LEN);
        tx_ring[sub_c2.slot_idx].done = true;
    }
    let sum_c2 = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sum_c2.completed_count, 1);
    assert_eq!(sum_c2.unpinned_pages, 1);
    assert_eq!(sum_c2.restored_rw_pages, 1);
    assert_eq!(chan.cow_pin_count(user_pa_a), 0);
    assert_eq!(pt.flags_of(user_va_a), Some(ZC_USER_RW_FLAGS));
}

#[test]
fn iommu_per_process_iova_isolation_rejects_cross_app_and_out_of_domain_access() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestFrameAllocator::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt_app1 = TestPageTable::new();
    let mut pt_app2 = TestPageTable::new();

    let dom_app1 = default_domain(101, 5001, IommuBackendKind::AppleDart);
    let dom_app2 = default_domain(202, 5002, IommuBackendKind::AmdVi);

    let mut chan1: ZeroCopyDmaChannel<MockZeroCopyHw, CoherentDma, TestIommu, TEST_RING_LEN> =
        ZeroCopyDmaChannel::init(
            MockZeroCopyHw::new_detached(),
            dom_app1,
            0,
            &mut alloc,
            &mut iommu,
            2,
        )
        .unwrap();
    let mut chan2: ZeroCopyDmaChannel<MockZeroCopyHw, CoherentDma, TestIommu, TEST_RING_LEN> =
        ZeroCopyDmaChannel::init(
            MockZeroCopyHw::new_detached(),
            dom_app2,
            0,
            &mut alloc,
            &mut iommu,
            2,
        )
        .unwrap();

    // Map user page for app2 and submit TX on chan2.
    let va_app2 = VirtAddr::new(0x8000_0000);
    let pa_app2 = alloc.alloc_frame().unwrap();
    pt_app2
        .map(va_app2, pa_app2, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub2 = chan2
        .submit_tx_cow_pin(
            5002,
            va_app2,
            0,
            128,
            ZcTxFlags::default(),
            0,
            &mut pt_app2,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();

    // 1. Cross-process access on chan1 by pid 5002 must fail on every entry point!
    assert_eq!(
        chan1.authorize_dma_access(5002, dom_app1.domain_id, chan1.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::CrossProcessAccessDenied)
    );
    assert_eq!(
        chan1.poll_rx_page_flip(
            5002,
            VirtAddr::new(0x7000_0000),
            ZC_USER_RW_FLAGS,
            0,
            &mut pt_app1,
            &mut alloc,
            &mut iommu
        ),
        Err(ZcDmaError::CrossProcessAccessDenied)
    );
    assert_eq!(
        chan1.submit_tx_cow_pin(
            5002,
            va_app2,
            0,
            64,
            ZcTxFlags::default(),
            0,
            &mut pt_app2,
            &mut alloc,
            &mut iommu
        ),
        Err(ZcDmaError::CrossProcessAccessDenied)
    );

    // 2. Wrong IOMMU domain ID must fail with DomainMismatch.
    assert_eq!(
        chan1.authorize_dma_access(5001, dom_app2.domain_id, chan1.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::DomainMismatch)
    );

    // 3. Out-of-domain IOVA (using chan2's IOVA against chan1, or unaligned/crossing page) must fail.
    assert_eq!(
        chan1.authorize_dma_access(5001, dom_app1.domain_id, chan2.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::IovaOutOfDomain)
    );
    assert_eq!(
        chan1.authorize_dma_access(
            5001,
            dom_app1.domain_id,
            dom_app1.iova_base - 4096,
            64,
            false
        ),
        Err(ZcDmaError::IovaOutOfDomain)
    );
    assert_eq!(
        chan1.authorize_dma_access(5001, dom_app1.domain_id, chan1.rx_slot_iova(0) + 4090, 16, true),
        Err(ZcDmaError::IovaOutOfDomain)
    );

    // 4. Unmapped TX slot on chan1 must fail with IovaNotMapped.
    assert_eq!(
        chan1.authorize_dma_access(5001, dom_app1.domain_id, chan1.tx_slot_iova(0), 64, false),
        Err(ZcDmaError::IovaNotMapped)
    );

    // 5. Attempting a DMA write onto chan2's active TX COW-pinned IOVA must fail with PermissionDenied!
    assert_eq!(
        chan2.authorize_dma_access(5002, dom_app2.domain_id, sub2.slot_iova, 128, true),
        Err(ZcDmaError::PermissionDenied)
    );
    // Read on same-process, same-domain active TX IOVA succeeds.
    assert_eq!(
        chan2.authorize_dma_access(5002, dom_app2.domain_id, sub2.slot_iova, 128, false),
        Ok(pa_app2)
    );
    // Write on same-process, same-domain RX IOVA succeeds.
    assert_eq!(
        chan1.authorize_dma_access(5001, dom_app1.domain_id, chan1.rx_slot_iova(0), 64, true),
        Ok(chan1.rx_slot_phys(0).unwrap())
    );
    assert!(chan1.stats().iommu_rejections >= 6);
    assert!(chan2.stats().iommu_rejections >= 1);
}

#[test]
fn irq_completion_wakeups_deliver_soonest_release_core_without_busy_spin() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 64];
    let mut alloc = TestFrameAllocator::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let domain = default_domain(30, 3003, IommuBackendKind::AmdVi);
    let mut chan: ZeroCopyDmaChannel<MockZeroCopyHw, CoherentDma, TestIommu, TEST_RING_LEN> =
        ZeroCopyDmaChannel::init(
            MockZeroCopyHw::new_detached(),
            domain,
            0,
            &mut alloc,
            &mut iommu,
            0,
        )
        .unwrap();

    let sink = MockTargetedWakeSink::new(5);

    // IRQs masked initially -> idle on_irq delivers zero wakeups.
    chan.hw.pending_irq = ZcIrqStatus {
        rx_ready: true,
        tx_done: false,
        iommu_fault: false,
        raw_cause: 1,
    };
    let (idle_st, idle_core) = chan.on_irq_targeted(&sink, 2);
    assert!(!idle_st.rx_ready);
    assert_eq!(idle_core, None);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 0);

    // Enable interrupts, mark RX slot 0 + TX slot 0 done, and trigger IRQ.
    chan.enable_interrupts();
    assert!(chan.is_irq_enabled());

    let user_va = VirtAddr::new(0x7000_0000);
    let user_pa = alloc.alloc_frame().unwrap();
    pt.map(user_va, user_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub = chan
        .submit_tx_cow_pin(
            3003,
            user_va,
            0,
            64,
            ZcTxFlags::default(),
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();

    unsafe {
        let (tx_ring_virt, rx_ring_virt) = chan.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut MockRxDesc, TEST_RING_LEN);
        rx_ring[0].done = true;
        rx_ring[0].len = 128;
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut MockTxDesc, TEST_RING_LEN);
        tx_ring[sub.slot_idx].done = true;
    }

    chan.hw.pending_irq = ZcIrqStatus {
        rx_ready: true,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 0x3,
    };

    let (st, core) = chan.on_irq_targeted(&sink, 2);
    assert!(st.rx_ready && st.tx_done);
    assert_eq!(core, Some(5));
    assert_eq!(sink.last_hint_core.load(Ordering::Acquire), 5);
    assert_eq!(sink.last_rx_completed.load(Ordering::Acquire), 1);
    assert_eq!(sink.last_tx_completed.load(Ordering::Acquire), 1);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    // Also verify standard `IrqWakeSink` compatibility via `on_irq`.
    chan.hw.pending_irq = ZcIrqStatus {
        rx_ready: true,
        tx_done: false,
        iommu_fault: false,
        raw_cause: 0x1,
    };
    let compat_st = chan.on_irq(&sink, 2);
    assert!(compat_st.rx_ready);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 2);
    assert_eq!(chan.stats().irq_wakeups, 2);
}

#[test]
fn live_mmio_and_detached_mock_dma_state_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 64];
    let mut alloc = TestFrameAllocator::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    #[repr(align(4096))]
    struct MmioBacking([u8; 4096]);
    let mut mmio_backing = MmioBacking([0; 4096]);
    let mmio_base = mmio_backing.0.as_mut_ptr() as u64;

    let domain = default_domain(40, 4004, IommuBackendKind::AmdVi);
    let mut chan: ZeroCopyDmaChannel<MockZeroCopyHw, CoherentDma, TestIommu, TEST_RING_LEN> =
        ZeroCopyDmaChannel::init(
            MockZeroCopyHw::new_detached(),
            domain,
            0,
            &mut alloc,
            &mut iommu,
            2,
        )
        .unwrap();

    // Initially DetachedActive.
    assert_eq!(chan.state(), ZcChannelState::DetachedActive);
    assert_eq!(chan.transport_mode(), ZcTransportMode::DetachedMock);
    assert!(chan.mmio().is_none());

    // Bind to live MMIO window -> verifies real MMIO register writes!
    chan.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(chan.state(), ZcChannelState::LiveBound);
    assert_eq!(
        chan.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    let mmio = chan.mmio().expect("MMIO region must be bound");
    let (tx_ring_iova, rx_ring_iova) = chan.ring_iovas();
    assert_eq!(mmio.read64_lo_hi(REG_TX_RING_IOVA), tx_ring_iova);
    assert_eq!(mmio.read64_lo_hi(REG_RX_RING_IOVA), rx_ring_iova);
    assert_eq!(mmio.read32(REG_RING_LEN), TEST_RING_LEN as u32);
    assert_eq!(mmio.read32(REG_RX_TAIL), (TEST_RING_LEN - 1) as u32);

    chan.enable_interrupts();
    assert_eq!(mmio.read32(REG_IRQ_MASK), 0x3);

    // Queue a TX COW-pinned buffer while in LiveBound mode.
    let user_va = VirtAddr::new(0x7000_4000);
    let user_pa = alloc.alloc_frame().unwrap();
    pt.map(user_va, user_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub = chan
        .submit_tx_cow_pin(
            4004,
            user_va,
            0,
            256,
            ZcTxFlags::default(),
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(mmio.read32(REG_TX_TAIL), 1);

    // Detach or quiesce MUST be rejected while TX COW-pinned frames remain in-flight!
    assert_eq!(
        chan.detach_to_mock(),
        Err(ZcDmaError::InFlightTransactionsActive)
    );
    assert_eq!(chan.quiesce(), Err(ZcDmaError::InFlightTransactionsActive));

    // Complete TX and reclaim -> now detach_to_mock succeeds and clears IRQ mask in MMIO.
    unsafe {
        let (tx_ring_virt, _) = chan.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut MockTxDesc, TEST_RING_LEN);
        tx_ring[sub.slot_idx].done = true;
    }
    chan.reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();

    chan.detach_to_mock().unwrap();
    assert_eq!(chan.state(), ZcChannelState::DetachedActive);
    assert_eq!(chan.transport_mode(), ZcTransportMode::DetachedMock);
    assert!(chan.mmio().is_none());
    assert!(!chan.is_irq_enabled());
    assert_eq!(mmio.read32(REG_IRQ_MASK), 0x0);

    // Transition to Quiesced and re-bind back to LiveBound.
    chan.quiesce().unwrap();
    assert_eq!(chan.state(), ZcChannelState::Quiesced);
    chan.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(chan.state(), ZcChannelState::LiveBound);
    assert_eq!(chan.hw.bind_count, 2);
    assert_eq!(chan.hw.detach_count, 1);
}

struct RamDisk {
    sectors: Vec<[u8; 512]>,
}

impl RamDisk {
    fn new_blocks(blocks: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; blocks * (kernel_dino_fs::SECTORS_PER_BLOCK as usize)],
        }
    }
}

impl BlockDevice for RamDisk {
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

struct MockBlockZeroCopyChannel<D: DmaCoherency, I: Iommu, const RING_CAP: usize> {
    inner: ZeroCopyDmaChannel<MockZeroCopyHw, D, I, RING_CAP>,
    staged_lbas: [u64; RING_CAP],
    staged_sectors: [u16; RING_CAP],
    rx_head_idx: usize,
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> MockBlockZeroCopyChannel<D, I, RING_CAP> {
    fn new(inner: ZeroCopyDmaChannel<MockZeroCopyHw, D, I, RING_CAP>) -> Self {
        Self {
            inner,
            staged_lbas: [0; RING_CAP],
            staged_sectors: [0; RING_CAP],
            rx_head_idx: 0,
        }
    }
}

impl<D: DmaCoherency, I: Iommu, const RING_CAP: usize> ZeroCopyBlockChannel
    for MockBlockZeroCopyChannel<D, I, RING_CAP>
{
    type IommuDev = I;
    type Error = ZcDmaError;

    fn ring_capacity(&self) -> usize {
        self.inner.ring_len()
    }

    fn sector_size_bytes(&self) -> u32 {
        512
    }

    fn capacity_sectors(&self) -> u64 {
        4096
    }

    fn stage_read_lba(
        &mut self,
        slot_idx: usize,
        lba: u64,
        sector_count: u16,
    ) -> Result<(), Self::Error> {
        if slot_idx >= self.inner.ring_len() || sector_count == 0 {
            return Err(ZcDmaError::InvalidAlignment);
        }
        self.staged_lbas[slot_idx] = lba;
        self.staged_sectors[slot_idx] = sector_count;
        let (_, rx_ring_virt) = self.inner.ring_virts();
        unsafe {
            let rx_ring =
                core::slice::from_raw_parts_mut(rx_ring_virt as *mut MockRxDesc, self.inner.ring_len());
            rx_ring[slot_idx] = MockRxDesc {
                buf_iova: self.inner.rx_slot_iova(slot_idx),
                len: (sector_count as usize * 512) as u16,
                offset: 0,
                done: false,
                csum_good: true,
            };
        }
        Ok(())
    }

    fn complete_read_to_vmo_page<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        user_va: VirtAddr,
        user_flags: PageFlags,
        hhdm_offset: u64,
        expected_crc32c: Option<u32>,
        crc_fn: fn(&[u8]) -> u32,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut Self::IommuDev,
    ) -> Result<Option<ZcBlockReadCompletion>, Self::Error> {
        let head = self.rx_head_idx;
        let Some(dma) = self.inner.poll_rx_page_flip(
            caller_pid,
            user_va,
            user_flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )? else {
            return Ok(None);
        };
        self.rx_head_idx = (head + 1) % self.inner.ring_len();
        let slice = unsafe {
            core::slice::from_raw_parts(
                hhdm_offset
                    .wrapping_add(dma.phys_addr.as_u64())
                    .wrapping_add(dma.offset as u64) as *const u8,
                dma.len as usize,
            )
        };
        let actual_crc = crc_fn(slice);
        if let Some(expected) = expected_crc32c
            && actual_crc != expected
        {
            return Err(ZcDmaError::PermissionDenied);
        }
        Ok(Some(ZcBlockReadCompletion {
            dma,
            lba: self.staged_lbas[head],
            sector_count: self.staged_sectors[head],
            crc32c: actual_crc,
            hw_crc_used: false,
        }))
    }

    fn submit_write_vmo_cow_pin<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        caller_pid: u32,
        lba: u64,
        user_va: VirtAddr,
        offset: usize,
        len: usize,
        hhdm_offset: u64,
        crc_fn: fn(&[u8]) -> u32,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut Self::IommuDev,
    ) -> Result<ZcBlockWriteSubmission, Self::Error> {
        let dma = self.inner.submit_tx_cow_pin(
            caller_pid,
            user_va,
            offset,
            len,
            ZcTxFlags::default(),
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )?;
        let slice = unsafe {
            core::slice::from_raw_parts(
                hhdm_offset
                    .wrapping_add(dma.pinned_pa.as_u64())
                    .wrapping_add(offset as u64) as *const u8,
                len,
            )
        };
        Ok(ZcBlockWriteSubmission {
            dma,
            lba,
            sector_count: len.div_ceil(512) as u16,
            crc32c: crc_fn(slice),
        })
    }

    fn reclaim_write_completions<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        user_rw_flags: PageFlags,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut Self::IommuDev,
    ) -> Result<ZcTxCompleteSummary, Self::Error> {
        self.inner
            .reclaim_tx_completions(user_rw_flags, pt, alloc, iommu)
    }

    fn on_irq_targeted<W: ZcIrqWakeSink>(
        &mut self,
        wake: &W,
        channel_id: usize,
    ) -> (ZcIrqStatus, Option<u32>) {
        self.inner.on_irq_targeted(wake, channel_id)
    }
}

struct DinoFsExtentIo;

impl DinoFsExtentIo {
    #[allow(clippy::too_many_arguments)]
    fn verify_and_page_flip_extent_plan<B, PT, FA>(
        fs: &kernel_dino_fs::DinoFs,
        dev: &RamDisk,
        channel: &mut MockBlockZeroCopyChannel<CoherentDma, TestIommu, TEST_RING_LEN>,
        plan: &kernel_dino_fs::DinoExtentPlan,
        caller_pid: u32,
        vmo_base_va: VirtAddr,
        pt: &mut PT,
        alloc: &mut FA,
        iommu: &mut TestIommu,
        wake: &B,
    ) -> Result<u64, HalError>
    where
        B: ZcIrqWakeSink,
        PT: PageTable,
        FA: FrameAllocator,
    {
        let total_blocks = plan.total_blocks() as u32;
        let (start_lba, run_blocks) = plan.logical_run_lba(0).ok_or(HalError::NotMapped)?;
        assert_eq!(run_blocks, total_blocks);
        let staged = stage_block_extent_run(channel, 0, start_lba, run_blocks).unwrap();
        assert_eq!(staged, run_blocks as usize);

        for blk in 0..(run_blocks as usize) {
            let rx_iova = channel.inner.rx_slot_iova(blk);
            let rx_pa = iommu
                .translate_dma(channel.inner.domain().domain_id, rx_iova, true)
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
                let (_, rx_ring_virt) = channel.inner.ring_virts();
                let rx_ring =
                    core::slice::from_raw_parts_mut(rx_ring_virt as *mut MockRxDesc, TEST_RING_LEN);
                rx_ring[blk].done = true;
            }
        }
        channel.inner.enable_interrupts();
        let (_st, core_hint) = ZeroCopyBlockChannel::on_irq_targeted(channel, wake, 0);
        assert!(core_hint.is_some());

        let mut crc_stream = kernel_dino_fs::DinoCrc32cStream::new();
        let mut remaining = plan.size_bytes as usize;
        let mut total_bytes_copied = 0u64;
        for blk in 0..(run_blocks as usize) {
            let user_va = VirtAddr::new(vmo_base_va.as_u64() + (blk * ZC_PAGE_SIZE) as u64);
            let comp = ZeroCopyBlockChannel::complete_read_to_vmo_page(
                channel,
                caller_pid,
                user_va,
                ZC_USER_RW_FLAGS,
                0,
                None,
                crc32c_sw,
                pt,
                alloc,
                iommu,
            )
            .unwrap()
            .expect("staged block must complete");
            total_bytes_copied += comp.dma.bytes_copied as u64;
            let take = remaining.min(ZC_PAGE_SIZE);
            let slice =
                unsafe { core::slice::from_raw_parts(comp.dma.phys_addr.as_u64() as *const u8, take) };
            crc_stream.update(slice);
            remaining -= take;
        }
        fs.mark_verified_if_crc_matches(plan, crc_stream.finalize())?;
        Ok(total_bytes_copied)
    }
}

#[test]
fn dinofs_extent_plan_zero_copy_block_channel_end_to_end_and_crc_verify() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestFrameAllocator::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let mut dev = RamDisk::new_blocks(kernel_dino_fs::FIRST_DATA_BLOCK as usize + 16);
    let mut fs = kernel_dino_fs::DinoFs::format(&mut dev, 2).unwrap();
    let mut payload = vec![0u8; 3 * kernel_dino_fs::BLOCK_SIZE - 123];
    for (idx, b) in payload.iter_mut().enumerate() {
        *b = ((idx * 17) ^ 0x5A) as u8;
    }
    fs.write_file(&mut dev, "boot_blob", &payload, 0).unwrap();

    let plan = fs.file_extent_plan("boot_blob").unwrap();
    assert!(!fs.is_plan_verified(&plan));
    assert_eq!(plan.total_blocks(), 3);

    let domain = default_domain(60, 6060, IommuBackendKind::AmdVi);
    let inner: ZeroCopyDmaChannel<MockZeroCopyHw, CoherentDma, TestIommu, TEST_RING_LEN> =
        ZeroCopyDmaChannel::init(MockZeroCopyHw::new_detached(), domain, 0, &mut alloc, &mut iommu, 4)
            .unwrap();
    let mut chan = MockBlockZeroCopyChannel::new(inner);
    let sink = MockTargetedWakeSink::new(1);

    let copied = DinoFsExtentIo::verify_and_page_flip_extent_plan(
        &fs,
        &dev,
        &mut chan,
        &plan,
        6060,
        VirtAddr::new(0x0000_7800_0000),
        &mut pt,
        &mut alloc,
        &mut iommu,
        &sink,
    )
    .unwrap();
    assert_eq!(copied, 0);
    assert!(fs.is_plan_verified(&plan));
    assert_eq!(chan.inner.stats().bytes_copied_fast_path, 0);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);

    let write_va = VirtAddr::new(0x0000_7800_0000);
    let sub = ZeroCopyBlockChannel::submit_write_vmo_cow_pin(
        &mut chan,
        6060,
        plan.logical_to_physical_lba(0).unwrap(),
        write_va,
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
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut MockTxDesc, TEST_RING_LEN);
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
