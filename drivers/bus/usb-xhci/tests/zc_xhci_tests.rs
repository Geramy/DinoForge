use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_usb_xhci::{
    CC_SUCCESS, INTR0_IMAN, XHCI_ZC_RING_LEN, XhciZcRxDesc, XhciZcTxDesc, XhciZeroCopyChannel,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZC_USER_RO_FLAGS,
    ZC_USER_RW_FLAGS, ZcChannelState, ZcDmaError, ZcIrqStatus, ZcIrqWakeSink, ZcTransportMode,
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageSize, PageTable, PhysAddr,
    VirtAddr,
};
use std::collections::BTreeMap;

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
    free_stack: Vec<PhysAddr>,
    next: usize,
}

impl TestAlloc {
    fn new(pages: &mut [AlignedPage]) -> Self {
        Self {
            base: pages.as_mut_ptr() as u64,
            cap: pages.len(),
            free_stack: Vec::new(),
            next: 0,
        }
    }
}

impl FrameAllocator for TestAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if let Some(pa) = self.free_stack.pop() {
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
        self.free_stack.push(frame);
    }
}

#[derive(Clone, Copy)]
struct Pte {
    pa: PhysAddr,
    flags: PageFlags,
}

struct TestPt {
    map: BTreeMap<u64, Pte>,
}

impl TestPt {
    fn new() -> Self {
        Self {
            map: BTreeMap::new(),
        }
    }

    fn flags_of(&self, va: VirtAddr) -> Option<PageFlags> {
        self.map.get(&va.as_u64()).map(|p| p.flags)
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
        if (va.as_u64() & 0xFFF) != 0 || (pa.as_u64() & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        if self.map.contains_key(&va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        self.map.insert(va.as_u64(), Pte { pa, flags });
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        self.map
            .remove(&va.as_u64())
            .map(|p| p.pa)
            .ok_or(HalError::NotMapped)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let page = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        self.map.get(&page).map(|p| PhysAddr::new(p.pa.as_u64() + off))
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
        let pte = self.map.get_mut(&va.as_u64()).ok_or(HalError::NotMapped)?;
        pte.flags = flags;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct IommuMap {
    pa: PhysAddr,
    writable: bool,
}

struct TestIommu {
    entries: BTreeMap<(u32, u64), IommuMap>,
}

impl TestIommu {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    fn translate(&self, domain_id: u32, iova: u64, write: bool) -> Result<PhysAddr, HalError> {
        let page = iova & !0xFFF;
        let off = iova & 0xFFF;
        let Some(entry) = self.entries.get(&(domain_id, page)) else {
            return Err(HalError::NotMapped);
        };
        if write && !entry.writable {
            return Err(HalError::Unsupported);
        }
        Ok(PhysAddr::new(entry.pa.as_u64() + off))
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
        for p in 0..(len / ZC_PAGE_SIZE) {
            self.entries.insert(
                (domain_id, iova + (p * ZC_PAGE_SIZE) as u64),
                IommuMap {
                    pa: PhysAddr::new(pa.as_u64() + (p * ZC_PAGE_SIZE) as u64),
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
        for p in 0..(len / ZC_PAGE_SIZE) {
            self.entries.remove(&(domain_id, iova + (p * ZC_PAGE_SIZE) as u64));
        }
        Ok(())
    }

    fn flush_iotlb(&mut self, _domain_id: u32) {}
}

struct XhciWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl XhciWakeSink {
    fn new(core: u32) -> Self {
        Self {
            core,
            rx_wakes: AtomicUsize::new(0),
            tx_wakes: AtomicUsize::new(0),
            last_core: AtomicU32::new(u32::MAX),
            last_rx: AtomicU16::new(0),
            last_tx: AtomicU16::new(0),
        }
    }
}

impl IrqWakeSink for XhciWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for XhciWakeSink {
    fn select_soonest_release_core(&self, _channel_id: usize, _owner_pid: u32) -> Option<u32> {
        Some(self.core)
    }

    fn on_zc_completion(&self, hint: WakeTargetHint) {
        self.last_core.store(
            hint.soonest_release_core.unwrap_or(u32::MAX),
            Ordering::Release,
        );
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
        iova_base: 0x7000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((XHCI_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend: IommuBackendKind::AmdVi,
    }
}

#[test]
fn xhci_urb_trb_zero_copy_rx_page_flip_and_tx_cow_pin_with_irq_wakeup() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 128];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let domain = domain_cfg(50, 9500);
    let mut chan: XhciZeroCopyChannel<CoherentDma, TestIommu> =
        XhciZeroCopyChannel::init(2, 3, domain, 0, &mut alloc, &mut iommu, 4).unwrap();

    // 1. URB IN RX page-flip with zero bytes copied.
    let rx_va = VirtAddr::new(0x0000_7600_0000);
    let old_rx_pa = alloc.alloc_frame().unwrap();
    pt.map(rx_va, old_rx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let rx_iova_0 = chan.inner.rx_slot_iova(0);
    let orig_rx_pa = chan.inner.rx_slot_phys(0).unwrap();
    let urb_in = b"XHCI-BULK-IN-TRB-ZERO-COPY-DATA";
    unsafe {
        core::ptr::copy_nonoverlapping(urb_in.as_ptr(), orig_rx_pa.as_u64() as *mut u8, urb_in.len());
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut XhciZcRxDesc, XHCI_ZC_RING_LEN);
        assert_eq!(rx_ring[0].trb.param, rx_iova_0);
        rx_ring[0].completion_code = CC_SUCCESS;
        rx_ring[0].transferred_len = urb_in.len() as u16;
        rx_ring[0].done = true;
    }

    let comp = chan
        .poll_urb_in_to_vmo_page(9500, rx_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .expect("URB IN page-flipped");
    assert_eq!(comp.bytes_copied, 0);
    assert_eq!(comp.phys_addr, orig_rx_pa);
    assert_eq!(pt.translate(rx_va), Some(orig_rx_pa));

    let fresh_rx_pa = chan.inner.rx_slot_phys(0).unwrap();
    assert_ne!(fresh_rx_pa, orig_rx_pa);
    let fresh_bytes = unsafe { core::slice::from_raw_parts(fresh_rx_pa.as_u64() as *const u8, ZC_PAGE_SIZE) };
    assert!(fresh_bytes.iter().all(|&b| b == 0));

    // 2. URB OUT TX COW-pin + concurrent COW split + completion unpin.
    let tx_va = VirtAddr::new(0x0000_7610_0000);
    let tx_pa = alloc.alloc_frame().unwrap();
    let urb_out = b"XHCI-BULK-OUT-TRB-COW-PINNED";
    unsafe {
        core::ptr::copy_nonoverlapping(urb_out.as_ptr(), tx_pa.as_u64() as *mut u8, urb_out.len());
    }
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .submit_urb_out_cow_pin(9500, tx_va, 0, urb_out.len(), 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sub.bytes_copied, 0);
    assert_eq!(pt.flags_of(tx_va), Some(ZC_USER_RO_FLAGS));
    assert_eq!(iommu.translate(domain.domain_id, sub.slot_iova, true), Err(HalError::Unsupported));

    let cow = chan
        .handle_urb_cow_fault(9500, tx_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, tx_pa);
    unsafe {
        core::ptr::write_bytes(cow.new_writable_pa.as_u64() as *mut u8, 0x77, urb_out.len());
    }
    let dma_view = unsafe { core::slice::from_raw_parts(tx_pa.as_u64() as *const u8, urb_out.len()) };
    assert_eq!(dma_view, urb_out);

    // 3. Detached IRQ wakeup via ZcIrqWakeSink without busy-spin.
    let sink = XhciWakeSink::new(5);
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 1,
    });
    assert_eq!(chan.on_xhci_irq_targeted(&sink, 0).1, None);
    chan.enable_interrupts();
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut XhciZcTxDesc, XHCI_ZC_RING_LEN);
        assert_eq!(tx_ring[sub.slot_idx].trb.param, sub.slot_iova);
        tx_ring[sub.slot_idx].completion_code = CC_SUCCESS;
        tx_ring[sub.slot_idx].done = true;
    }
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 1,
    });
    let (irq_st, target_core) = chan.on_xhci_irq_targeted(&sink, 0);
    assert!(irq_st.tx_done);
    assert_eq!(target_core, Some(5));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    let summary = chan
        .reclaim_urb_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(summary.completed_count, 1);
    assert_eq!(summary.freed_cow_pages, 1);
}

#[test]
fn xhci_iommu_isolation_and_live_runtime_doorbell_mmio_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 128];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let dom_a = domain_cfg(51, 9600);
    let dom_b = domain_cfg(52, 9700);

    let mut chan_a: XhciZeroCopyChannel<CoherentDma, TestIommu> =
        XhciZeroCopyChannel::init(1, 2, dom_a, 0, &mut alloc, &mut iommu, 0).unwrap();
    let chan_b: XhciZeroCopyChannel<CoherentDma, TestIommu> =
        XhciZeroCopyChannel::init(3, 4, dom_b, 0, &mut alloc, &mut iommu, 0).unwrap();

    assert_eq!(
        chan_a.authorize_dma_access(9700, dom_a.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::CrossProcessAccessDenied)
    );
    assert_eq!(
        chan_a.authorize_dma_access(9600, dom_b.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::DomainMismatch)
    );
    assert_eq!(
        chan_a.authorize_dma_access(9600, dom_a.domain_id, chan_b.inner.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::IovaOutOfDomain)
    );

    // Bind live xHCI runtime + doorbell MMIO pages.
    let mut rt_mmio = Box::new(AlignedPage([0; 4096]));
    let mut db_mmio = Box::new(AlignedPage([0; 4096]));
    let rt_base = rt_mmio.0.as_mut_ptr() as u64;
    let db_base = db_mmio.0.as_mut_ptr() as u64;

    assert_eq!(chan_a.inner.transport_mode(), ZcTransportMode::DetachedMock);
    chan_a.inner.hw.attach_doorbell(db_base);
    chan_a.bind_live_mmio(rt_base).unwrap();
    assert_eq!(
        chan_a.inner.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base: rt_base }
    );
    assert_eq!(chan_a.inner.state(), ZcChannelState::LiveBound);

    chan_a.enable_interrupts();
    let iman = unsafe { core::ptr::read_volatile((rt_base + INTR0_IMAN as u64) as *const u32) };
    assert_ne!(iman & (1 << 1), 0);

    // Submit URB OUT and check doorbell slot 1 register was written.
    let va = VirtAddr::new(0x0000_7620_0000);
    let pa = alloc.alloc_frame().unwrap();
    pt.map(va, pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub = chan_a
        .submit_urb_out_cow_pin(9600, va, 0, 64, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    let db_val = unsafe { core::ptr::read_volatile((db_base + 4) as *const u32) };
    assert_eq!(db_val, 2);

    // Assert IMAN.IP (bit 0) and confirm live on_xhci_irq_targeted wakes without busy-spin.
    unsafe {
        core::ptr::write_volatile((rt_base + INTR0_IMAN as u64) as *mut u32, iman | 1);
    }
    let sink = XhciWakeSink::new(2);
    let (st, core) = chan_a.on_xhci_irq_targeted(&sink, 0);
    assert!(st.rx_ready || st.tx_done);
    assert_eq!(core, Some(2));

    unsafe {
        let (tx_ring_virt, _) = chan_a.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut XhciZcTxDesc, XHCI_ZC_RING_LEN);
        tx_ring[sub.slot_idx].completion_code = CC_SUCCESS;
        tx_ring[sub.slot_idx].done = true;
    }
    let rec = chan_a
        .reclaim_urb_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(rec.completed_count, 1);

    chan_a.quiesce().unwrap();
    assert_eq!(chan_a.inner.state(), ZcChannelState::Quiesced);
    chan_a.detach_to_mock().unwrap();
    assert_eq!(chan_a.inner.transport_mode(), ZcTransportMode::DetachedMock);
}
