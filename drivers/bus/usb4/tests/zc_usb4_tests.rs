use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_usb4::{
    NHI_REG_RX_RING_BASE, NHI_REG_TX_RING_BASE, USB4_PDF_WRITE_REQ, USB4_ZC_RING_LEN,
    Usb4LaneMode, Usb4ZcRxDesc, Usb4ZcTxDesc, Usb4ZeroCopyChannel,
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

struct Usb4WakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl Usb4WakeSink {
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

impl IrqWakeSink for Usb4WakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for Usb4WakeSink {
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

fn domain_cfg(domain_id: u32, owner_pid: u32, backend: IommuBackendKind) -> IovaDomainConfig {
    IovaDomainConfig {
        domain_id,
        owner_pid,
        iova_base: 0x6000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((USB4_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend,
    }
}

#[test]
fn usb4_tb5_nhi_zero_copy_rx_page_flip_and_tx_cow_pin_with_irq_wakeup() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let domain = domain_cfg(40, 9100, IommuBackendKind::AppleDart);
    let mut chan: Usb4ZeroCopyChannel<CoherentDma, TestIommu> = Usb4ZeroCopyChannel::init(
        0,
        Usb4LaneMode::Tb5Asymmetric120Tx40Rx,
        domain,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    // 1. RX NHI frame page-flip into user VMO with zero bytes copied.
    let rx_va = VirtAddr::new(0x0000_7500_0000);
    let old_rx_pa = alloc.alloc_frame().unwrap();
    pt.map(rx_va, old_rx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let rx_iova_0 = chan.inner.rx_slot_iova(0);
    let orig_rx_pa = chan.inner.rx_slot_phys(0).unwrap();
    let nhi_payload = b"TB5-NHI-TUNNELED-ZERO-COPY-FRAME";
    unsafe {
        core::ptr::copy_nonoverlapping(nhi_payload.as_ptr(), orig_rx_pa.as_u64() as *mut u8, nhi_payload.len());
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut Usb4ZcRxDesc, USB4_ZC_RING_LEN);
        assert_eq!(
            ((rx_ring[0].raw.phys_hi as u64) << 32) | rx_ring[0].raw.phys_lo as u64,
            rx_iova_0
        );
        rx_ring[0].len = nhi_payload.len() as u16;
        rx_ring[0].pdf = USB4_PDF_WRITE_REQ;
        rx_ring[0].done = true;
    }

    let comp = chan
        .poll_rx_to_vmo_page(9100, rx_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .expect("NHI RX completed");
    assert_eq!(comp.bytes_copied, 0);
    assert_eq!(comp.phys_addr, orig_rx_pa);
    assert_eq!(pt.translate(rx_va), Some(orig_rx_pa));

    let fresh_rx_pa = chan.inner.rx_slot_phys(0).unwrap();
    assert_ne!(fresh_rx_pa, orig_rx_pa);
    let fresh_bytes = unsafe { core::slice::from_raw_parts(fresh_rx_pa.as_u64() as *const u8, ZC_PAGE_SIZE) };
    assert!(fresh_bytes.iter().all(|&b| b == 0));

    // 2. TX COW-pin + concurrent user mutation safety + completion unpin.
    let tx_va = VirtAddr::new(0x0000_7510_0000);
    let tx_pa = alloc.alloc_frame().unwrap();
    let tx_msg = b"USB4-TX-COW-PINNED-PAYLOAD";
    unsafe {
        core::ptr::copy_nonoverlapping(tx_msg.as_ptr(), tx_pa.as_u64() as *mut u8, tx_msg.len());
    }
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .submit_tx_vmo_cow_pin(9100, tx_va, 0, tx_msg.len(), 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sub.bytes_copied, 0);
    assert_eq!(pt.flags_of(tx_va), Some(ZC_USER_RO_FLAGS));
    assert_eq!(iommu.translate(domain.domain_id, sub.slot_iova, true), Err(HalError::Unsupported));

    let cow = chan
        .handle_tx_cow_fault(9100, tx_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, tx_pa);
    unsafe {
        core::ptr::write_bytes(cow.new_writable_pa.as_u64() as *mut u8, 0xAA, tx_msg.len());
    }
    let dma_view = unsafe { core::slice::from_raw_parts(tx_pa.as_u64() as *const u8, tx_msg.len()) };
    assert_eq!(dma_view, tx_msg);

    // 3. NHI IRQ wakeups via ZcIrqWakeSink without busy-spin.
    let sink = Usb4WakeSink::new(4);
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: true,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 3,
    });
    assert_eq!(chan.on_nhi_irq_targeted(&sink, 0).1, None);
    chan.enable_interrupts();
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut Usb4ZcTxDesc, USB4_ZC_RING_LEN);
        assert_eq!(
            ((tx_ring[sub.slot_idx].raw.phys_hi as u64) << 32) | tx_ring[sub.slot_idx].raw.phys_lo as u64,
            sub.slot_iova
        );
        tx_ring[sub.slot_idx].done = true;
    }
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 2,
    });
    let (irq_st, core) = chan.on_nhi_irq_targeted(&sink, 0);
    assert!(irq_st.tx_done);
    assert_eq!(core, Some(4));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    let summary = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(summary.completed_count, 1);
    assert_eq!(summary.freed_cow_pages, 1);
}

#[test]
fn usb4_iommu_isolation_and_live_nhi_mmio_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();

    let dom_a = domain_cfg(41, 9200, IommuBackendKind::AmdVi);
    let dom_b = domain_cfg(42, 9300, IommuBackendKind::AppleDart);

    let mut chan_a: Usb4ZeroCopyChannel<CoherentDma, TestIommu> = Usb4ZeroCopyChannel::init(
        0,
        Usb4LaneMode::Gen3Symmetric40Gbps,
        dom_a,
        0,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();
    let chan_b: Usb4ZeroCopyChannel<CoherentDma, TestIommu> = Usb4ZeroCopyChannel::init(
        1,
        Usb4LaneMode::Tb5Asymmetric120Tx40Rx,
        dom_b,
        0,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();

    assert_eq!(
        chan_a.authorize_dma_access(9300, dom_a.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::CrossProcessAccessDenied)
    );
    assert_eq!(
        chan_a.authorize_dma_access(9200, dom_b.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::DomainMismatch)
    );
    assert_eq!(
        chan_a.authorize_dma_access(9200, dom_a.domain_id, chan_b.inner.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::IovaOutOfDomain)
    );

    // NHI TX/RX options live at 0x19800 / 0x29800, so allocate a 0x30000-byte aligned MMIO region.
    #[repr(align(4096))]
    struct NhiMmio([u8; 0x30000]);
    let mut mmio = Box::new(NhiMmio([0; 0x30000]));
    let mmio_base = mmio.0.as_mut_ptr() as u64;

    assert_eq!(chan_a.inner.transport_mode(), ZcTransportMode::DetachedMock);
    chan_a.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(
        chan_a.inner.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    assert_eq!(chan_a.inner.state(), ZcChannelState::LiveBound);

    let (tx_iova, rx_iova) = chan_a.inner.ring_iovas();
    let tx_lo = unsafe { core::ptr::read_volatile((mmio_base + NHI_REG_TX_RING_BASE as u64) as *const u32) };
    let rx_lo = unsafe { core::ptr::read_volatile((mmio_base + NHI_REG_RX_RING_BASE as u64) as *const u32) };
    assert_eq!(tx_lo, (tx_iova & 0xFFFF_FFFF) as u32);
    assert_eq!(rx_lo, (rx_iova & 0xFFFF_FFFF) as u32);

    chan_a.quiesce().unwrap();
    assert_eq!(chan_a.inner.state(), ZcChannelState::Quiesced);
    chan_a.detach_to_mock().unwrap();
    assert_eq!(chan_a.inner.transport_mode(), ZcTransportMode::DetachedMock);
}
