use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use drv_intel_e1000e::{
    E1000E_ZC_RING_LEN, E1000eFlowConsent, E1000eVppFlowRule, E1000eZcError, E1000eZcRxDesc,
    E1000eZcTxDesc, E1000eZeroCopyChannel,
};
use drv_intel_e1000e::device::{ICR_RXT0, ICR_TXDW, IMS_ENABLE_MASK};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZC_USER_RO_FLAGS,
    ZC_USER_RW_FLAGS, ZcChannelState, ZcDmaError, ZcIrqWakeSink, ZcTransportMode, ZcTxFlags,
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageSize, PageTable, PhysAddr,
    VirtAddr,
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
}

impl TestAlloc {
    fn new(pages: &mut [AlignedPage]) -> Self {
        Self {
            base: pages.as_mut_ptr() as u64,
            cap: pages.len(),
            free: Vec::new(),
            next: 0,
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

struct MockWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
}

impl MockWakeSink {
    fn new(core: u32) -> Self {
        Self {
            core,
            rx_wakes: AtomicUsize::new(0),
            tx_wakes: AtomicUsize::new(0),
            last_core: AtomicU32::new(u32::MAX),
        }
    }
}

impl IrqWakeSink for MockWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }
    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for MockWakeSink {
    fn select_soonest_release_core(&self, _channel_id: usize, _owner_pid: u32) -> Option<u32> {
        Some(self.core)
    }

    fn on_zc_completion(&self, hint: WakeTargetHint) {
        self.last_core
            .store(hint.soonest_release_core.unwrap_or(u32::MAX), Ordering::Release);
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
        iova_base: 0x5000_0000 + (domain_id as u64) * 0x20_0000,
        iova_window_bytes: ((E1000E_ZC_RING_LEN * 2 + 2) * ZC_PAGE_SIZE) as u64,
        backend: IommuBackendKind::AmdVi,
    }
}

fn build_udp_frame(dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total = 14 + 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    pkt[14] = 0x45;
    let ip_len = (20 + 8 + payload.len()) as u16;
    pkt[16..18].copy_from_slice(&ip_len.to_be_bytes());
    pkt[23] = 17; // UDP
    pkt[26..30].copy_from_slice(&[192, 168, 1, 1]);
    pkt[30..34].copy_from_slice(&dst_ip);
    pkt[34..36].copy_from_slice(&12345u16.to_be_bytes());
    pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
    pkt[42..].copy_from_slice(payload);
    pkt
}

#[test]
fn e1000e_hds_rx_page_flip_vpp_fallback_tx_cow_and_irq_wake() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 128];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let dom = domain_cfg(50, 4100);
    let mut chan = E1000eZeroCopyChannel::<CoherentDma, TestIommu>::init(
        [0x02, 0xE1, 0x00, 0x0E, 0x00, 0x01],
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    // Consent gate for VPP 5-tuple rule must never auto-approve.
    let rule = E1000eVppFlowRule {
        rule_id: 1,
        dst_ip: [10, 0, 2, 15],
        dst_port: 5353,
        proto: 17,
        target_queue: 3,
        owner_pid: 4100,
    };
    assert_eq!(
        chan.register_vpp_flow_with_consent(rule, E1000eFlowConsent::Pending),
        Err(E1000eZcError::ConsentRequired)
    );
    chan.register_vpp_flow_with_consent(rule, E1000eFlowConsent::Approved { consent_epoch: 1 })
        .unwrap();

    // Inject RX frame -> HDS splits 42B header into metadata ring and flips 4 KiB page!
    let frame = build_udp_frame([10, 0, 2, 15], 5353, b"E1000E-ZERO-COPY-UDP");
    let rx_iova = chan.inner.rx_slot_iova(0);
    let rx_pa = iommu.translate(dom.domain_id, rx_iova, true).unwrap();
    unsafe {
        core::ptr::copy_nonoverlapping(frame.as_ptr(), rx_pa.as_u64() as *mut u8, frame.len());
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring =
            core::slice::from_raw_parts_mut(rx_ring_virt as *mut E1000eZcRxDesc, E1000E_ZC_RING_LEN);
        rx_ring[0].raw.length = frame.len() as u16;
        rx_ring[0].raw.status = 1;
    }

    let socket_va = VirtAddr::new(0x7100_0000);
    let comp = chan
        .poll_rx_hds_page_flip(
            4100,
            socket_va,
            ZC_USER_RW_FLAGS,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap()
        .expect("e1000e HDS completion expected");
    assert_eq!(comp.dma.bytes_copied, 0);
    assert_eq!(comp.dma.phys_addr, rx_pa);
    assert!(comp.used_vpp_fallback);
    assert_eq!(comp.routed_queue_id, 3);
    assert_eq!(comp.header_meta.hdr_len, 42);
    assert_eq!(comp.header_meta.payload_len, 20);
    assert_eq!(pt.translate(socket_va), Some(rx_pa));

    // TX COW-pin + concurrent write mutation safety + IRQ wake.
    let tx_va = VirtAddr::new(0x7101_0000);
    let tx_pa = alloc.alloc_frame().unwrap();
    let tx_msg = b"E1000E-TX-COW-IMMUTABLE";
    unsafe {
        core::ptr::copy_nonoverlapping(tx_msg.as_ptr(), tx_pa.as_u64() as *mut u8, tx_msg.len());
    }
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .submit_tx_cow_pin(
            4100,
            tx_va,
            0,
            tx_msg.len(),
            ZcTxFlags {
                csum_ip: true,
                csum_l4: true,
                ..ZcTxFlags::default()
            },
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub.bytes_copied, 0);
    assert_eq!(pt.flags_of(tx_va), Some(ZC_USER_RO_FLAGS));

    let cow = chan
        .handle_tx_cow_fault(4100, tx_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, tx_pa);

    let sink = MockWakeSink::new(2);
    chan.enable_interrupts();
    assert_eq!(chan.inner.hw.ims(), IMS_ENABLE_MASK);
    chan.inner.hw.inject_detached_irq(ICR_RXT0 | ICR_TXDW);
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring =
            core::slice::from_raw_parts_mut(tx_ring_virt as *mut E1000eZcTxDesc, E1000E_ZC_RING_LEN);
        tx_ring[sub.slot_idx].raw.status = 1;
    }
    let (st, core) = chan.on_irq_targeted(&sink, 0);
    assert!(st.rx_ready && st.tx_done);
    assert_eq!(core, Some(2));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    let sum = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sum.freed_cow_pages, 1);

    // Live MMIO vs Detached Mock transitions + IOMMU isolation check.
    let mut mmio_bar = vec![0u8; 0x1_0000];
    assert_eq!(chan.state(), ZcChannelState::DetachedActive);
    chan.bind_live_mmio(mmio_bar.as_mut_ptr() as u64).unwrap();
    assert_eq!(chan.state(), ZcChannelState::LiveBound);
    chan.detach_to_mock().unwrap();
    assert_eq!(chan.transport_mode(), ZcTransportMode::DetachedMock);
    assert_eq!(
        chan.inner
            .authorize_dma_access(9999, dom.domain_id, chan.inner.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::CrossProcessAccessDenied)
    );
}
