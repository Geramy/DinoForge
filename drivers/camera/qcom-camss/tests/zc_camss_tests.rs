use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_qcom_camss::csiphy::{
    CSID_RDI_IRQ_EOF, CSID_RDI0_IRQ_CLEAR, CSID_RDI0_IRQ_STATUS, TfeCsidIndex,
};
use drv_qcom_camss::{
    CAMSS_ZC_RING_LEN, CamssConsentStatus, CamssFrameFormat, CamssZcError, CamssZcRxDesc,
    CamssZeroCopyChannel,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZC_USER_RW_FLAGS,
    ZcChannelState, ZcDmaError, ZcIrqWakeSink, ZcTransportMode,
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

struct CamssWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
}

impl CamssWakeSink {
    fn new(core: u32) -> Self {
        Self {
            core,
            rx_wakes: AtomicUsize::new(0),
            last_core: AtomicU32::new(u32::MAX),
            last_rx: AtomicU16::new(0),
        }
    }
}

impl IrqWakeSink for CamssWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {}
}

impl ZcIrqWakeSink for CamssWakeSink {
    fn select_soonest_release_core(&self, _channel_id: usize, _owner_pid: u32) -> Option<u32> {
        Some(self.core)
    }

    fn on_zc_completion(&self, hint: WakeTargetHint) {
        self.last_core.store(
            hint.soonest_release_core.unwrap_or(u32::MAX),
            Ordering::Release,
        );
        self.last_rx.store(hint.rx_completed, Ordering::Release);
        if hint.rx_completed > 0 {
            self.wake_rx_waiters(hint.channel_id);
        }
    }
}

fn domain_cfg(domain_id: u32, owner_pid: u32) -> IovaDomainConfig {
    IovaDomainConfig {
        domain_id,
        owner_pid,
        iova_base: 0x5000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((CAMSS_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend: IommuBackendKind::ArmSmmuV3,
    }
}

#[test]
fn camss_consent_gate_zero_copy_nv12_raw10_page_flip_and_eof_irq_wakeup() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let domain = domain_cfg(30, 8100);
    let mut chan: CamssZeroCopyChannel<CoherentDma, TestIommu> = CamssZeroCopyChannel::init(
        TfeCsidIndex::Csid0,
        CamssFrameFormat::Raw10,
        4032,
        3024,
        domain,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    let vmo_va = VirtAddr::new(0x0000_7400_0000);
    let old_pa = alloc.alloc_frame().unwrap();
    pt.map(vmo_va, old_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    assert_eq!(
        chan.poll_frame_to_vmo(8100, vmo_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu),
        Err(CamssZcError::StreamNotAuthorized)
    );
    assert_eq!(
        chan.open_capture_with_consent(CamssConsentStatus::Pending),
        Err(CamssZcError::CameraConsentRequired)
    );
    assert_eq!(
        chan.open_capture_with_consent(CamssConsentStatus::Denied),
        Err(CamssZcError::CameraConsentDenied)
    );

    chan.open_capture_with_consent(CamssConsentStatus::Approved { consent_epoch: 5 })
        .unwrap();

    let rx_iova_0 = chan.inner.rx_slot_iova(0);
    let orig_rx_pa = chan.inner.rx_slot_phys(0).unwrap();
    assert_eq!(iommu.translate(domain.domain_id, rx_iova_0, true).unwrap(), orig_rx_pa);

    let raw10_payload = b"CAMSS-RDI0-RAW10-FRAME-ZERO-COPY";
    unsafe {
        core::ptr::copy_nonoverlapping(raw10_payload.as_ptr(), orig_rx_pa.as_u64() as *mut u8, raw10_payload.len());
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut CamssZcRxDesc, CAMSS_ZC_RING_LEN);
        assert_eq!(rx_ring[0].frame_iova, rx_iova_0);
        rx_ring[0].bytes_used = raw10_payload.len() as u16;
        rx_ring[0].frame_seq = 9;
        rx_ring[0].done = true;
    }

    let comp = chan
        .poll_frame_to_vmo(8100, vmo_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .expect("RAW10 frame flipped into user VMO");
    assert_eq!(comp.dma.bytes_copied, 0);
    assert_eq!(comp.dma.phys_addr, orig_rx_pa);
    assert_eq!(pt.translate(vmo_va), Some(orig_rx_pa));

    let fresh_pa = chan.inner.rx_slot_phys(0).unwrap();
    assert_ne!(fresh_pa, orig_rx_pa);
    let fresh_bytes = unsafe { core::slice::from_raw_parts(fresh_pa.as_u64() as *const u8, ZC_PAGE_SIZE) };
    assert!(fresh_bytes.iter().all(|&b| b == 0));

    let sink = CamssWakeSink::new(7);
    chan.inner.hw.inject_detached_eof();
    assert_eq!(chan.on_eof_irq_targeted(&sink, 0).1, None);
    chan.enable_interrupts();
    chan.inner.hw.inject_detached_eof();
    let (irq_st, target_core) = chan.on_eof_irq_targeted(&sink, 2);
    assert!(irq_st.rx_ready);
    assert_eq!(target_core, Some(7));
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);
}

#[test]
fn camss_iommu_isolation_and_live_csid_mmio_vs_detached_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();

    let dom_a = domain_cfg(31, 8200);
    let dom_b = domain_cfg(32, 8300);

    let mut chan_a: CamssZeroCopyChannel<CoherentDma, TestIommu> = CamssZeroCopyChannel::init(
        TfeCsidIndex::Csid1,
        CamssFrameFormat::Nv12,
        1920,
        1080,
        dom_a,
        0,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();
    let chan_b: CamssZeroCopyChannel<CoherentDma, TestIommu> = CamssZeroCopyChannel::init(
        TfeCsidIndex::Csid2,
        CamssFrameFormat::Bgra8888,
        1920,
        1080,
        dom_b,
        0,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();

    assert_eq!(
        chan_a.authorize_dma_access(8300, dom_a.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(CamssZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    assert_eq!(
        chan_a.authorize_dma_access(8200, dom_b.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(CamssZcError::Dma(ZcDmaError::DomainMismatch))
    );
    assert_eq!(
        chan_a.authorize_dma_access(8200, dom_a.domain_id, chan_b.inner.rx_slot_iova(0), 64, true),
        Err(CamssZcError::Dma(ZcDmaError::IovaOutOfDomain))
    );

    // Live CSID MMIO binding + EOF IRQ status/clear cycle.
    let mut mmio_page = Box::new(AlignedPage([0; 4096]));
    let mmio_base = mmio_page.0.as_mut_ptr() as u64;
    assert_eq!(chan_a.inner.transport_mode(), ZcTransportMode::DetachedMock);
    chan_a.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(
        chan_a.inner.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    assert_eq!(chan_a.inner.state(), ZcChannelState::LiveBound);
    chan_a.enable_interrupts();

    // Simulate CSID hardware asserting CSID_RDI_IRQ_EOF in CSID_RDI0_IRQ_STATUS.
    unsafe {
        core::ptr::write_volatile(
            (mmio_base + CSID_RDI0_IRQ_STATUS as u64) as *mut u32,
            CSID_RDI_IRQ_EOF,
        );
    }
    let sink = CamssWakeSink::new(1);
    let (st, core) = chan_a.on_eof_irq_targeted(&sink, 0);
    assert!(st.rx_ready);
    assert_eq!(core, Some(1));
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);

    let cleared = unsafe { core::ptr::read_volatile((mmio_base + CSID_RDI0_IRQ_CLEAR as u64) as *const u32) };
    assert_eq!(cleared & CSID_RDI_IRQ_EOF, CSID_RDI_IRQ_EOF);

    chan_a.quiesce().unwrap();
    assert_eq!(chan_a.inner.state(), ZcChannelState::Quiesced);
    chan_a.detach_to_mock().unwrap();
    assert_eq!(chan_a.inner.transport_mode(), ZcTransportMode::DetachedMock);
}
