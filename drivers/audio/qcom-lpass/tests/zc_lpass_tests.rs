use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_qcom_lpass::{
    LPASS_ZC_RING_LEN, LpassConsentStatus, LpassZcError, LpassZcRxDesc, LpassZcTxDesc,
    LpassZeroCopyChannel,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZC_USER_RO_FLAGS,
    ZC_USER_RW_FLAGS, ZcChannelState, ZcDmaError, ZcIrqWakeSink, ZcTransportMode,
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageSize, PageTable, PhysAddr,
    VirtAddr,
};
use std::collections::BTreeMap;

const LPAIF_RDMA_PER_DONE: u32 = 1 << 0;
const LPAIF_WRDMA_PER_DONE: u32 = 1 << 3;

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

struct LpassWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl LpassWakeSink {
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

impl IrqWakeSink for LpassWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for LpassWakeSink {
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
        iova_base: 0x3000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((LPASS_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend: IommuBackendKind::ArmSmmuV3,
    }
}

#[test]
fn lpass_dmic_consent_gate_and_zero_copy_capture_page_flip() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let domain = domain_cfg(10, 6100);
    let mut chan: LpassZeroCopyChannel<CoherentDma, TestIommu> =
        LpassZeroCopyChannel::init(domain, 0, &mut alloc, &mut iommu, 4).unwrap();

    let user_va = VirtAddr::new(0x0000_7000_0000);
    let old_pa = alloc.alloc_frame().unwrap();
    pt.map(user_va, old_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    assert_eq!(
        chan.poll_capture_to_vmo_page(6100, user_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu),
        Err(LpassZcError::MicNotArmed)
    );
    assert_eq!(
        chan.bind_capture_with_consent(LpassConsentStatus::Pending),
        Err(LpassZcError::MicConsentRequired)
    );
    assert_eq!(
        chan.bind_capture_with_consent(LpassConsentStatus::Denied),
        Err(LpassZcError::MicConsentDenied)
    );

    chan.bind_capture_with_consent(LpassConsentStatus::Approved { consent_epoch: 3 })
        .unwrap();

    let rx_iova_0 = chan.inner.rx_slot_iova(0);
    let orig_rx_pa = chan.inner.rx_slot_phys(0).unwrap();
    let dmic_pcm = b"LPASS-WRDMA-ZERO-COPY-AUDIO-SAMPLES";
    unsafe {
        core::ptr::copy_nonoverlapping(dmic_pcm.as_ptr(), orig_rx_pa.as_u64() as *mut u8, dmic_pcm.len());
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut LpassZcRxDesc, LPASS_ZC_RING_LEN);
        assert_eq!(rx_ring[0].buf_iova, rx_iova_0);
        rx_ring[0].bytes = dmic_pcm.len() as u16;
        rx_ring[0].done = true;
    }

    let comp = chan
        .poll_capture_to_vmo_page(6100, user_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .expect("WRDMA capture completed");
    assert_eq!(comp.bytes_copied, 0);
    assert_eq!(comp.phys_addr, orig_rx_pa);
    assert_eq!(pt.translate(user_va), Some(orig_rx_pa));

    let sink = LpassWakeSink::new(6);
    chan.enable_interrupts();
    chan.inner
        .hw
        .inject_detached_irq(LPAIF_RDMA_PER_DONE | LPAIF_WRDMA_PER_DONE);
    let (st, core) = chan.on_period_irq_targeted(&sink, 1);
    assert!(st.rx_ready);
    assert!(st.tx_done);
    assert_eq!(core, Some(6));
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);
}

#[test]
fn lpass_rdma_cow_pin_iommu_isolation_and_live_mmio_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let domain = domain_cfg(11, 6200);
    let mut chan: LpassZeroCopyChannel<CoherentDma, TestIommu> =
        LpassZeroCopyChannel::init(domain, 0, &mut alloc, &mut iommu, 2).unwrap();

    let user_va = VirtAddr::new(0x0000_7010_0000);
    let orig_pa = alloc.alloc_frame().unwrap();
    let playback = b"LPASS-RDMA-COW-PINNED-PCM-BUFFER";
    unsafe {
        core::ptr::copy_nonoverlapping(playback.as_ptr(), orig_pa.as_u64() as *mut u8, playback.len());
    }
    pt.map(user_va, orig_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .submit_playback_vmo_cow_pin(6200, user_va, 0, playback.len(), 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sub.bytes_copied, 0);
    assert_eq!(pt.flags_of(user_va), Some(ZC_USER_RO_FLAGS));
    assert_eq!(iommu.translate(domain.domain_id, sub.slot_iova, true), Err(HalError::Unsupported));

    let cow = chan
        .handle_playback_cow_fault(6200, user_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, orig_pa);
    unsafe {
        core::ptr::write_bytes(cow.new_writable_pa.as_u64() as *mut u8, 0x5A, playback.len());
    }
    let dma_view = unsafe { core::slice::from_raw_parts(orig_pa.as_u64() as *const u8, playback.len()) };
    assert_eq!(dma_view, playback);

    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut LpassZcTxDesc, LPASS_ZC_RING_LEN);
        tx_ring[sub.slot_idx].done = true;
    }
    let summary = chan
        .reclaim_playback_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(summary.completed_count, 1);
    assert_eq!(summary.freed_cow_pages, 1);

    // IOMMU cross-process rejection.
    assert_eq!(
        chan.authorize_dma_access(6201, domain.domain_id, chan.inner.rx_slot_iova(0), 64, true),
        Err(LpassZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );

    // Live LPAIF MMIO transitions (use 64 KiB aligned buffer for LPAIF registers).
    #[repr(align(4096))]
    struct LpaifMmio([u8; 0x10000]);
    let mut mmio = Box::new(LpaifMmio([0; 0x10000]));
    let mmio_base = mmio.0.as_mut_ptr() as u64;
    assert_eq!(chan.inner.transport_mode(), ZcTransportMode::DetachedMock);
    chan.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(
        chan.inner.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    assert_eq!(chan.inner.state(), ZcChannelState::LiveBound);
    chan.enable_interrupts();
    assert!(mmio.0.iter().any(|&b| b != 0));
    chan.quiesce().unwrap();
    assert_eq!(chan.inner.state(), ZcChannelState::Quiesced);
    chan.detach_to_mock().unwrap();
    assert_eq!(chan.inner.transport_mode(), ZcTransportMode::DetachedMock);
}
