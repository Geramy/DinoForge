use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_audio_universal::devices::intel_hda::{HDA_REG_INTCTL, INTCTL_CIE, INTCTL_GIE, SD_BDPL, hda_sd_offset};
use drv_audio_universal::{
    AUDIO_ZC_RING_LEN, AudioConsentStatus, AudioZcError, AudioZcRxDesc, AudioZcTransport,
    AudioZcTxDesc, AudioZeroCopyChannel,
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
    deallocs: usize,
}

impl TestAlloc {
    fn new(pages: &mut [AlignedPage]) -> Self {
        Self {
            base: pages.as_mut_ptr() as u64,
            cap: pages.len(),
            free_stack: Vec::new(),
            next: 0,
            deallocs: 0,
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
        self.deallocs += 1;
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

struct MockAudioWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl MockAudioWakeSink {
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

impl IrqWakeSink for MockAudioWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for MockAudioWakeSink {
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
        iova_base: 0x2000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((AUDIO_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend,
    }
}

#[test]
fn audio_mic_capture_strictly_gated_by_consent_and_page_flips_zero_copy() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let domain = domain_cfg(1, 4100, IommuBackendKind::AmdVi);
    let mut chan: AudioZeroCopyChannel<CoherentDma, TestIommu> = AudioZeroCopyChannel::init(
        AudioZcTransport::IntelHda { stream_idx: 1 },
        48_000,
        2,
        domain,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    let user_va = VirtAddr::new(0x0000_7000_0000);
    let old_user_pa = alloc.alloc_frame().unwrap();
    pt.map(user_va, old_user_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    // Never silently auto-approved: capture fails before explicit consent.
    assert!(!chan.is_mic_capture_authorized());
    assert_eq!(
        chan.poll_capture_to_vmo_page(4100, user_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu),
        Err(AudioZcError::MicNotArmed)
    );
    assert_eq!(
        chan.bind_capture_with_consent(AudioConsentStatus::Pending),
        Err(AudioZcError::MicConsentRequired)
    );
    assert_eq!(
        chan.bind_capture_with_consent(AudioConsentStatus::Denied),
        Err(AudioZcError::MicConsentDenied)
    );
    assert!(!chan.is_mic_capture_authorized());

    // Explicit approval arms capture.
    chan.bind_capture_with_consent(AudioConsentStatus::Approved { consent_epoch: 7 })
        .unwrap();
    assert!(chan.is_mic_capture_authorized());

    // Simulate HDA period DMA write into RX slot 0 via IOMMU.
    let rx_iova_0 = chan.inner.rx_slot_iova(0);
    let orig_rx_pa = chan.inner.rx_slot_phys(0).unwrap();
    assert_eq!(iommu.translate(domain.domain_id, rx_iova_0, true).unwrap(), orig_rx_pa);

    let pcm_samples: [u8; 16] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 9, 10, 11, 12, 13, 14, 15, 16];
    unsafe {
        core::ptr::copy_nonoverlapping(pcm_samples.as_ptr(), orig_rx_pa.as_u64() as *mut u8, pcm_samples.len());
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut AudioZcRxDesc, AUDIO_ZC_RING_LEN);
        assert_eq!(rx_ring[0].bdl.addr, rx_iova_0);
        assert_eq!(rx_ring[0].bdl.ioc, 1);
        rx_ring[0].period_frames = 4;
        rx_ring[0].done = true;
    }

    let comp = chan
        .poll_capture_to_vmo_page(4100, user_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .expect("capture period ready");
    assert_eq!(comp.bytes_copied, 0);
    assert_eq!(comp.phys_addr, orig_rx_pa);
    assert_eq!(comp.replaced_user_pa, Some(old_user_pa));
    assert_eq!(pt.translate(user_va), Some(orig_rx_pa));

    let fresh_rx_pa = chan.inner.rx_slot_phys(0).unwrap();
    assert_ne!(fresh_rx_pa, orig_rx_pa);
    let fresh_bytes = unsafe { core::slice::from_raw_parts(fresh_rx_pa.as_u64() as *const u8, ZC_PAGE_SIZE) };
    assert!(fresh_bytes.iter().all(|&b| b == 0));

    // Revoking consent immediately disables microphone capture again.
    chan.revoke_capture_consent();
    assert!(!chan.is_mic_capture_authorized());
    assert_eq!(
        chan.poll_capture_to_vmo_page(4100, user_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu),
        Err(AudioZcError::MicNotArmed)
    );
}

#[test]
fn audio_playback_tx_cow_pin_concurrent_mutation_safe_and_period_irq_wakes() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let domain = domain_cfg(2, 4200, IommuBackendKind::AppleDart);
    let mut chan: AudioZeroCopyChannel<CoherentDma, TestIommu> = AudioZeroCopyChannel::init(
        AudioZcTransport::AppleMca,
        96_000,
        2,
        domain,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();

    let user_va = VirtAddr::new(0x0000_7010_0000);
    let orig_pa = alloc.alloc_frame().unwrap();
    let pcm_frame = b"AUDIO-PCM-ZERO-COPY-TX-FRAME-1234";
    unsafe {
        core::ptr::copy_nonoverlapping(pcm_frame.as_ptr(), orig_pa.as_u64() as *mut u8, pcm_frame.len());
    }
    pt.map(user_va, orig_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .submit_playback_vmo_cow_pin(4200, user_va, 0, pcm_frame.len(), 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sub.bytes_copied, 0);
    assert_eq!(pt.flags_of(user_va), Some(ZC_USER_RO_FLAGS));
    assert_eq!(iommu.translate(domain.domain_id, sub.slot_iova, true), Err(HalError::Unsupported));

    // User mutates audio buffer concurrently -> COW splits page while DMA keeps reading original.
    let cow = chan
        .handle_playback_cow_fault(4200, user_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, orig_pa);
    unsafe {
        core::ptr::write_bytes(cow.new_writable_pa.as_u64() as *mut u8, 0xEE, pcm_frame.len());
    }
    let dma_slice = unsafe { core::slice::from_raw_parts(orig_pa.as_u64() as *const u8, pcm_frame.len()) };
    assert_eq!(dma_slice, pcm_frame);

    // Period IRQ wakeup via ZcIrqWakeSink (without busy-spin).
    let sink = MockAudioWakeSink::new(3);
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 1,
    });
    assert_eq!(chan.on_period_irq_targeted(&sink, 0).1, None);

    chan.enable_interrupts();
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut AudioZcTxDesc, AUDIO_ZC_RING_LEN);
        assert_eq!(tx_ring[sub.slot_idx].bdl.addr, sub.slot_iova);
        assert_eq!(tx_ring[sub.slot_idx].bdl.len, pcm_frame.len() as u32);
        tx_ring[sub.slot_idx].done = true;
    }
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 1,
    });
    let (irq_st, target_core) = chan.on_period_irq_targeted(&sink, 4);
    assert!(irq_st.tx_done);
    assert_eq!(target_core, Some(3));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    let summary = chan
        .reclaim_playback_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(summary.completed_count, 1);
    assert_eq!(summary.freed_cow_pages, 1);
    assert_eq!(chan.inner.tx_in_flight(), 0);
}

#[test]
fn audio_iommu_isolation_and_live_mmio_vs_detached_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();

    let dom_a = domain_cfg(3, 5001, IommuBackendKind::ArmSmmuV3);
    let dom_b = domain_cfg(4, 5002, IommuBackendKind::AmdVi);

    let mut chan_a: AudioZeroCopyChannel<CoherentDma, TestIommu> = AudioZeroCopyChannel::init(
        AudioZcTransport::IntelHda { stream_idx: 2 },
        48_000,
        2,
        dom_a,
        0,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();
    let chan_b: AudioZeroCopyChannel<CoherentDma, TestIommu> = AudioZeroCopyChannel::init(
        AudioZcTransport::TegraAlc5639,
        48_000,
        2,
        dom_b,
        0,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();

    // Cross-process & out-of-domain checks.
    assert_eq!(
        chan_a.authorize_dma_access(5002, dom_a.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(AudioZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    assert_eq!(
        chan_a.authorize_dma_access(5001, dom_b.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(AudioZcError::Dma(ZcDmaError::DomainMismatch))
    );
    assert_eq!(
        chan_a.authorize_dma_access(5001, dom_a.domain_id, chan_b.inner.rx_slot_iova(0), 64, true),
        Err(AudioZcError::Dma(ZcDmaError::IovaOutOfDomain))
    );

    // Bind live HDA MMIO and verify real register writes.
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
    let intctl = unsafe { core::ptr::read_volatile((mmio_base + HDA_REG_INTCTL as u64) as *const u32) };
    assert_eq!(intctl & (INTCTL_GIE | INTCTL_CIE), INTCTL_GIE | INTCTL_CIE);

    let sd_bdpl = unsafe { core::ptr::read_volatile((mmio_base + hda_sd_offset(2, SD_BDPL)) as *const u32) };
    assert_eq!(sd_bdpl, (chan_a.inner.ring_iovas().0 & 0xFFFF_FFFF) as u32);

    chan_a.quiesce().unwrap();
    assert_eq!(chan_a.inner.state(), ZcChannelState::Quiesced);
    chan_a.detach_to_mock().unwrap();
    assert_eq!(chan_a.inner.transport_mode(), ZcTransportMode::DetachedMock);
}
