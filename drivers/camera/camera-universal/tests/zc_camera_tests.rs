use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_camera_universal::{
    CAMERA_ZC_RING_LEN, CameraConsentStatus, CameraPixelFormat, CameraZcError, CameraZcRxDesc,
    CameraZcTransport, CameraZeroCopyChannel,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZC_USER_RW_FLAGS,
    ZcChannelState, ZcDmaError, ZcIrqStatus, ZcIrqWakeSink, ZcTransportMode,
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

struct CameraWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
}

impl CameraWakeSink {
    fn new(core: u32) -> Self {
        Self {
            core,
            rx_wakes: AtomicUsize::new(0),
            last_core: AtomicU32::new(u32::MAX),
            last_rx: AtomicU16::new(0),
        }
    }
}

impl IrqWakeSink for CameraWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {}
}

impl ZcIrqWakeSink for CameraWakeSink {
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

fn domain_cfg(domain_id: u32, owner_pid: u32, backend: IommuBackendKind) -> IovaDomainConfig {
    IovaDomainConfig {
        domain_id,
        owner_pid,
        iova_base: 0x4000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((CAMERA_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend,
    }
}

#[test]
fn camera_apple_isp_consent_gate_and_nv12_zero_copy_window_vmo_page_flip() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let domain = domain_cfg(20, 7100, IommuBackendKind::AppleDart);
    let mut chan: CameraZeroCopyChannel<CoherentDma, TestIommu> = CameraZeroCopyChannel::init(
        CameraZcTransport::AppleIspRtkit { sensor_idx: 0 },
        CameraPixelFormat::Nv12,
        1920,
        1080,
        domain,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    let window_vmo_va = VirtAddr::new(0x0000_7200_0000);
    let old_window_pa = alloc.alloc_frame().unwrap();
    pt.map(window_vmo_va, old_window_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    // Never silently auto-approved: camera stream blocked until explicit consent.
    assert!(!chan.is_camera_authorized());
    assert_eq!(
        chan.poll_frame_to_vmo(7100, window_vmo_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu),
        Err(CameraZcError::StreamNotAuthorized)
    );
    assert_eq!(
        chan.open_stream_with_consent(CameraConsentStatus::Pending),
        Err(CameraZcError::CameraConsentRequired)
    );
    assert_eq!(
        chan.open_stream_with_consent(CameraConsentStatus::Denied),
        Err(CameraZcError::CameraConsentDenied)
    );

    chan.open_stream_with_consent(CameraConsentStatus::Approved { consent_epoch: 12 })
        .unwrap();
    assert!(chan.is_camera_authorized());

    // Simulate Apple ISP DMA writing NV12 frame straight into RX slot 0.
    let rx_iova_0 = chan.inner.rx_slot_iova(0);
    let orig_rx_pa = chan.inner.rx_slot_phys(0).unwrap();
    assert_eq!(iommu.translate(domain.domain_id, rx_iova_0, true).unwrap(), orig_rx_pa);

    let nv12_header = b"APPLE-ISP-NV12-SURFACE-FRAME-42";
    unsafe {
        core::ptr::copy_nonoverlapping(nv12_header.as_ptr(), orig_rx_pa.as_u64() as *mut u8, nv12_header.len());
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut CameraZcRxDesc, CAMERA_ZC_RING_LEN);
        assert_eq!(rx_ring[0].surface_iova, rx_iova_0);
        rx_ring[0].bytes_used = nv12_header.len() as u16;
        rx_ring[0].frame_seq = 42;
        rx_ring[0].done = true;
    }

    let frame = chan
        .poll_frame_to_vmo(7100, window_vmo_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .expect("NV12 frame page-flipped into compositor DfWindowHandle VMO");
    assert_eq!(frame.dma.bytes_copied, 0);
    assert_eq!(frame.dma.phys_addr, orig_rx_pa);
    assert_eq!(frame.pixel_format, CameraPixelFormat::Nv12);
    assert_eq!(frame.width, 1920);
    assert_eq!(frame.height, 1080);
    assert_eq!(frame.frame_seq, 42);
    assert_eq!(pt.translate(window_vmo_va), Some(orig_rx_pa));

    // Replenished RX slot is fresh and zeroed.
    let fresh_rx_pa = chan.inner.rx_slot_phys(0).unwrap();
    assert_ne!(fresh_rx_pa, orig_rx_pa);
    let fresh_bytes = unsafe { core::slice::from_raw_parts(fresh_rx_pa.as_u64() as *const u8, ZC_PAGE_SIZE) };
    assert!(fresh_bytes.iter().all(|&b| b == 0));

    // Frame-ready IRQ wakes compositor waiter without busy-spin.
    let sink = CameraWakeSink::new(2);
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: true,
        tx_done: false,
        iommu_fault: false,
        raw_cause: 1,
    });
    assert_eq!(chan.on_frame_irq_targeted(&sink, 0).1, None);
    chan.enable_interrupts();
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: true,
        tx_done: false,
        iommu_fault: false,
        raw_cause: 1,
    });
    let (irq_st, target_core) = chan.on_frame_irq_targeted(&sink, 1);
    assert!(irq_st.rx_ready);
    assert_eq!(target_core, Some(2));
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);

    // Revoking consent immediately halts stream reads.
    chan.revoke_camera_consent();
    assert_eq!(
        chan.poll_frame_to_vmo(7100, window_vmo_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu),
        Err(CameraZcError::StreamNotAuthorized)
    );
}

#[test]
fn camera_spectra_uvc_iommu_isolation_and_live_mmio_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let dom_spectra = domain_cfg(21, 7200, IommuBackendKind::ArmSmmuV3);
    let dom_uvc = domain_cfg(22, 7300, IommuBackendKind::AmdVi);

    let mut spectra: CameraZeroCopyChannel<CoherentDma, TestIommu> = CameraZeroCopyChannel::init(
        CameraZcTransport::QcomSpectra { sensor_idx: 0 },
        CameraPixelFormat::Bgra8888,
        1280,
        720,
        dom_spectra,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    let mut uvc: CameraZeroCopyChannel<CoherentDma, TestIommu> = CameraZeroCopyChannel::init(
        CameraZcTransport::UsbUvc { endpoint: 0x81 },
        CameraPixelFormat::Bgra8888,
        1280,
        720,
        dom_uvc,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();

    // IOMMU isolation rejects cross-PID, domain mismatch, and cross-channel IOVAs.
    assert_eq!(
        spectra.authorize_dma_access(7300, dom_spectra.domain_id, spectra.inner.rx_slot_iova(0), 64, true),
        Err(CameraZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    assert_eq!(
        spectra.authorize_dma_access(7200, dom_uvc.domain_id, spectra.inner.rx_slot_iova(0), 64, true),
        Err(CameraZcError::Dma(ZcDmaError::DomainMismatch))
    );
    assert_eq!(
        spectra.authorize_dma_access(7200, dom_spectra.domain_id, uvc.inner.rx_slot_iova(0), 64, true),
        Err(CameraZcError::Dma(ZcDmaError::IovaOutOfDomain))
    );

    // USB UVC zero-copy BGRA page-flip with approved consent.
    let uvc_va = VirtAddr::new(0x0000_7300_0000);
    let old_uvc_pa = alloc.alloc_frame().unwrap();
    pt.map(uvc_va, old_uvc_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    uvc.open_stream_with_consent(CameraConsentStatus::Approved { consent_epoch: 1 })
        .unwrap();
    let uvc_pa0 = uvc.inner.rx_slot_phys(0).unwrap();
    unsafe {
        let (_, rx_ring_virt) = uvc.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut CameraZcRxDesc, CAMERA_ZC_RING_LEN);
        rx_ring[0].bytes_used = 512;
        rx_ring[0].frame_seq = 1;
        rx_ring[0].done = true;
    }
    let uvc_comp = uvc
        .poll_frame_to_vmo(7300, uvc_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .unwrap();
    assert_eq!(uvc_comp.dma.bytes_copied, 0);
    assert_eq!(uvc_comp.dma.phys_addr, uvc_pa0);

    // Live MMIO vs detached transitions on QcomSpectra (needs 0x50000-byte MMIO buffer).
    #[repr(align(4096))]
    struct SpectraMmio([u8; 0x50000]);
    let mut spectra_mmio = Box::new(SpectraMmio([0; 0x50000]));
    let spectra_mmio_base = spectra_mmio.0.as_mut_ptr() as u64;
    assert_eq!(spectra.inner.transport_mode(), ZcTransportMode::DetachedMock);
    spectra.bind_live_mmio(spectra_mmio_base).unwrap();
    assert_eq!(
        spectra.inner.transport_mode(),
        ZcTransportMode::LiveMmio {
            mmio_base: spectra_mmio_base
        }
    );
    assert_eq!(spectra.inner.state(), ZcChannelState::LiveBound);
    spectra.enable_interrupts();
    assert!(spectra_mmio.0.iter().any(|&b| b != 0));
    spectra.quiesce().unwrap();
    assert_eq!(spectra.inner.state(), ZcChannelState::Quiesced);
    spectra.detach_to_mock().unwrap();
    assert_eq!(spectra.inner.transport_mode(), ZcTransportMode::DetachedMock);

    // Live MMIO transition on AppleIspRtkit (4 KiB MMIO buffer, A2I_CONTROL == 0 so send succeeds).
    let mut apple_mmio = Box::new(AlignedPage([0; 4096]));
    let apple_mmio_base = apple_mmio.0.as_mut_ptr() as u64;
    let mut apple_isp: CameraZeroCopyChannel<CoherentDma, TestIommu> = CameraZeroCopyChannel::init(
        CameraZcTransport::AppleIspRtkit { sensor_idx: 1 },
        CameraPixelFormat::Nv12,
        640,
        480,
        domain_cfg(23, 7400, IommuBackendKind::AppleDart),
        0,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();
    apple_isp.bind_live_mmio(apple_mmio_base).unwrap();
    assert_eq!(
        apple_isp.inner.transport_mode(),
        ZcTransportMode::LiveMmio {
            mmio_base: apple_mmio_base
        }
    );
    apple_isp.detach_to_mock().unwrap();
    assert_eq!(apple_isp.inner.transport_mode(), ZcTransportMode::DetachedMock);
}
