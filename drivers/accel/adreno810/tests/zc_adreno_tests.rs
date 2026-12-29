use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_adreno810::gmu::{
    RBBM_INT_0_MASK_DEFAULT, REG_CP_RB_WPTR, REG_RBBM_INT_0_MASK, REG_RBBM_INT_0_STATUS,
    REG_RBBM_INT_CLEAR_CMD,
};
use drv_adreno810::profiles::{ADRENO_810_DESC, ADRENO_830_DESC};
use drv_adreno810::smmu::AdrenoSmmu;
use drv_adreno810::{
    ADRENO_ZC_RING_LEN, AdrenoPeerSource, AdrenoZcError, AdrenoZcRxDesc, AdrenoZcTxDesc,
    AdrenoZeroCopyChannel,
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
    hhdm: u64,
    base_pa: u64,
    cap: usize,
    free_stack: Vec<PhysAddr>,
    next: usize,
}

impl TestAlloc {
    fn new(pages: &mut [AlignedPage]) -> Self {
        let virt_base = pages.as_mut_ptr() as u64;
        let base_pa = 0x0010_0000u64;
        Self {
            hhdm: virt_base.wrapping_sub(base_pa),
            base_pa,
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
        let pa = PhysAddr::new(self.base_pa + (self.next as u64) * 4096);
        self.next += 1;
        Some(pa)
    }

    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if count == 0 || self.next + count > self.cap {
            return None;
        }
        let pa = PhysAddr::new(self.base_pa + (self.next as u64) * 4096);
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

struct AdrenoWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl AdrenoWakeSink {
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

impl IrqWakeSink for AdrenoWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for AdrenoWakeSink {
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
        iova_window_bytes: ((ADRENO_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend: IommuBackendKind::ArmSmmuV3,
    }
}

#[test]
fn adreno8xx_unified_smmu_zero_copy_pm4_and_cow_pin() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 128];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let hhdm = alloc.hhdm;
    let dom = domain_cfg(30, 7100);
    let mut chan = AdrenoZeroCopyChannel::<CoherentDma, TestIommu>::init(
        &ADRENO_830_DESC,
        dom,
        hhdm,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    let mut smmu = AdrenoSmmu::new(0, 0, 0, 1);
    smmu.init_context_bank(&mut alloc, hhdm).unwrap();
    assert!(smmu.is_physical_backed());

    let nvme_va = VirtAddr::new(0x0000_7200_0000);
    let nvme_pa = alloc.alloc_frame().unwrap();
    let shader_tensor = b"ADRENO830-SMMU-UNIFIED-NVME-TO-PM4-ZERO-COPY";
    unsafe {
        core::ptr::copy_nonoverlapping(
            shader_tensor.as_ptr(),
            hhdm.wrapping_add(nvme_pa.as_u64()) as *mut u8,
            shader_tensor.len(),
        );
    }
    pt.map(nvme_va, nvme_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .pin_vmo_to_smmu_and_submit_pm4(
            7100,
            AdrenoPeerSource::NvmeTensorVmo,
            &mut smmu,
            0x0000_8000_0000,
            nvme_va,
            0,
            shader_tensor.len(),
            128,
            hhdm,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub.dma.bytes_copied, 0);
    assert_eq!(sub.host_cpu_bytes_copied, 0);
    assert_eq!(smmu.translate(0x0000_8000_0000), Some(nvme_pa));
    assert_eq!(pt.flags_of(nvme_va), Some(ZC_USER_RO_FLAGS));
    assert_eq!(
        iommu.translate(dom.domain_id, sub.dma.slot_iova, true),
        Err(HalError::Unsupported)
    );

    // Concurrent COW split keeps Adreno GPU SMMU page untouched.
    let cow = chan
        .handle_tx_cow_fault(7100, nvme_va, ZC_USER_RW_FLAGS, hhdm, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, nvme_pa);
    unsafe {
        core::ptr::write_bytes(
            hhdm.wrapping_add(cow.new_writable_pa.as_u64()) as *mut u8,
            0x44,
            shader_tensor.len(),
        );
    }
    let gpu_view = unsafe {
        core::slice::from_raw_parts(
            hhdm.wrapping_add(nvme_pa.as_u64()) as *const u8,
            shader_tensor.len(),
        )
    };
    assert_eq!(gpu_view, shader_tensor);

    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut AdrenoZcTxDesc, ADRENO_ZC_RING_LEN);
        assert_eq!(tx_ring[sub.dma.slot_idx].pm4_words[0] >> 28, 0x7);
        tx_ring[sub.dma.slot_idx].done = true;
    }
    let rec = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(rec.completed_count, 1);
    assert_eq!(rec.freed_cow_pages, 1);

    // GPU compute output page-flip straight into user VMO (0 CPU copies).
    let out_va = VirtAddr::new(0x0000_7210_0000);
    let old_out_pa = alloc.alloc_frame().unwrap();
    pt.map(out_va, old_out_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let rx_pa0 = chan.inner.rx_slot_phys(0).unwrap();
    unsafe {
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut AdrenoZcRxDesc, ADRENO_ZC_RING_LEN);
        rx_ring[0].len = 512;
        rx_ring[0].done = true;
    }
    let comp = chan
        .poll_gpu_output_to_vmo(7100, out_va, ZC_USER_RW_FLAGS, hhdm, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .unwrap();
    assert_eq!(comp.bytes_copied, 0);
    assert_eq!(comp.phys_addr, rx_pa0);
    assert_eq!(pt.translate(out_va), Some(rx_pa0));
}

#[test]
fn adreno810_iommu_isolation_rbbm_fence_irq_and_live_mmio_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 128];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();
    let hhdm = alloc.hhdm;

    let dom_a = domain_cfg(31, 7200);
    let dom_b = domain_cfg(32, 7300);

    let mut chan_a = AdrenoZeroCopyChannel::<CoherentDma, TestIommu>::init(
        &ADRENO_810_DESC,
        dom_a,
        hhdm,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    let chan_b = AdrenoZeroCopyChannel::<CoherentDma, TestIommu>::init(
        &ADRENO_830_DESC,
        dom_b,
        hhdm,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();

    assert_eq!(
        chan_a.authorize_dma_access(7300, dom_a.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(AdrenoZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    assert_eq!(
        chan_a.authorize_dma_access(7200, dom_b.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(AdrenoZcError::Dma(ZcDmaError::DomainMismatch))
    );
    assert_eq!(
        chan_a.authorize_dma_access(7200, dom_a.domain_id, chan_b.inner.rx_slot_iova(0), 64, true),
        Err(AdrenoZcError::Dma(ZcDmaError::IovaOutOfDomain))
    );

    #[repr(align(4096))]
    struct KgslMmio([u8; 0x1_0000]);
    let mut mmio = Box::new(KgslMmio([0; 0x1_0000]));
    let mmio_base = mmio.0.as_mut_ptr() as u64;

    chan_a.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(
        chan_a.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    assert_eq!(chan_a.state(), ZcChannelState::LiveBound);

    let mut smmu = AdrenoSmmu::new(0, 0, 0, 1);
    let va = VirtAddr::new(0x0000_7220_0000);
    let pa = alloc.alloc_frame().unwrap();
    pt.map(va, pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub = chan_a
        .pin_vmo_to_smmu_and_submit_pm4(
            7200,
            AdrenoPeerSource::NicRxVmo,
            &mut smmu,
            0x0000_9000_0000,
            va,
            0,
            256,
            64,
            hhdm,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    let wptr = unsafe { core::ptr::read_volatile((mmio_base + REG_CP_RB_WPTR) as *const u32) };
    assert_eq!(wptr, 1);

    // RBBM fence IRQ masked -> silent; unmasked -> wakes CPU task and clears status.
    let sink = AdrenoWakeSink::new(4);
    unsafe {
        core::ptr::write_volatile((mmio_base + REG_RBBM_INT_0_STATUS) as *mut u32, 1 << 20);
    }
    assert_eq!(chan_a.on_fence_irq_targeted(&sink, 0).1, None);
    chan_a.enable_interrupts();
    let mask = unsafe { core::ptr::read_volatile((mmio_base + REG_RBBM_INT_0_MASK) as *const u32) };
    assert_eq!(mask, RBBM_INT_0_MASK_DEFAULT);
    let (st, core) = chan_a.on_fence_irq_targeted(&sink, 0);
    assert!(st.tx_done);
    assert_eq!(core, Some(4));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);
    let cleared = unsafe { core::ptr::read_volatile((mmio_base + REG_RBBM_INT_CLEAR_CMD) as *const u32) };
    assert_eq!(cleared, 1 << 20);

    unsafe {
        let (tx_ring_virt, _) = chan_a.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut AdrenoZcTxDesc, ADRENO_ZC_RING_LEN);
        tx_ring[sub.dma.slot_idx].done = true;
    }
    chan_a
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    chan_a.quiesce().unwrap();
    assert_eq!(chan_a.state(), ZcChannelState::Quiesced);
    chan_a.detach_to_mock().unwrap();
    assert_eq!(chan_a.transport_mode(), ZcTransportMode::DetachedMock);
}
