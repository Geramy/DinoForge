use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_tegra_gm20b::regs::{
    NV_PFIFO_RUNLIST, NV_PFIFO_RUNLIST_BASE, NV_PMC_ENABLE, NV_PMC_ENABLE_ALL, NV_USERMODE_DOORBELL,
};
use drv_tegra_gm20b::{
    GM20B_ZC_RING_LEN, Gm20bPeerSource, Gm20bZcError, Gm20bZcRxDesc, Gm20bZcTxDesc,
    TegraGm20bZeroCopyChannel,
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

struct Gm20bWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl Gm20bWakeSink {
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

impl IrqWakeSink for Gm20bWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for Gm20bWakeSink {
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
        iova_base: 0x4000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((GM20B_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend: IommuBackendKind::ArmSmmuV3,
    }
}

#[test]
fn gm20b_unified_gmmu_zero_copy_gpfifo_cow_pin_and_irq_wakeup() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let dom = domain_cfg(40, 8100);
    let mut chan =
        TegraGm20bZeroCopyChannel::<CoherentDma, TestIommu>::init(dom, 0, &mut alloc, &mut iommu, 4)
            .unwrap();

    let vmo_va = VirtAddr::new(0x0000_7300_0000);
    let vmo_pa = alloc.alloc_frame().unwrap();
    let shader_push = b"TEGRA-GM20B-UNIFIED-GPFIFO-ZERO-COPY";
    unsafe {
        core::ptr::copy_nonoverlapping(shader_push.as_ptr(), vmo_pa.as_u64() as *mut u8, shader_push.len());
    }
    pt.map(vmo_va, vmo_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .pin_vmo_to_gmmu_and_submit_gpfifo(
            8100,
            Gm20bPeerSource::NvmeTensorVmo,
            0x0001_0000_0000,
            vmo_va,
            0,
            shader_push.len(),
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub.dma.bytes_copied, 0);
    assert_eq!(sub.host_cpu_bytes_copied, 0);
    assert_eq!(sub.gpfifo.gpu_va(), 0x0001_0000_0000);
    assert_eq!(chan.inner.hw.gmmu_mapping_count(), 1);
    assert_eq!(
        chan.inner.hw.gmmu_mapping(0).unwrap().phys_base,
        vmo_pa
    );
    assert_eq!(pt.flags_of(vmo_va), Some(ZC_USER_RO_FLAGS));
    assert_eq!(
        iommu.translate(dom.domain_id, sub.dma.slot_iova, true),
        Err(HalError::Unsupported)
    );

    let cow = chan
        .handle_tx_cow_fault(8100, vmo_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, vmo_pa);
    unsafe {
        core::ptr::write_bytes(cow.new_writable_pa.as_u64() as *mut u8, 0xBB, shader_push.len());
    }
    let gpu_view = unsafe { core::slice::from_raw_parts(vmo_pa.as_u64() as *const u8, shader_push.len()) };
    assert_eq!(gpu_view, shader_push);

    let sink = Gm20bWakeSink::new(2);
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 1,
    });
    assert_eq!(chan.on_fence_irq_targeted(&sink, 0).1, None);
    chan.enable_interrupts();
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut Gm20bZcTxDesc, GM20B_ZC_RING_LEN);
        tx_ring[sub.dma.slot_idx].done = true;
    }
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 1,
    });
    let (st, core) = chan.on_fence_irq_targeted(&sink, 0);
    assert!(st.tx_done);
    assert_eq!(core, Some(2));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    let summary = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(summary.completed_count, 1);
    assert_eq!(summary.freed_cow_pages, 1);

    // CE output page-flip straight into user VMO (0 CPU copies).
    let out_va = VirtAddr::new(0x0000_7310_0000);
    let old_out_pa = alloc.alloc_frame().unwrap();
    pt.map(out_va, old_out_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let rx_pa0 = chan.inner.rx_slot_phys(0).unwrap();
    unsafe {
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut Gm20bZcRxDesc, GM20B_ZC_RING_LEN);
        rx_ring[0].len = 256;
        rx_ring[0].done = true;
    }
    let comp = chan
        .poll_ce_output_to_vmo(8100, out_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .unwrap();
    assert_eq!(comp.bytes_copied, 0);
    assert_eq!(comp.phys_addr, rx_pa0);
    assert_eq!(pt.translate(out_va), Some(rx_pa0));
}

#[test]
fn gm20b_iommu_isolation_and_live_mmio_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let dom_a = domain_cfg(41, 8200);
    let dom_b = domain_cfg(42, 8300);

    let mut chan_a =
        TegraGm20bZeroCopyChannel::<CoherentDma, TestIommu>::init(dom_a, 0, &mut alloc, &mut iommu, 0)
            .unwrap();
    let chan_b =
        TegraGm20bZeroCopyChannel::<CoherentDma, TestIommu>::init(dom_b, 0, &mut alloc, &mut iommu, 0)
            .unwrap();

    assert_eq!(
        chan_a.authorize_dma_access(8300, dom_a.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(Gm20bZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    assert_eq!(
        chan_a.authorize_dma_access(8200, dom_b.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(Gm20bZcError::Dma(ZcDmaError::DomainMismatch))
    );
    assert_eq!(
        chan_a.authorize_dma_access(8200, dom_a.domain_id, chan_b.inner.rx_slot_iova(0), 64, true),
        Err(Gm20bZcError::Dma(ZcDmaError::IovaOutOfDomain))
    );

    #[repr(align(4096))]
    struct Gm20bMmio([u8; 0x4000]);
    let mut mmio = Box::new(Gm20bMmio([0; 0x4000]));
    let mmio_base = mmio.0.as_mut_ptr() as u64;

    chan_a.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(
        chan_a.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    assert_eq!(chan_a.state(), ZcChannelState::LiveBound);

    let pmc = unsafe { core::ptr::read_volatile((mmio_base + NV_PMC_ENABLE) as *const u32) };
    let rl_base = unsafe { core::ptr::read_volatile((mmio_base + NV_PFIFO_RUNLIST_BASE) as *const u32) };
    let rl = unsafe { core::ptr::read_volatile((mmio_base + NV_PFIFO_RUNLIST) as *const u32) };
    assert_eq!(pmc, NV_PMC_ENABLE_ALL);
    assert_eq!(rl_base, (chan_a.inner.ring_iovas().0 >> 12) as u32);
    assert_ne!(rl, 0);

    let va = VirtAddr::new(0x0000_7320_0000);
    let pa = alloc.alloc_frame().unwrap();
    pt.map(va, pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub = chan_a
        .pin_vmo_to_gmmu_and_submit_gpfifo(
            8200,
            Gm20bPeerSource::NicRxVmo,
            0x0002_0000_0000,
            va,
            0,
            128,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    let db = unsafe { core::ptr::read_volatile((mmio_base + NV_USERMODE_DOORBELL) as *const u32) };
    assert_eq!(db, 1);

    unsafe {
        let (tx_ring_virt, _) = chan_a.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut Gm20bZcTxDesc, GM20B_ZC_RING_LEN);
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
