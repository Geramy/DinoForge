use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_apple_m5_gpu::rtkit::{MBOX_A2I_SEND0, MBOX_I2A_CONTROL, MBOX_I2A_RECV0, MBOX_I2A_RECV1};
use drv_apple_m5_gpu::sku::M5_MAX_40CORE_SKU;
use drv_apple_m5_gpu::uat::AgxUatContext;
use drv_apple_m5_gpu::{
    APPLE_GPU_ZC_RING_LEN, AppleGpuPeerSource, AppleGpuZcError, AppleGpuZcRxDesc,
    AppleGpuZcTxDesc, AppleGpuZeroCopyChannel,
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
        if count == 0 {
            return None;
        }
        // Align 4-page UAT table allocations to 16 KiB boundary cleanly.
        if count == 4 {
            while (self.base + (self.next as u64) * 4096) & 0x3FFF != 0 {
                if self.next >= self.cap {
                    return None;
                }
                self.next += 1;
            }
        }
        if self.next + count > self.cap {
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

struct AppleGpuWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl AppleGpuWakeSink {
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

impl IrqWakeSink for AppleGpuWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for AppleGpuWakeSink {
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
        iova_base: 0x2000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((APPLE_GPU_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend: IommuBackendKind::AppleDart,
    }
}

#[test]
fn apple_m5_gpu_unified_uat_zero_copy_cdm_and_cow_pin() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 160];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let dom = domain_cfg(20, 6100);
    let mut chan = AppleGpuZeroCopyChannel::<CoherentDma, TestIommu>::init(
        M5_MAX_40CORE_SKU,
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    let mut uat = AgxUatContext::new(0, 0, 0);
    uat.bind_physical_tables(&mut alloc, 0).unwrap();

    let nic_va = VirtAddr::new(0x0000_7100_0000);
    let nic_pa = alloc.alloc_frame().unwrap();
    let tensor_data = b"M5-MAX-UNIFIED-NIC-TO-AGX-UAT-ZERO-COPY";
    unsafe {
        core::ptr::copy_nonoverlapping(tensor_data.as_ptr(), nic_pa.as_u64() as *mut u8, tensor_data.len());
    }
    pt.map(nic_va, nic_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .pin_vmo_to_uat_and_submit_cdm(
            6100,
            AppleGpuPeerSource::NicRxVmo,
            &mut uat,
            0x0004_0000_0000,
            nic_va,
            0,
            tensor_data.len(),
            0x0004_0001_0000,
            64,
            256,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub.dma.bytes_copied, 0);
    assert_eq!(sub.host_cpu_bytes_copied, 0);
    assert_eq!(uat.translate(sub.uat_gpuva), Some(nic_pa));
    assert_eq!(pt.flags_of(nic_va), Some(ZC_USER_RO_FLAGS));
    assert_eq!(
        iommu.translate(dom.domain_id, sub.dma.slot_iova, true),
        Err(HalError::Unsupported)
    );

    // Concurrent user mutation triggers COW split; AGX GPU page remains untouched.
    let cow = chan
        .handle_tx_cow_fault(6100, nic_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, nic_pa);
    unsafe {
        core::ptr::write_bytes(cow.new_writable_pa.as_u64() as *mut u8, 0x99, tensor_data.len());
    }
    let gpu_view = unsafe { core::slice::from_raw_parts(nic_pa.as_u64() as *const u8, tensor_data.len()) };
    assert_eq!(gpu_view, tensor_data);

    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut AppleGpuZcTxDesc, APPLE_GPU_ZC_RING_LEN);
        assert_eq!(tx_ring[sub.dma.slot_idx].uat_gpuva, sub.uat_gpuva);
        assert_eq!(tx_ring[sub.dma.slot_idx].stamp_val, sub.stamp_val);
        tx_ring[sub.dma.slot_idx].done = true;
    }
    let summary = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(summary.completed_count, 1);
    assert_eq!(summary.freed_cow_pages, 1);

    // Compute shader output page-flip straight into user VMO (0 CPU copies).
    let out_va = VirtAddr::new(0x0000_7110_0000);
    let old_out_pa = alloc.alloc_frame().unwrap();
    pt.map(out_va, old_out_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let rx_pa0 = chan.inner.rx_slot_phys(0).unwrap();
    unsafe {
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut AppleGpuZcRxDesc, APPLE_GPU_ZC_RING_LEN);
        rx_ring[0].bytes_used = 1024;
        rx_ring[0].stamp_val = sub.stamp_val;
        rx_ring[0].done = true;
    }
    let comp = chan
        .poll_compute_output_to_vmo(6100, out_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .unwrap();
    assert_eq!(comp.bytes_copied, 0);
    assert_eq!(comp.phys_addr, rx_pa0);
    assert_eq!(pt.translate(out_va), Some(rx_pa0));
}

#[test]
fn apple_m5_gpu_iommu_isolation_rtkit_irq_and_live_mmio_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 160];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let dom_a = domain_cfg(21, 6200);
    let dom_b = domain_cfg(22, 6300);

    let mut chan_a = AppleGpuZeroCopyChannel::<CoherentDma, TestIommu>::init(
        M5_MAX_40CORE_SKU,
        dom_a,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    let chan_b = AppleGpuZeroCopyChannel::<CoherentDma, TestIommu>::init(
        M5_MAX_40CORE_SKU,
        dom_b,
        0,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();

    assert_eq!(
        chan_a.authorize_dma_access(6300, dom_a.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(AppleGpuZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    assert_eq!(
        chan_a.authorize_dma_access(6200, dom_b.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(AppleGpuZcError::Dma(ZcDmaError::DomainMismatch))
    );
    assert_eq!(
        chan_a.authorize_dma_access(6200, dom_a.domain_id, chan_b.inner.rx_slot_iova(0), 64, true),
        Err(AppleGpuZcError::Dma(ZcDmaError::IovaOutOfDomain))
    );

    let mut asc_mmio = Box::new(AlignedPage([0; 4096]));
    let mmio_base = asc_mmio.0.as_mut_ptr() as u64;
    chan_a.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(
        chan_a.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    assert_eq!(chan_a.state(), ZcChannelState::LiveBound);

    let mut uat = AgxUatContext::new(0, 0, 0);
    let va = VirtAddr::new(0x0000_7120_0000);
    let pa = alloc.alloc_frame().unwrap();
    pt.map(va, pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub = chan_a
        .pin_vmo_to_uat_and_submit_cdm(
            6200,
            AppleGpuPeerSource::NvmeTensorVmo,
            &mut uat,
            0x0008_0000_0000,
            va,
            0,
            256,
            0x0008_0001_0000,
            32,
            64,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    let send0 = unsafe { core::ptr::read_volatile((mmio_base + MBOX_A2I_SEND0) as *const u64) };
    assert_ne!(send0, 0);

    // RTKit I2A stamp completion wakes CPU waiter via ZcIrqWakeSink without busy-spin.
    let sink = AppleGpuWakeSink::new(1);
    unsafe {
        core::ptr::write_volatile((mmio_base + MBOX_I2A_CONTROL) as *mut u32, 0);
        core::ptr::write_volatile((mmio_base + MBOX_I2A_RECV0) as *mut u64, 0x0300_0000_0000_0001);
        core::ptr::write_volatile((mmio_base + MBOX_I2A_RECV1) as *mut u64, 0x20);
    }
    assert_eq!(chan_a.on_fence_irq_targeted(&sink, 0).1, None);
    chan_a.enable_interrupts();
    let (irq_st, core) = chan_a.on_fence_irq_targeted(&sink, 0);
    assert!(irq_st.tx_done);
    assert_eq!(core, Some(1));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    unsafe {
        let (tx_ring_virt, _) = chan_a.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut AppleGpuZcTxDesc, APPLE_GPU_ZC_RING_LEN);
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
