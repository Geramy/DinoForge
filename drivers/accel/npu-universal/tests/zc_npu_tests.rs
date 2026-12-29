use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_npu_universal::devices::amd_xdna2::{
    ERT_EXECBUF, MPNPU_PUB_FENCE_LO, MPNPU_PUB_SEC_INTR, MPNPU_SRAM_X2I_MAILBOX_0,
};
use drv_npu_universal::devices::apple_ane::{ANE_IRQ_STAT, ANE_IRQ_TQ_DONE, ANE_TQ_ENQUEUE};
use drv_npu_universal::devices::qcom_hexagon::IPCC_SEND_CDSP;
use drv_npu_universal::profiles::{
    AMD_XDNA2_STRIX_HALO, APPLE_M5_MAX_ANE, QCOM_HEXAGON_V79_SM8750,
};
use drv_npu_universal::{
    NPU_ZC_RING_LEN, NpuPeerMode, NpuPeerSource, NpuZcError, NpuZcRxDesc, NpuZcTxDesc,
    NpuZeroCopyChannel,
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

struct NpuWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl NpuWakeSink {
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

impl IrqWakeSink for NpuWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for NpuWakeSink {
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
        iova_base: 0x5000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((NPU_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend,
    }
}

#[test]
fn npu_xdna2_pcie_bar_p2p_rdma_ert_zero_copy_and_irq_wakeup() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let bar_phys = 0x0020_0000_0000u64;
    let bar_size = 0x0100_0000u64;
    let dom = domain_cfg(50, 9100, IommuBackendKind::AmdVi);
    let mut chan = NpuZeroCopyChannel::<CoherentDma, TestIommu>::init(
        &AMD_XDNA2_STRIX_HALO,
        NpuPeerMode::PcieBarP2pRdma { bar_phys, bar_size },
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    // Out-of-bounds BAR aperture must fail.
    assert_eq!(
        chan.stage_tensor_read(0, bar_size - 512, 4096),
        Err(NpuZcError::BarApertureOutOfRange)
    );

    // NVMe -> XDNA2 BAR P2P RDMA tensor weights (0 CPU copy).
    let weights_va = VirtAddr::new(0x0000_7400_0000);
    let weights_pa = alloc.alloc_frame().unwrap();
    let weights = b"NVME-LOOM-TENSOR-WEIGHTS-TO-XDNA2-P2P";
    unsafe {
        core::ptr::copy_nonoverlapping(weights.as_ptr(), weights_pa.as_u64() as *mut u8, weights.len());
    }
    pt.map(weights_va, weights_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let mut xdna_mmio = Box::new(AlignedPage([0; 4096]));
    let mmio_base = xdna_mmio.0.as_mut_ptr() as u64;
    chan.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(
        chan.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    assert_eq!(chan.state(), ZcChannelState::LiveBound);

    let sub = chan
        .submit_tensor_cow_pin(
            9100,
            NpuPeerSource::NvmeLoomWeights,
            weights_va,
            0,
            weights.len(),
            0x0010_0000,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub.dma.bytes_copied, 0);
    assert_eq!(sub.host_cpu_bytes_copied, 0);
    assert_eq!(sub.peer_bar_addr, bar_phys + 0x0010_0000);
    assert_eq!(pt.flags_of(weights_va), Some(ZC_USER_RO_FLAGS));
    assert_eq!(
        iommu.translate(dom.domain_id, sub.dma.slot_iova, true),
        Err(HalError::Unsupported)
    );

    let ert_op = unsafe { core::ptr::read_volatile((mmio_base + MPNPU_SRAM_X2I_MAILBOX_0) as *const u32) };
    let db_val = unsafe { core::ptr::read_volatile((mmio_base + MPNPU_PUB_SEC_INTR) as *const u32) };
    assert_eq!(ert_op, ERT_EXECBUF);
    assert_eq!(db_val, 1);

    // Concurrent COW split safety.
    let cow = chan
        .handle_tx_cow_fault(9100, weights_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, weights_pa);

    // XDNA2 hardware fence IRQ wakeup via ZcIrqWakeSink without busy-spin.
    let sink = NpuWakeSink::new(7);
    unsafe {
        core::ptr::write_volatile((mmio_base + MPNPU_PUB_FENCE_LO) as *mut u32, sub.fence_val as u32);
    }
    assert_eq!(chan.on_fence_irq_targeted(&sink, 0).1, None);
    chan.enable_interrupts();
    let (st, core) = chan.on_fence_irq_targeted(&sink, 0);
    assert!(st.tx_done);
    assert_eq!(core, Some(7));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut NpuZcTxDesc, NPU_ZC_RING_LEN);
        tx_ring[sub.dma.slot_idx].done = true;
    }
    chan.reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();

    // P2P RX inference output page-flip straight into user VMO (0 CPU copies).
    let out_va = VirtAddr::new(0x0000_7410_0000);
    let old_out_pa = alloc.alloc_frame().unwrap();
    pt.map(out_va, old_out_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    chan.stage_tensor_read(0, 0x0020_0000, 1024).unwrap();
    let rx_pa0 = chan.inner.rx_slot_phys(0).unwrap();
    unsafe {
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut NpuZcRxDesc, NPU_ZC_RING_LEN);
        rx_ring[0].done = true;
    }
    let comp = chan
        .poll_tensor_to_vmo(9100, out_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .unwrap();
    assert_eq!(comp.bytes_copied, 0);
    assert_eq!(comp.phys_addr, rx_pa0);
    assert_eq!(pt.translate(out_va), Some(rx_pa0));

    chan.quiesce().unwrap();
    chan.detach_to_mock().unwrap();
    assert_eq!(chan.transport_mode(), ZcTransportMode::DetachedMock);
}

#[test]
fn npu_apple_ane_and_qcom_hexagon_unified_zero_copy_iommu_and_irqs() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    // Apple M5 Max ANE unified zero-copy.
    let dom_ane = domain_cfg(51, 9200, IommuBackendKind::AppleDart);
    let mut ane = NpuZeroCopyChannel::<CoherentDma, TestIommu>::init(
        &APPLE_M5_MAX_ANE,
        NpuPeerMode::UnifiedMemorySmmuDart,
        dom_ane,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    let mut ane_mmio = Box::new(AlignedPage([0; 4096]));
    let ane_base = ane_mmio.0.as_mut_ptr() as u64;
    ane.bind_live_mmio(ane_base).unwrap();

    let va_ane = VirtAddr::new(0x0000_7500_0000);
    let pa_ane = alloc.alloc_frame().unwrap();
    pt.map(va_ane, pa_ane, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub_ane = ane
        .submit_tensor_cow_pin(
            9200,
            NpuPeerSource::NicRxTensor,
            va_ane,
            0,
            512,
            0,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub_ane.host_cpu_bytes_copied, 0);
    let tq_enq = unsafe { core::ptr::read_volatile((ane_base + ANE_TQ_ENQUEUE) as *const u32) };
    assert_eq!(tq_enq, 1);

    let sink_ane = NpuWakeSink::new(1);
    ane.enable_interrupts();
    unsafe {
        core::ptr::write_volatile((ane_base + ANE_IRQ_STAT) as *mut u32, ANE_IRQ_TQ_DONE);
    }
    let (st_ane, core_ane) = ane.on_fence_irq_targeted(&sink_ane, 0);
    assert!(st_ane.tx_done);
    assert_eq!(core_ane, Some(1));
    assert_eq!(sink_ane.tx_wakes.load(Ordering::Acquire), 1);

    // Qualcomm Hexagon v79 unified zero-copy + IOMMU isolation.
    let dom_hex = domain_cfg(52, 9300, IommuBackendKind::ArmSmmuV3);
    let mut hex = NpuZeroCopyChannel::<CoherentDma, TestIommu>::init(
        &QCOM_HEXAGON_V79_SM8750,
        NpuPeerMode::UnifiedMemorySmmuDart,
        dom_hex,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    let mut hex_mmio = Box::new(AlignedPage([0; 4096]));
    let hex_base = hex_mmio.0.as_mut_ptr() as u64;
    hex.bind_live_mmio(hex_base).unwrap();

    assert_eq!(
        hex.authorize_dma_access(9200, dom_hex.domain_id, hex.inner.rx_slot_iova(0), 64, true),
        Err(NpuZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    assert_eq!(
        hex.authorize_dma_access(9300, dom_ane.domain_id, hex.inner.rx_slot_iova(0), 64, true),
        Err(NpuZcError::Dma(ZcDmaError::DomainMismatch))
    );
    assert_eq!(
        hex.authorize_dma_access(9300, dom_hex.domain_id, ane.inner.rx_slot_iova(0), 64, true),
        Err(NpuZcError::Dma(ZcDmaError::IovaOutOfDomain))
    );

    let va_hex = VirtAddr::new(0x0000_7510_0000);
    let pa_hex = alloc.alloc_frame().unwrap();
    pt.map(va_hex, pa_hex, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub_hex = hex
        .submit_tensor_cow_pin(
            9300,
            NpuPeerSource::UnifiedAppTensor,
            va_hex,
            0,
            256,
            0,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub_hex.host_cpu_bytes_copied, 0);
    let ipcc = unsafe { core::ptr::read_volatile((hex_base + IPCC_SEND_CDSP) as *const u32) };
    assert_eq!(ipcc, 1);
}
