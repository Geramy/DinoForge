use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use drv_amdgpu::gpuvm::GpuVmSpace;
use drv_amdgpu::mes::{
    AmdGpuFamily, DEFAULT_IH_MMIO_BASE, DEFAULT_SDMA0_MMIO_BASE, IH_DOORBELL_RPTR_REL,
    IH_RB_RPTR_REL, IH_RB_WPTR_REL, MES_DOORBELL_SLOT, SDMA_QUEUE0_DOORBELL_REL,
};
use drv_amdgpu::queues::{HSA_PACKET_TYPE_KERNEL_DISPATCH, SDMA_OP_COPY, SDMA_OP_FENCE};
use drv_amdgpu::{
    AMDGPU_ZC_RING_LEN, AmdGpuP2pPeerKind, AmdGpuZcError, AmdGpuZcRxDesc, AmdGpuZcTxDesc,
    AmdGpuZeroCopyChannel,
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

struct AmdGpuWakeSink {
    core: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
    last_rx: AtomicU16,
    last_tx: AtomicU16,
}

impl AmdGpuWakeSink {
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

impl IrqWakeSink for AmdGpuWakeSink {
    fn wake_rx_waiters(&self, _iface_idx: usize) {
        self.rx_wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_tx_waiters(&self, _iface_idx: usize) {
        self.tx_wakes.fetch_add(1, Ordering::AcqRel);
    }
}

impl ZcIrqWakeSink for AmdGpuWakeSink {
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
        iova_base: 0x1000_0000 + (domain_id as u64) * 0x0010_0000,
        iova_window_bytes: ((AMDGPU_ZC_RING_LEN * 2 + 4) * ZC_PAGE_SIZE) as u64,
        backend,
    }
}

#[test]
fn amdgpu_pcie_p2p_rdma_nic_vram_and_nvme_loom_shader_zero_cpu_copy() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 128];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPt::new();

    let vram_bar = 0x0010_0000_0000u64;
    let vram_size = 0x0400_0000u64;
    let dom = domain_cfg(10, 5100, IommuBackendKind::AmdVi);
    let mut chan = AmdGpuZeroCopyChannel::<CoherentDma, TestIommu>::init(
        AmdGpuFamily::Rdna4Gfx1201,
        vram_bar,
        vram_size,
        false,
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    // 1. Out-of-range BAR aperture must be rejected cleanly.
    assert_eq!(
        chan.stage_p2p_bar_rdma_read(
            0,
            AmdGpuP2pPeerKind::NicRxPayload,
            vram_size - 512,
            4096,
            0x9000_0000
        ),
        Err(AmdGpuZcError::VramBarOutOfRange)
    );

    // 2. NIC <-> GPU VRAM PCIe P2P BAR RDMA write (0 CPU copy, SDMA COPY_LINEAR + FENCE).
    let nic_va = VirtAddr::new(0x0000_7000_0000);
    let nic_pa = alloc.alloc_frame().unwrap();
    let nic_payload = b"NIC-RX-PAYLOAD-DIRECT-P2P-TO-GPU-VRAM";
    unsafe {
        core::ptr::copy_nonoverlapping(nic_payload.as_ptr(), nic_pa.as_u64() as *mut u8, nic_payload.len());
    }
    pt.map(nic_va, nic_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub_nic = chan
        .submit_p2p_bar_rdma_write(
            5100,
            AmdGpuP2pPeerKind::NicRxPayload,
            nic_va,
            0,
            nic_payload.len(),
            0x0020_0000,
            0x0000_DEAD_BEEF,
            0x0000_F000_1000,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub_nic.dma.bytes_copied, 0);
    assert_eq!(sub_nic.host_cpu_bytes_copied, 0);
    assert_eq!(sub_nic.vram_bar_addr, vram_bar + 0x0020_0000);
    assert_eq!(pt.flags_of(nic_va), Some(ZC_USER_RO_FLAGS));
    assert_eq!(
        iommu.translate(dom.domain_id, sub_nic.dma.slot_iova, true),
        Err(HalError::Unsupported)
    );

    // Concurrent COW mutation safety on the pinned NIC page.
    let cow = chan
        .handle_tx_cow_fault(5100, nic_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, nic_pa);
    unsafe {
        core::ptr::write_bytes(cow.new_writable_pa.as_u64() as *mut u8, 0xCC, nic_payload.len());
    }
    let dma_slice = unsafe { core::slice::from_raw_parts(nic_pa.as_u64() as *const u8, nic_payload.len()) };
    assert_eq!(dma_slice, nic_payload);

    // 3. NVMe <-> Loom shader/tensor P2P BAR RDMA write verifying SDMA + 64B HSA AQL dispatch packet.
    let nvme_va = VirtAddr::new(0x0000_7010_0000);
    let nvme_pa = alloc.alloc_frame().unwrap();
    pt.map(nvme_va, nvme_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let sub_nvme = chan
        .submit_p2p_bar_rdma_write(
            5100,
            AmdGpuP2pPeerKind::NvmeLoomShaderTensor,
            nvme_va,
            0,
            1024,
            0x0040_0000,
            0x0000_CAFE_BABE,
            0x0000_F000_2000,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub_nvme.host_cpu_bytes_copied, 0);

    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut AmdGpuZcTxDesc, AMDGPU_ZC_RING_LEN);
        assert_eq!(tx_ring[sub_nvme.dma.slot_idx].sdma_copy[0] & 0xFF, SDMA_OP_COPY);
        assert_eq!(tx_ring[sub_nvme.dma.slot_idx].sdma_fence[0] & 0xFF, SDMA_OP_FENCE);
        assert_eq!(
            tx_ring[sub_nvme.dma.slot_idx].aql.packet_type(),
            HSA_PACKET_TYPE_KERNEL_DISPATCH
        );
        assert_eq!(tx_ring[sub_nvme.dma.slot_idx].aql.kernel_object, 0x0000_CAFE_BABE);
        tx_ring[sub_nic.dma.slot_idx].done = true;
        tx_ring[sub_nvme.dma.slot_idx].done = true;
    }

    let reclaimed = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(reclaimed.completed_count, 2);
    assert_eq!(reclaimed.freed_cow_pages, 1);
    assert_eq!(reclaimed.restored_rw_pages, 1);

    // 4. GPU VRAM -> Host/NIC P2P RX page-flip (0 CPU copies).
    let rx_va = VirtAddr::new(0x0000_7020_0000);
    let old_rx_pa = alloc.alloc_frame().unwrap();
    pt.map(rx_va, old_rx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    chan.stage_p2p_bar_rdma_read(0, AmdGpuP2pPeerKind::NicRxPayload, 0x0080_0000, 512, 0xF000_3000)
        .unwrap();
    let rx_pa0 = chan.inner.rx_slot_phys(0).unwrap();
    let gpu_out = b"RDNA4-VRAM-OUT-ZERO-COPY";
    unsafe {
        core::ptr::copy_nonoverlapping(gpu_out.as_ptr(), rx_pa0.as_u64() as *mut u8, gpu_out.len());
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(rx_ring_virt as *mut AmdGpuZcRxDesc, AMDGPU_ZC_RING_LEN);
        rx_ring[0].done = true;
    }
    let comp = chan
        .poll_p2p_rdma_to_vmo(5100, rx_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap()
        .unwrap();
    assert_eq!(comp.bytes_copied, 0);
    assert_eq!(comp.phys_addr, rx_pa0);
    assert_eq!(pt.translate(rx_va), Some(rx_pa0));
    assert_eq!(chan.stats().bytes_copied_fast_path, 0);
}

#[test]
fn amdgpu_strix_halo_unified_gpuvm_ih_fence_irq_and_live_mmio_transitions() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 128];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();

    let dom_a = domain_cfg(11, 5200, IommuBackendKind::AmdVi);
    let dom_b = domain_cfg(12, 5300, IommuBackendKind::AmdVi);

    let mut chan_a = AmdGpuZeroCopyChannel::<CoherentDma, TestIommu>::init(
        AmdGpuFamily::StrixHaloGfx1151,
        0,
        0x1_0000_0000,
        true,
        dom_a,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    let chan_b = AmdGpuZeroCopyChannel::<CoherentDma, TestIommu>::init(
        AmdGpuFamily::Rdna4Gfx1201,
        0x2000_0000,
        0x1000_0000,
        false,
        dom_b,
        0,
        &mut alloc,
        &mut iommu,
        0,
    )
    .unwrap();
    assert!(chan_a.inner.hw.unified_memory());

    // Unified-memory Strix Halo maps pinned VMO page straight into 4-level GpuVmSpace (0 copies).
    let mut gpuvm = GpuVmSpace::new(0, true);
    gpuvm.bind_physical_tables(&mut alloc, 0).unwrap();
    let pinned_pa = alloc.alloc_frame().unwrap();
    chan_a
        .map_pinned_vmo_to_gpuvm(&mut gpuvm, 0x0000_8000_0000, pinned_pa, 4096, false, &mut alloc)
        .unwrap();
    assert_eq!(gpuvm.translate(0x0000_8000_0000), Some(pinned_pa));

    // IOMMU isolation checks.
    assert_eq!(
        chan_a.authorize_dma_access(5300, dom_a.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(AmdGpuZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    assert_eq!(
        chan_a.authorize_dma_access(5200, dom_b.domain_id, chan_a.inner.rx_slot_iova(0), 64, true),
        Err(AmdGpuZcError::Dma(ZcDmaError::DomainMismatch))
    );
    assert_eq!(
        chan_a.authorize_dma_access(5200, dom_a.domain_id, chan_b.inner.rx_slot_iova(0), 64, true),
        Err(AmdGpuZcError::Dma(ZcDmaError::IovaOutOfDomain))
    );

    // Live MMIO + doorbell + IH fence IRQ wakeups without busy-spin.
    #[repr(align(4096))]
    struct AmdMmio([u8; 0x2_0000]);
    let mut mmio = Box::new(AmdMmio([0; 0x2_0000]));
    let mut db = Box::new(AlignedPage([0; 4096]));
    let mmio_base = mmio.0.as_mut_ptr() as u64;
    let db_base = db.0.as_mut_ptr() as u64;

    chan_a.inner.hw.set_mmio_window_size(0x2_0000);
    chan_a.inner.hw.attach_doorbell(db_base);
    chan_a.bind_live_mmio(mmio_base).unwrap();
    assert_eq!(
        chan_a.transport_mode(),
        ZcTransportMode::LiveMmio { mmio_base }
    );
    assert_eq!(chan_a.state(), ZcChannelState::LiveBound);

    chan_a
        .stage_p2p_bar_rdma_read(0, AmdGpuP2pPeerKind::HostUnifiedVmo, 0x1000, 512, 0x8000)
        .unwrap();
    let sdma_db = unsafe {
        core::ptr::read_volatile(
            (mmio_base + DEFAULT_SDMA0_MMIO_BASE + SDMA_QUEUE0_DOORBELL_REL) as *const u32,
        )
    };
    let mes_db = unsafe {
        core::ptr::read_volatile((db_base + (MES_DOORBELL_SLOT as u64) * 8) as *const u32)
    };
    assert_eq!(sdma_db, 1);
    assert_eq!(mes_db, 1);

    // Masked IH IRQ -> no wakeup.
    let sink = AmdGpuWakeSink::new(6);
    unsafe {
        core::ptr::write_volatile((mmio_base + DEFAULT_IH_MMIO_BASE + IH_RB_WPTR_REL) as *mut u32, 3);
    }
    assert_eq!(chan_a.on_fence_irq_targeted(&sink, 0).1, None);
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 0);

    // Unmasked IH IRQ -> wakes soonest-release core and advances IH RPTR/doorbell.
    chan_a.enable_interrupts();
    let (irq_st, core) = chan_a.on_fence_irq_targeted(&sink, 0);
    assert!(irq_st.rx_ready);
    assert_eq!(core, Some(6));
    assert_eq!(sink.rx_wakes.load(Ordering::Acquire), 1);
    let ih_rptr = unsafe {
        core::ptr::read_volatile((mmio_base + DEFAULT_IH_MMIO_BASE + IH_RB_RPTR_REL) as *const u32)
    };
    let ih_db = unsafe {
        core::ptr::read_volatile(
            (mmio_base + DEFAULT_IH_MMIO_BASE + IH_DOORBELL_RPTR_REL) as *const u32,
        )
    };
    assert_eq!(ih_rptr, 3);
    assert_eq!(ih_db, 3);

    chan_a.quiesce().unwrap();
    assert_eq!(chan_a.state(), ZcChannelState::Quiesced);
    chan_a.detach_to_mock().unwrap();
    assert_eq!(chan_a.transport_mode(), ZcTransportMode::DetachedMock);
}
