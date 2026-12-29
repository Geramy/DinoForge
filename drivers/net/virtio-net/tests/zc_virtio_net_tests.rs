use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use drv_virtio_net::device::{QUEUE_SIZE, VirtqAvail, VirtqDesc, VirtqUsed};
use drv_virtio_net::header::VIRTIO_NET_HDR_F_NEEDS_CSUM;
use drv_virtio_net::{
    VIRTIO_NET_ZC_RING_LEN, VirtioNetFlowConsent, VirtioNetHdrV1, VirtioNetVppFlowRule,
    VirtioNetZcError, VirtioNetZcRxDesc, VirtioNetZcTxDesc, VirtioNetZeroCopyChannel,
    virtio_net_zc_required_iova_bytes,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::pci_crtp::VirtQueueMem;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZC_USER_RO_FLAGS,
    ZC_USER_RW_FLAGS, ZcChannelState, ZcDmaError, ZcIrqStatus, ZcIrqWakeSink, ZcTransportMode,
    ZcTxFlags,
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageSize, PageTable, PhysAddr,
    VirtAddr,
};
use kernel_net::nic::NicOffloads;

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
        iova_base: 0x6000_0000 + (domain_id as u64) * 0x20_0000,
        iova_window_bytes: virtio_net_zc_required_iova_bytes(VIRTIO_NET_ZC_RING_LEN),
        backend: IommuBackendKind::ArmSmmuV3,
    }
}

fn build_tcp_frame(dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total = 14 + 20 + 20 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    pkt[14] = 0x45;
    let ip_len = (20 + 20 + payload.len()) as u16;
    pkt[16..18].copy_from_slice(&ip_len.to_be_bytes());
    pkt[23] = 6; // TCP
    pkt[26..30].copy_from_slice(&[10, 0, 2, 2]);
    pkt[30..34].copy_from_slice(&dst_ip);
    pkt[34..36].copy_from_slice(&443u16.to_be_bytes());
    pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
    pkt[46] = 0x50;
    pkt[54..].copy_from_slice(payload);
    pkt
}

#[test]
fn virtio_net_hds_rx_page_flip_vpp_fallback_tx_2desc_cow_and_irq_wake() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 96];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let mut rx_desc = vec![0u8; 4096];
    let mut rx_avail = vec![0u8; 4096];
    let mut rx_used = vec![0u8; 4096];
    let mut rx_notify = vec![0u8; 64];

    let mut tx_desc = vec![0u8; 4096];
    let mut tx_avail = vec![0u8; 4096];
    let mut tx_used = vec![0u8; 4096];
    let mut tx_notify = vec![0u8; 64];
    let mut isr = [1u8; 16];

    let dom = domain_cfg(60, 5100);
    let mut chan = VirtioNetZeroCopyChannel::<CoherentDma, TestIommu>::init(
        [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC],
        NicOffloads::CSUM_RX.union(NicOffloads::CSUM_TX),
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    chan.attach_virtqueues(
        VirtQueueMem {
            desc_virt: rx_desc.as_mut_ptr() as u64,
            avail_virt: rx_avail.as_mut_ptr() as u64,
            used_virt: rx_used.as_mut_ptr() as u64,
            notify_virt: rx_notify.as_mut_ptr() as u64,
        },
        VirtQueueMem {
            desc_virt: tx_desc.as_mut_ptr() as u64,
            avail_virt: tx_avail.as_mut_ptr() as u64,
            used_virt: tx_used.as_mut_ptr() as u64,
            notify_virt: tx_notify.as_mut_ptr() as u64,
        },
        Some(isr.as_mut_ptr() as u64),
    );

    // Software VPP 5-tuple fallback consent gate must reject Pending!
    let rule = VirtioNetVppFlowRule {
        rule_id: 9,
        dst_ip: [10, 0, 2, 15],
        dst_port: 8080,
        proto: 6,
        target_queue: 2,
        owner_pid: 5100,
    };
    assert_eq!(
        chan.register_vpp_flow_with_consent(rule, VirtioNetFlowConsent::Pending),
        Err(VirtioNetZcError::ConsentRequired)
    );
    chan.register_vpp_flow_with_consent(rule, VirtioNetFlowConsent::Approved { consent_epoch: 1 })
        .unwrap();

    // Inject RX packet with VirtioNetHdrV1 + Ethernet/IPv4/TCP frame into RX slot 0.
    let vhdr_size = core::mem::size_of::<VirtioNetHdrV1>();
    let frame = build_tcp_frame([10, 0, 2, 15], 8080, b"VIRTIO-NET-HDS-ZERO-COPY");
    let rx_iova = chan.inner.rx_slot_iova(0);
    let rx_pa = iommu.translate(dom.domain_id, rx_iova, true).unwrap();
    unsafe {
        let vhdr = VirtioNetHdrV1 {
            flags: 0,
            gso_type: 0,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
            num_buffers: 1,
        };
        (rx_pa.as_u64() as *mut VirtioNetHdrV1).write_unaligned(vhdr);
        core::ptr::copy_nonoverlapping(
            frame.as_ptr(),
            (rx_pa.as_u64() + vhdr_size as u64) as *mut u8,
            frame.len(),
        );
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring = core::slice::from_raw_parts_mut(
            rx_ring_virt as *mut VirtioNetZcRxDesc,
            VIRTIO_NET_ZC_RING_LEN,
        );
        rx_ring[0].total_len = (vhdr_size + frame.len()) as u16;
        rx_ring[0].has_virtio_hdr = true;
        rx_ring[0].done = true;
    }

    let socket_va = VirtAddr::new(0x7200_0000);
    let comp = chan
        .poll_rx_hds_page_flip(
            5100,
            socket_va,
            ZC_USER_RW_FLAGS,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap()
        .expect("virtio-net HDS RX completion expected");
    assert_eq!(comp.dma.bytes_copied, 0);
    assert_eq!(comp.dma.phys_addr, rx_pa);
    assert!(comp.used_vpp_fallback);
    assert_eq!(comp.routed_queue_id, 2);
    assert_eq!(comp.header_meta.payload_offset, (vhdr_size + 54) as u16);
    assert_eq!(comp.header_meta.payload_len, 24);
    assert_eq!(pt.translate(socket_va), Some(rx_pa));

    // TX 2-descriptor zero-copy chain (`VirtioNetHdrV1` -> COW-pinned socket VMO IOVA) + COW split.
    let tx_va = VirtAddr::new(0x7201_0000);
    let tx_pa = alloc.alloc_frame().unwrap();
    let tx_frame = build_tcp_frame([10, 0, 2, 2], 443, b"VIRTIO-TX-COW-PIN");
    unsafe {
        core::ptr::copy_nonoverlapping(tx_frame.as_ptr(), tx_pa.as_u64() as *mut u8, tx_frame.len());
    }
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .submit_tx_cow_pin(
            5100,
            tx_va,
            0,
            tx_frame.len(),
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

    // Verify 2-descriptor VirtIO TX chain: d0 = VirtioNetHdrV1 (NEEDS_CSUM), d1 = sub.slot_iova!
    unsafe {
        let descs = core::slice::from_raw_parts(tx_desc.as_ptr() as *const VirtqDesc, QUEUE_SIZE as usize);
        let avail = &*(tx_avail.as_ptr() as *const VirtqAvail);
        assert_eq!(avail.idx, 1);
        let hdr_pa = iommu.translate(dom.domain_id, descs[0].addr, false).unwrap();
        let nhdr = core::ptr::read_volatile(hdr_pa.as_u64() as *const VirtioNetHdrV1);
        assert_eq!(nhdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(descs[1].addr, sub.slot_iova);
        assert_eq!(descs[1].len, tx_frame.len() as u32);
    }

    // Concurrent user mutation triggers COW split; DMA page stays immutable!
    let cow = chan
        .handle_tx_cow_fault(5100, tx_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, tx_pa);

    // Targeted IRQ wakeup without busy-spin.
    let sink = MockWakeSink::new(1);
    chan.enable_interrupts();
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(
            tx_ring_virt as *mut VirtioNetZcTxDesc,
            VIRTIO_NET_ZC_RING_LEN,
        );
        tx_ring[sub.slot_idx].done = true;
        let used = &mut *(tx_used.as_mut_ptr() as *mut VirtqUsed);
        used.idx = 1;
    }
    chan.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 0,
    });
    let (st, core) = chan.on_irq_targeted(&sink, 0);
    assert!(st.tx_done);
    assert_ne!(st.raw_cause & 1, 0);
    assert_eq!(core, Some(1));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    let sum = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sum.freed_cow_pages, 1);

    // Live MMIO vs Detached Mock transitions + IOMMU isolation check.
    assert_eq!(chan.state(), ZcChannelState::DetachedActive);
    chan.bind_live_mmio(tx_notify.as_mut_ptr() as u64).unwrap();
    assert_eq!(chan.state(), ZcChannelState::LiveBound);
    chan.detach_to_mock().unwrap();
    assert_eq!(chan.transport_mode(), ZcTransportMode::DetachedMock);
    assert_eq!(
        chan.inner
            .authorize_dma_access(8888, dom.domain_id, chan.inner.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::CrossProcessAccessDenied)
    );
}

#[test]
fn virtio_net_tx_doorbell_fires_strictly_after_desc_and_avail_idx_and_syncs_cursors() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 64];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut pt = TestPageTable::new();
    let mut iommu = TestIommu::new();

    let mut rx_desc: Vec<VirtqDesc> = (0..QUEUE_SIZE as usize)
        .map(|_| VirtqDesc { addr: 0, len: 0, flags: 0, next: 0 })
        .collect();
    let mut rx_avail = vec![VirtqAvail { flags: 0, idx: 0, ring: [0; QUEUE_SIZE as usize] }];
    let mut rx_used = vec![
        VirtqUsed {
            flags: 0,
            idx: 5,
            ring: core::array::from_fn(|_| drv_virtio_net::device::VirtqUsedElem { id: 0, len: 0 }),
        },
    ];
    let mut rx_notify = vec![0xFFFFu16; 32];

    let mut tx_desc: Vec<VirtqDesc> = (0..QUEUE_SIZE as usize)
        .map(|_| VirtqDesc { addr: 0, len: 0, flags: 0, next: 0 })
        .collect();
    let mut tx_avail = vec![VirtqAvail { flags: 0, idx: 3, ring: [0; QUEUE_SIZE as usize] }];
    let mut tx_used = vec![
        VirtqUsed {
            flags: 0,
            idx: 3,
            ring: core::array::from_fn(|_| drv_virtio_net::device::VirtqUsedElem { id: 0, len: 0 }),
        },
    ];
    let mut tx_notify = vec![0xFFFFu16; 32];
    let mut isr = [0u8; 4];

    let dom = domain_cfg(19, 6100);
    let mut chan = VirtioNetZeroCopyChannel::<CoherentDma, TestIommu>::init(
        [0x52, 0x54, 0x00, 0xCC, 0xDD, 0xEE],
        NicOffloads::CSUM_TX,
        dom,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    assert!(!chan.has_live_virtqueues());

    chan.attach_virtqueues(
        VirtQueueMem {
            desc_virt: rx_desc.as_mut_ptr() as u64,
            avail_virt: rx_avail.as_mut_ptr() as u64,
            used_virt: rx_used.as_mut_ptr() as u64,
            notify_virt: rx_notify.as_mut_ptr() as u64,
        },
        VirtQueueMem {
            desc_virt: tx_desc.as_mut_ptr() as u64,
            avail_virt: tx_avail.as_mut_ptr() as u64,
            used_virt: tx_used.as_mut_ptr() as u64,
            notify_virt: tx_notify.as_mut_ptr() as u64,
        },
        Some(isr.as_mut_ptr() as u64),
    );
    assert!(chan.has_live_virtqueues());
    chan.enable_interrupts();

    // Attaching pre-populated VirtQueues (rx_used=5, tx_used=3) must sync IRQ cursors cleanly.
    let sink = MockWakeSink::new(2);
    let (pre_st, _) = chan.on_irq_targeted(&sink, 0);
    assert!(!pre_st.rx_ready);
    assert!(!pre_st.tx_done);

    // Map two user pages: verify `inner.submit_tx_cow_pin` (`hw_ring_tx_doorbell`) does NOT
    // prematurely ring TX notify before `post_tx_vq_chain` writes descriptors and `avail.idx`.
    let pre_va = VirtAddr::new(0x7400_1000);
    let pre_pa = alloc.alloc_frame().unwrap();
    pt.map(pre_va, pre_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let frame = build_tcp_frame([10, 0, 2, 2], 443, b"DOORBELL-ORDER-CHECK");
    unsafe {
        core::ptr::copy_nonoverlapping(frame.as_ptr(), pre_pa.as_u64() as *mut u8, frame.len());
    }
    let _ = chan
        .inner
        .submit_tx_cow_pin(6100, pre_va, 0, frame.len(), ZcTxFlags::default(), 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(tx_notify[0], 0xFFFF, "hw_ring_tx_doorbell must not notify before descriptors are posted");
    assert_eq!(tx_avail[0].idx, 3, "avail.idx must remain untouched until post_tx_vq_chain");

    // Full `chan.submit_tx_cow_pin` publishes the 2-descriptor chain, updates avail.idx to 4, then notifies queue 1.
    let tx_va = VirtAddr::new(0x7400_2000);
    let tx_pa = alloc.alloc_frame().unwrap();
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    unsafe {
        core::ptr::copy_nonoverlapping(frame.as_ptr(), tx_pa.as_u64() as *mut u8, frame.len());
    }
    let sub = chan
        .submit_tx_cow_pin(6100, tx_va, 0, frame.len(), ZcTxFlags::default(), 0, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(tx_avail[0].idx, 4);
    assert_eq!(tx_desc[1].addr, sub.slot_iova);
    assert_eq!(tx_notify[0], 1, "post_tx_vq_chain must notify TX queue 1 after descriptor publish");

    // Advance used.idx past synced baseline -> targeted IRQ wakes immediately without synthetic pending_irq.
    unsafe {
        core::ptr::write_volatile(&mut tx_used[0].idx, 4);
    }
    let (post_st, _) = chan.on_irq_targeted(&sink, 0);
    assert!(post_st.tx_done);
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);
}
