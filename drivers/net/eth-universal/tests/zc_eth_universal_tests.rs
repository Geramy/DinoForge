use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use drv_eth_universal::{
    ETH_ZC_RING_LEN, EthUniversalMultiQueue, EthUniversalZcError, EthZcRxDesc, EthZcTxDesc,
    FiveTupleFlowRule, FlowConsentStatus, HdsSplitMode, IntelIceTxDesc16B, Mlx5CmdSlot64B,
    Mlx5Wqe64B, PCI_VENDOR_BROADCOM, PCI_VENDOR_INTEL, PCI_VENDOR_MELLANOX, PCI_VENDOR_REALTEK,
    lookup_pci,
};
use drv_pci::{PciBdf, PciDevice};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZC_USER_RO_FLAGS,
    ZC_USER_RW_FLAGS, ZcChannelState, ZcDmaError, ZcIrqStatus, ZcIrqWakeSink, ZcTxFlags,
};
use kernel_hal::{
    DmaCoherency, FrameAllocator, HalError, Iommu, PageFlags, PageSize, PageTable, PhysAddr,
    VirtAddr,
};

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
    deallocs: usize,
}

impl TestAlloc {
    fn new(pages: &mut [AlignedPage]) -> Self {
        Self {
            base: pages.as_mut_ptr() as u64,
            cap: pages.len(),
            free: Vec::new(),
            next: 0,
            deallocs: 0,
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
        self.deallocs += 1;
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
    core_id: u32,
    rx_wakes: AtomicUsize,
    tx_wakes: AtomicUsize,
    last_core: AtomicU32,
}

impl MockWakeSink {
    fn new(core_id: u32) -> Self {
        Self {
            core_id,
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
        Some(self.core_id)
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

fn fake_pci(vendor: u16, device: u16) -> PciDevice {
    PciDevice {
        bdf: PciBdf {
            segment: 0,
            bus: 4,
            device: 0,
            function: 0,
        },
        vendor_id: vendor,
        device_id: device,
        class_code: 0x02,
        subclass: 0x00,
        prog_if: 0,
        header_type: 0,
        bars: [None; 6],
        has_msi: true,
        has_msix: true,
        rebar_caps: [None; 6],
        rebar_count: 0,
    }
}

fn queue_domain(domain_id: u32, owner_pid: u32) -> IovaDomainConfig {
    IovaDomainConfig {
        domain_id,
        owner_pid,
        iova_base: 0x4000_0000 + (domain_id as u64) * 0x20_0000,
        iova_window_bytes: ((ETH_ZC_RING_LEN * 2 + 2) * ZC_PAGE_SIZE) as u64,
        backend: IommuBackendKind::AmdVi,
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
    pkt[26..30].copy_from_slice(&[10, 0, 0, 99]);
    pkt[30..34].copy_from_slice(&dst_ip);
    pkt[34..36].copy_from_slice(&50000u16.to_be_bytes());
    pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
    pkt[46] = 0x50; // 20B TCP header
    pkt[54..].copy_from_slice(payload);
    pkt
}

#[test]
fn connectx7_and_e810_consent_gated_5tuple_flow_steering_hds_and_tx_cow() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 256];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    // 1) NVIDIA ConnectX-7 / BlueField-3 (0x15B3:0x1021)
    let cx7_desc = lookup_pci(&fake_pci(PCI_VENDOR_MELLANOX, 0x1021)).unwrap();
    let mut mq = EthUniversalMultiQueue::<CoherentDma, TestIommu, 4>::new(cx7_desc);
    assert!(mq.supports_hw_flow_queues());

    let dom_q2 = queue_domain(22, 9001);
    // Consent MUST NOT auto-approve! Pending or Denied must be rejected.
    assert_eq!(
        mq.init_queue_with_consent(
            2,
            2,
            dom_q2,
            FlowConsentStatus::Pending,
            0,
            &mut alloc,
            &mut iommu,
            2
        )
        .err(),
        Some(EthUniversalZcError::ConsentRequired)
    );
    assert_eq!(
        mq.init_queue_with_consent(
            2,
            2,
            dom_q2,
            FlowConsentStatus::Denied,
            0,
            &mut alloc,
            &mut iommu,
            2
        )
        .err(),
        Some(EthUniversalZcError::ConsentDenied)
    );

    // Explicit approval attaches per-queue IOMMU domain #22 on RX Queue #2.
    mq.init_queue_with_consent(
        2,
        2,
        dom_q2,
        FlowConsentStatus::Approved { consent_epoch: 1 },
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();

    let mut adminq_buf = [0u8; 4096];
    mq.queue_mut(2)
        .unwrap()
        .inner
        .hw
        .set_adminq_virt(adminq_buf.as_mut_ptr() as u64);

    let rule = FiveTupleFlowRule {
        rule_id: 7,
        src_ip: [0; 4],
        dst_ip: [10, 10, 0, 42],
        src_port: 0,
        dst_port: 8443,
        proto: 6,
        target_queue: 2,
        owner_pid: 9001,
        domain_id: dom_q2.domain_id,
    };

    // Pending consent must also reject flow rule installation!
    assert_eq!(
        mq.install_flow_rule_with_consent(rule, FlowConsentStatus::Pending),
        Err(EthUniversalZcError::ConsentRequired)
    );
    let used_hw = mq
        .install_flow_rule_with_consent(rule, FlowConsentStatus::Approved { consent_epoch: 1 })
        .unwrap();
    assert!(used_hw);
    assert_eq!(mq.queue(2).unwrap().inner.hw.hw_rules_installed(), 1);

    // Verify real ConnectX-7 Mlx5CmdSlot64B SET_FTE (0x0904) was written to AdminQ!
    unsafe {
        let cmd = core::ptr::read_volatile(adminq_buf.as_ptr() as *const Mlx5CmdSlot64B);
        assert_eq!(cmd.cmd_type, 0x07);
        assert_eq!(u16::from_be_bytes([cmd.in_inline[0], cmd.in_inline[1]]), 0x0904);
        assert_eq!(&cmd.in_inline[4..8], &[10, 10, 0, 42]);
        assert_eq!(u16::from_be_bytes([cmd.in_inline[11], cmd.in_inline[12]]), 2);
    }

    // 2) Hardware Header-Data Split (HDS) on Queue #2:
    // NIC splits L2/L3/L4 headers into kernel HDS buffer and DMAs ONLY payload at offset 0 of RX page!
    let hdr_page = alloc.alloc_frame().unwrap();
    let frame = build_tcp_frame([10, 10, 0, 42], 8443, b"CONNECTX7-HDS-ZERO-COPY-PAYLOAD");
    let rx_iova_0 = mq.queue(2).unwrap().inner.rx_slot_iova(0);
    let rx_pa_0 = iommu.translate(dom_q2.domain_id, rx_iova_0, true).unwrap();
    unsafe {
        // Copy only 54B header into kernel header buffer, and pure payload into offset 0 of RX page!
        core::ptr::copy_nonoverlapping(frame.as_ptr(), hdr_page.as_u64() as *mut u8, 54);
        core::ptr::copy_nonoverlapping(
            b"CONNECTX7-HDS-ZERO-COPY-PAYLOAD".as_ptr(),
            rx_pa_0.as_u64() as *mut u8,
            31,
        );
        let (_, rx_ring_virt) = mq.queue(2).unwrap().inner.ring_virts();
        let rx_ring =
            core::slice::from_raw_parts_mut(rx_ring_virt as *mut EthZcRxDesc, ETH_ZC_RING_LEN);
        rx_ring[0].hds_hdr_iova = hdr_page.as_u64();
        rx_ring[0].hdr_len = 54;
        rx_ring[0].total_len = 31;
        rx_ring[0].hds_hardware_split = true;
        rx_ring[0].csum_good = true;
        rx_ring[0].done = true;
    }

    let socket_va = VirtAddr::new(0x6000_0000);
    let comp = mq
        .poll_rx_steered_or_vpp_fallback(
            2,
            9001,
            socket_va,
            ZC_USER_RW_FLAGS,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap()
        .expect("HDS RX completion expected");

    assert_eq!(comp.dma.bytes_copied, 0);
    assert_eq!(comp.dma.phys_addr, rx_pa_0);
    assert_eq!(comp.header_meta.split_mode, HdsSplitMode::HardwareSplit);
    assert_eq!(comp.header_meta.dst_ip, [10, 10, 0, 42]);
    assert_eq!(comp.header_meta.dst_port, 8443);
    assert_eq!(comp.header_meta.payload_offset, 0);
    assert_eq!(comp.header_meta.payload_len, 31);
    assert!(!comp.used_vpp_fallback);
    assert_eq!(pt.translate(socket_va), Some(rx_pa_0));

    // 3) TX COW-pin + concurrent write split + Mlx5Wqe64B verification + MSI-X core targeting
    let tx_va = VirtAddr::new(0x6001_0000);
    let tx_pa = alloc.alloc_frame().unwrap();
    let tx_msg = b"MLX5-TX-COW-PINNED-PAYLOAD";
    unsafe {
        core::ptr::copy_nonoverlapping(tx_msg.as_ptr(), tx_pa.as_u64() as *mut u8, tx_msg.len());
    }
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = mq
        .queue_mut(2)
        .unwrap()
        .submit_tx_cow_pin(
            9001,
            tx_va,
            0,
            tx_msg.len(),
            ZcTxFlags {
                csum_ip: true,
                csum_l4: true,
                end_of_packet: true,
                report_status: true,
            },
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub.bytes_copied, 0);
    assert_eq!(pt.flags_of(tx_va), Some(ZC_USER_RO_FLAGS));

    // Verify ConnectX-7 Mlx5Wqe64B was encoded into TX ring!
    unsafe {
        let (tx_ring_virt, _) = mq.queue(2).unwrap().inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts(tx_ring_virt as *const EthZcTxDesc, ETH_ZC_RING_LEN);
        let wqe = core::ptr::read_unaligned(tx_ring[sub.slot_idx].silicon_raw.as_ptr() as *const Mlx5Wqe64B);
        assert_eq!(u32::from_be(wqe.byte_count), tx_msg.len() as u32);
    }

    // Concurrent user mutation while TX is in-flight!
    let cow = mq
        .queue_mut(2)
        .unwrap()
        .handle_tx_cow_fault(9001, tx_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    unsafe {
        core::ptr::copy_nonoverlapping(
            b"USER-MUTATED-AFTER-SEND!".as_ptr(),
            cow.new_writable_pa.as_u64() as *mut u8,
            24,
        );
    }
    let dma_pa = iommu.translate(dom_q2.domain_id, sub.slot_iova, false).unwrap();
    assert_eq!(dma_pa, tx_pa);

    // MSI-X completion wake without busy-spin.
    let sink = MockWakeSink::new(7);
    let q2 = mq.queue_mut(2).unwrap();
    q2.enable_interrupts();
    unsafe {
        let (tx_ring_virt, _) = q2.inner.ring_virts();
        let tx_ring =
            core::slice::from_raw_parts_mut(tx_ring_virt as *mut EthZcTxDesc, ETH_ZC_RING_LEN);
        tx_ring[sub.slot_idx].done = true;
    }
    q2.inner.hw.set_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 1 << 2,
    });
    let (st, core) = q2.on_msix_irq_targeted(&sink);
    assert!(st.tx_done);
    assert_eq!(core, Some(7));
    assert_eq!(sink.last_core.load(Ordering::Acquire), 7);
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    let sum = q2
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sum.completed_count, 1);
    assert_eq!(sum.freed_cow_pages, 1);
    assert_eq!(
        q2.inner
            .authorize_dma_access(9999, dom_q2.domain_id, q2.inner.rx_slot_iova(0), 64, true),
        Err(ZcDmaError::CrossProcessAccessDenied)
    );
}

#[test]
fn e810_adq_broadcom_thor2_and_single_queue_software_vpp_fallback() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 256];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    // Test Intel E810 ADQ (0x8086:0x1592) and Broadcom Thor 2 (0x14E4:0x1760) silicon descriptors.
    let e810_desc = lookup_pci(&fake_pci(PCI_VENDOR_INTEL, 0x1592)).unwrap();
    let mut e810 = EthUniversalMultiQueue::<CoherentDma, TestIommu, 4>::new(e810_desc);
    let dom_e810 = queue_domain(30, 9002);
    e810.init_queue_with_consent(
        1,
        1,
        dom_e810,
        FlowConsentStatus::Approved { consent_epoch: 2 },
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    assert!(
        e810.install_flow_rule_with_consent(
            FiveTupleFlowRule {
                rule_id: 11,
                src_ip: [0; 4],
                dst_ip: [10, 0, 1, 5],
                src_port: 0,
                dst_port: 9000,
                proto: 17,
                target_queue: 1,
                owner_pid: 9002,
                domain_id: dom_e810.domain_id,
            },
            FlowConsentStatus::Approved { consent_epoch: 2 }
        )
        .unwrap()
    );
    let e810_va = VirtAddr::new(0x6100_0000);
    let e810_pa = alloc.alloc_frame().unwrap();
    pt.map(e810_va, e810_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    let e810_sub = e810
        .queue_mut(1)
        .unwrap()
        .submit_tx_cow_pin(
            9002,
            e810_va,
            0,
            256,
            ZcTxFlags::default(),
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    unsafe {
        let (tx_ring_virt, _) = e810.queue(1).unwrap().inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts(tx_ring_virt as *const EthZcTxDesc, ETH_ZC_RING_LEN);
        let ice = core::ptr::read_unaligned(
            tx_ring[e810_sub.slot_idx].silicon_raw.as_ptr() as *const IntelIceTxDesc16B
        );
        assert_eq!(ice.buf_addr, e810_sub.slot_iova);
    }

    // Broadcom Thor 2 live MMIO transition test.
    let thor2_desc = lookup_pci(&fake_pci(PCI_VENDOR_BROADCOM, 0x1760)).unwrap();
    let mut thor2 = EthUniversalMultiQueue::<CoherentDma, TestIommu, 4>::new(thor2_desc);
    let dom_brcm = queue_domain(31, 9003);
    thor2
        .init_queue_with_consent(
            0,
            0,
            dom_brcm,
            FlowConsentStatus::Approved { consent_epoch: 3 },
            0,
            &mut alloc,
            &mut iommu,
            2,
        )
        .unwrap();
    let mut mmio_buf = vec![0u8; 0x2000];
    let q0 = thor2.queue_mut(0).unwrap();
    assert_eq!(q0.state(), ZcChannelState::DetachedActive);
    q0.bind_live_mmio(mmio_buf.as_mut_ptr() as u64).unwrap();
    assert_eq!(q0.state(), ZcChannelState::LiveBound);
    q0.detach_to_mock().unwrap();
    assert_eq!(q0.state(), ZcChannelState::DetachedActive);

    // Single-queue Realtek r8168 (no HW flow queues) -> clean Software VPP fallback!
    let r8168_desc = lookup_pci(&fake_pci(PCI_VENDOR_REALTEK, 0x8168)).unwrap();
    let mut rtk = EthUniversalMultiQueue::<CoherentDma, TestIommu, 4>::new(r8168_desc);
    assert!(!rtk.supports_hw_flow_queues());
    let dom_rtk = queue_domain(32, 9004);
    rtk.init_queue_with_consent(
        0,
        0,
        dom_rtk,
        FlowConsentStatus::Approved { consent_epoch: 4 },
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    let used_hw = rtk
        .install_flow_rule_with_consent(
            FiveTupleFlowRule {
                rule_id: 21,
                src_ip: [0; 4],
                dst_ip: [10, 0, 2, 15],
                src_port: 0,
                dst_port: 443,
                proto: 6,
                target_queue: 0,
                owner_pid: 9004,
                domain_id: dom_rtk.domain_id,
            },
            FlowConsentStatus::Approved { consent_epoch: 4 },
        )
        .unwrap();
    assert!(!used_hw);

    let frame = build_tcp_frame([10, 0, 2, 15], 443, b"VPP-FALLBACK-PAYLOAD");
    let rx_iova = rtk.queue(0).unwrap().inner.rx_slot_iova(0);
    let rx_pa = iommu.translate(dom_rtk.domain_id, rx_iova, true).unwrap();
    unsafe {
        core::ptr::copy_nonoverlapping(frame.as_ptr(), rx_pa.as_u64() as *mut u8, frame.len());
        let (_, rx_ring_virt) = rtk.queue(0).unwrap().inner.ring_virts();
        let rx_ring =
            core::slice::from_raw_parts_mut(rx_ring_virt as *mut EthZcRxDesc, ETH_ZC_RING_LEN);
        rx_ring[0].total_len = frame.len() as u16;
        rx_ring[0].csum_good = true;
        rx_ring[0].done = true;
    }

    let rtk_va = VirtAddr::new(0x6200_0000);
    let comp = rtk
        .poll_rx_steered_or_vpp_fallback(
            0,
            9004,
            rtk_va,
            ZC_USER_RW_FLAGS,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap()
        .expect("VPP fallback completion expected");
    assert!(comp.used_vpp_fallback);
    assert_eq!(comp.dma.bytes_copied, 0);
    assert_eq!(comp.header_meta.payload_offset, 54);
    assert_eq!(comp.header_meta.payload_len, 20);
    assert_eq!(pt.translate(rtk_va), Some(rx_pa));
    assert_eq!(rtk.vpp_fallback_count(), 1);
}
