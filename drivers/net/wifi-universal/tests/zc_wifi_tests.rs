use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use drv_wifi_universal::{
    APPLE_N1_IRQ_MASK_ENABLE, AmsduSubframeSpan, AppleN1ZcLeaf, BRCM_PCIE_MB_INTMASK_ENABLE,
    BrcmfmacZcLeaf, Dot11FrameClass, IWL_CSR_INT_MASK_ENABLE, IntelWifiZcLeaf,
    QCOM_PCIE_INTR_ENABLE_VAL, QcomWcn7851ZcLeaf, WIFI_ZC_RING_LEN, WifiHwCipher, WifiZcError,
    WifiZcHw, WifiZcRxDesc, WifiZcTxDesc, WifiZeroCopyChannel,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, IovaDomainConfig, WakeTargetHint, ZC_PAGE_SIZE, ZC_USER_RO_FLAGS,
    ZC_USER_RW_FLAGS, ZcChannelState, ZcDmaError, ZcIrqStatus, ZcIrqWakeSink, ZcTransportMode,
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

fn wifi_domain(domain_id: u32, owner_pid: u32, backend: IommuBackendKind) -> IovaDomainConfig {
    IovaDomainConfig {
        domain_id,
        owner_pid,
        iova_base: 0x7000_0000 + (domain_id as u64) * 0x20_0000,
        iova_window_bytes: ((WIFI_ZC_RING_LEN * 2 + 2) * ZC_PAGE_SIZE) as u64,
        backend,
    }
}

fn make_qos_amsdu_data_frame(payload: &[u8]) -> Vec<u8> {
    // 802.11 QoS Data (FC = 0x0088 LE) + 24B MAC + 2B QoS Control (bit 7 = A-MSDU)
    let mut frame = vec![0u8; 26 + payload.len()];
    frame[0] = 0x88; // type=2 (Data), subtype=8 (QoS Data)
    frame[1] = 0x41; // ToDS | Protected
    frame[24] = 0x80; // QoS Control: A-MSDU Present
    frame[26..].copy_from_slice(payload);
    frame
}

fn make_mlme_mgmt_auth_frame(secret_sae: &[u8]) -> Vec<u8> {
    // 802.11 Management Authentication frame (FC = 0x00B0 LE)
    let mut frame = vec![0u8; 24 + secret_sae.len()];
    frame[0] = 0xB0; // type=0 (Management), subtype=11 (Auth)
    frame[1] = 0x00;
    frame[24..].copy_from_slice(secret_sae);
    frame
}

fn make_ctrl_block_ack_frame() -> Vec<u8> {
    // 802.11 Control BlockAck (FC = 0x0094 LE)
    let mut frame = vec![0u8; 32];
    frame[0] = 0x94; // type=1 (Control), subtype=9 (BlockAck)
    frame[1] = 0x00;
    frame
}

#[test]
fn wifi_hw_gcmp256_amsdu_rx_page_flip_tx_cow_and_mlme_isolation() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 128];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    // Test Apple N1 Wi-Fi 7 leaf with Apple DART IOMMU isolation!
    let dom = wifi_domain(70, 3100, IommuBackendKind::AppleDart);
    let mut chan = WifiZeroCopyChannel::<AppleN1ZcLeaf, CoherentDma, TestIommu>::init(
        AppleN1ZcLeaf::new_detached(1),
        dom,
        0,
        &mut alloc,
        &mut iommu,
        4,
    )
    .unwrap();
    chan.set_require_hw_decrypt(true);
    chan.set_hw_cipher(WifiHwCipher::Gcmp256 { key_idx: 1 });

    // 1) Inject an 802.11 MLME Management (SAE Auth) frame into RX slot 0 -> MUST be isolated!
    let mlme_secret = b"KERNEL-ONLY-WPA3-SAE-SECRET-NONCE";
    let mgmt_frame = make_mlme_mgmt_auth_frame(mlme_secret);
    let rx_iova_0 = chan.inner.rx_slot_iova(0);
    let rx_pa_0 = iommu.translate(dom.domain_id, rx_iova_0, true).unwrap();
    unsafe {
        core::ptr::copy_nonoverlapping(
            mgmt_frame.as_ptr(),
            rx_pa_0.as_u64() as *mut u8,
            mgmt_frame.len(),
        );
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring =
            core::slice::from_raw_parts_mut(rx_ring_virt as *mut WifiZcRxDesc, WIFI_ZC_RING_LEN);
        rx_ring[0].len = mgmt_frame.len() as u16;
        rx_ring[0].done = true;
    }

    let user_vmo_va = VirtAddr::new(0x7500_0000);
    let err = chan
        .poll_rx_data_to_vmo(
            3100,
            user_vmo_va,
            ZC_USER_RW_FLAGS,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap_err();
    assert_eq!(err, WifiZcError::MlmeFrameIsolated);
    // User VMO MUST remain unmapped!
    assert_eq!(pt.translate(user_vmo_va), None);
    // Kernel MLME ring captured the frame safely, and the DMA page was scrubbed to zero!
    assert_eq!(chan.mlme_pending(), 1);
    assert_eq!(chan.mlme_intercepted_count(), 1);
    let mlme_popped = chan.pop_mlme_kernel_frame().unwrap();
    assert_eq!(mlme_popped.class, Dot11FrameClass::Management);
    assert_eq!(mlme_popped.as_slice(), mgmt_frame.as_slice());
    let scrubbed =
        unsafe { core::slice::from_raw_parts(rx_pa_0.as_u64() as *const u8, ZC_PAGE_SIZE) };
    assert!(scrubbed.iter().all(|&b| b == 0));

    // Control frames (BlockAck) are also strictly isolated!
    let ctrl_frame = make_ctrl_block_ack_frame();
    unsafe {
        core::ptr::copy_nonoverlapping(
            ctrl_frame.as_ptr(),
            rx_pa_0.as_u64() as *mut u8,
            ctrl_frame.len(),
        );
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring =
            core::slice::from_raw_parts_mut(rx_ring_virt as *mut WifiZcRxDesc, WIFI_ZC_RING_LEN);
        rx_ring[0].len = ctrl_frame.len() as u16;
        rx_ring[0].done = true;
    }
    assert_eq!(
        chan.poll_rx_data_to_vmo(
            3100,
            user_vmo_va,
            ZC_USER_RW_FLAGS,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap_err(),
        WifiZcError::MlmeFrameIsolated
    );
    assert_eq!(chan.pop_mlme_kernel_frame().unwrap().class, Dot11FrameClass::Control);

    // 2) Undecrypted Data frame rejected when `require_hw_decrypt == true`!
    let data_frame = make_qos_amsdu_data_frame(b"SUBFRAME-A|SUBFRAME-B");
    unsafe {
        core::ptr::copy_nonoverlapping(
            data_frame.as_ptr(),
            rx_pa_0.as_u64() as *mut u8,
            data_frame.len(),
        );
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring =
            core::slice::from_raw_parts_mut(rx_ring_virt as *mut WifiZcRxDesc, WIFI_ZC_RING_LEN);
        rx_ring[0].len = data_frame.len() as u16;
        rx_ring[0].hw_decrypted = false;
        rx_ring[0].crypto_ok = false;
        rx_ring[0].done = true;
    }
    assert_eq!(
        chan.poll_rx_data_to_vmo(
            3100,
            user_vmo_va,
            ZC_USER_RW_FLAGS,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap_err(),
        WifiZcError::HwDecryptFailed
    );

    // 3) Hardware GCMP-256 decrypted + A-MSDU de-aggregated Data frame -> 0-copy RX page-flip!
    unsafe {
        let (_, rx_ring_virt) = chan.inner.ring_virts();
        let rx_ring =
            core::slice::from_raw_parts_mut(rx_ring_virt as *mut WifiZcRxDesc, WIFI_ZC_RING_LEN);
        rx_ring[0].payload_offset = 26;
        rx_ring[0].mlo_link_id = 1;
        rx_ring[0].tid = 5;
        rx_ring[0].hw_decrypted = true;
        rx_ring[0].crypto_ok = true;
        rx_ring[0].amsdu_count = 2;
        rx_ring[0].amsdu_spans[0] = AmsduSubframeSpan { offset: 26, len: 10 };
        rx_ring[0].amsdu_spans[1] = AmsduSubframeSpan { offset: 37, len: 10 };
    }
    let comp = chan
        .poll_rx_data_to_vmo(
            3100,
            user_vmo_va,
            ZC_USER_RW_FLAGS,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap()
        .expect("HW-decrypted Wi-Fi RX Data completion expected");
    assert_eq!(comp.dma.bytes_copied, 0);
    assert_eq!(comp.dma.phys_addr, rx_pa_0);
    assert!(comp.hw_decrypted);
    assert_eq!(comp.mlo_link_id, 1);
    assert_eq!(comp.tid, 5);
    assert_eq!(comp.amsdu_count, 2);
    assert_eq!(pt.translate(user_vmo_va), Some(rx_pa_0));
    assert_ne!(chan.inner.rx_slot_phys(0).unwrap(), rx_pa_0);

    // 4) Userspace cannot inject raw MLME frames on TX!
    let bad_tx_va = VirtAddr::new(0x7501_0000);
    let bad_tx_pa = alloc.alloc_frame().unwrap();
    unsafe {
        core::ptr::copy_nonoverlapping(
            mgmt_frame.as_ptr(),
            bad_tx_pa.as_u64() as *mut u8,
            mgmt_frame.len(),
        );
    }
    pt.map(bad_tx_va, bad_tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();
    assert_eq!(
        chan.submit_tx_data_cow_pin(
            3100,
            bad_tx_va,
            0,
            mgmt_frame.len(),
            0,
            0,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .err(),
        Some(WifiZcError::MlmeFrameIsolated)
    );

    // 5) Valid 802.11 Data TX VMO COW-pin + Apple N1 GCMP-256 TXD + concurrent mutation safety!
    let tx_va = VirtAddr::new(0x7502_0000);
    let tx_pa = alloc.alloc_frame().unwrap();
    let tx_dot11 = make_qos_amsdu_data_frame(b"APPLE-N1-TX-COW-GCMP256");
    unsafe {
        core::ptr::copy_nonoverlapping(tx_dot11.as_ptr(), tx_pa.as_u64() as *mut u8, tx_dot11.len());
    }
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    let sub = chan
        .submit_tx_data_cow_pin(
            3100,
            tx_va,
            0,
            tx_dot11.len(),
            1,
            6,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    assert_eq!(sub.dma.bytes_copied, 0);
    assert_eq!(pt.flags_of(tx_va), Some(ZC_USER_RO_FLAGS));
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts(tx_ring_virt as *const WifiZcTxDesc, WIFI_ZC_RING_LEN);
        assert!(tx_ring[sub.dma.slot_idx].hw_encrypt);
        assert_eq!(tx_ring[sub.dma.slot_idx].silicon_txd[8], 0x21); // APPLE_N1_TX_POST
        assert_eq!(tx_ring[sub.dma.slot_idx].silicon_txd[9], 1); // mlo_link_id
    }

    // Concurrent user write -> COW split while DMA page stays immutable!
    let cow = chan
        .handle_tx_cow_fault(3100, tx_va, ZC_USER_RW_FLAGS, 0, &mut pt, &mut alloc)
        .unwrap();
    assert_ne!(cow.new_writable_pa, tx_pa);

    let sink = MockWakeSink::new(4);
    chan.enable_interrupts();
    unsafe {
        let (tx_ring_virt, _) = chan.inner.ring_virts();
        let tx_ring =
            core::slice::from_raw_parts_mut(tx_ring_virt as *mut WifiZcTxDesc, WIFI_ZC_RING_LEN);
        tx_ring[sub.dma.slot_idx].done = true;
    }
    chan.inner.hw.hw_inject_pending_irq(ZcIrqStatus {
        rx_ready: false,
        tx_done: true,
        iommu_fault: false,
        raw_cause: 1,
    });
    let (st, core_hint) = chan.on_irq_targeted(&sink, 1);
    assert!(st.tx_done);
    assert_eq!(core_hint, Some(4));
    assert_eq!(sink.tx_wakes.load(Ordering::Acquire), 1);

    let sum = chan
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    assert_eq!(sum.freed_cow_pages, 1);
}

#[test]
fn intel_qcom_wcn7851_apple_n1_and_brcmfmac_live_mmio_and_iommu_isolation() {
    let mut arena = [const { AlignedPage([0; 4096]) }; 256];
    let mut alloc = TestAlloc::new(&mut arena);
    let mut iommu = TestIommu::new();
    let mut pt = TestPageTable::new();

    let tx_frame = make_qos_amsdu_data_frame(b"MULTI-VENDOR-WIFI-COW-PAYLOAD");
    let tx_va = VirtAddr::new(0x7600_0000);
    let tx_pa = alloc.alloc_frame().unwrap();
    unsafe {
        core::ptr::copy_nonoverlapping(tx_frame.as_ptr(), tx_pa.as_u64() as *mut u8, tx_frame.len());
    }
    pt.map(tx_va, tx_pa, ZC_USER_RW_FLAGS, PageSize::Base, &mut alloc)
        .unwrap();

    // 1) Intel BE200 (`iwlwifi`) live MMIO + CCMP/GCMP TXD + IRQ mask + IOMMU check
    let mut intel_mmio = vec![0u8; 0x4000];
    let intel_base = intel_mmio.as_mut_ptr() as u64;
    let dom_intel = wifi_domain(81, 4001, IommuBackendKind::AmdVi);
    let mut intel = WifiZeroCopyChannel::<IntelWifiZcLeaf, CoherentDma, TestIommu>::init(
        IntelWifiZcLeaf::new_detached(0x272B, 2),
        dom_intel,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    intel.bind_live_mmio(intel_base).unwrap();
    assert_eq!(intel.state(), ZcChannelState::LiveBound);
    intel.enable_interrupts();
    let intel_regs = MmioRegion::new(intel_base);
    assert_eq!(
        intel_regs.read32(intel.inner.hw.chip_descriptor().reg_map.irq_mask_reg),
        IWL_CSR_INT_MASK_ENABLE | (1 << 2)
    );
    let sub_i = intel
        .submit_tx_data_cow_pin(
            4001,
            tx_va,
            0,
            tx_frame.len(),
            0,
            4,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    unsafe {
        let (tx_ring_virt, _) = intel.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut WifiZcTxDesc, WIFI_ZC_RING_LEN);
        assert_eq!(tx_ring[sub_i.dma.slot_idx].silicon_txd[16], 0x05); // GCMP256 sec_ctl
        tx_ring[sub_i.dma.slot_idx].done = true;
    }
    intel
        .reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    intel.detach_to_mock().unwrap();
    assert_eq!(intel.transport_mode(), ZcTransportMode::DetachedMock);

    // 2) Qualcomm WCN7851 (`qcom-wcn7851-wifi7`) live MMIO + SMMUv3 IOMMU isolation
    let mut qcom_mmio = vec![0u8; 0x4000];
    let qcom_base = qcom_mmio.as_mut_ptr() as u64;
    let dom_qcom = wifi_domain(82, 4002, IommuBackendKind::ArmSmmuV3);
    let mut qcom = WifiZeroCopyChannel::<QcomWcn7851ZcLeaf, CoherentDma, TestIommu>::init(
        QcomWcn7851ZcLeaf::new_detached(3),
        dom_qcom,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    qcom.bind_live_mmio(qcom_base).unwrap();
    qcom.enable_interrupts();
    let qcom_regs = MmioRegion::new(qcom_base);
    assert_eq!(
        qcom_regs.read32(qcom.inner.hw.chip_descriptor().reg_map.irq_mask_reg),
        QCOM_PCIE_INTR_ENABLE_VAL | (1 << 3)
    );
    assert_eq!(
        qcom.authorize_dma_access(9999, dom_qcom.domain_id, qcom.inner.rx_slot_iova(0), 64, true),
        Err(WifiZcError::Dma(ZcDmaError::CrossProcessAccessDenied))
    );
    let sub_q = qcom
        .submit_tx_data_cow_pin(
            4002,
            tx_va,
            0,
            tx_frame.len(),
            1,
            3,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    unsafe {
        let (tx_ring_virt, _) = qcom.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut WifiZcTxDesc, WIFI_ZC_RING_LEN);
        assert_eq!(
            u16::from_le_bytes([
                tx_ring[sub_q.dma.slot_idx].silicon_txd[0],
                tx_ring[sub_q.dma.slot_idx].silicon_txd[1]
            ]),
            0x17CB
        );
        tx_ring[sub_q.dma.slot_idx].done = true;
    }
    qcom.reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();

    // 3) Broadcom `brcmfmac` (BCM4389 Wi-Fi 7) live MMIO + MsgBuf TXD + Apple N1 live MMIO check
    let mut brcm_mmio = vec![0u8; 0x4000];
    let brcm_base = brcm_mmio.as_mut_ptr() as u64;
    let dom_brcm = wifi_domain(83, 4003, IommuBackendKind::AppleDart);
    let mut brcm = WifiZeroCopyChannel::<BrcmfmacZcLeaf, CoherentDma, TestIommu>::init(
        BrcmfmacZcLeaf::new_detached(0x4435, 1),
        dom_brcm,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    brcm.bind_live_mmio(brcm_base).unwrap();
    brcm.enable_interrupts();
    let brcm_regs = MmioRegion::new(brcm_base);
    assert_eq!(
        brcm_regs.read32(brcm.inner.hw.chip_descriptor().reg_map.irq_mask_reg),
        BRCM_PCIE_MB_INTMASK_ENABLE | (1 << 1)
    );
    let sub_b = brcm
        .submit_tx_data_cow_pin(
            4003,
            tx_va,
            0,
            tx_frame.len(),
            0,
            2,
            0,
            &mut pt,
            &mut alloc,
            &mut iommu,
        )
        .unwrap();
    unsafe {
        let (tx_ring_virt, _) = brcm.inner.ring_virts();
        let tx_ring = core::slice::from_raw_parts_mut(tx_ring_virt as *mut WifiZcTxDesc, WIFI_ZC_RING_LEN);
        assert_eq!(tx_ring[sub_b.dma.slot_idx].silicon_txd[8], 0x11); // MSGBUF_TYPE_TX_POST
        tx_ring[sub_b.dma.slot_idx].done = true;
    }
    brcm.reclaim_tx_completions(ZC_USER_RW_FLAGS, &mut pt, &mut alloc, &mut iommu)
        .unwrap();
    brcm.quiesce().unwrap();
    assert_eq!(brcm.state(), ZcChannelState::Quiesced);

    // 4) Apple N1 live MMIO check
    let mut n1_mmio = vec![0u8; 0x4000];
    let n1_base = n1_mmio.as_mut_ptr() as u64;
    let dom_n1 = wifi_domain(84, 4004, IommuBackendKind::AppleDart);
    let mut n1 = WifiZeroCopyChannel::<AppleN1ZcLeaf, CoherentDma, TestIommu>::init(
        AppleN1ZcLeaf::new_detached(2),
        dom_n1,
        0,
        &mut alloc,
        &mut iommu,
        2,
    )
    .unwrap();
    n1.bind_live_mmio(n1_base).unwrap();
    n1.enable_interrupts();
    let n1_regs = MmioRegion::new(n1_base);
    assert_eq!(
        n1_regs.read32(n1.inner.hw.chip_descriptor().reg_map.irq_mask_reg),
        APPLE_N1_IRQ_MASK_ENABLE | (1 << 2)
    );
    assert_eq!(n1.inner.hw.hw_bind_count(), 1);
    n1.detach_to_mock().unwrap();
    assert_eq!(n1.inner.hw.hw_detach_count(), 1);
}
