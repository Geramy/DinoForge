use drv_npu_universal::*;
use kernel_driver_kit::DriverMeta;
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelKind};
use kernel_driver_kit::rtkit_crtp::{
    A2I_SEND1, CTRL_EMPTY, EP_MGMT, I2A_CONTROL, I2A_RECV0, I2A_RECV1, RTKIT_MAX_VERSION,
    RTKIT_MIN_VERSION, RTKIT_PWR_STATE_ON, RtkitMsg,
};
use kernel_hal::{DmaCoherency, HalError, PhysAddr, VirtAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::vec;
use std::vec::Vec;

struct DummyCoherent;
impl DmaCoherency for DummyCoherent {
    const COHERENT: bool = true;
    fn clean_for_device(_: VirtAddr, _: usize) {}
    fn invalidate_from_device(_: VirtAddr, _: usize) {}
}

fn build_fw_image(magic: [u8; 4], major: u16, minor: u16, total_size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; total_size];
    buf[0..4].copy_from_slice(&magic);
    buf[4..6].copy_from_slice(&major.to_le_bytes());
    buf[6..8].copy_from_slice(&minor.to_le_bytes());
    buf[8..12].copy_from_slice(&(total_size as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&32u32.to_le_bytes()); // entry_offset
    buf
}

#[test]
fn registry_and_lookups_cover_all_four_npu_profiles() {
    let reg = registry();
    assert_eq!(reg.len(), 4);

    let amd = lookup_pci(0x1022, 0x17F0).expect("AMD XDNA 2 PCI lookup");
    assert_eq!(amd.name, "amd-xdna2-strix-halo");
    assert_eq!(amd.tops_int8, 50);
    assert_eq!(amd.compute_units, 32);
    assert_eq!(amd.firmware_path, "firmware/amdnpu/17f0_10/npu.sbin");
    assert!(amd.unified_memory);
    assert_eq!(lookup_by_name("amd-xdna2-strix-halo"), Some(amd));
    assert_eq!(lookup_by_name("xdna2_aie2p"), Some(amd));

    let apple = lookup_by_name("apple-m5-max-ane").expect("Apple M5 Max ANE lookup");
    assert_eq!(apple.transport, NpuTransport::AppleRtkitMmio);
    assert_eq!(apple.compute_units, 16);
    assert!(apple.gpu_coschedule_supported);
    assert_eq!(apple.gpu_neural_accel_units, 40);
    assert_eq!(apple.firmware_path, "firmware/apple/ane_m5_max.bin");

    let s25 = lookup_by_name("qcom-hexagon-v79-sm8750").expect("SM8750 Hexagon v79 lookup");
    assert_eq!(s25.transport, NpuTransport::QcomFastRpcNspMmio);
    assert_eq!(s25.mmio_base, 0x0830_0000);
    assert_eq!(s25.firmware_path, "firmware/qcom/sm8750/cdsp.mbn");

    let moto = lookup_by_name("qcom-hexagon-v73-sm7635").expect("SM7635 Hexagon v73 lookup");
    assert_eq!(moto.transport, NpuTransport::QcomFastRpcNspMmio);
    assert_eq!(moto.firmware_path, "firmware/qcom/sm7635/cdsp.mbn");

    // Non-PCIe or unknown IDs must not falsely match.
    assert_eq!(lookup_pci(0, 0), None);
    assert_eq!(lookup_pci(0x1022, 0x9999), None);
    assert_eq!(lookup_by_name("unknown-npu"), None);
}

#[test]
fn firmware_header_validation_enforces_format_and_bounds() {
    let amd_fw = build_fw_image(MAGIC_AMD_XDNA, 2, 1, 256);
    let info = validate_firmware_header(&AMD_XDNA2_STRIX_HALO, &amd_fw).expect("valid XDNA fw");
    assert_eq!(info.magic, MAGIC_AMD_XDNA);
    assert_eq!(info.version_major, 2);
    assert_eq!(info.version_minor, 1);
    assert_eq!(info.image_size_bytes, 256);

    // Wrong vendor magic rejected with Unsupported.
    let bad_vendor = build_fw_image(MAGIC_APPLE_ANE5, 1, 0, 128);
    assert_eq!(
        validate_firmware_header(&AMD_XDNA2_STRIX_HALO, &bad_vendor),
        Err(HalError::Unsupported)
    );

    // Truncated buffer rejected with InvalidAlignment.
    assert_eq!(
        validate_firmware_header(&QCOM_HEXAGON_V79_SM8750, &[0x7F, b'E', b'L', b'F']),
        Err(HalError::InvalidAlignment)
    );

    // Valid Qualcomm ELF MBN and Apple ANE5 headers succeed.
    let qcom_fw = build_fw_image(MAGIC_ELF, 79, 0, 512);
    assert!(validate_firmware_header(&QCOM_HEXAGON_V79_SM8750, &qcom_fw).is_ok());
    assert!(validate_firmware_header(&QCOM_HEXAGON_V73_SM7635, &qcom_fw).is_ok());

    let apple_fw = build_fw_image(MAGIC_APPLE_ANE5, 5, 0, 1024);
    assert!(validate_firmware_header(&APPLE_M5_MAX_ANE, &apple_fw).is_ok());
}

#[test]
fn detached_engines_map_vmo_load_fw_and_submit_for_all_chips() {
    let cases: [(&'static NpuChipDescriptor, [u8; 4]); 4] = [
        (&AMD_XDNA2_STRIX_HALO, MAGIC_AMD_XDNA),
        (&APPLE_M5_MAX_ANE, MAGIC_APPLE_ANE5),
        (&QCOM_HEXAGON_V79_SM8750, MAGIC_ELF),
        (&QCOM_HEXAGON_V73_SM7635, MAGIC_QCOM_MBN0),
    ];

    for (desc, magic) in cases {
        let mut engine = new_detached_npu_engine::<DummyCoherent>(desc);
        assert_eq!(UniversalNpuHw::NAME, "npu-universal");
        let info = engine.info();
        assert_eq!(info.kind, AccelKind::Npu);
        assert_eq!(info.isa_name, desc.isa_name);
        assert_eq!(info.compute_units, desc.compute_units);
        assert!(info.unified_memory);

        let fw = build_fw_image(magic, 1, 2, 128);
        let fw_info = engine
            .hw
            .load_firmware(&fw, PhysAddr::new(0x1000_0000))
            .expect("load firmware");
        assert_eq!(fw_info.magic, magic);
        assert!(engine.hw.is_firmware_loaded());

        let iova = engine
            .map_vmo(PhysAddr::new(0x2000_0000), 8192, true)
            .expect("map VMO");
        assert_eq!(
            engine.hw.translate_iova(iova + 0x123),
            Some(PhysAddr::new(0x2000_0123))
        );

        let f1 = engine.submit_and_wait(0, iova, 64).expect("submit pkt 1");
        let f2 = engine.submit_and_wait(0, iova + 64, 128).expect("submit pkt 2");
        assert_eq!(f1, 1);
        assert_eq!(f2, 2);
        assert_eq!(engine.stats(), (1, 2));
        assert_eq!(engine.hw.doorbell_rings(), 2);
    }
}

#[test]
fn amd_xdna2_live_mmio_ert_mailbox_and_fence_polling() {
    let mut mmio = vec![0u32; 0x400].into_boxed_slice();
    let mmio_va = mmio.as_mut_ptr() as u64;
    let mmio_size = mmio.len() * 4;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let regs = AMD_XDNA2_STRIX_HALO.regs;
    let hw_thread = thread::spawn(move || {
        let mut last_db = 0u32;
        while !stop_bg.load(Ordering::Relaxed) {
            unsafe {
                let db = core::ptr::read_volatile((mmio_va + regs.doorbell_offset) as *const u32);
                if db != 0 && db != last_db {
                    last_db = db;
                    let fence_val = (db & 0xFFFF) as u64;
                    core::ptr::write_volatile(
                        (mmio_va + regs.fence_lo_offset) as *mut u32,
                        fence_val as u32,
                    );
                    core::ptr::write_volatile(
                        (mmio_va + regs.fence_hi_offset) as *mut u32,
                        (fence_val >> 32) as u32,
                    );
                }
            }
            thread::yield_now();
        }
    });

    let mut engine = new_npu_engine::<DummyCoherent>(&AMD_XDNA2_STRIX_HALO, mmio_va, mmio_size);
    assert!(engine.hw.is_live_mmio());
    assert_eq!(engine.hw.set_gpu_coschedule(true), Err(HalError::Unsupported));

    let fw = build_fw_image(MAGIC_AMD_XDNA, 2, 0, 256);
    engine
        .hw
        .load_firmware(&fw, PhysAddr::new(0x4000_0000))
        .expect("stage AMD XDNA 2 fw");
    assert_eq!(
        mmio[(regs.fw_base_lo_offset / 4) as usize],
        0x4000_0000u32
    );
    assert_eq!(mmio[(regs.fw_ctrl_offset / 4) as usize], 1);

    let iova = engine
        .map_vmo(PhysAddr::new(0x5000_0000), 4096, true)
        .expect("map VMO");
    let f1 = engine.submit_and_wait(2, iova, 256).expect("live ERT submit");
    assert_eq!(f1, 1);
    assert_eq!(engine.hw.completed_fence(), 1);
    assert_eq!(mmio[(regs.cmd_len_offset / 4) as usize], 256);

    stop.store(true, Ordering::Relaxed);
    hw_thread.join().expect("ERT mock thread exit");
}

#[test]
fn apple_m5_max_ane_rtkit_mailbox_handshake_coschedule_and_fence() {
    let mut engine = new_detached_npu_engine::<DummyCoherent>(&APPLE_M5_MAX_ANE);
    assert!(engine.hw.gpu_coschedule_enabled());
    engine.hw.set_gpu_coschedule(false).expect("disable cosched");
    assert!(!engine.hw.gpu_coschedule_enabled());
    engine.hw.set_gpu_coschedule(true).expect("enable cosched");

    // Disable auto-reply and drive scripted RTKit I2A replies explicitly.
    engine.hw.rtkit_mailbox.set_auto_reply(false);
    engine
        .hw
        .rtkit_mailbox
        .inject_rx(RtkitMsg::hello_ack(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION))
        .expect("inject HELLO_ACK");
    engine
        .hw
        .rtkit_mailbox
        .inject_rx(RtkitMsg::iop_pwr_state_ack(RTKIT_PWR_STATE_ON))
        .expect("inject IOP_PWR_STATE_ACK");

    let ver = engine
        .hw
        .boot_rtkit_mailbox(100)
        .expect("RTKit v12 ANE boot");
    assert_eq!(ver, 12);
    assert_eq!(engine.hw.rtkit_version(), 12);

    // Submit a packet and verify fence waits until ANE completion message arrives.
    let iova = engine
        .map_vmo(PhysAddr::new(0x9000_0000), 4096, true)
        .expect("map VMO");
    engine
        .hw
        .hw_submit_packet(0, iova, 128, 7)
        .expect("submit ANE RTKit packet");
    assert!(!engine.hw.hw_poll_fence(0, 7));

    let comp_msg = RtkitMsg::new(
        APPLE_M5_MAX_ANE.regs.rtkit_app_endpoint,
        ((ANE_RTKIT_OP_COMPLETE as u64) << 52) | 7,
    );
    engine
        .hw
        .rtkit_mailbox
        .inject_rx(comp_msg)
        .expect("inject ANE completion");
    assert!(engine.hw.hw_poll_fence(0, 7));
    assert_eq!(engine.hw.completed_fence(), 7);
}

#[test]
fn apple_m5_max_ane_live_mmio_rtkit_mailbox_roundtrip() {
    let mut mmio = vec![0u32; 0x400].into_boxed_slice();
    mmio[(I2A_CONTROL / 4) as usize] = CTRL_EMPTY;
    let mmio_va = mmio.as_mut_ptr() as u64;
    let mmio_size = mmio.len() * 4;

    let mut engine = new_npu_engine::<DummyCoherent>(&APPLE_M5_MAX_ANE, mmio_va, mmio_size);
    assert!(engine.hw.rtkit_mailbox.is_live_mmio());
    engine.hw.rtkit_mailbox.set_emulate_doorbell(true);

    let iova = engine
        .map_vmo(PhysAddr::new(0xA000_0000), 4096, true)
        .expect("map VMO");
    engine
        .hw
        .hw_submit_packet(1, iova, 64, 3)
        .expect("live MMIO RTKit send");
    assert_eq!(
        mmio[(A2I_SEND1 / 4) as usize],
        APPLE_M5_MAX_ANE.regs.rtkit_app_endpoint as u32
    );

    // Populate I2A completion message in mock MMIO mailbox registers.
    let comp = ((ANE_RTKIT_OP_COMPLETE as u64) << 52) | 3;
    mmio[(I2A_RECV0 / 4) as usize] = comp as u32;
    mmio[((I2A_RECV0 + 4) / 4) as usize] = (comp >> 32) as u32;
    mmio[(I2A_RECV1 / 4) as usize] = APPLE_M5_MAX_ANE.regs.rtkit_app_endpoint as u32;
    mmio[(I2A_CONTROL / 4) as usize] = 0; // non-empty

    assert!(engine.hw.hw_poll_fence(1, 3));
    assert_eq!(engine.hw.completed_fence(), 3);
    assert_ne!(mmio[(I2A_CONTROL / 4) as usize] & CTRL_EMPTY, 0);
    // Keep unused import check clean: verify EP_MGMT constant is zero.
    assert_eq!(EP_MGMT, 0);
}

#[test]
fn qcom_hexagon_v79_sm8750_live_fastrpc_nsp_mmio() {
    let mut mmio = vec![0u32; 0x400].into_boxed_slice();
    let mmio_va = mmio.as_mut_ptr() as u64;
    let mmio_size = mmio.len() * 4;
    let regs = QCOM_HEXAGON_V79_SM8750.regs;

    let mut engine = new_npu_engine::<DummyCoherent>(&QCOM_HEXAGON_V79_SM8750, mmio_va, mmio_size);
    let fw = build_fw_image(MAGIC_ELF, 79, 1, 512);
    engine
        .hw
        .load_firmware(&fw, PhysAddr::new(0x8800_0000))
        .expect("load cdsp.mbn");

    let iova = engine
        .map_vmo(PhysAddr::new(0x9100_0000), 16384, true)
        .expect("map FastRPC buffer");
    engine
        .hw
        .hw_submit_packet(0, iova, 512, 5)
        .expect("FastRPC NSP invoke");
    assert_eq!(mmio[(regs.cmd_len_offset / 4) as usize], 512);
    assert!(!engine.hw.hw_poll_fence(0, 5));

    // Simulate NSP writing back fence 5.
    mmio[(regs.fence_lo_offset / 4) as usize] = 5;
    mmio[(regs.fence_hi_offset / 4) as usize] = 0;
    assert!(engine.hw.hw_poll_fence(0, 5));
}

// ============================================================================
// Real-Silicon Leaf Device Tests (AmdXdna2, AppleAne, QcomHexagon)
// ============================================================================

#[test]
fn real_silicon_amd_xdna2_psp_doorbell_ert_sram_and_fence() {
    // Full BAR0 mock buffer covering MPNPU SRAM (0x0000..0x0098) and PSP_C2PMSG_37 (0x10994)
    let mut bar0 = vec![0u32; 0x11000 / 4].into_boxed_slice();
    let base = bar0.as_mut_ptr() as u64;

    let mut dev: AmdXdna2Device<DummyCoherent> = AmdXdna2Hw::new_device(Some(base));
    assert_eq!(AmdXdna2Hw::NAME, "amd-xdna2");
    assert_eq!(dev.info().kind, AccelKind::Npu);
    assert_eq!(dev.info().compute_units, 32);
    assert_eq!(AMD_XDNA2_PCI_VENDOR, 0x1022);
    assert_eq!(AMD_XDNA2_PCI_DEVICE, 0x17F0);
    assert_eq!(core::mem::size_of::<XdnaErtPacket>(), 32);

    // Rejects invalid firmware magic; accepts XDNA, xclb, and ELF
    let bad_fw = build_fw_image(MAGIC_APPLE_ANE5, 1, 0, 128);
    assert_eq!(
        dev.hw.load_firmware(&bad_fw, PhysAddr::new(0x4000_0000)),
        Err(HalError::Unsupported)
    );
    let xclb_fw = build_fw_image(MAGIC_AMD_XCLBIN, 2, 3, 256);
    assert!(validate_xdna_firmware(&xclb_fw).is_ok());

    let xdna_fw = build_fw_image(MAGIC_AMD_XDNA, 2, 1, 512);
    let hdr = dev
        .hw
        .load_firmware(&xdna_fw, PhysAddr::new(0x4000_0000))
        .expect("load AMD XDNA2 fw");
    assert_eq!(hdr.magic, MAGIC_AMD_XDNA);
    assert!(dev.hw.is_firmware_loaded());
    // Verify ERT_CONFIGURE written to MPNPU_SRAM_X2I_MAILBOX_0 & PSP_C2PMSG_37 doorbell rung
    assert_eq!(bar0[(MPNPU_SRAM_X2I_MAILBOX_0 / 4) as usize], ERT_CONFIGURE);
    assert_eq!(
        bar0[(PSP_C2PMSG_37 / 4) as usize],
        (1u32 << 31) | ((0x4000_0000u64 >> 12) as u32)
    );

    // Map VMO and submit an ERT_EXECBUF command packet via AccelEngine
    let iova = dev
        .map_vmo(PhysAddr::new(0x5000_0000), 8192, true)
        .expect("map XDNA2 VMO");
    dev.hw
        .hw_submit_packet(3, iova, 128, 11)
        .expect("submit ERT_EXECBUF");
    assert_eq!(bar0[(MPNPU_SRAM_X2I_MAILBOX_0 / 4) as usize], ERT_EXECBUF);
    assert_eq!(bar0[((MPNPU_SRAM_X2I_MAILBOX_0 + 0x0C) / 4) as usize], 1 << 3);
    assert_eq!(
        bar0[((MPNPU_SRAM_X2I_MAILBOX_0 + 0x10) / 4) as usize],
        iova as u32
    );
    assert_eq!(
        bar0[((MPNPU_SRAM_X2I_MAILBOX_0 + 0x18) / 4) as usize],
        11
    );
    assert_eq!(bar0[(MPNPU_PUB_SEC_INTR / 4) as usize], (3 << 16) | 1);
    assert!(!dev.hw.hw_poll_fence(3, 11));

    // Hardware completes fence 11 in MPNPU_PUB_FENCE_LO/HI
    bar0[(MPNPU_PUB_FENCE_LO / 4) as usize] = 11;
    bar0[(MPNPU_PUB_FENCE_HI / 4) as usize] = 0;
    assert!(dev.hw.hw_poll_fence(3, 11));
    assert_eq!(dev.hw.completed_fence(), 11);

    // Also verify explicit ERT_START_CU submission in detached mode
    let mut detached: AmdXdna2Device<DummyCoherent> = AmdXdna2Hw::new_device(None);
    let cu_pkt = XdnaErtPacket::new_start_cu(0xF, 0x0001_0000_0000, 1);
    detached.hw.submit_ert_packet(0, cu_pkt).unwrap();
    assert_eq!(detached.hw.last_packet(), Some(cu_pkt));
    assert!(detached.hw.hw_poll_fence(0, 1));
}

#[test]
fn real_silicon_apple_ane_mmio_tq_td_l2_and_rtkit_mailbox() {
    // Unified MMIO buffer covering ANE registers (0x0000..0x0044) + RTKit ASC mailbox (0x0110..0x083C)
    let mut mmio = vec![0u32; 0x900 / 4].into_boxed_slice();
    mmio[(I2A_CONTROL / 4) as usize] = CTRL_EMPTY;
    let base = mmio.as_mut_ptr() as u64;

    let mut dev: AppleAneDevice<DummyCoherent> = AccelEngine::new(AppleAneHw::new_unified(Some(base)));
    assert_eq!(AppleAneHw::NAME, "apple-ane");
    assert_eq!(dev.info().kind, AccelKind::Npu);
    assert_eq!(dev.info().compute_units, 16);
    assert!(dev.hw.is_mmio_attached());
    dev.hw.mailbox.set_emulate_doorbell(true);

    // Configure L2 SRAM
    dev.hw.init_l2_sram(ANE_L2_CFG_ENABLE_DEFAULT);
    assert_eq!(mmio[(ANE_L2_CFG / 4) as usize], ANE_L2_CFG_ENABLE_DEFAULT);

    // Validate Apple ANE5 firmware boot command over RTKit endpoint 0x20
    let ane_fw = build_fw_image(MAGIC_APPLE_ANE5, 5, 0, 256);
    dev.hw
        .load_firmware(&ane_fw, PhysAddr::new(0x7000_0000))
        .expect("load Apple ANE fw");
    assert!(dev.hw.is_firmware_loaded());
    assert_eq!(mmio[(A2I_SEND1 / 4) as usize], ANE_RTKIT_EP as u32);
    // Clear emulated A2I_CONTROL full bit for next send
    mmio[(kernel_driver_kit::rtkit_crtp::A2I_CONTROL / 4) as usize] = 0;

    // Map VMO and submit model program -> writes ANE_TD_BASE_LO/HI, ANE_TQ_ENQUEUE & RTKit EP 0x20
    let iova = dev
        .map_vmo(PhysAddr::new(0x8000_0000), 16384, true)
        .expect("map ANE VMO");
    dev.hw
        .hw_submit_packet(2, iova, 256, 9)
        .expect("submit ANE program");
    assert_eq!(mmio[(ANE_TD_BASE_LO / 4) as usize], iova as u32);
    assert_eq!(mmio[(ANE_TD_BASE_HI / 4) as usize], (iova >> 32) as u32);
    assert_eq!(
        mmio[(ANE_TQ_ENQUEUE / 4) as usize],
        (2 << 24) | (256 << 8) | 1
    );
    assert_eq!(mmio[(A2I_SEND1 / 4) as usize], ANE_RTKIT_EP as u32);
    assert!(!dev.hw.hw_poll_fence(2, 9));

    // Complete via RTKit I2A message on ANE_RTKIT_EP
    let comp = ((ANE_MSG_MODEL_COMPLETE as u64) << 52) | 9;
    mmio[(I2A_RECV0 / 4) as usize] = comp as u32;
    mmio[((I2A_RECV0 + 4) / 4) as usize] = (comp >> 32) as u32;
    mmio[(I2A_RECV1 / 4) as usize] = ANE_RTKIT_EP as u32;
    mmio[(I2A_CONTROL / 4) as usize] = 0;
    assert!(dev.hw.hw_poll_fence(2, 9));
    assert_eq!(dev.hw.completed_fence(), 9);

    // Also verify detached RTKit handshake + submit_and_wait roundtrip
    let mut detached: AppleAneDevice<DummyCoherent> = AppleAneHw::new_device(None, None);
    assert_eq!(detached.hw.boot_rtkit(64).unwrap(), 12);
    let d_iova = detached.map_vmo(PhysAddr::new(0x8100_0000), 4096, true).unwrap();
    assert_eq!(detached.submit_and_wait(0, d_iova, 64).unwrap(), 1);
}

#[test]
fn real_silicon_qcom_hexagon_v79_and_v73_qdsp6ss_ipcc_fastrpc() {
    // Separate QDSP6SS and IPCC MMIO windows
    let mut qdsp6ss = vec![0u32; 0x500 / 4].into_boxed_slice();
    let mut ipcc = vec![0u32; 0x100 / 4].into_boxed_slice();
    let qdsp_base = qdsp6ss.as_mut_ptr() as u64;
    let ipcc_base = ipcc.as_mut_ptr() as u64;

    // 1. SM8750 Hexagon v79 (Samsung S25 Ultra)
    let mut v79: QcomHexagonDevice<DummyCoherent> =
        QcomHexagonHw::new_device(HexagonArch::V79Sm8750, Some(qdsp_base), Some(ipcc_base));
    assert_eq!(QcomHexagonHw::NAME, "qcom-hexagon");
    assert_eq!(v79.info().kind, AccelKind::Npu);
    assert_eq!(v79.info().isa_name, "hexagon_v79");
    assert_eq!(v79.info().compute_units, 8);

    // Boot CDSP firmware -> writes QDSP6SS_RST_EVB (pa >> 4) and QDSP6SS_BOOT_CORE_START = 1
    let cdsp_fw = build_fw_image(MAGIC_ELF, 79, 0, 512);
    v79.hw
        .boot_cdsp(&cdsp_fw, PhysAddr::new(0x8800_0000))
        .expect("boot SM8750 CDSP");
    assert!(v79.hw.is_cdsp_booted());
    assert_eq!(
        qdsp6ss[(QDSP6SS_RST_EVB / 4) as usize],
        (0x8800_0000u64 >> 4) as u32
    );
    assert_eq!(qdsp6ss[(QDSP6SS_BOOT_CORE_START / 4) as usize], 1);

    // Submit FastRPC invoke -> verifies FastRpcInvokeHdr + IPCC_SEND_CDSP doorbell
    let iova = v79
        .map_vmo(PhysAddr::new(0x9200_0000), 8192, true)
        .expect("map FastRPC buffer");
    v79.hw
        .hw_submit_packet(1, iova, 320, 6)
        .expect("submit FastRPC invoke");
    let hdr = v79.hw.last_invoke_hdr().expect("FastRpcInvokeHdr recorded");
    assert_eq!(
        hdr,
        FastRpcInvokeHdr {
            handle: 1,
            sc: fastrpc_scalars(1, 1, 1),
            cmd_iova: iova,
            cmd_len: 320,
            fence: 6,
        }
    );
    assert_eq!(ipcc[(IPCC_SEND_CDSP / 4) as usize], (1 << 16) | 6);
    assert!(!v79.hw.hw_poll_fence(1, 6));

    // Hardware signals completion via QDSP6SS_BOOT_STATUS
    qdsp6ss[(QDSP6SS_BOOT_STATUS / 4) as usize] = 6;
    assert!(v79.hw.hw_poll_fence(1, 6));
    assert_eq!(v79.hw.completed_fence(), 6);

    // 2. SM7635 Hexagon v73 (Motorola Edge 70 Fusion) detached full AccelEngine roundtrip
    let mut v73: QcomHexagonDevice<DummyCoherent> =
        QcomHexagonHw::new_device(HexagonArch::V73Sm7635, None, None);
    assert_eq!(v73.info().isa_name, "hexagon_v73");
    assert_eq!(v73.info().compute_units, 4);
    assert_eq!(v73.info().max_queues, 4);
    let mbn_fw = build_fw_image(MAGIC_QCOM_MBN0, 73, 0, 256);
    v73.hw
        .boot_cdsp(&mbn_fw, PhysAddr::new(0x8900_0000))
        .expect("boot SM7635 CDSP");
    let iova73 = v73.map_vmo(PhysAddr::new(0x9300_0000), 4096, true).unwrap();
    assert_eq!(v73.submit_and_wait(0, iova73, 128).unwrap(), 1);
}
