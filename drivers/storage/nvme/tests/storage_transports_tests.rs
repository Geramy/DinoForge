use drv_nvme::*;
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{
    EP_MGMT, EPMAP, HELLO, IOP_PWR_STATE, RTKIT_MAX_VERSION, RtkitState, STARTEP,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{BlockDevice, DmaCoherency, HalError, VirtAddr};

struct TestCoherentDma;
impl DmaCoherency for TestCoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_va: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_va: VirtAddr, _len: usize) {}
}

#[repr(align(4096))]
struct AlignedPage([u8; 4096]);

#[test]
fn apple_ans2_rtkit_boot_linear_sq_mmio_and_64_tag_tcb_lifecycle() {
    assert_eq!(AppleAns2Hw::NAME, "apple-ans2-nvme");
    assert_eq!(AppleAns2Hw::KIND, DriverKind::Storage);
    assert_eq!(ANS2_MAX_TAGS, 64);

    // 256 KiB mock MMIO window covering ANS2_BOOT_STATUS (0x1300) .. ANS2_NVMMU_TCB_STAT (0x28120)
    let mut nvme_mmio = vec![0u8; 0x30000];
    let nvme_base = nvme_mmio.as_mut_ptr() as u64;
    let regs = MmioRegion::new(nvme_base);
    regs.write32(ANS2_BOOT_STATUS, ANS2_BOOT_STATUS_OK);

    let mut bounce = AlignedPage([0u8; 4096]);
    let bounce_phys = bounce.0.as_mut_ptr() as u64;

    let hw = AppleAns2Hw::new_mmio(
        nvme_base,
        None, // detached RTKit mailbox with deterministic auto-handshake
        0x0080_0000,
        0x0081_0000,
        bounce_phys,
        0,
        ANS2_DEFAULT_SECTOR_SIZE,
        1024,
    );
    let mut dev: AppleAns2Device<TestCoherentDma> = BlockEngine::new(hw);

    // 1. RTKit v12 boot handshake + ANS2 Linear SQ & NVMMU TCB table programming
    let rtkit_ver = dev.hw.init_controller().expect("ANS2 init_controller");
    assert_eq!(rtkit_ver, RTKIT_MAX_VERSION);
    assert_eq!(dev.hw.rtkit_state(), RtkitState::Running);
    assert!(dev.hw.is_linear_sq_enabled());

    // Verify RTKit TX history includes HELLO, EPMAP_ACK, STARTEP(0x20), IOP_PWR_STATE(ON)
    let tx_hist = dev.hw.mailbox().tx_history();
    assert!(tx_hist.iter().any(|m| m.endpoint() == EP_MGMT && m.msg_type() == HELLO));
    assert!(tx_hist.iter().any(|m| m.endpoint() == EP_MGMT && m.msg_type() == EPMAP));
    assert!(
        tx_hist
            .iter()
            .any(|m| m.endpoint() == EP_MGMT && m.msg_type() == STARTEP && ((m.msg0 >> 32) & 0xFF) == ANS2_RTKIT_EP_NVME as u64)
    );
    assert!(tx_hist.iter().any(|m| m.endpoint() == EP_MGMT && m.msg_type() == IOP_PWR_STATE));

    // Verify ANS2 MMIO register programming
    assert_eq!(regs.read32(ANS2_NVMMU_NUM), (63 << 16) | 63);
    assert_eq!(regs.read64_lo_hi(ANS2_NVMMU_BASE_ASQ), 0x0080_0000);
    assert_eq!(regs.read64_lo_hi(ANS2_NVMMU_BASE_IOSQ), 0x0081_0000);
    assert_eq!(regs.read32(ANS2_LINEAR_SQ_CTRL), ANS2_LINEAR_SQ_EN);

    // 2. Admin Identify Controller via reused NvmeCmd over ANS2 Linear ASQ doorbell
    let id_cmd = NvmeCmd::identify_controller(bounce_phys);
    let cqe = dev
        .hw
        .submit_admin_linear(id_cmd, 4096)
        .expect("ANS2 admin identify");
    assert!(cqe.is_ok());
    assert_eq!(dev.hw.asq_doorbells(), 1);
    assert_eq!(dev.hw.tcb_invalidations(), 1);
    assert_eq!(dev.hw.last_admin_cmd().opcode(), NVME_ADMIN_IDENTIFY);
    assert_eq!(regs.read32(ANS2_LINEAR_ASQ_DB), 0); // tag 0
    assert_eq!(regs.read32(ANS2_NVMMU_TCB_INVAL), 0);

    // 3. BlockDevice write + read + flush via BlockEngine<AppleAns2Hw, CoherentDma>
    let mut tx_sector = [0u8; 4096];
    tx_sector[0..16].copy_from_slice(b"APPLE-M5-ANS2-OK");
    tx_sector[4095] = 0xA5;
    dev.write_sector(42, &tx_sector).expect("ANS2 write sector");
    assert_eq!(dev.hw.last_io_cmd().opcode(), NVME_NVM_WRITE);
    assert_eq!(dev.hw.last_io_cmd().cdw10, 42);
    assert_eq!(dev.hw.iosq_doorbells(), 1);
    assert_eq!(regs.read32(ANS2_LINEAR_IOSQ_DB), 1); // tag 1
    assert_eq!(regs.read32(ANS2_NVMMU_TCB_INVAL), 1);
    let tcb1 = dev.hw.tcb_slot(1).expect("TCB slot 1");
    assert_eq!(tcb1.opcode, NVME_NVM_WRITE);
    assert_eq!(tcb1.dma_flags, ANS2_TCB_DMA_TO_DEV);
    assert_eq!(tcb1.length, 4096);
    assert_eq!(tcb1.prp1, bounce_phys);

    let mut rx_sector = [0u8; 4096];
    dev.read_sector(42, &mut rx_sector)
        .expect("ANS2 read sector");
    assert_eq!(rx_sector, tx_sector);
    assert_eq!(dev.hw.last_io_cmd().opcode(), NVME_NVM_READ);
    let tcb2 = dev.hw.tcb_slot(2).expect("TCB slot 2");
    assert_eq!(tcb2.opcode, NVME_NVM_READ);
    assert_eq!(tcb2.dma_flags, ANS2_TCB_DMA_FROM_DEV);

    dev.flush().expect("ANS2 flush");
    assert_eq!(dev.hw.last_io_cmd().opcode(), NVME_NVM_FLUSH);
    assert_eq!(dev.stats(), (1, 1));
    assert_eq!(dev.flush_count(), 1);
    assert_eq!(dev.hw.in_flight_tag_mask(), 0);

    // 4. Exhaust all 64 hardware tags, verify 65th fails with Exhausted, then invalidate all 64
    for expected_tag in 0..ANS2_MAX_TAGS {
        let tag = dev.hw.alloc_tag().expect("alloc within 64 tags");
        assert!((tag as usize) < ANS2_MAX_TAGS);
        let _ = expected_tag;
    }
    assert_eq!(dev.hw.in_flight_tag_mask(), u64::MAX);
    assert_eq!(dev.hw.alloc_tag(), Err(HalError::Exhausted));
    for tag in 0..(ANS2_MAX_TAGS as u8) {
        dev.hw.invalidate_and_free_tag(tag).expect("free tag");
    }
    assert_eq!(dev.hw.in_flight_tag_mask(), 0);
}

#[test]
fn apple_ans2_detached_roundtrip_and_boot_fault_rejection() {
    let mut hw = AppleAns2Hw::new_detached(ANS2_DEFAULT_SECTOR_SIZE, 256);
    // Reject I/O before init_controller enables linear SQ
    let mut buf = [0u8; 4096];
    assert_eq!(hw.hw_read_sector(0, &mut buf), Err(HalError::Unsupported));

    let ver = hw.init_controller().expect("detached init");
    assert_eq!(ver, RTKIT_MAX_VERSION);
    hw.send_ans2_ep_msg(0xCAFE_BABE_0001)
        .expect("ANS2 EP app msg");

    let mut eng: AppleAns2Device<TestCoherentDma> = BlockEngine::new(hw);
    let mut w = [0x3Cu8; 4096];
    w[0..8].copy_from_slice(b"M5MAXSSD");
    eng.write_sector(7, &w).expect("detached write");
    let mut r = [0u8; 4096];
    eng.read_sector(7, &mut r).expect("detached read");
    assert_eq!(r, w);

    // Out-of-bounds LBA rejected by shared BlockEngine
    assert_eq!(eng.read_sector(256, &mut r), Err(HalError::InvalidAlignment));

    // Corrupted ANS2_BOOT_STATUS sentinel rejected during MMIO init
    let mut bad_mmio = vec![0u8; 0x30000];
    let base = bad_mmio.as_mut_ptr() as u64;
    MmioRegion::new(base).write32(ANS2_BOOT_STATUS, 0xBAD0_DEAD);
    let mut bad_hw = AppleAns2Hw::new_mmio(base, None, 0, 0, 0x1000, 0, 4096, 64);
    assert_eq!(bad_hw.init_controller(), Err(HalError::Unsupported));
}

#[test]
fn ufs4_descriptors_cover_s25_ultra_sm8750_and_edge70_sm7635() {
    assert_eq!(Ufs4Hw::NAME, "ufshci-v4");
    assert_eq!(Ufs4Hw::KIND, DriverKind::Storage);
    assert_eq!(UFS_CHIP_REGISTRY.len(), 2);

    let s25u = lookup_ufs_profile("SM8750").expect("S25 Ultra SM8750 profile");
    assert_eq!(s25u.ufshc_mmio_base, 0x01D8_4000);
    assert_eq!(s25u.max_gear, 5); // HS-Gear5
    assert_eq!(s25u.lanes, 2);
    assert_eq!(s25u.max_mb_s, 4200);
    assert_eq!(s25u.ufshci_version, UFSHCI_VERSION_4_0);
    assert!(s25u.supports_mcq);
    assert!(s25u.supports_ice_crypto);
    assert!(s25u.platform.contains("SM-S938W"));

    let edge70 = lookup_ufs_profile("SM7635").expect("Edge 70 Fusion SM7635 profile");
    assert_eq!(edge70.ufshc_mmio_base, 0x01D8_4000);
    assert_eq!(edge70.lanes, 2);
    assert_eq!(edge70.ufshci_version, UFSHCI_VERSION_4_0);
    assert!(edge70.platform.contains("Motorola Edge 70 Fusion"));
}

#[test]
fn ufs4_mmio_linkstartup_utrd_scsi_upiu_framing_and_block_engine_io() {
    let mut ufshc_mmio = vec![0u8; 0x1000];
    let mmio_base = ufshc_mmio.as_mut_ptr() as u64;
    let regs = MmioRegion::new(mmio_base);

    let mut data_page = AlignedPage([0u8; 4096]);
    let data_phys = data_page.0.as_mut_ptr() as u64;

    let hw = Ufs4Hw::new_mmio(
        &UFS_PROFILE_SM8750_S25_ULTRA,
        mmio_base,
        0x0040_0000,
        0x0040_2000,
        data_phys,
        0,
        2048,
    );
    let mut dev: Ufs4Device<TestCoherentDma> = BlockEngine::new(hw);

    // Must reject I/O before link startup
    let mut scratch = [0u8; 4096];
    assert_eq!(dev.read_sector(0, &mut scratch), Err(HalError::Unsupported));

    // Init UFSHCI v4.0 controller
    dev.hw.init_controller().expect("UFSHCI v4.0 init");
    assert!(dev.hw.is_link_up());
    assert_eq!(dev.hw.active_gear(), 5);
    assert_eq!(regs.read32(UFSHCI_REG_HCE), UFSHCI_HCE_ENABLE);
    assert_eq!(regs.read32(UFSHCI_REG_UICCMD), UIC_CMD_DME_LINKSTARTUP);
    assert_eq!(regs.read32(UFSHCI_REG_UTRLBA), 0x0040_0000);
    assert_eq!(regs.read32(UFSHCI_REG_UTRLBAU), 0);
    assert_eq!(regs.read32(UFSHCI_REG_UTRLRSR), 1);

    // SCSI WRITE(10) via BlockEngine::write_sector
    let mut write_buf = [0u8; 4096];
    write_buf[0..15].copy_from_slice(b"S25U-UFS4-GEAR5");
    write_buf[4095] = 0x5E;
    dev.write_sector(123, &write_buf).expect("UFS4 write");
    assert_eq!(regs.read32(UFSHCI_REG_UTRLDBR), 1 << 0); // slot 0 doorbell
    let w_upiu = dev.hw.last_upiu();
    assert_eq!(w_upiu.trans_type, UPIU_TRANSACTION_COMMAND);
    assert_eq!(w_upiu.flags, UPIU_CMD_FLAGS_WRITE);
    assert_eq!(w_upiu.scsi_opcode(), SCSI_OP_WRITE_10);
    assert_eq!(w_upiu.cdb_lba10(), 123);
    assert_eq!(w_upiu.cdb_blocks10(), 1);
    assert_eq!(w_upiu.expected_xfer_len(), 4096);
    assert!(dev.hw.last_utrd().is_success());
    assert_eq!(dev.hw.last_prdt().byte_count_minus_1, 4095);

    // SCSI READ(10) via BlockEngine::read_sector
    let mut read_buf = [0u8; 4096];
    dev.read_sector(123, &mut read_buf).expect("UFS4 read");
    assert_eq!(read_buf, write_buf);
    assert_eq!(regs.read32(UFSHCI_REG_UTRLDBR), 1 << 1); // slot 1 doorbell
    let r_upiu = dev.hw.last_upiu();
    assert_eq!(r_upiu.flags, UPIU_CMD_FLAGS_READ);
    assert_eq!(r_upiu.scsi_opcode(), SCSI_OP_READ_10);
    assert_eq!(r_upiu.cdb_lba10(), 123);

    // SCSI SYNCHRONIZE_CACHE(10) via BlockEngine::flush
    dev.flush().expect("UFS4 flush");
    assert_eq!(regs.read32(UFSHCI_REG_UTRLDBR), 1 << 2); // slot 2 doorbell
    let f_upiu = dev.hw.last_upiu();
    assert_eq!(f_upiu.flags, UPIU_CMD_FLAGS_NONE);
    assert_eq!(f_upiu.scsi_opcode(), SCSI_OP_SYNCHRONIZE_CACHE_10);
    assert_eq!(f_upiu.expected_xfer_len(), 0);
    assert_eq!(dev.hw.doorbells_rung(), 3);
    assert_eq!(dev.stats(), (1, 1));
    assert_eq!(dev.flush_count(), 1);
}

#[test]
fn ufs4_detached_edge70_sm7635_roundtrip() {
    let mut hw = Ufs4Hw::new_detached(&UFS_PROFILE_SM7635_EDGE70, 512);
    hw.set_lun(2);
    hw.init_controller().expect("Edge70 UFS4 init");
    assert_eq!(hw.active_gear(), 4);

    let mut dev: Ufs4Device<TestCoherentDma> = BlockEngine::new(hw);
    let mut payload = [0x77u8; 4096];
    payload[0..6].copy_from_slice(b"SM7635");
    dev.write_sector(19, &payload).expect("SM7635 write");
    assert_eq!(dev.hw.last_upiu().lun, 2);

    let mut out = [0u8; 4096];
    dev.read_sector(19, &mut out).expect("SM7635 read");
    assert_eq!(out, payload);
}

#[test]
fn tegra_sdmmc_switch_microsd1_and_emmc4_mmio_and_detached_roundtrip() {
    assert_eq!(TegraSdmmcHw::NAME, "tegra-sdmmc");
    assert_eq!(TegraSdmmcHw::KIND, DriverKind::Storage);
    assert_eq!(TegraSdmmcSlot::MicroSd1.phys_base(), 0x700B_0000);
    assert_eq!(TegraSdmmcSlot::Emmc4.phys_base(), 0x700B_0600);
    assert_eq!(TegraSdmmcSlot::MicroSd1.bus_width_bits(), 4);
    assert_eq!(TegraSdmmcSlot::Emmc4.bus_width_bits(), 8);

    // 1. Live MMIO programming for Switch eMMC4 (SDMMC4 @ 0x700B_0600)
    let mut sdhci_mmio = vec![0u8; 0x100];
    let mmio_base = sdhci_mmio.as_mut_ptr() as u64;
    let regs = MmioRegion::new(mmio_base);

    let mut bounce = AlignedPage([0u8; 4096]);
    let bounce_addr = bounce.0.as_mut_ptr() as u64;

    let mut emmc: TegraSdmmcDevice<TestCoherentDma> =
        open_tegra_sdmmc(TegraSdmmcSlot::Emmc4, Some(mmio_base), 1024);
    assert!(emmc.hw.is_mmio_attached());
    assert!(emmc.hw.is_initialized());
    assert_eq!(
        regs.read16(SDHCI_CLK_CTRL),
        SDHCI_CLK_INT_EN | SDHCI_CLK_CARD_EN
    );
    assert_eq!(
        regs.read8(SDHCI_HOST_CTRL),
        SDHCI_HOST_8BIT | SDHCI_HOST_HIGH_SPEED
    );
    assert_eq!(regs.read16(SDHCI_BLK_SIZE), SDMMC_SECTOR_SIZE as u16);

    emmc.hw.set_dma_buffer(bounce_addr, bounce_addr);
    let mut tx = [0u8; 512];
    tx[0..16].copy_from_slice(b"SWITCH-EMMC4-OK!");
    tx[511] = 0xCC;
    emmc.write_sector(100, &tx).expect("SDMMC4 single write");
    assert_eq!(emmc.hw.last_cmd_opcode(), CMD24_WRITE_SINGLE);
    assert_eq!(regs.read32(SDHCI_ARGUMENT), 100);
    assert_eq!(regs.read16(SDHCI_BLK_COUNT), 1);
    assert_eq!(regs.read32(SDHCI_DMA_ADDR), bounce_addr as u32);
    assert_eq!(regs.read16(SDHCI_TRANSFER_MODE), SDHCI_TRNS_DMA);

    let mut rx = [0u8; 512];
    emmc.read_sector(100, &mut rx).expect("SDMMC4 single read");
    assert_eq!(rx, tx);
    assert_eq!(emmc.hw.last_cmd_opcode(), CMD17_READ_SINGLE);
    assert_eq!(
        regs.read16(SDHCI_TRANSFER_MODE),
        SDHCI_TRNS_DMA | SDHCI_TRNS_READ
    );
    assert_eq!(emmc.stats(), (1, 1));

    // 2. Detached RAM-backed mode for microSD1 (SDMMC1 @ 0x700B_0000) including multi-block CMD25/CMD18 + CMD12
    let mut sd: TegraSdmmcDevice<TestCoherentDma> =
        open_tegra_sdmmc(TegraSdmmcSlot::MicroSd1, None, 2048);
    assert!(!sd.hw.is_mmio_attached());
    assert_eq!(sd.sector_size(), 512);
    assert_eq!(sd.sector_count(), 2048);

    let mut multi_w = [0u8; 1024];
    multi_w[0..12].copy_from_slice(b"MICROSD-BLK0");
    multi_w[512..524].copy_from_slice(b"MICROSD-BLK1");
    sd.hw.write_blocks(32, 2, &multi_w).expect("CMD25 multi write");
    assert_eq!(sd.hw.last_cmd_opcode(), CMD12_STOP_TRANSMISSION);

    let mut multi_r = [0u8; 1024];
    sd.hw.read_blocks(32, 2, &mut multi_r).expect("CMD18 multi read");
    assert_eq!(multi_r, multi_w);
    assert_eq!(sd.hw.last_cmd_opcode(), CMD12_STOP_TRANSMISSION);

    // Single-sector read via BlockDevice trait hits cached block 33
    let mut b33 = [0u8; 512];
    sd.read_sector(33, &mut b33).expect("read block 33");
    assert_eq!(&b33[0..12], b"MICROSD-BLK1");

    // Out-of-bounds LBA rejected by BlockEngine
    assert_eq!(sd.read_sector(2048, &mut b33), Err(HalError::InvalidAlignment));
}
