use boot_board_tegra210_switch1::devices::car_pmc::opt_mmio;
use boot_board_tegra210_switch1::devices::emc_mc::{
    EMC_CFG, EMC_CFG_UPDATE, EMC_MRW, EMC_QUSE, EMC_R2W, EMC_RAS, EMC_RC, EMC_RD_RCD, EMC_REXT,
    EMC_RFC, EMC_RP, EMC_RRD, EMC_TIMING_CONTROL, EMC_W2R, EMC_WDV, EMC_WR_RCD, EMC_ZCAL_INTERVAL,
    EMC_ZCAL_WAIT_CNT, EMC_ZQ_CAL, EMC_ZQ_CAL_LATCH, MC_EMEM_ADR_CFG, MC_EMEM_ADR_CFG_CHANNEL_MASK,
    MC_EMEM_ADR_CFG_DEV0, MC_EMEM_ARB_CFG, MC_EMEM_ARB_OUTSTANDING_REQ, MC_EMEM_CFG,
    MC_TIMING_CONTROL, MC_VIDEO_PROTECT_BOM, MC_VIDEO_PROTECT_SIZE_MB, dram_vendor_for_strap,
    encode_mrw,
};
use boot_board_tegra210_switch1::devices::pmic::{
    I2C_CMD_DATA1, I2C_CONFIG_LOAD, I2C_CONFIG_LOAD_MSTR, MAX77620_REG_LDO2_CFG,
};
use std::sync::atomic::{AtomicU64, Ordering};

static SDMMC_I2C_CFG_ADDR: AtomicU64 = AtomicU64::new(0);
unsafe fn sd_rd8(a: u64) -> u8 { unsafe { core::ptr::read_volatile(a as *const u8) } }
unsafe fn sd_wr8(a: u64, v: u8) { unsafe { core::ptr::write_volatile(a as *mut u8, v) } }
unsafe fn sd_rd16(a: u64) -> u16 { unsafe { core::ptr::read_volatile(a as *const u16) } }
unsafe fn sd_wr16(a: u64, v: u16) { unsafe { core::ptr::write_volatile(a as *mut u16, v) } }
unsafe fn sd_rd32(a: u64) -> u32 { unsafe { core::ptr::read_volatile(a as *const u32) } }
unsafe fn sd_wr32(a: u64, v: u32) {
    let target = SDMMC_I2C_CFG_ADDR.load(Ordering::Acquire);
    let eff = if target != 0 && a == target { v & !I2C_CONFIG_LOAD_MSTR } else { v };
    unsafe { core::ptr::write_volatile(a as *mut u32, eff) };
}
unsafe fn sd_rd64(a: u64) -> u64 { unsafe { core::ptr::read_volatile(a as *const u64) } }
unsafe fn sd_wr64(a: u64, v: u64) { unsafe { core::ptr::write_volatile(a as *mut u64, v) } }
use boot_board_tegra210_switch1::devices::regs::*;
use boot_board_tegra210_switch1::devices::sdmmc::{
    SDHCI_ARGUMENT, SDHCI_BLOCK_COUNT, SDHCI_BLOCK_SIZE, SDHCI_BUF_DATA_PORT,
    SDHCI_BUFFER_READ_READY, SDHCI_CLK_CTRL, SDHCI_CMD, SDHCI_CTRL2_EXEC_TUNING,
    SDHCI_CTRL2_TUNED_CLK, SDHCI_CTRL2_UHS_MASK, SDHCI_CTRL2_UHS_SDR104, SDHCI_CTRL2_VDD_180,
    SDHCI_DATA_LVL_MASK, SDHCI_HOST_4BIT, SDHCI_HOST_CTRL, SDHCI_HOST_CTRL2, SDHCI_HOST_HIGHSPEED,
    SDHCI_INT_CMD_COMPLETE, SDHCI_INT_STATUS, SDHCI_INT_XFER_COMPLETE, SDHCI_PRESENT_STATE,
    SDHCI_PWR_CTRL, SDHCI_RESPONSE_0, SDHCI_SW_RESET, SDHCI_XFER_MODE, SdhciBus,
    TEGRA_SDMMC_VENDOR_CLOCK_CNTRL, TegraSdmmc,
};
use boot_board_tegra210_switch1::devices::sdmmc_tuning::{
    CAR_CLK_SRC_SDMMC1_DS25, CAR_CLK_SRC_SDMMC1_HS50, CAR_CLK_SRC_SDMMC1_SDR50,
    CAR_CLK_SRC_SDMMC1_SDR104, SdmmcSpeedMode, select_best_tuning_tap,
};
use boot_board_tegra210_switch1::{
    CarPmcController, CarPmcMmioConfig, EmcMcController, Max77620Pmic,
};
use boot_stage_core::config::{
    BootDisplayConfig, BootMemoryTrainingConfig, BootPmicConfig, BootStageConfig,
    BootStorageConfig, BootStorageKind, DramType, DramVendor, SocRevision,
};
use boot_stage_core::fat32::{BlockSource, Fat32Volume};
use boot_stage_core::ramdisk::find_esp_partition;

/// Deterministic mock SDHCI bus implementing genuine hardware FIFO + W1C `INT_STATUS` semantics:
/// reading word 128 of block `N` immediately advances the FIFO to block `N+1` and asserts
/// `INT_BRR` for block `N+1`, so any driver that clears `INT_BRR` *after* draining 128 words
/// loses block `N+1`'s `INT_BRR` and fails with a timeout.
struct MockSdhciFifoBus {
    disk: Vec<u8>,
    blk_size: u16,
    blk_cnt: u16,
    arg: u32,
    xfer_mode: u16,
    resp0: u32,
    int_status: u32,
    host_ctrl: u8,
    pwr_ctrl: u8,
    clk_ctrl: u16,
    host_ctrl2: u16,
    venclkctl: u32,
    present_state: u32,
    cur_lba: usize,
    blocks_left: usize,
    word_in_block: usize,
    cmd6_buf: Option<[u8; 64]>,
    cmd6_word: usize,
    cmd6_modes_mask: u8,
    cmd6_fail: bool,
    allow_1v8: bool,
    card_s18a: bool,
    cmd11_fail: bool,
    vddio_1v8_switches: usize,
    cmd19_pass_for_car: Option<u32>,
    cmd19_tuned_tap: u8,
    cmd19_iters: usize,
    last_car_clk_src: u32,
    cmd17_count: usize,
    cmd18_count: usize,
    auto_cmd12_count: usize,
    brr_cleared_before_drain: usize,
    cmd_dat_resets: usize,
    inject_err_on_block: Option<usize>,
    blocks_transferred_in_cmd: usize,
}

impl MockSdhciFifoBus {
    fn new(disk: Vec<u8>) -> Self {
        Self {
            disk,
            blk_size: 512,
            blk_cnt: 0,
            arg: 0,
            xfer_mode: 0,
            resp0: 0,
            int_status: 0,
            host_ctrl: 0,
            pwr_ctrl: 0,
            clk_ctrl: 0,
            host_ctrl2: 0,
            venclkctl: 0,
            present_state: 0,
            cur_lba: 0,
            blocks_left: 0,
            word_in_block: 0,
            cmd6_buf: None,
            cmd6_word: 0,
            cmd6_modes_mask: 0,
            cmd6_fail: false,
            allow_1v8: false,
            card_s18a: false,
            cmd11_fail: false,
            vddio_1v8_switches: 0,
            cmd19_pass_for_car: None,
            cmd19_tuned_tap: 28,
            cmd19_iters: 0,
            last_car_clk_src: 0,
            cmd17_count: 0,
            cmd18_count: 0,
            auto_cmd12_count: 0,
            brr_cleared_before_drain: 0,
            cmd_dat_resets: 0,
            inject_err_on_block: None,
            blocks_transferred_in_cmd: 0,
        }
    }

    fn handle_cmd(&mut self, cmd_val: u16) {
        let idx = ((cmd_val >> 8) & 0x3F) as u8;
        let has_data = (cmd_val & 0x20) != 0;
        self.int_status |= SDHCI_INT_CMD_COMPLETE;
        match idx {
            0 => self.resp0 = 0,
            8 => self.resp0 = 0x0000_01AA,
            41 => {
                let s18a = if self.card_s18a && (self.arg & (1 << 24)) != 0 { 1 << 24 } else { 0 };
                self.resp0 = 0xC0FF_8000 | s18a;
            }
            11 => {
                if self.cmd11_fail {
                    self.int_status |= 0x0001_0000; // Command Timeout Error
                } else {
                    self.resp0 = 0x0000_0300;
                    self.present_state |= SDHCI_DATA_LVL_MASK;
                }
            }
            3 => self.resp0 = 0x1234_0000, // RCA 0x1234
            6 if has_data => {
                if self.cmd6_fail || self.cmd6_modes_mask == 0 {
                    self.int_status |= 0x0001_0000; // Command Timeout Error
                    return;
                }
                let mut status = [0u8; 64];
                status[0] = 0x00;
                status[1] = 0xC8; // 200 mA
                status[13] = 0x01 | self.cmd6_modes_mask;
                let req_mode = (self.arg & 0x0F) as u8;
                let supported = req_mode == 0x0F || (status[13] & (1u8 << (req_mode & 7))) != 0;
                status[16] = if req_mode == 0x0F { 0 } else if supported { req_mode } else { 0x0F };
                self.cmd6_buf = Some(status);
                self.cmd6_word = 0;
                self.resp0 = 0x0000_0900;
                self.int_status |= SDHCI_BUFFER_READ_READY;
            }
            19 => {
                self.cmd19_iters += 1;
                if self.cmd19_pass_for_car == Some(self.last_car_clk_src) {
                    self.int_status |= SDHCI_BUFFER_READ_READY;
                    if self.cmd19_iters >= 16 {
                        self.venclkctl =
                            (self.venclkctl & !0x00FF_0000) | ((self.cmd19_tuned_tap as u32) << 16);
                        self.host_ctrl2 = (self.host_ctrl2 & !SDHCI_CTRL2_EXEC_TUNING)
                            | SDHCI_CTRL2_TUNED_CLK;
                    }
                } else {
                    self.int_status |= 0x0020_0000; // Data CRC Error
                }
            }
            17 | 18 => {
                if idx == 17 {
                    self.cmd17_count += 1;
                } else {
                    self.cmd18_count += 1;
                }
                self.resp0 = 0x0000_0900;
                self.cur_lba = self.arg as usize;
                self.blocks_left = if idx == 17 { 1 } else { self.blk_cnt as usize };
                self.word_in_block = 0;
                self.blocks_transferred_in_cmd = 0;
                self.present_state = (self.present_state & SDHCI_DATA_LVL_MASK) | 0x02;
                if self.inject_err_on_block == Some(0) {
                    self.int_status |= 0x0020_0000; // Data CRC Error
                } else {
                    self.int_status |= SDHCI_BUFFER_READ_READY;
                }
            }
            _ => self.resp0 = 0x0000_0900,
        }
    }
}

impl SdhciBus for MockSdhciFifoBus {
    fn is_live(&self) -> bool { true }
    fn supports_1v8_switch(&self) -> bool { self.allow_1v8 }
    fn switch_vddio_1v8(&mut self) -> Result<(), &'static str> {
        if !self.allow_1v8 { return Err("1.8V disabled"); }
        self.vddio_1v8_switches += 1;
        Ok(())
    }
    fn set_car_clk_source(&mut self, clk_src: u32) { self.last_car_clk_src = clk_src; }
    fn read8(&mut self, off: u64) -> u8 {
        match off {
            SDHCI_HOST_CTRL => self.host_ctrl,
            SDHCI_PWR_CTRL => self.pwr_ctrl,
            SDHCI_SW_RESET => 0,
            _ => 0,
        }
    }
    fn write8(&mut self, off: u64, val: u8) {
        match off {
            SDHCI_HOST_CTRL => self.host_ctrl = val,
            SDHCI_PWR_CTRL => self.pwr_ctrl = val,
            SDHCI_SW_RESET if (val & 0x06) == 0x06 => {
                self.cmd_dat_resets += 1;
                self.blocks_left = 0;
                self.cmd6_buf = None;
                self.present_state &= SDHCI_DATA_LVL_MASK;
            }
            _ => {}
        }
    }
    fn read16(&mut self, off: u64) -> u16 {
        match off {
            SDHCI_CLK_CTRL => self.clk_ctrl | 0x0002,
            SDHCI_HOST_CTRL2 => self.host_ctrl2,
            _ => 0,
        }
    }
    fn write16(&mut self, off: u64, val: u16) {
        match off {
            SDHCI_BLOCK_SIZE => self.blk_size = val,
            SDHCI_BLOCK_COUNT => self.blk_cnt = val,
            SDHCI_XFER_MODE => self.xfer_mode = val,
            SDHCI_CLK_CTRL => self.clk_ctrl = val,
            SDHCI_HOST_CTRL2 => {
                if (val & SDHCI_CTRL2_EXEC_TUNING) != 0 && (self.host_ctrl2 & SDHCI_CTRL2_EXEC_TUNING) == 0 {
                    self.cmd19_iters = 0;
                }
                self.host_ctrl2 = val;
            }
            SDHCI_CMD => self.handle_cmd(val),
            _ => {}
        }
    }
    fn read32(&mut self, off: u64) -> u32 {
        match off {
            SDHCI_INT_STATUS => self.int_status,
            SDHCI_RESPONSE_0 => self.resp0,
            SDHCI_PRESENT_STATE => self.present_state,
            TEGRA_SDMMC_VENDOR_CLOCK_CNTRL => self.venclkctl,
            SDHCI_BUF_DATA_PORT => {
                if let Some(buf) = self.cmd6_buf {
                    let o = self.cmd6_word * 4;
                    let w = u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
                    self.cmd6_word += 1;
                    if self.cmd6_word == 16 {
                        self.cmd6_buf = None;
                        self.int_status |= SDHCI_INT_XFER_COMPLETE;
                    }
                    return w;
                }
                assert!(self.blocks_left > 0, "FIFO read with no active block");
                if self.word_in_block == 0 && (self.int_status & SDHCI_BUFFER_READ_READY) == 0 {
                    self.brr_cleared_before_drain += 1;
                }
                let byte_off = self.cur_lba * 512 + self.word_in_block * 4;
                let word = u32::from_le_bytes([
                    self.disk[byte_off],
                    self.disk[byte_off + 1],
                    self.disk[byte_off + 2],
                    self.disk[byte_off + 3],
                ]);
                self.word_in_block += 1;
                if self.word_in_block == 128 {
                    self.word_in_block = 0;
                    self.cur_lba += 1;
                    self.blocks_left -= 1;
                    self.blocks_transferred_in_cmd += 1;
                    if self.blocks_left > 0 {
                        if self.inject_err_on_block == Some(self.blocks_transferred_in_cmd) {
                            self.int_status |= 0x0020_0000; // Data CRC Error
                        } else {
                            self.int_status |= SDHCI_BUFFER_READ_READY;
                        }
                    } else {
                        if (self.xfer_mode & 0x000C) == 0x0004 {
                            self.auto_cmd12_count += 1;
                        }
                        self.present_state &= SDHCI_DATA_LVL_MASK;
                        self.int_status |= SDHCI_INT_XFER_COMPLETE;
                    }
                }
                word
            }
            _ => 0,
        }
    }
    fn write32(&mut self, off: u64, val: u32) {
        match off {
            SDHCI_ARGUMENT => self.arg = val,
            SDHCI_INT_STATUS => self.int_status &= !val, // Hardware W1C!
            TEGRA_SDMMC_VENDOR_CLOCK_CNTRL => self.venclkctl = val,
            _ => {}
        }
    }
}

fn storage_cfg_4bit() -> BootStorageConfig {
    BootStorageConfig {
        kind: BootStorageKind::Sdmmc,
        bus_width: 4,
        max_khz: 50_000,
        partition_index: 0,
        esp_subdir: "EFI/DINOFORGE",
    }
}

/// Builds a FAT32 disk image (MBR-partitioned or raw-VBR superfloppy) with cluster size `spc`.
fn build_fat32_disk(spc: usize, use_mbr: bool, stage1_payload: &[u8]) -> (Vec<u8>, usize) {
    let part_lba = if use_mbr { 2048usize } else { 0usize };
    let reserved = 32usize;
    let fat_secs = 32usize;
    let data_lba = part_lba + reserved + fat_secs;
    let total_secs = data_lba + 32 * spc;
    let mut img = vec![0u8; total_secs * 512];

    if use_mbr {
        img[510] = 0x55;
        img[511] = 0xAA;
        let p0 = &mut img[446..462];
        p0[4] = 0x0C; // FAT32 LBA
        p0[8..12].copy_from_slice(&(part_lba as u32).to_le_bytes());
        p0[12..16].copy_from_slice(&((total_secs - part_lba) as u32).to_le_bytes());
    }

    let bpb = &mut img[part_lba * 512..(part_lba + 1) * 512];
    bpb[0] = 0xEB;
    bpb[1] = 0x58;
    bpb[2] = 0x90;
    bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
    bpb[13] = spc as u8;
    bpb[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
    bpb[16] = 1;
    bpb[32..36].copy_from_slice(&((total_secs - part_lba) as u32).to_le_bytes());
    bpb[36..40].copy_from_slice(&(fat_secs as u32).to_le_bytes());
    bpb[44..48].copy_from_slice(&2u32.to_le_bytes());
    bpb[82..90].copy_from_slice(b"FAT32   ");
    bpb[510] = 0x55;
    bpb[511] = 0xAA;

    let fat_off = (part_lba + reserved) * 512;
    let cluster_off = |c: usize| (data_lba + (c - 2) * spc) * 512;
    let set_fat = |disk: &mut [u8], c: usize, val: u32| {
        let o = fat_off + c * 4;
        disk[o..o + 4].copy_from_slice(&val.to_le_bytes());
    };
    set_fat(&mut img, 0, 0x0FFF_FFF8);
    set_fat(&mut img, 1, 0x0FFF_FFFF);
    set_fat(&mut img, 2, 0x0FFF_FFFF); // root
    set_fat(&mut img, 3, 0x0FFF_FFFF); // EFI

    let write_entry = |dir: &mut [u8], slot: usize, name: &[u8; 11], attr: u8, cl: u32, sz: u32| {
        let e = &mut dir[slot * 32..(slot + 1) * 32];
        e[0..11].copy_from_slice(name);
        e[11] = attr;
        e[20..22].copy_from_slice(&((cl >> 16) as u16).to_le_bytes());
        e[26..28].copy_from_slice(&(cl as u16).to_le_bytes());
        e[28..32].copy_from_slice(&sz.to_le_bytes());
    };

    let csize = spc * 512;
    let file_clusters = stage1_payload.len().div_ceil(csize).max(1);
    for i in 0..file_clusters {
        let c = 4 + i;
        let dst = cluster_off(c);
        let src_start = i * csize;
        let take = (stage1_payload.len() - src_start).min(csize);
        img[dst..dst + take].copy_from_slice(&stage1_payload[src_start..src_start + take]);
        set_fat(&mut img, c, if i + 1 < file_clusters { (c + 1) as u32 } else { 0x0FFF_FFFF });
    }
    write_entry(&mut img[cluster_off(2)..cluster_off(2) + 512], 0, b"EFI        ", 0x10, 3, 0);
    write_entry(
        &mut img[cluster_off(3)..cluster_off(3) + 512],
        0,
        b"STAGE1  BIN",
        0x20,
        4,
        stage1_payload.len() as u32,
    );
    (img, data_lba + 2 * spc)
}

#[test]
fn sdmmc_multiblock_cmd18_2_8_16_sectors_with_real_fifo_semantics() {
    let mut disk = vec![0u8; 64 * 512];
    for (i, b) in disk.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37)) ^ (i >> 9) ^ 0xA5) as u8;
    }
    let mut sd = TegraSdmmc::with_bus(MockSdhciFifoBus::new(disk.clone()));
    sd.init_card(&storage_cfg_4bit()).unwrap();
    assert!(sd.is_initialized());
    assert!(sd.is_sdhc());
    assert_eq!(sd.rca(), 0x1234);

    // Single-block CMD17 check
    let mut sec1 = [0u8; 512];
    sd.read_sector(3, &mut sec1).unwrap();
    assert_eq!(&sec1[..], &disk[3 * 512..4 * 512]);
    assert_eq!(sd.bus().cmd17_count, 1);

    // Multi-block CMD18 checks: 2, 8, and 16 sectors (would hang if INT_BRR cleared after drain!)
    for (lba, count) in [(4u64, 2u16), (8u64, 8u16), (20u64, 16u16)] {
        let mut buf = vec![0u8; (count as usize) * 512];
        sd.read_sectors(lba, count, &mut buf).unwrap();
        let off = (lba as usize) * 512;
        assert_eq!(buf.as_slice(), &disk[off..off + buf.len()]);
    }
    assert_eq!(sd.bus().cmd18_count, 3);
    assert_eq!(sd.bus().auto_cmd12_count, 3);
    assert_eq!(sd.bus().brr_cleared_before_drain, 1 + 2 + 8 + 16);
}

#[test]
fn sdmmc_fat32_mbr_and_raw_vbr_across_cluster_sizes_1_8_64() {
    let payload: Vec<u8> = (0..(10 * 512 + 173))
        .map(|i| ((i * 19 + 7) & 0xFF) as u8)
        .collect();
    for spc in [1usize, 8, 32, 64, 128] {
        for use_mbr in [true, false] {
            let (disk, file_lba) = build_fat32_disk(spc, use_mbr, &payload);
            let mut sd = TegraSdmmc::with_bus(MockSdhciFifoBus::new(disk.clone()));
            sd.init_card(&storage_cfg_4bit()).unwrap();

            // Direct multi-sector read of a full cluster (`spc` = 1, 8, or 64 sectors)
            let mut cluster_buf = vec![0u8; spc * 512];
            sd.read_sectors(file_lba as u64, spc as u16, &mut cluster_buf).unwrap();
            assert_eq!(&cluster_buf[..], &disk[file_lba * 512..(file_lba + spc) * 512]);

            // Full FAT32 mount + file read over `TegraSdmmc<MockSdhciFifoBus>`
            let part = find_esp_partition(&mut sd).unwrap();
            assert_eq!(part.first_lba, if use_mbr { 2048 } else { 0 });
            let mut vol = Fat32Volume::mount(sd, part.first_lba).unwrap();
            let got = vol.read_file("/EFI/STAGE1.BIN").unwrap();
            assert_eq!(got, payload, "mismatch for spc={spc} use_mbr={use_mbr}");
        }
    }
}

#[test]
fn sdmmc_int_err_returns_explicit_error_and_resets_lines() {
    let disk = vec![0x5Au8; 16 * 512];
    let mut mock = MockSdhciFifoBus::new(disk);
    mock.inject_err_on_block = Some(2);
    let mut sd = TegraSdmmc::with_bus(mock);
    sd.init_card(&storage_cfg_4bit()).unwrap();
    let mut buf = vec![0u8; 8 * 512];
    assert!(sd.read_sectors(0, 8, &mut buf).is_err());
    assert!(sd.bus().cmd_dat_resets >= 1);
}

#[test]
fn switch1_sdmmc1_pinmux_gpio_e4_ldo2_sysctr0_and_rcm_recovery() {
    let mut car = vec![0u32; 0x700 / 4];
    let mut pmc = vec![0u32; 0x500 / 4];
    let mut apb = vec![0u32; 0xB00 / 4];
    let mut pinmux = vec![0u32; 0x100 / 4];
    let mut gpio2 = vec![0u32; 0x100 / 4];
    let mut sysctr0 = vec![0u32; 0x100 / 4];
    let mut i2c = vec![0u32; 0x100 / 4];

    pmc[(PMC_NO_IOPOWER / 4) as usize] = PMC_SDMMC1_IO_RAIL_BIT;
    car[(CAR_PLLMB_BASE / 4) as usize] = CAR_PLL_LOCK;

    let mmio = CarPmcMmioConfig {
        car: opt_mmio(car.as_mut_ptr() as u64),
        pmc: opt_mmio(pmc.as_mut_ptr() as u64),
        flow: None,
        sb: None,
        apb_misc: opt_mmio(apb.as_mut_ptr() as u64),
        fuse: None,
        strap_gpio: None,
        strap_mask: 0x0F,
        configured_soc: SocRevision::T210,
    };
    let mut ctrl = CarPmcController::new(mmio);
    ctrl.configure_sdmmc1_pins_and_power(
        opt_mmio(pinmux.as_mut_ptr() as u64),
        opt_mmio(gpio2.as_mut_ptr() as u64),
    );
    assert_eq!(pmc[(PMC_NO_IOPOWER / 4) as usize] & PMC_SDMMC1_IO_RAIL_BIT, 0);
    assert_ne!(pmc[(PMC_PWR_DET_VAL / 4) as usize] & PMC_SDMMC1_IO_RAIL_BIT, 0);
    assert_eq!(pinmux[(PINMUX_AUX_SDMMC1_CLK / 4) as usize], PINMUX_SDMMC1_CLK_VAL);
    assert_eq!(pinmux[(PINMUX_AUX_SDMMC1_CMD / 4) as usize], PINMUX_SDMMC1_DATA_VAL);
    assert_eq!(pinmux[(PINMUX_AUX_SDMMC1_DAT0 / 4) as usize], PINMUX_SDMMC1_DATA_VAL);
    assert_eq!(pinmux[(PINMUX_AUX_DMIC3_CLK / 4) as usize], PINMUX_PULL_DOWN);
    assert_ne!(gpio2[(GPIO_CNF_PORT_E / 4) as usize] & GPIO_E4_BIT, 0);
    assert_ne!(gpio2[(GPIO_OE_PORT_E / 4) as usize] & GPIO_E4_BIT, 0);
    assert_ne!(gpio2[(GPIO_OUT_PORT_E / 4) as usize] & GPIO_E4_BIT, 0);
    assert_eq!(apb[(APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL / 4) as usize], 0x1010_0000);

    ctrl.enable_sysctr0(opt_mmio(sysctr0.as_mut_ptr() as u64));
    assert_eq!(sysctr0[(SYSCTR0_CNTFID0 / 4) as usize], SYSCTR0_FREQ_19_2MHZ);
    assert_eq!(sysctr0[(SYSCTR0_CNTCR / 4) as usize], SYSCTR0_CNTCR_EN_HDBG);

    ctrl.mark_rcm_recovery();
    assert_ne!(pmc[(PMC_SCRATCH0 / 4) as usize] & PMC_SCRATCH0_MODE_RCM, 0);

    // MAX77620 LDO2 3.3V enable via bounded I2C5 (simulate hardware I2C_CONFIG_LOAD self-clear)
    let mut cfg = BootStageConfig::empty();
    cfg.pmic_i2c_base = i2c.as_mut_ptr() as u64;
    cfg.pmic_addr = 0x3C;
    SDMMC_I2C_CFG_ADDR.store(cfg.pmic_i2c_base + I2C_CONFIG_LOAD, Ordering::Release);
    kernel_hal::register_mmio_ops(kernel_hal::MmioOps {
        read8: sd_rd8, write8: sd_wr8, read16: sd_rd16, write16: sd_wr16,
        read32: sd_rd32, write32: sd_wr32, read64: sd_rd64, write64: sd_wr64,
    });
    let mut pmic = Max77620Pmic::from_config(&cfg);
    let res = pmic.enable_sdmmc1_ldo2_3v3();
    SDMMC_I2C_CFG_ADDR.store(0, Ordering::Release);
    kernel_hal::clear_mmio_ops();
    res.unwrap();
    assert_eq!(
        i2c[(I2C_CMD_DATA1 / 4) as usize],
        (0xF2u32 << 8) | (MAX77620_REG_LDO2_CFG as u32)
    );
}

#[test]
fn cold_boot_lpddr4_and_lpddr4x_training_erista_and_mariko() {
    for (soc, strap, exp_vendor, exp_type, exp_mr22) in [
        (SocRevision::T210, 0u8, DramVendor::Samsung, DramType::Lpddr4, 0x00u8),
        (SocRevision::T210, 1u8, DramVendor::Hynix, DramType::Lpddr4, 0x00u8),
        (SocRevision::T210, 2u8, DramVendor::Micron, DramType::Lpddr4, 0x00u8),
        (SocRevision::T210B01, 4u8, DramVendor::Samsung, DramType::Lpddr4x, 0x23u8),
        (SocRevision::T210B01, 5u8, DramVendor::Hynix, DramType::Lpddr4x, 0x23u8),
        (SocRevision::T210B01, 6u8, DramVendor::Micron, DramType::Lpddr4x, 0x23u8),
    ] {
        assert_eq!(dram_vendor_for_strap(soc, strap), (exp_vendor, exp_type));
        let mut mc = vec![0u32; 0xA00 / 4];
        let mut emc = vec![0u32; 0x700 / 4];
        let cfg = BootStageConfig {
            profile_id: "nintendo-switch-1",
            soc_rev: soc,
            car_base: 0,
            pmc_base: 0,
            emc_base: emc.as_mut_ptr() as u64,
            mc_base: mc.as_mut_ptr() as u64,
            sdmmc_base: 0,
            dc_base: 0,
            dsi_base: 0,
            pinmux_base: 0,
            gpio_base: 0,
            pmic_i2c_base: 0,
            pmic_addr: 0x3C,
            pins: &[],
            gpios: &[],
            memory_training: BootMemoryTrainingConfig {
                enabled: true,
                dram_base: 0x8000_0000,
                max_size_mib: 4096,
                strap_gpio_base: 0,
                strap_mask: 0x0F,
                init_khz: 204_000,
                target_khz: 1_600_000,
            },
            ram_profiles: &[],
            display: BootDisplayConfig::disabled(),
            pmic: BootPmicConfig::disabled(),
            storage: storage_cfg_4bit(),
        };
        let mut emc_mc = EmcMcController::from_config(&cfg);
        let res = emc_mc.cold_boot_train(&cfg, strap, soc).unwrap();
        assert_eq!(res.profile.vendor, exp_vendor);
        assert_eq!(res.profile.dram_type, exp_type);
        assert_eq!(res.dram_size_bytes, 4 * 1024 * 1024 * 1024);
        assert_eq!(mc[(MC_EMEM_CFG / 4) as usize], 4096);
        assert_eq!(mc[(MC_EMEM_ADR_CFG / 4) as usize], 1);
        assert_eq!(mc[(MC_EMEM_ADR_CFG_DEV0 / 4) as usize], 0x0008_0303);
        assert_eq!(mc[(MC_EMEM_ADR_CFG_CHANNEL_MASK / 4) as usize], 0xFFFF_2400);
        assert_eq!(mc[(MC_EMEM_ARB_CFG / 4) as usize], 0x0000_000C);
        assert_eq!(mc[(MC_EMEM_ARB_OUTSTANDING_REQ / 4) as usize], 0x8000_0080);
        assert_eq!(mc[(MC_VIDEO_PROTECT_BOM / 4) as usize], 0xFFF0_0000);
        assert_eq!(mc[(MC_VIDEO_PROTECT_SIZE_MB / 4) as usize], 0);
        assert_eq!(mc[(MC_TIMING_CONTROL / 4) as usize], 1);
        assert_ne!(emc[(EMC_CFG / 4) as usize], 0);
        for off in [
            EMC_RC, EMC_RFC, EMC_RAS, EMC_RP, EMC_R2W, EMC_W2R, EMC_RD_RCD, EMC_WR_RCD, EMC_RRD,
            EMC_REXT, EMC_WDV, EMC_QUSE,
        ] {
            assert_ne!(emc[(off / 4) as usize], 0, "EMC reg 0x{off:X} not programmed");
        }
        assert_eq!(emc[(EMC_ZCAL_INTERVAL / 4) as usize], 0x0000_0200);
        assert_eq!(emc[(EMC_ZCAL_WAIT_CNT / 4) as usize], 0x0000_0100);
        assert_eq!(emc[(EMC_ZQ_CAL / 4) as usize], EMC_ZQ_CAL_LATCH);
        assert_eq!(emc[(EMC_MRW / 4) as usize], encode_mrw(22, exp_mr22));
        assert_eq!(emc[(EMC_CFG_UPDATE / 4) as usize], 0);
        assert_eq!(emc[(EMC_TIMING_CONTROL / 4) as usize], 1);
    }
}

fn mask_range(ranges: &[(usize, usize)]) -> [u32; 4] {
    let mut m = [0u32; 4];
    for &(start, end) in ranges {
        for i in start..=end {
            m[i >> 5] |= 1u32 << (i & 31);
        }
    }
    m
}

#[test]
fn select_best_tuning_tap_handles_multiple_windows_wrap_edges_and_rejection() {
    // Multiple interior windows -> pick widest ([40..=69], width 30, mid = 54)
    let multi = mask_range(&[(10, 19), (40, 69), (90, 104)]);
    assert_eq!(select_best_tuning_tap(&multi, 8), Some((54, 30)));

    // Circular wrap across tap 127 -> 0: [120..=127] (8) + [0..=15] (16) = width 24 > [50..=65] (16)
    let wrapped = mask_range(&[(0, 15), (50, 65), (120, 127)]);
    assert_eq!(select_best_tuning_tap(&wrapped, 8), Some((3, 24)));

    // Edge windows touching 0 or 127 without wrapping
    assert_eq!(select_best_tuning_tap(&mask_range(&[(0, 15)]), 8), Some((7, 16)));
    assert_eq!(select_best_tuning_tap(&mask_range(&[(112, 127)]), 8), Some((119, 16)));

    // All 128 taps passing -> midpoint 63, width 128
    assert_eq!(select_best_tuning_tap(&[u32::MAX; 4], 8), Some((63, 128)));

    // Minimum-window rejection and all-zero rejection
    assert_eq!(select_best_tuning_tap(&mask_range(&[(10, 16), (60, 65)]), 8), None);
    assert_eq!(select_best_tuning_tap(&[0u32; 4], 8), None);
}

#[test]
fn sdmmc_cmd6_hs50_and_uhs_sdr104_sdr50_and_ds25_fallback() {
    // 1. CMD6 High-Speed 50 MHz negotiation (3.3V)
    let mut hs_bus = MockSdhciFifoBus::new(vec![0u8; 8 * 512]);
    hs_bus.cmd6_modes_mask = 0x02; // HS supported
    let mut sd_hs = TegraSdmmc::with_bus(hs_bus);
    sd_hs.init_card(&storage_cfg_4bit()).unwrap();
    assert_eq!(sd_hs.speed_mode(), SdmmcSpeedMode::HighSpeed50);
    assert_eq!(sd_hs.bus().host_ctrl, SDHCI_HOST_4BIT | SDHCI_HOST_HIGHSPEED);
    assert_eq!(sd_hs.bus().last_car_clk_src, CAR_CLK_SRC_SDMMC1_HS50);

    // 2. CMD6 fails -> clean fallback to DS 25 MHz without HISPD
    let mut fail_bus = MockSdhciFifoBus::new(vec![0u8; 8 * 512]);
    fail_bus.cmd6_fail = true;
    let mut sd_ds = TegraSdmmc::with_bus(fail_bus);
    sd_ds.init_card(&storage_cfg_4bit()).unwrap();
    assert_eq!(sd_ds.speed_mode(), SdmmcSpeedMode::DefaultSpeed25);
    assert_eq!(sd_ds.bus().host_ctrl, SDHCI_HOST_4BIT);
    assert_eq!(sd_ds.bus().last_car_clk_src, CAR_CLK_SRC_SDMMC1_DS25);

    // 3. UHS-I 1.8V CMD11 + CMD6 SDR104 + CMD19 tuning
    let mut sdr104_bus = MockSdhciFifoBus::new(vec![0u8; 8 * 512]);
    sdr104_bus.allow_1v8 = true;
    sdr104_bus.card_s18a = true;
    sdr104_bus.cmd6_modes_mask = 0x02 | 0x04 | 0x08; // SDR25 + SDR50 + SDR104
    sdr104_bus.cmd19_pass_for_car = Some(CAR_CLK_SRC_SDMMC1_SDR104);
    sdr104_bus.cmd19_tuned_tap = 42;
    let mut sd_104 = TegraSdmmc::with_bus(sdr104_bus);
    sd_104.init_card(&storage_cfg_4bit()).unwrap();
    assert_eq!(sd_104.speed_mode(), SdmmcSpeedMode::UhsSdr104);
    assert_eq!(sd_104.tuning_result().tuned_tap, 42);
    assert_eq!(sd_104.bus().vddio_1v8_switches, 1);
    assert_eq!(sd_104.bus().last_car_clk_src, CAR_CLK_SRC_SDMMC1_SDR104);
    assert_eq!(sd_104.bus().host_ctrl2 & (SDHCI_CTRL2_UHS_MASK | SDHCI_CTRL2_VDD_180), SDHCI_CTRL2_UHS_SDR104 | SDHCI_CTRL2_VDD_180);

    // 4. UHS-I SDR104 CMD19 fails -> automatic fallback to SDR50 (with Tegra210 Errata UHS_SDR104 host mode!)
    let mut sdr50_bus = MockSdhciFifoBus::new(vec![0u8; 8 * 512]);
    sdr50_bus.allow_1v8 = true;
    sdr50_bus.card_s18a = true;
    sdr50_bus.cmd6_modes_mask = 0x02 | 0x04 | 0x08;
    sdr50_bus.cmd19_pass_for_car = Some(CAR_CLK_SRC_SDMMC1_SDR50);
    sdr50_bus.cmd19_tuned_tap = 19;
    let mut sd_50 = TegraSdmmc::with_bus(sdr50_bus);
    sd_50.init_card(&storage_cfg_4bit()).unwrap();
    assert_eq!(sd_50.speed_mode(), SdmmcSpeedMode::UhsSdr50);
    assert_eq!(sd_50.tuning_result().tuned_tap, 19);
    assert_eq!(sd_50.bus().last_car_clk_src, CAR_CLK_SRC_SDMMC1_SDR50);
    assert_eq!(sd_50.bus().host_ctrl2 & SDHCI_CTRL2_UHS_MASK, SDHCI_CTRL2_UHS_SDR104);

    // 5. CMD11 fails -> clean fallback to 3.3V DS25 when CMD6 also fails
    let mut c11_fail = MockSdhciFifoBus::new(vec![0u8; 8 * 512]);
    c11_fail.allow_1v8 = true;
    c11_fail.card_s18a = true;
    c11_fail.cmd11_fail = true;
    c11_fail.cmd6_fail = true;
    let mut sd_c11 = TegraSdmmc::with_bus(c11_fail);
    sd_c11.init_card(&storage_cfg_4bit()).unwrap();
    assert_eq!(sd_c11.speed_mode(), SdmmcSpeedMode::DefaultSpeed25);
    assert_eq!(sd_c11.bus().vddio_1v8_switches, 0);
    assert_eq!(sd_c11.bus().host_ctrl, SDHCI_HOST_4BIT);
}
