use drv_nvme::*;
use kernel_dino_fs::DinoFs;
use kernel_driver_kit::block_crtp::BlockEngine;
use kernel_hal::{BlockDevice, DmaCoherency, HalError, VirtAddr};

struct TestCoherentDma;
impl DmaCoherency for TestCoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_va: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_va: VirtAddr, _len: usize) {}
}

struct MemBlock {
    data: Vec<u8>,
}

impl MemBlock {
    fn new(sectors: usize) -> Self {
        Self {
            data: vec![0u8; sectors * 512],
        }
    }
}

impl BlockDevice for MemBlock {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        (self.data.len() / 512) as u64
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let off = (lba as usize) * 512;
        if off + 512 > self.data.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        buf[..512].copy_from_slice(&self.data[off..off + 512]);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let off = (lba as usize) * 512;
        if off + 512 > self.data.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        self.data[off..off + 512].copy_from_slice(&buf[..512]);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), HalError> {
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum XferDir {
    None,
    Read,
    Write,
}

/// Cycle-accurate simulated Tegra210 SDHCI v3 controller modeling real W1C `INT_BRR`/`INT_BWR`
/// ordering (re-arming next block's BRR/BWR on FIFO word 128 just like silicon & QEMU `sdhci.c`).
struct MockSdhciController {
    disk: Vec<u8>,
    blk_size: u16,
    blk_count: u16,
    argument: u32,
    trns_mode: u16,
    response0: u32,
    present_state: u32,
    host_ctrl: u8,
    pwr_ctrl: u8,
    clk_ctrl: u16,
    timeout_ctrl: u8,
    int_status: u32,
    int_enable: u32,
    int_sig_enable: u32,
    xfer_dir: XferDir,
    xfer_lba: u64,
    blocks_remaining: u16,
    fifo_word_idx: usize,
    write_stage: [u8; 512],
    app_cmd_next: bool,
    pub write_count: usize,
    pub cmd18_count: usize,
    pub cmd25_count: usize,
    pub cmd12_count: usize,
    pub brr_clears_before_fifo: usize,
    pub bwr_clears_before_fifo: usize,
    pub ordering_violations: usize,
    pub cold_cmds: Vec<u8>,
    corrupt_read_after_write_lba: Option<u64>,
}

impl MockSdhciController {
    fn new(disk: Vec<u8>, pre_initialized: bool) -> Self {
        let (pwr, clk) = if pre_initialized {
            (
                SDHCI_PWR_3V3,
                (0x02 << 8) | SDHCI_CLK_INT_EN | SDHCI_CLK_INT_STABLE | SDHCI_CLK_CARD_EN,
            )
        } else {
            (0, 0)
        };
        Self {
            disk,
            blk_size: 512,
            blk_count: 0,
            argument: 0,
            trns_mode: 0,
            response0: 0,
            present_state: SDHCI_PRESENT_CARD_INSERTED,
            host_ctrl: if pre_initialized {
                SDHCI_HOST_4BIT | SDHCI_HOST_HIGH_SPEED
            } else {
                0
            },
            pwr_ctrl: pwr,
            clk_ctrl: clk,
            timeout_ctrl: 0x0E,
            int_status: 0,
            int_enable: 0xFFFF_FFFF,
            int_sig_enable: 0,
            xfer_dir: XferDir::None,
            xfer_lba: 0,
            blocks_remaining: 0,
            fifo_word_idx: 0,
            write_stage: [0u8; 512],
            app_cmd_next: false,
            write_count: 0,
            cmd18_count: 0,
            cmd25_count: 0,
            cmd12_count: 0,
            brr_clears_before_fifo: 0,
            bwr_clears_before_fifo: 0,
            ordering_violations: 0,
            cold_cmds: Vec::new(),
            corrupt_read_after_write_lba: None,
        }
    }

    fn exec_cmd(&mut self, cmd_reg: u16) {
        let opcode = ((cmd_reg >> 8) & 0x3F) as u8;
        self.cold_cmds.push(opcode);
        let was_app = self.app_cmd_next;
        self.app_cmd_next = false;

        match opcode {
            CMD0_GO_IDLE_STATE | CMD2_ALL_SEND_CID | CMD7_SELECT_CARD | CMD16_SET_BLOCKLEN => {
                self.response0 = 0x0000_0900;
                self.int_status |= SDHCI_INT_CMD_COMPLETE;
            }
            CMD8_SEND_IF_COND => {
                self.response0 = self.argument & 0xFFF;
                self.int_status |= SDHCI_INT_CMD_COMPLETE;
            }
            CMD55_APP_CMD => {
                self.app_cmd_next = true;
                self.response0 = 0x0000_0020;
                self.int_status |= SDHCI_INT_CMD_COMPLETE;
            }
            CMD41_SD_SEND_OP_COND if was_app => {
                self.response0 = 0xC0FF_8000; // Ready + SDHC CCS=1
                self.int_status |= SDHCI_INT_CMD_COMPLETE;
            }
            CMD6_SET_BUS_WIDTH if was_app => {
                self.response0 = 0x0000_0920;
                self.int_status |= SDHCI_INT_CMD_COMPLETE;
            }
            CMD3_SEND_RELATIVE_ADDR => {
                self.response0 = 0x0001_0000;
                self.int_status |= SDHCI_INT_CMD_COMPLETE;
            }
            CMD12_STOP_TRANSMISSION => {
                self.cmd12_count += 1;
                self.xfer_dir = XferDir::None;
                self.blocks_remaining = 0;
                self.present_state &= !SDHCI_PRESENT_DAT_INHIBIT;
                self.response0 = 0x0000_0900;
                self.int_status |= SDHCI_INT_CMD_COMPLETE | SDHCI_INT_XFER_COMPLETE;
            }
            CMD17_READ_SINGLE | CMD18_READ_MULTI => {
                if opcode == CMD18_READ_MULTI {
                    self.cmd18_count += 1;
                }
                self.xfer_dir = XferDir::Read;
                self.xfer_lba = self.argument as u64;
                self.blocks_remaining = if opcode == CMD17_READ_SINGLE {
                    1
                } else {
                    self.blk_count.max(1)
                };
                self.fifo_word_idx = 0;
                self.present_state |= SDHCI_PRESENT_DAT_INHIBIT;
                self.response0 = 0x0000_0900;
                self.int_status |= SDHCI_INT_CMD_COMPLETE | SDHCI_INT_BRR;
            }
            CMD24_WRITE_SINGLE | CMD25_WRITE_MULTI => {
                if opcode == CMD25_WRITE_MULTI {
                    self.cmd25_count += 1;
                }
                self.xfer_dir = XferDir::Write;
                self.xfer_lba = self.argument as u64;
                self.blocks_remaining = if opcode == CMD24_WRITE_SINGLE {
                    1
                } else {
                    self.blk_count.max(1)
                };
                self.fifo_word_idx = 0;
                self.present_state |= SDHCI_PRESENT_DAT_INHIBIT;
                self.response0 = 0x0000_0900;
                self.int_status |= SDHCI_INT_CMD_COMPLETE | SDHCI_INT_BWR;
            }
            _ => {
                self.int_status |= SDHCI_INT_ERROR;
            }
        }
    }
}

impl SdhciBus for MockSdhciController {
    fn is_attached(&self) -> bool {
        true
    }

    fn read8(&mut self, offset: u64) -> u8 {
        match offset {
            SDHCI_HOST_CTRL => self.host_ctrl,
            SDHCI_PWR_CTRL => self.pwr_ctrl,
            SDHCI_TIMEOUT_CTRL => self.timeout_ctrl,
            SDHCI_SW_RESET => 0,
            _ => 0,
        }
    }

    fn write8(&mut self, offset: u64, val: u8) {
        match offset {
            SDHCI_HOST_CTRL => self.host_ctrl = val,
            SDHCI_PWR_CTRL => self.pwr_ctrl = val,
            SDHCI_TIMEOUT_CTRL => self.timeout_ctrl = val,
            SDHCI_SW_RESET => {
                if (val & SDHCI_RESET_ALL) != 0 {
                    self.int_status = 0;
                    self.xfer_dir = XferDir::None;
                    self.present_state = SDHCI_PRESENT_CARD_INSERTED;
                }
            }
            _ => {}
        }
    }

    fn read16(&mut self, offset: u64) -> u16 {
        match offset {
            SDHCI_BLK_SIZE => self.blk_size,
            SDHCI_BLK_COUNT => self.blk_count,
            SDHCI_TRANSFER_MODE => self.trns_mode,
            SDHCI_CLK_CTRL => self.clk_ctrl,
            _ => 0,
        }
    }

    fn write16(&mut self, offset: u64, val: u16) {
        match offset {
            SDHCI_BLK_SIZE => self.blk_size = val,
            SDHCI_BLK_COUNT => self.blk_count = val,
            SDHCI_TRANSFER_MODE => self.trns_mode = val,
            SDHCI_CLK_CTRL => {
                self.clk_ctrl = if (val & SDHCI_CLK_INT_EN) != 0 {
                    val | SDHCI_CLK_INT_STABLE
                } else {
                    val & !SDHCI_CLK_INT_STABLE
                };
            }
            SDHCI_COMMAND => self.exec_cmd(val),
            _ => {}
        }
    }

    fn read32(&mut self, offset: u64) -> u32 {
        match offset {
            SDHCI_ARGUMENT => self.argument,
            SDHCI_RESPONSE0 => self.response0,
            SDHCI_PRESENT_STATE => self.present_state,
            SDHCI_INT_STATUS => self.int_status,
            SDHCI_INT_ENABLE => self.int_enable,
            SDHCI_INT_SIG_ENABLE => self.int_sig_enable,
            SDHCI_BUFFER_DATA => {
                if self.xfer_dir != XferDir::Read || self.blocks_remaining == 0 {
                    self.ordering_violations += 1;
                    return 0;
                }
                // INT_BRR MUST have been cleared BEFORE reading any FIFO words of this block.
                if (self.int_status & SDHCI_INT_BRR) != 0 {
                    self.ordering_violations += 1;
                }
                let sec_off = (self.xfer_lba as usize) * 512;
                let woff = sec_off + self.fifo_word_idx * 4;
                let mut word = if woff + 4 <= self.disk.len() {
                    u32::from_le_bytes([
                        self.disk[woff],
                        self.disk[woff + 1],
                        self.disk[woff + 2],
                        self.disk[woff + 3],
                    ])
                } else {
                    0
                };
                if self.write_count > 0
                    && self.corrupt_read_after_write_lba == Some(self.xfer_lba)
                    && self.fifo_word_idx == 0
                {
                    word ^= 1;
                }
                self.fifo_word_idx += 1;
                if self.fifo_word_idx == 128 {
                    self.fifo_word_idx = 0;
                    self.xfer_lba += 1;
                    self.blocks_remaining -= 1;
                    if self.blocks_remaining > 0 {
                        // Immediately assert BRR for next block (breaks buggy clear-after-FIFO drivers!)
                        self.int_status |= SDHCI_INT_BRR;
                    } else {
                        if (self.trns_mode & SDHCI_TRNS_AUTO_CMD12) != 0 {
                            self.cmd12_count += 1;
                        }
                        self.xfer_dir = XferDir::None;
                        self.present_state &= !SDHCI_PRESENT_DAT_INHIBIT;
                        self.int_status |= SDHCI_INT_XFER_COMPLETE;
                    }
                }
                word
            }
            _ => 0,
        }
    }

    fn write32(&mut self, offset: u64, val: u32) {
        match offset {
            SDHCI_ARGUMENT => self.argument = val,
            SDHCI_INT_ENABLE => self.int_enable = val,
            SDHCI_INT_SIG_ENABLE => self.int_sig_enable = val,
            SDHCI_INT_STATUS => {
                if (val & SDHCI_INT_BRR) != 0 && self.xfer_dir == XferDir::Read {
                    if self.fifo_word_idx == 0 {
                        self.brr_clears_before_fifo += 1;
                    } else {
                        self.ordering_violations += 1;
                    }
                }
                if (val & SDHCI_INT_BWR) != 0 && self.xfer_dir == XferDir::Write {
                    if self.fifo_word_idx == 0 {
                        self.bwr_clears_before_fifo += 1;
                    } else {
                        self.ordering_violations += 1;
                    }
                }
                self.int_status &= !val; // W1C
            }
            SDHCI_BUFFER_DATA => {
                if self.xfer_dir != XferDir::Write || self.blocks_remaining == 0 {
                    self.ordering_violations += 1;
                    return;
                }
                // INT_BWR MUST have been cleared BEFORE writing any FIFO words of this block.
                if (self.int_status & SDHCI_INT_BWR) != 0 {
                    self.ordering_violations += 1;
                }
                let woff = self.fifo_word_idx * 4;
                self.write_stage[woff..woff + 4].copy_from_slice(&val.to_le_bytes());
                self.fifo_word_idx += 1;
                if self.fifo_word_idx == 128 {
                    let sec_off = (self.xfer_lba as usize) * 512;
                    if sec_off + 512 <= self.disk.len() {
                        self.disk[sec_off..sec_off + 512].copy_from_slice(&self.write_stage);
                        self.write_count += 1;
                    }
                    self.fifo_word_idx = 0;
                    self.xfer_lba += 1;
                    self.blocks_remaining -= 1;
                    if self.blocks_remaining > 0 {
                        // Immediately assert BWR for next block (breaks buggy clear-after-FIFO drivers!)
                        self.int_status |= SDHCI_INT_BWR;
                    } else {
                        if (self.trns_mode & SDHCI_TRNS_AUTO_CMD12) != 0 {
                            self.cmd12_count += 1;
                        }
                        self.xfer_dir = XferDir::None;
                        self.present_state &= !SDHCI_PRESENT_DAT_INHIBIT;
                        self.int_status |= SDHCI_INT_XFER_COMPLETE;
                    }
                }
            }
            _ => {}
        }
    }
}

fn write_lfn_entry(dst: &mut [u8], seq: u8, name: &str, checksum: u8) {
    dst.fill(0xFF);
    dst[0] = seq;
    dst[11] = 0x0F;
    dst[12] = 0x00;
    dst[13] = checksum;
    dst[26] = 0x00;
    dst[27] = 0x00;
    const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    let bytes = name.as_bytes();
    for (k, &off) in OFFSETS.iter().enumerate() {
        let code: u16 = if k < bytes.len() {
            bytes[k] as u16
        } else if k == bytes.len() {
            0x0000
        } else {
            0xFFFF
        };
        dst[off..off + 2].copy_from_slice(&code.to_le_bytes());
    }
}

fn write_short_entry(
    dst: &mut [u8],
    name11: &[u8; 11],
    attr: u8,
    first_cluster: u32,
    file_size: u32,
) {
    dst.fill(0);
    dst[0..11].copy_from_slice(name11);
    dst[11] = attr;
    dst[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
    dst[26..28].copy_from_slice(&((first_cluster & 0xFFFF) as u16).to_le_bytes());
    dst[28..32].copy_from_slice(&file_size.to_le_bytes());
}

/// Builds a synthetic MBR + FAT32 disk image (`spc = 8`, 4 KiB clusters) with Partition 1 at
/// LBA 2048 and optional `EFI/DINOFORGE/ROOTFS.IMG` (split across 2 disjoint cluster extents to
/// exercise multi-extent translation!).
fn build_mbr_fat32_disk(rootfs_img: Option<&[u8]>, part2_dinofs: Option<&[u8]>) -> Vec<u8> {
    let total_sectors: usize = 8192;
    let mut disk = vec![0u8; total_sectors * 512];

    // MBR at LBA 0
    let part1_lba: u32 = 2048;
    let part1_secs: u32 = 2048;
    disk[446 + 4] = 0x0C; // FAT32 LBA
    disk[446 + 8..446 + 12].copy_from_slice(&part1_lba.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&part1_secs.to_le_bytes());

    if let Some(p2) = part2_dinofs {
        let part2_lba: u32 = 4096;
        let part2_secs = (p2.len() / 512) as u32;
        disk[462 + 4] = 0x83; // Linux/DinoFS partition
        disk[462 + 8..462 + 12].copy_from_slice(&part2_lba.to_le_bytes());
        disk[462 + 12..462 + 16].copy_from_slice(&part2_secs.to_le_bytes());
        let p2_off = (part2_lba as usize) * 512;
        disk[p2_off..p2_off + p2.len()].copy_from_slice(p2);
    }
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // FAT32 BPB at part1_lba (LBA 2048) with spc = 8 (4 KiB clusters)
    let reserved: u16 = 32;
    let num_fats: u8 = 2;
    let fat_sz: u32 = 16;
    let spc: u8 = 8;
    let vbr_off = (part1_lba as usize) * 512;
    disk[vbr_off..vbr_off + 3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    disk[vbr_off + 11..vbr_off + 13].copy_from_slice(&512u16.to_le_bytes());
    disk[vbr_off + 13] = spc;
    disk[vbr_off + 14..vbr_off + 16].copy_from_slice(&reserved.to_le_bytes());
    disk[vbr_off + 16] = num_fats;
    disk[vbr_off + 32..vbr_off + 36].copy_from_slice(&part1_secs.to_le_bytes());
    disk[vbr_off + 36..vbr_off + 40].copy_from_slice(&fat_sz.to_le_bytes());
    disk[vbr_off + 44..vbr_off + 48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
    disk[vbr_off + 510] = 0x55;
    disk[vbr_off + 511] = 0xAA;

    let fat_lba = part1_lba as usize + reserved as usize;
    let data_lba = fat_lba + (num_fats as usize) * (fat_sz as usize);

    let set_fat = |disk: &mut [u8], cluster: u32, val: u32| {
        let off = fat_lba * 512 + (cluster as usize) * 4;
        disk[off..off + 4].copy_from_slice(&val.to_le_bytes());
    };
    let cluster_off =
        |cluster: u32| -> usize { (data_lba + (cluster as usize - 2) * (spc as usize)) * 512 };

    // Reserved FAT entries + root(2), EFI(3), DINOFORGE(4)
    set_fat(&mut disk, 0, 0x0FFF_FFF8);
    set_fat(&mut disk, 1, 0x0FFF_FFFF);
    set_fat(&mut disk, 2, 0x0FFF_FFFF); // /
    set_fat(&mut disk, 3, 0x0FFF_FFFF); // /EFI
    set_fat(&mut disk, 4, 0x0FFF_FFFF); // /EFI/DINOFORGE

    // Root dir (cluster 2): "EFI" (8.3)
    let root_off = cluster_off(2);
    write_short_entry(
        &mut disk[root_off..root_off + 32],
        b"EFI        ",
        0x10,
        3,
        0,
    );

    // EFI dir (cluster 3): LFN "DINOFORGE" + 8.3 "DINOFO~1" (9-char dir name!)
    let efi_off = cluster_off(3);
    write_lfn_entry(&mut disk[efi_off..efi_off + 32], 0x41, "DINOFORGE", 0x5A);
    write_short_entry(
        &mut disk[efi_off + 32..efi_off + 64],
        b"DINOFO~1   ",
        0x10,
        4,
        0,
    );

    // DINOFORGE dir (cluster 4): STAGE1.BIN + optional ROOTFS.IMG across 2 non-contiguous extents
    let df_off = cluster_off(4);
    set_fat(&mut disk, 5, 0x0FFF_FFFF);
    write_short_entry(
        &mut disk[df_off..df_off + 32],
        b"STAGE1  BIN",
        0x20,
        5,
        4096,
    );

    if let Some(img) = rootfs_img {
        let cluster_bytes = (spc as usize) * 512;
        assert_eq!(img.len() % cluster_bytes, 0);
        let num_clusters = (img.len() / cluster_bytes) as u32;
        assert!(num_clusters >= 4);

        // Place first half in clusters 10..10+half and second half in 100..100+rem (2 extents!)
        let half = num_clusters / 2;
        let mut chain: Vec<u32> = Vec::with_capacity(num_clusters as usize);
        for i in 0..half {
            chain.push(10 + i);
        }
        for i in 0..(num_clusters - half) {
            chain.push(100 + i);
        }
        for (idx, &cl) in chain.iter().enumerate() {
            let next = if idx + 1 < chain.len() {
                chain[idx + 1]
            } else {
                0x0FFF_FFFF
            };
            set_fat(&mut disk, cl, next);
            let dst = cluster_off(cl);
            let src = idx * cluster_bytes;
            disk[dst..dst + cluster_bytes].copy_from_slice(&img[src..src + cluster_bytes]);
        }

        write_short_entry(
            &mut disk[df_off + 32..df_off + 64],
            b"ROOTFS  IMG",
            0x20,
            chain[0],
            img.len() as u32,
        );
    }

    disk
}

/// Installs a 64 KiB, 8.3 BOOT.LOG into the synthetic FAT32 image. The cluster number can be
/// chosen to overlap ROOTFS.IMG deliberately for a negative ownership test.
fn add_boot_log(disk: &mut [u8], start_cluster: u32, file_size: u32, marked: bool) -> u64 {
    const PART_LBA: u64 = 2048;
    const FAT_LBA: u64 = PART_LBA + 32;
    const DATA_LBA: u64 = FAT_LBA + 32;
    const CLUSTER_SECTORS: u64 = 8;
    let first_lba = DATA_LBA + u64::from(start_cluster - 2) * CLUSTER_SECTORS;
    let dir_lba = DATA_LBA + (4 - 2) * CLUSTER_SECTORS;
    let dir_base = dir_lba as usize * 512;
    let entry_offset = if disk[dir_base + 32] == 0 { 32 } else { 64 };
    write_short_entry(
        &mut disk[dir_base + entry_offset..dir_base + entry_offset + 32],
        b"BOOT    LOG",
        0x20,
        start_cluster,
        file_size,
    );
    for i in 0..16u32 {
        let fat_off = FAT_LBA as usize * 512 + (start_cluster + i) as usize * 4;
        let next = if i == 15 {
            0x0FFF_FFFF
        } else {
            start_cluster + i + 1
        };
        disk[fat_off..fat_off + 4].copy_from_slice(&next.to_le_bytes());
    }
    disk[first_lba as usize * 512..(first_lba + 128) as usize * 512].fill(b' ');
    if marked {
        disk[first_lba as usize * 512..first_lba as usize * 512 + BOOT_LOG_MARKER.len()]
            .copy_from_slice(BOOT_LOG_MARKER);
    }
    first_lba
}

#[test]
fn sdhci_multiblock_cmd18_read_and_cmd25_write_clear_brr_bwr_before_fifo() {
    let raw_disk = vec![0u8; 512 * 512];
    let bus = MockSdhciController::new(raw_disk, false);
    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 512);

    assert!(dev.hw.is_initialized());
    assert!(dev.hw.is_live_card());
    assert_eq!(dev.hw.backing_kind(), RootfsBackingKind::Raw);
    // Verify cold SD card bringup sequence ran cleanly (CMD0 -> CMD8 -> ACMD41 -> CMD2 -> CMD3 -> CMD7 -> ACMD6 -> CMD16)
    let cmds = &dev.hw.bus().cold_cmds;
    for expected in [
        CMD0_GO_IDLE_STATE,
        CMD8_SEND_IF_COND,
        CMD55_APP_CMD,
        CMD41_SD_SEND_OP_COND,
        CMD2_ALL_SEND_CID,
        CMD3_SEND_RELATIVE_ADDR,
        CMD7_SELECT_CARD,
        CMD6_SET_BUS_WIDTH,
        CMD16_SET_BLOCKLEN,
    ] {
        assert!(cmds.contains(&expected), "missing cold init CMD{expected}");
    }

    // Write 12 sectors (6 KiB) with CMD25 + CMD12
    let mut tx = vec![0u8; 12 * 512];
    for (i, b) in tx.iter_mut().enumerate() {
        *b = ((i * 37 + 13) & 0xFF) as u8;
    }
    dev.write_sectors(40, &tx).expect("CMD25 multi-block write");

    // Read 12 sectors back with CMD18 + CMD12
    let mut rx = vec![0u8; 12 * 512];
    dev.read_sectors(40, &mut rx)
        .expect("CMD18 multi-block read");
    assert_eq!(rx, tx);

    let ctrl = dev.hw.bus();
    assert!(ctrl.cmd25_count >= 1, "expected CMD25 multi-block write");
    assert!(ctrl.cmd18_count >= 1, "expected CMD18 multi-block read");
    assert!(ctrl.cmd12_count >= 2, "expected CMD12 stop transmission");
    assert_eq!(ctrl.bwr_clears_before_fifo, 12);
    assert!(ctrl.brr_clears_before_fifo >= 12);
    assert_eq!(
        ctrl.ordering_violations, 0,
        "INT_BRR/INT_BWR MUST be cleared BEFORE FIFO word access"
    );
}

#[test]
fn fat32_hosted_rootfs_img_with_spc8_and_lfn_mounts_real_dinofs_and_reads_file() {
    // 1. Format a real 256 KiB (64 blocks = 512 sectors) DinoFS image containing /etc/switch-test
    let mut img_blk = MemBlock::new(512);
    let mut orig_fs = DinoFs::format(&mut img_blk, 4).expect("format DinoFS image");
    let expected_payload = b"nintendo-switch-1-tegra210-sdmmc1-fat32-rootfs-ok!\n";
    orig_fs
        .write_file(&mut img_blk, "etc/switch-test", expected_payload, 0)
        .expect("write etc/switch-test");

    // Also write a 12 KiB file spanning multiple blocks to exercise multi-block extent reads
    let big_payload: Vec<u8> = (0..12_288).map(|i| ((i * 17 + 5) & 0xFF) as u8).collect();
    orig_fs
        .write_file(&mut img_blk, "etc/big-blob", &big_payload, 0)
        .expect("write etc/big-blob");

    // 2. Pack into a realistic MBR + FAT32 (spc=8) SD card with fragmented 2-extent ROOTFS.IMG
    let sd_image = build_mbr_fat32_disk(Some(&img_blk.data), None);
    let mbr_snapshot = sd_image[0..512].to_vec();
    let vbr_snapshot = sd_image[2048 * 512..2049 * 512].to_vec();

    // 3. Boot TegraSdmmcCore over simulated live SDHCI (Stage-1 already initialized card)
    let bus = MockSdhciController::new(sd_image, true);
    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);

    assert_eq!(dev.hw.backing_kind(), RootfsBackingKind::Fat32Image);
    assert_eq!(dev.hw.backing().extent_count(), 2);
    assert_eq!(dev.sector_count(), 512);

    // 4. Mount real DinoFs directly through the extent-mapped TegraSdmmcDevice and read files back!
    let mut mounted = DinoFs::mount(&mut dev).expect("DinoFs::mount over FAT32 ROOTFS.IMG");
    let mut read_back = vec![0u8; expected_payload.len()];
    let n = mounted
        .read_file(&mut dev, "etc/switch-test", &mut read_back)
        .expect("read etc/switch-test");
    assert_eq!(&read_back[..n], expected_payload);

    let mut big_back = vec![0u8; big_payload.len()];
    let bn = mounted
        .read_file(&mut dev, "etc/big-blob", &mut big_back)
        .expect("read etc/big-blob");
    assert_eq!(&big_back[..bn], big_payload.as_slice());

    // 5. Write a new file through the extent table and re-mount to verify real persistence
    let live_msg = b"written-through-fat32-extents";
    mounted
        .write_file(&mut dev, "etc/live-write", live_msg, 0)
        .expect("write etc/live-write");
    let remounted = DinoFs::mount(&mut dev).expect("remount after write");
    let mut live_back = vec![0u8; live_msg.len()];
    let ln = remounted
        .read_file(&mut dev, "etc/live-write", &mut live_back)
        .expect("read etc/live-write");
    assert_eq!(&live_back[..ln], live_msg);

    // 6. Verify MBR sector 0 and FAT32 VBR at LBA 2048 were NEVER touched, and zero SDHCI violations
    let ctrl = dev.hw.bus();
    assert_eq!(ctrl.ordering_violations, 0);
    assert_eq!(&ctrl.disk[0..512], mbr_snapshot.as_slice());
    assert_eq!(&ctrl.disk[2048 * 512..2049 * 512], vbr_snapshot.as_slice());
}

#[test]
fn mbr_fat32_card_without_rootfs_img_never_overwrites_mbr_on_dinofs_format() {
    let sd_image = build_mbr_fat32_disk(None, None);
    let full_snapshot = sd_image.clone();

    let bus = MockSdhciController::new(sd_image, true);
    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);

    assert_eq!(dev.hw.backing_kind(), RootfsBackingKind::DetachedRam);

    // Simulate kernel boot fallback calling DinoFs::format() when DinoFs::mount() fails:
    assert!(DinoFs::mount(&mut dev).is_err());
    let mut scratch_fs =
        DinoFs::format(&mut dev, 4).expect("DinoFs::format must succeed in protective DetachedRam");
    scratch_fs
        .write_file(&mut dev, "motd", b"safe-scratch-ram", 0)
        .expect("write motd to DetachedRam");
    let mut motd_buf = [0u8; 32];
    let n = scratch_fs
        .read_file(&mut dev, "motd", &mut motd_buf)
        .expect("read motd from DetachedRam");
    assert_eq!(&motd_buf[..n], b"safe-scratch-ram");

    // CRITICAL SAFETY GUARANTEE: ZERO writes to the physical SD card; MBR sector 0 untouched!
    let ctrl = dev.hw.bus();
    assert_eq!(ctrl.write_count, 0, "physical SD card MUST NOT be written");
    assert_eq!(&ctrl.disk[0..512], &full_snapshot[0..512]);
    assert_eq!(ctrl.disk, full_snapshot);
}

#[test]
fn mbr_partition2_dinofs_mounts_at_lba_offset_without_touching_partition1() {
    let mut p2_blk = MemBlock::new(512);
    let mut p2_fs = DinoFs::format(&mut p2_blk, 4).expect("format Partition-2 DinoFS");
    let marker = b"switch1-mbr-partition2-dinofs-ok";
    p2_fs
        .write_file(&mut p2_blk, "etc/part2-marker", marker, 0)
        .expect("write marker");

    let sd_image = build_mbr_fat32_disk(None, Some(&p2_blk.data));
    let bus = MockSdhciController::new(sd_image, true);
    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);

    assert_eq!(dev.hw.backing_kind(), RootfsBackingKind::Partition);
    assert_eq!(dev.hw.backing().lba_offset(), 4096);
    assert_eq!(dev.sector_count(), 512);

    let mounted = DinoFs::mount(&mut dev).expect("mount Partition-2 DinoFS");
    let mut out = vec![0u8; marker.len()];
    let n = mounted
        .read_file(&mut dev, "etc/part2-marker", &mut out)
        .expect("read etc/part2-marker");
    assert_eq!(&out[..n], marker);
    assert_eq!(dev.hw.bus().ordering_violations, 0);
}

#[test]
fn marked_boot_log_mirror_changes_only_its_own_fat_data_sectors_and_reads_back() {
    let rootfs = vec![0u8; 512 * 512];
    let mut disk = build_mbr_fat32_disk(Some(&rootfs), None);
    let log_lba = add_boot_log(&mut disk, 150, BOOT_LOG_BYTES as u32, true);
    let before = disk.clone();
    let bus = MockSdhciController::new(disk, true);
    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);

    assert_eq!(dev.hw.backing_kind(), RootfsBackingKind::Fat32Image);
    assert_eq!(
        dev.hw.backing().boot_log_extent().unwrap().phys_lba,
        log_lba
    );
    assert!(dev.write_boot_log_mirror(b"[DINOBOOT] hello\n"));
    let after = &dev.hw.bus().disk;
    let changed: Vec<usize> = before
        .chunks_exact(512)
        .zip(after.chunks_exact(512))
        .enumerate()
        .filter_map(|(lba, (old, new))| (old != new).then_some(lba))
        .collect();
    assert_eq!(changed, vec![log_lba as usize]);
    let start = log_lba as usize * 512;
    assert!(after[start..].starts_with(BOOT_LOG_MARKER));
    assert_eq!(
        &after[start + BOOT_LOG_MARKER.len()..start + BOOT_LOG_MARKER.len() + 17],
        b"[DINOBOOT] hello\n"
    );
    assert_eq!(dev.hw.bus().ordering_violations, 0);
}

#[test]
fn unmarked_or_incomplete_boot_log_never_enables_raw_writes() {
    for case in 0..4 {
        let mut disk = build_mbr_fat32_disk(None, None);
        let log_lba = add_boot_log(&mut disk, 150, BOOT_LOG_BYTES as u32, case != 0);
        if case == 1 {
            let dir_lba = 2112 + (4 - 2) * 8;
            let size_off = dir_lba * 512 + 32 + 28;
            disk[size_off..size_off + 4]
                .copy_from_slice(&(BOOT_LOG_BYTES as u32 - 1).to_le_bytes());
        } else if case == 2 {
            let fat_off = 2080 * 512 + (150 + 7) * 4;
            disk[fat_off..fat_off + 4].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        } else if case == 3 {
            let fat_off = 2080 * 512 + 150 * 4;
            disk[fat_off..fat_off + 4].copy_from_slice(&170u32.to_le_bytes());
            let fat_off = 2080 * 512 + 170 * 4;
            disk[fat_off..fat_off + 4].copy_from_slice(&151u32.to_le_bytes());
        }
        let before = disk.clone();
        let bus = MockSdhciController::new(disk, true);
        let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
            open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);
        assert_eq!(dev.hw.backing().boot_log_extent(), None, "case {case}");
        assert!(!dev.write_boot_log_mirror(b"must not write"), "case {case}");
        assert_eq!(dev.hw.bus().disk, before, "case {case}, lba {log_lba}");
    }
}

#[test]
fn boot_log_extent_overlapping_rootfs_is_rejected_before_any_write() {
    let rootfs = vec![0u8; 512 * 512];
    let mut disk = build_mbr_fat32_disk(Some(&rootfs), None);
    // ROOTFS.IMG's second extent occupies clusters 100..131.
    add_boot_log(&mut disk, 116, BOOT_LOG_BYTES as u32, true);
    let before = disk.clone();
    let bus = MockSdhciController::new(disk, true);
    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);
    assert_eq!(dev.hw.backing_kind(), RootfsBackingKind::Fat32Image);
    assert_eq!(dev.hw.backing().boot_log_extent(), None);
    assert!(!dev.write_boot_log_mirror(b"must not corrupt ROOTFS.IMG"));
    assert_eq!(dev.hw.bus().disk, before);
}

#[test]
fn boot_log_mirror_rejects_failed_exact_readback() {
    let mut disk = build_mbr_fat32_disk(None, None);
    let log_lba = add_boot_log(&mut disk, 150, BOOT_LOG_BYTES as u32, true);
    let bus = MockSdhciController::new(disk, true);
    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);
    dev.hw.bus_mut().corrupt_read_after_write_lba = Some(log_lba);
    assert!(!dev.write_boot_log_mirror(b"readback must fail"));
}

#[test]
fn shorter_boot_log_clears_every_sector_from_a_previous_long_boot() {
    let mut disk = build_mbr_fat32_disk(None, None);
    let log_lba = add_boot_log(&mut disk, 150, BOOT_LOG_BYTES as u32, true);
    let bus = MockSdhciController::new(disk, true);
    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);
    assert!(
        dev.write_boot_log_mirror(&vec![b'X'; 3 * 512]),
        "write_count={} cmd={} arg={:#x} order={}",
        dev.hw.bus().write_count,
        dev.hw.last_cmd_opcode(),
        dev.hw.last_arg(),
        dev.hw.bus().ordering_violations
    );
    assert!(dev.write_boot_log_mirror(b"short\n"));
    let start = log_lba as usize * 512;
    let after = &dev.hw.bus().disk[start..start + BOOT_LOG_BYTES as usize];
    assert!(after.starts_with(BOOT_LOG_MARKER));
    assert_eq!(
        &after[BOOT_LOG_MARKER.len()..BOOT_LOG_MARKER.len() + 6],
        b"short\n"
    );
    assert!(!after.contains(&b'X'));
    assert_eq!(dev.hw.bus().ordering_violations, 0);
}

#[test]
fn boot_log_mirror_refuses_oversized_snapshot_without_modifying_sd() {
    let mut disk = build_mbr_fat32_disk(None, None);
    add_boot_log(&mut disk, 150, BOOT_LOG_BYTES as u32, true);
    let before = disk.clone();
    let bus = MockSdhciController::new(disk, true);
    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);
    assert!(!dev.write_boot_log_mirror(&vec![b'A'; BOOT_LOG_BYTES as usize]));
    assert_eq!(dev.hw.bus().disk, before);
}
