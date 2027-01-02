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
    ReadCmd6,
    Write,
}

/// Cycle-accurate simulated Tegra210 SDHCI v3 controller modeling real W1C `INT_BRR`/`INT_BWR`
/// ordering (re-arming next block's BRR/BWR on FIFO word 128 just like silicon & QEMU `sdhci.c`).
struct MockSdhciController {
    disk: Vec<u8>,
    block_addressing: bool,
    blk_size: u16,
    blk_count: u16,
    argument: u32,
    trns_mode: u16,
    response0: u32,
    present_state: u32,
    host_ctrl: u8,
    host_ctrl2: u16,
    pwr_ctrl: u8,
    clk_ctrl: u16,
    timeout_ctrl: u8,
    int_status: u32,
    int_enable: u32,
    int_sig_enable: u32,
    ven_clk_ctrl: u32,
    ven_tuning_ctrl0: u32,
    ven_tuning_ctrl1: u32,
    xfer_dir: XferDir,
    xfer_lba: u64,
    blocks_remaining: u16,
    fifo_word_idx: usize,
    cmd6_status: [u8; 64],
    write_stage: [u8; 512],
    app_cmd_next: bool,
    pub support_cmd6_hs: bool,
    pub cmd6_switch_calls: Vec<u32>,
    pub cmd19_count: usize,
    pub cmd19_hw_tuned_tap: Option<u8>,
    pub write_count: usize,
    pub cmd18_count: usize,
    pub cmd25_count: usize,
    pub cmd12_count: usize,
    pub brr_clears_before_fifo: usize,
    pub bwr_clears_before_fifo: usize,
    pub ordering_violations: usize,
    pub cold_cmds: Vec<u8>,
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
            block_addressing: true,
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
            host_ctrl2: 0,
            pwr_ctrl: pwr,
            clk_ctrl: clk,
            timeout_ctrl: 0x0E,
            int_status: 0,
            int_enable: 0xFFFF_FFFF,
            int_sig_enable: 0,
            ven_clk_ctrl: 0,
            ven_tuning_ctrl0: 0,
            ven_tuning_ctrl1: 0,
            xfer_dir: XferDir::None,
            xfer_lba: 0,
            blocks_remaining: 0,
            fifo_word_idx: 0,
            cmd6_status: [0u8; 64],
            write_stage: [0u8; 512],
            app_cmd_next: false,
            support_cmd6_hs: false,
            cmd6_switch_calls: Vec::new(),
            cmd19_count: 0,
            cmd19_hw_tuned_tap: None,
            write_count: 0,
            cmd18_count: 0,
            cmd25_count: 0,
            cmd12_count: 0,
            brr_clears_before_fifo: 0,
            bwr_clears_before_fifo: 0,
            ordering_violations: 0,
            cold_cmds: Vec::new(),
        }
    }

    fn with_byte_addressing(mut self) -> Self {
        self.block_addressing = false;
        self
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
                self.response0 = if self.block_addressing {
                    0xC0FF_8000
                } else {
                    0x80FF_8000
                };
                self.int_status |= SDHCI_INT_CMD_COMPLETE;
            }
            CMD6_SET_BUS_WIDTH if was_app => {
                self.response0 = 0x0000_0920;
                self.int_status |= SDHCI_INT_CMD_COMPLETE;
            }
            CMD6_SWITCH_FUNC => {
                self.cmd6_switch_calls.push(self.argument);
                if self.support_cmd6_hs {
                    self.cmd6_status = [0u8; 64];
                    // Max current = 200 mA (<= 800), Group 1 supports DS (bit 0) + HS (bit 1),
                    // Group 1 selection reflects requested function (1 = HS).
                    self.cmd6_status[0] = 0x00;
                    self.cmd6_status[1] = 200;
                    self.cmd6_status[13] = 0x03;
                    self.cmd6_status[16] = (self.argument & 0x0F) as u8;
                    self.xfer_dir = XferDir::ReadCmd6;
                    self.blocks_remaining = 1;
                    self.fifo_word_idx = 0;
                    self.present_state |= SDHCI_PRESENT_DAT_INHIBIT;
                    self.response0 = 0x0000_0900;
                    self.int_status |= SDHCI_INT_CMD_COMPLETE | SDHCI_INT_BRR;
                } else {
                    self.int_status |= SDHCI_INT_ERROR;
                }
            }
            CMD19_SEND_TUNING_BLOCK => {
                self.cmd19_count += 1;
                if let Some(target_tap) = self.cmd19_hw_tuned_tap {
                    self.int_status |= SDHCI_INT_BRR;
                    if self.cmd19_count >= 16 {
                        self.ven_clk_ctrl =
                            (self.ven_clk_ctrl & 0xFF00_FFFF) | ((target_tap as u32) << 16);
                        self.host_ctrl2 =
                            (self.host_ctrl2 & !SDHCI_CTRL2_EXEC_TUNING) | SDHCI_CTRL2_TUNED_CLK;
                    }
                } else {
                    self.int_status |= SDHCI_INT_ERROR;
                }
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
                self.xfer_lba = if self.block_addressing {
                    self.argument as u64
                } else {
                    (self.argument as u64) / 512
                };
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
                self.xfer_lba = if self.block_addressing {
                    self.argument as u64
                } else {
                    (self.argument as u64) / 512
                };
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
                } else if (val & (SDHCI_RESET_CMD | SDHCI_RESET_DAT)) != 0 {
                    self.xfer_dir = XferDir::None;
                    self.blocks_remaining = 0;
                    self.present_state &=
                        !(SDHCI_PRESENT_CMD_INHIBIT | SDHCI_PRESENT_DAT_INHIBIT);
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
            SDHCI_HOST_CTRL2 => self.host_ctrl2,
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
            SDHCI_HOST_CTRL2 => self.host_ctrl2 = val,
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
            TEGRA_SDMMC_VENDOR_CLOCK_CNTRL => self.ven_clk_ctrl,
            TEGRA_SDMMC_VENDOR_TUNING_CTRL0 => self.ven_tuning_ctrl0,
            TEGRA_SDMMC_VENDOR_TUNING_CTRL1 => self.ven_tuning_ctrl1,
            SDHCI_BUFFER_DATA => {
                if self.xfer_dir == XferDir::ReadCmd6 && self.blocks_remaining > 0 {
                    if (self.int_status & SDHCI_INT_BRR) != 0 {
                        self.ordering_violations += 1;
                    }
                    let woff = self.fifo_word_idx * 4;
                    let word = u32::from_le_bytes([
                        self.cmd6_status[woff],
                        self.cmd6_status[woff + 1],
                        self.cmd6_status[woff + 2],
                        self.cmd6_status[woff + 3],
                    ]);
                    self.fifo_word_idx += 1;
                    if self.fifo_word_idx == 16 {
                        self.fifo_word_idx = 0;
                        self.blocks_remaining = 0;
                        self.xfer_dir = XferDir::None;
                        self.present_state &= !SDHCI_PRESENT_DAT_INHIBIT;
                        self.int_status |= SDHCI_INT_XFER_COMPLETE;
                    }
                    return word;
                }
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
                let word = if woff + 4 <= self.disk.len() {
                    u32::from_le_bytes([
                        self.disk[woff],
                        self.disk[woff + 1],
                        self.disk[woff + 2],
                        self.disk[woff + 3],
                    ])
                } else {
                    0
                };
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
            TEGRA_SDMMC_VENDOR_CLOCK_CNTRL => self.ven_clk_ctrl = val,
            TEGRA_SDMMC_VENDOR_TUNING_CTRL0 => self.ven_tuning_ctrl0 = val,
            TEGRA_SDMMC_VENDOR_TUNING_CTRL1 => self.ven_tuning_ctrl1 = val,
            SDHCI_INT_STATUS => {
                if (val & SDHCI_INT_BRR) != 0
                    && matches!(self.xfer_dir, XferDir::Read | XferDir::ReadCmd6)
                {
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
fn reused_sdsc_card_detects_byte_addressing_and_mounts_both_backing_layouts() {
    let mut img_blk = MemBlock::new(512);
    let mut original = DinoFs::format(&mut img_blk, 4).expect("format DinoFS");
    let marker = b"sdsc-byte-addressing-rootfs-marker";
    original
        .write_file(&mut img_blk, "etc/sdsc-marker", marker, 0)
        .expect("write marker");

    for partition in [false, true] {
        let sd_image = if partition {
            build_mbr_fat32_disk(None, Some(&img_blk.data))
        } else {
            build_mbr_fat32_disk(Some(&img_blk.data), None)
        };
        let bus = MockSdhciController::new(sd_image, true).with_byte_addressing();
        let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
            open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);
        assert_eq!(
            dev.hw.backing_kind(),
            if partition {
                RootfsBackingKind::Partition
            } else {
                RootfsBackingKind::Fat32Image
            }
        );
        let mounted = DinoFs::mount(&mut dev).expect("mount SDSC-backed DinoFS");
        let mut out = vec![0u8; marker.len()];
        let n = mounted
            .read_file(&mut dev, "etc/sdsc-marker", &mut out)
            .expect("read marker through SDSC addressing");
        assert_eq!(&out[..n], marker);
        assert_eq!(
            dev.hw.bus().write_count,
            0,
            "mount and read must not write SD"
        );
    }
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

/// Builds a synthetic MBR + FAT32 disk image with configurable `spc` (sectors/cluster),
/// MBR partition slot (`0..4`), MBR partition type byte, optional `ROOTFS.IMG` (2 disjoint
/// extents), and optional preallocated `BOOT.LOG`.
fn build_mbr_fat32_disk_ex(
    spc: u8,
    mbr_slot: usize,
    mbr_ptype: u8,
    rootfs_img: Option<&[u8]>,
    boot_log_bytes: Option<usize>,
) -> Vec<u8> {
    let spc_usize = spc as usize;
    let part1_lba: u32 = 2048;
    let reserved: u16 = 32;
    let num_fats: u8 = 2;
    let fat_sz: u32 = 16;
    // Ensure enough data clusters (up to cluster ~140) for spc up to 128.
    let needed_data_sectors = 140 * spc_usize;
    let part1_secs: u32 = (reserved as usize + (num_fats as usize) * (fat_sz as usize) + needed_data_sectors) as u32;
    let total_sectors = part1_lba as usize + part1_secs as usize;
    let mut disk = vec![0u8; total_sectors * 512];

    // Optional dummy non-FAT32/non-DinoFS partition in slot 0 when FAT32 sits in another slot.
    if mbr_slot != 0 {
        disk[446 + 4] = 0x17;
        disk[446 + 8..446 + 12].copy_from_slice(&64u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&128u32.to_le_bytes());
    }

    let mbr_off = 446 + mbr_slot * 16;
    disk[mbr_off + 4] = mbr_ptype;
    disk[mbr_off + 8..mbr_off + 12].copy_from_slice(&part1_lba.to_le_bytes());
    disk[mbr_off + 12..mbr_off + 16].copy_from_slice(&part1_secs.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let vbr_off = (part1_lba as usize) * 512;
    disk[vbr_off..vbr_off + 3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    disk[vbr_off + 11..vbr_off + 13].copy_from_slice(&512u16.to_le_bytes());
    disk[vbr_off + 13] = spc;
    disk[vbr_off + 14..vbr_off + 16].copy_from_slice(&reserved.to_le_bytes());
    disk[vbr_off + 16] = num_fats;
    disk[vbr_off + 32..vbr_off + 36].copy_from_slice(&part1_secs.to_le_bytes());
    disk[vbr_off + 36..vbr_off + 40].copy_from_slice(&fat_sz.to_le_bytes());
    disk[vbr_off + 44..vbr_off + 48].copy_from_slice(&2u32.to_le_bytes());
    disk[vbr_off + 510] = 0x55;
    disk[vbr_off + 511] = 0xAA;

    let fat_lba = part1_lba as usize + reserved as usize;
    let data_lba = fat_lba + (num_fats as usize) * (fat_sz as usize);
    let set_fat = |disk: &mut [u8], cluster: u32, val: u32| {
        let off = fat_lba * 512 + (cluster as usize) * 4;
        disk[off..off + 4].copy_from_slice(&val.to_le_bytes());
    };
    let cluster_off = |cluster: u32| -> usize {
        (data_lba + (cluster as usize - 2) * spc_usize) * 512
    };

    set_fat(&mut disk, 0, 0x0FFF_FFF8);
    set_fat(&mut disk, 1, 0x0FFF_FFFF);
    set_fat(&mut disk, 2, 0x0FFF_FFFF); // /
    set_fat(&mut disk, 3, 0x0FFF_FFFF); // /EFI
    set_fat(&mut disk, 4, 0x0FFF_FFFF); // /EFI/DINOFORGE

    let root_off = cluster_off(2);
    write_short_entry(&mut disk[root_off..root_off + 32], b"EFI        ", 0x10, 3, 0);

    let efi_off = cluster_off(3);
    write_lfn_entry(&mut disk[efi_off..efi_off + 32], 0x41, "DINOFORGE", 0x5A);
    write_short_entry(
        &mut disk[efi_off + 32..efi_off + 64],
        b"DINOFO~1   ",
        0x10,
        4,
        0,
    );

    let df_off = cluster_off(4);
    let mut entry_off = df_off;

    if let Some(log_len) = boot_log_bytes {
        let cluster_bytes = spc_usize * 512;
        let log_clusters = log_len.div_ceil(cluster_bytes).max(1) as u32;
        for i in 0..log_clusters {
            let cl = 6 + i;
            let next = if i + 1 < log_clusters {
                cl + 1
            } else {
                0x0FFF_FFFF
            };
            set_fat(&mut disk, cl, next);
        }
        write_short_entry(
            &mut disk[entry_off..entry_off + 32],
            b"BOOT    LOG",
            0x20,
            6,
            log_len as u32,
        );
        entry_off += 32;
    }

    if let Some(img) = rootfs_img {
        let cluster_bytes = spc_usize * 512;
        assert_eq!(img.len() % cluster_bytes, 0);
        let num_clusters = (img.len() / cluster_bytes) as u32;
        assert!(num_clusters >= 4);

        let half = num_clusters / 2;
        let mut chain: Vec<u32> = Vec::with_capacity(num_clusters as usize);
        for i in 0..half {
            chain.push(20 + i);
        }
        for i in 0..(num_clusters - half) {
            chain.push(80 + i);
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
            &mut disk[entry_off..entry_off + 32],
            b"ROOTFS  IMG",
            0x20,
            chain[0],
            img.len() as u32,
        );
    }

    disk
}

#[test]
fn fat32_spc_32_64_128_and_nonstandard_mbr_ptype_mount_dinofs_and_boot_log() {
    // Test spc=32 (16 KiB), spc=64 (32 KiB), and spc=128 (64 KiB) clusters, including
    // non-standard MBR partition types (0x07, 0xDA) in non-zero MBR slots.
    let cases: [(u8, usize, u8); 3] = [
        (32, 0, 0x0C),
        (64, 1, 0x07),
        (128, 2, 0xDA),
    ];

    for (spc, mbr_slot, mbr_ptype) in cases {
        let cluster_sectors = spc as usize;
        // 4 clusters of DinoFS image -> fits 2 disjoint extents cleanly for spc=32/64/128.
        let img_sectors = (cluster_sectors * 4).max(512);
        let mut img_blk = MemBlock::new(img_sectors);
        let mut orig_fs = DinoFs::format(&mut img_blk, 4).expect("format DinoFS");
        let payload = format!("switch1-fat32-spc-{spc}-slot-{mbr_slot}-ptype-0x{mbr_ptype:02x}");
        orig_fs
            .write_file(&mut img_blk, "etc/spc-test", payload.as_bytes(), 0)
            .expect("write etc/spc-test");

        let sd_image = build_mbr_fat32_disk_ex(
            spc,
            mbr_slot,
            mbr_ptype,
            Some(&img_blk.data),
            Some(65_536),
        );
        let total_sectors = (sd_image.len() / 512) as u64;
        let mbr_snapshot = sd_image[0..512].to_vec();

        let bus = MockSdhciController::new(sd_image, true);
        let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
            open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, total_sectors);

        assert_eq!(
            dev.hw.backing_kind(),
            RootfsBackingKind::Fat32Image,
            "spc={spc} ptype=0x{mbr_ptype:02x}"
        );
        assert_eq!(dev.hw.backing().extent_count(), 2, "spc={spc}");
        let log_ext = dev
            .hw
            .backing()
            .boot_log_extent()
            .expect("BOOT.LOG extent resolved");
        assert_eq!(log_ext.sector_count, 128, "BOOT.LOG capped at 64 KiB");

        // Mirror boot log to FAT32 BOOT.LOG and verify on-disk sector content.
        let log_msg = b"[DINOBOOT-BPMP] ok\n[DINOBOOT-STAGE1] ok\n";
        assert!(dev.write_boot_log_mirror(log_msg));
        let log_phys_off = (log_ext.phys_lba as usize) * 512;
        assert_eq!(
            &dev.hw.bus().disk[log_phys_off..log_phys_off + log_msg.len()],
            log_msg
        );

        // Mount real DinoFs and read back file across multi-sector clusters.
        let mounted = DinoFs::mount(&mut dev).expect("mount DinoFS over high-spc FAT32");
        let mut read_back = vec![0u8; payload.len()];
        let n = mounted
            .read_file(&mut dev, "etc/spc-test", &mut read_back)
            .expect("read etc/spc-test");
        assert_eq!(&read_back[..n], payload.as_bytes());
        assert_eq!(&dev.hw.bus().disk[0..512], mbr_snapshot.as_slice());
        assert_eq!(dev.hw.bus().ordering_violations, 0);
    }
}

#[test]
fn select_best_tuning_tap_picks_longest_window_midpoint_and_rejects_narrow_windows() {
    let set_range = |bits: &mut [u32; 4], start: usize, end_inclusive: usize| {
        for i in start..=end_inclusive {
            bits[i / 32] |= 1u32 << (i % 32);
        }
    };

    // Multiple passing windows: [4..=13] (len 10), [26..=55] (len 30, crosses u32 boundary), [100..=119] (len 20)
    let mut multi = [0u32; 4];
    set_range(&mut multi, 4, 13);
    set_range(&mut multi, 26, 55);
    set_range(&mut multi, 100, 119);
    assert_eq!(select_best_tuning_tap(&multi, 128, 8), Some((40, 30)));

    // Narrow window (len 7 < min_window 8) must be rejected; min_window 7 accepts it.
    let mut narrow = [0u32; 4];
    set_range(&mut narrow, 10, 16);
    assert_eq!(select_best_tuning_tap(&narrow, 128, 8), None);
    assert_eq!(select_best_tuning_tap(&narrow, 128, 7), Some((13, 7)));

    // Passing window reaching exact upper bound 127.
    let mut tail = [0u32; 4];
    set_range(&mut tail, 112, 127);
    assert_eq!(select_best_tuning_tap(&tail, 128, 8), Some((119, 16)));

    // Empty bitmap always returns None.
    assert_eq!(select_best_tuning_tap(&[0; 4], 128, 8), None);
}

#[test]
fn tegra_sdmmc_inherits_stage1_uhs_sdr104_mode_and_tap_without_downgrading() {
    let raw_disk = vec![0u8; 512 * 512];
    let mut bus = MockSdhciController::new(raw_disk, true);
    // Simulate Stage-1 having trained UHS-I SDR104 with TUNED_CLK=1 and venclkctl tap=0x2A.
    bus.host_ctrl = SDHCI_HOST_4BIT;
    bus.host_ctrl2 = SDHCI_CTRL2_VDD_180 | SDHCI_CTRL2_UHS_SDR104 | SDHCI_CTRL2_TUNED_CLK;
    bus.ven_clk_ctrl = (0x02 << 24) | (0x2A << 16);

    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 512);

    assert!(dev.hw.is_live_card());
    assert_eq!(dev.hw.speed_mode(), SdmmcSpeedMode::UhsSdr104);
    assert_eq!(dev.hw.tuned_tap(), 0x2A);
    assert!(dev.hw.tuning_state().tuning_passed);
    assert!(
        dev.hw.bus().cmd6_switch_calls.is_empty(),
        "must not issue CMD6 when inheriting tuned UHS-I SDR104"
    );
    assert_eq!(
        dev.hw.bus().cmd19_count, 0,
        "must not re-run CMD19 when Stage-1 already set TUNED_CLK"
    );
    // Verify diag_bits preserves compatibility while exposing speed_mode (bits 41..42) & tuned (bit 43).
    let diag = dev.diag_bits();
    assert_eq!((diag >> 40) & 1, 1);
    assert_eq!((diag >> 41) & 0x3, SdmmcSpeedMode::UhsSdr104 as u64);
    assert_eq!((diag >> 43) & 1, 1);
    assert_eq!((diag >> 44) & 0xF, RootfsBackingKind::Raw as u64);

    // Subsequent I/O continues cleanly at inherited SDR104 state.
    let tx = vec![0x5Au8; 512];
    dev.write_sector(10, &tx).expect("write at inherited SDR104");
    let mut rx = vec![0u8; 512];
    dev.read_sector(10, &mut rx).expect("read at inherited SDR104");
    assert_eq!(rx, tx);
    assert_eq!(dev.hw.bus().ordering_violations, 0);
}

#[test]
fn tegra_sdmmc_negotiates_cmd6_high_speed_50mhz_and_falls_back_cleanly_on_rejection() {
    // 1. Card supports CMD6 High-Speed 50 MHz on cold init.
    let mut bus_hs = MockSdhciController::new(vec![0u8; 512 * 512], false);
    bus_hs.support_cmd6_hs = true;
    let mut dev_hs: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus_hs, 512);

    assert_eq!(dev_hs.hw.speed_mode(), SdmmcSpeedMode::HighSpeed50);
    assert_eq!(dev_hs.hw.bus().cmd6_switch_calls, vec![0x00FF_FFF1, 0x80FF_FFF1]);
    assert_ne!(dev_hs.hw.bus().host_ctrl & SDHCI_HOST_HIGH_SPEED, 0);
    assert_eq!(dev_hs.hw.bus().blk_size, 512);
    assert_eq!(dev_hs.hw.bus().ordering_violations, 0);

    let pattern = vec![0xA5u8; 1024];
    dev_hs.write_sectors(20, &pattern).expect("write in HS50");
    let mut read_back = vec![0u8; 1024];
    dev_hs.read_sectors(20, &mut read_back).expect("read in HS50");
    assert_eq!(read_back, pattern);
    assert_eq!(dev_hs.hw.bus().ordering_violations, 0);

    // 2. Card/QEMU rejects CMD6 -> clean recovery & fallback to DS 25 MHz without breaking I/O.
    let mut bus_ds = MockSdhciController::new(vec![0u8; 512 * 512], false);
    bus_ds.support_cmd6_hs = false;
    let mut dev_ds: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus_ds, 512);

    assert_eq!(dev_ds.hw.speed_mode(), SdmmcSpeedMode::DefaultSpeed25);
    assert_eq!(dev_ds.hw.bus().cmd6_switch_calls, vec![0x00FF_FFF1]);
    assert_eq!(dev_ds.hw.bus().host_ctrl & SDHCI_HOST_HIGH_SPEED, 0);
    assert_eq!(dev_ds.hw.bus().blk_size, 512);

    dev_ds.write_sectors(22, &pattern).expect("write after DS25 fallback");
    let mut read_ds = vec![0u8; 1024];
    dev_ds.read_sectors(22, &mut read_ds).expect("read after DS25 fallback");
    assert_eq!(read_ds, pattern);
    assert_eq!(dev_ds.hw.bus().ordering_violations, 0);
}

#[test]
fn tegra_sdmmc_executes_cmd19_tuning_when_1v8_uhs_active_without_tuned_clk() {
    let mut bus = MockSdhciController::new(vec![0u8; 512 * 512], true);
    bus.host_ctrl = SDHCI_HOST_4BIT;
    bus.host_ctrl2 = SDHCI_CTRL2_VDD_180 | SDHCI_CTRL2_UHS_SDR104;
    bus.cmd19_hw_tuned_tap = Some(0x37);

    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 512);

    // Boot-time inheritance never runs destructive CMD19 on untuned UHS; it steps down SDCLK
    // divider safely first, and explicit `train_high_speed_or_uhs()` executes CMD19 tuning.
    assert_eq!(dev.hw.bus().cmd19_count, 0);
    assert_eq!((dev.hw.bus().clk_ctrl >> 8) & 0xFF, 2);
    let _ = dev.hw.train_high_speed_or_uhs();

    assert_eq!(dev.hw.speed_mode(), SdmmcSpeedMode::UhsSdr104);
    assert_eq!(dev.hw.tuned_tap(), 0x37);
    assert!(dev.hw.tuning_state().tuning_passed);
    assert!(dev.hw.bus().cmd19_count >= 16);
    assert_eq!(dev.hw.bus().ven_tuning_ctrl1, 0);
    assert_ne!(
        dev.hw.bus().ven_tuning_ctrl0 & TEGRA_SDMMC_TUNING_TAP_HW_UPDATED,
        0
    );
    assert_eq!(dev.hw.bus().blk_size, 512);
    assert_eq!(dev.hw.bus().ordering_violations, 0);

    let tx = vec![0x3Cu8; 512];
    dev.write_sector(12, &tx).expect("write after CMD19 tuning");
    let mut rx = vec![0u8; 512];
    dev.read_sector(12, &mut rx)
        .expect("read after CMD19 tuning");
    assert_eq!(rx, tx);
    assert_eq!(dev.hw.bus().ordering_violations, 0);
}

#[test]
fn tegra_sdmmc_uhs_dynamic_freq_scaling_reuses_cached_tap_without_retuning() {
    let mut bus = MockSdhciController::new(vec![0u8; 512 * 512], true);
    bus.support_cmd6_hs = true;
    bus.host_ctrl = SDHCI_HOST_4BIT;
    bus.host_ctrl2 = SDHCI_CTRL2_VDD_180 | SDHCI_CTRL2_UHS_SDR104 | SDHCI_CTRL2_TUNED_CLK;
    bus.ven_clk_ctrl = (0x02 << 24) | (0x2A << 16);

    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 512);

    assert_eq!(dev.current_clock_khz(), 204_000);
    assert!(dev.hw.is_vdd_180());
    assert_eq!(dev.hw.tuned_tap(), 0x2A);

    // Step down: 204 MHz -> 102 MHz -> 50 MHz -> 25 MHz using pure IRQ-safe SDHCI dividers
    // (preserving boot-negotiated 1.8V UHS-I SDR104 + TUNED_CLK with zero runtime CMD6/CMD19!).
    assert_eq!(dev.set_clock_khz(102_000).unwrap(), 102_000);
    assert_eq!(dev.hw.speed_mode(), SdmmcSpeedMode::UhsSdr50);
    assert_eq!((dev.hw.bus().clk_ctrl >> 8) & 0xFF, 1);
    assert_ne!(dev.hw.bus().host_ctrl2 & SDHCI_CTRL2_VDD_180, 0);
    assert_eq!(dev.hw.bus().host_ctrl2 & SDHCI_CTRL2_UHS_MASK, SDHCI_CTRL2_UHS_SDR104);
    assert_ne!(dev.hw.bus().host_ctrl2 & SDHCI_CTRL2_TUNED_CLK, 0);

    assert_eq!(dev.set_clock_khz(50_000).unwrap(), 50_000);
    assert_eq!(dev.hw.speed_mode(), SdmmcSpeedMode::HighSpeed50);
    assert_eq!((dev.hw.bus().clk_ctrl >> 8) & 0xFF, 3);
    assert_ne!(dev.hw.bus().host_ctrl2 & SDHCI_CTRL2_VDD_180, 0);
    assert_ne!(dev.hw.bus().host_ctrl2 & SDHCI_CTRL2_TUNED_CLK, 0);

    assert_eq!(dev.set_clock_khz(25_000).unwrap(), 25_000);
    assert_eq!(dev.hw.speed_mode(), SdmmcSpeedMode::DefaultSpeed25);
    assert_eq!((dev.hw.bus().clk_ctrl >> 8) & 0xFF, 5);
    assert_ne!(dev.hw.bus().host_ctrl2 & SDHCI_CTRL2_VDD_180, 0);
    assert_ne!(dev.hw.bus().host_ctrl2 & SDHCI_CTRL2_TUNED_CLK, 0);

    // Non-blocking busy guard: if DAT_INHIBIT is set (e.g. timer IRQ during active transfer),
    // set_clock_khz skips safely without resetting CMD/DAT or blocking.
    dev.hw.bus_mut().present_state |= SDHCI_PRESENT_DAT_INHIBIT;
    assert_eq!(dev.set_clock_khz(204_000).unwrap(), 25_000);
    dev.hw.bus_mut().present_state &= !SDHCI_PRESENT_DAT_INHIBIT;

    // Corrupt vendor tap while at 25 MHz to prove stepping back up restores cached 0x2A!
    dev.hw.bus_mut().ven_clk_ctrl = 0;

    // Step straight back up to 204 MHz: restores div=0 + cached tap 0x2A with ZERO CMD6/CMD19!
    assert_eq!(dev.set_clock_khz(204_000).unwrap(), 204_000);
    assert_eq!(dev.hw.speed_mode(), SdmmcSpeedMode::UhsSdr104);
    assert_eq!(dev.current_clock_khz(), 204_000);
    assert_eq!((dev.hw.bus().clk_ctrl >> 8) & 0xFF, 0);
    assert_ne!(dev.hw.bus().host_ctrl2 & SDHCI_CTRL2_VDD_180, 0);
    assert_eq!(dev.hw.bus().host_ctrl2 & SDHCI_CTRL2_UHS_MASK, SDHCI_CTRL2_UHS_SDR104);
    assert_ne!(dev.hw.bus().host_ctrl2 & SDHCI_CTRL2_TUNED_CLK, 0);
    assert_eq!(((dev.hw.bus().ven_clk_ctrl >> 16) & 0xFF) as u8, 0x2A);
    assert_eq!(dev.hw.bus().cmd19_count, 0, "must reuse cached tap without re-running CMD19");
    assert!(
        dev.hw.bus().cmd6_switch_calls.is_empty(),
        "IRQ-safe DFS must never issue runtime CMD6 bus commands"
    );
}

#[test]
fn tegra_sdmmc_3v3_caps_and_idle_sdclk_gating_with_auto_ungate_on_io() {
    // 1. 3.3V High-Speed card steps HS 50 MHz <-> DS 25 MHz and never exceeds 50 MHz
    let mut bus_hs = MockSdhciController::new(vec![0u8; 512 * 512], false);
    bus_hs.support_cmd6_hs = true;
    let mut dev_hs: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus_hs, 512);
    assert_eq!(dev_hs.current_clock_khz(), 50_000);
    assert_eq!(dev_hs.set_clock_khz(204_000).unwrap(), 50_000);
    assert_eq!(dev_hs.set_clock_khz(25_000).unwrap(), 25_000);
    assert_eq!((dev_hs.hw.bus().clk_ctrl >> 8) & 0xFF, 1);
    assert_ne!(dev_hs.hw.bus().host_ctrl & SDHCI_HOST_HIGH_SPEED, 0);
    assert_eq!(dev_hs.set_clock_khz(50_000).unwrap(), 50_000);
    assert_eq!((dev_hs.hw.bus().clk_ctrl >> 8) & 0xFF, 0);
    assert_ne!(dev_hs.hw.bus().host_ctrl & SDHCI_HOST_HIGH_SPEED, 0);

    // 2. 3.3V Default-Speed-only card (CMD6 HS rejected at boot) stays capped at 25 MHz
    let mut bus_ds = MockSdhciController::new(vec![0u8; 512 * 512], false);
    bus_ds.support_cmd6_hs = false;
    let mut dev_ds: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus_ds, 512);
    assert_eq!(dev_ds.current_clock_khz(), 25_000);
    assert_eq!(dev_ds.set_clock_khz(204_000).unwrap(), 25_000);
    assert_eq!(dev_ds.hw.speed_mode(), SdmmcSpeedMode::DefaultSpeed25);

    // 3. Idle SDCLK gating clears SDHCI_CLK_CARD_EN only when CMD/DAT are idle
    dev_hs.hw.bus_mut().present_state |= SDHCI_PRESENT_DAT_INHIBIT;
    dev_hs.set_clock_gated(true);
    assert!(!dev_hs.hw.is_clock_gated(), "must not gate while DAT line is busy");
    assert_ne!(dev_hs.hw.bus().clk_ctrl & SDHCI_CLK_CARD_EN, 0);

    dev_hs.hw.bus_mut().present_state &= !SDHCI_PRESENT_DAT_INHIBIT;
    dev_hs.set_clock_gated(true);
    assert!(dev_hs.hw.is_clock_gated());
    assert_eq!(dev_hs.hw.bus().clk_ctrl & SDHCI_CLK_CARD_EN, 0);

    // Write & read while gated MUST automatically ungate SDCLK and succeed cleanly!
    let tx = vec![0x7Eu8; 1024];
    dev_hs.write_sectors(30, &tx).expect("write auto-ungates SDCLK");
    assert!(!dev_hs.hw.is_clock_gated());
    assert_ne!(dev_hs.hw.bus().clk_ctrl & SDHCI_CLK_CARD_EN, 0);
    assert_ne!(dev_hs.hw.bus().clk_ctrl & SDHCI_CLK_INT_STABLE, 0);

    dev_hs.set_clock_gated(true);
    assert!(dev_hs.hw.is_clock_gated());
    let mut rx = vec![0u8; 1024];
    dev_hs.read_sectors(30, &mut rx).expect("read auto-ungates SDCLK");
    assert!(!dev_hs.hw.is_clock_gated());
    assert_ne!(dev_hs.hw.bus().clk_ctrl & SDHCI_CLK_CARD_EN, 0);
    assert_eq!(rx, tx);
    assert_eq!(dev_hs.hw.bus().ordering_violations, 0);
}

#[test]
fn tegra_sdmmc_gpt_partition_1_fat32_rootfs_and_format_diag() {
    // Build a FAT32 disk at LBA 2048, then convert LBA 0..2 into a GPT disk where
    // GPT entry 0 is an empty 200 MiB-style EFI partition (LBA 34..2047) and
    // GPT entry 1 is the FAT32 data partition at LBA 2048..4095 (macOS Disk Utility layout).
    let mut rootfs_img = vec![0u8; 64 * 512];
    rootfs_img[8 * 512..8 * 512 + 8].copy_from_slice(b"DINOFS01");
    rootfs_img[8 * 512 + 8..8 * 512 + 12].copy_from_slice(&4u32.to_le_bytes());
    rootfs_img[8 * 512 + 12..8 * 512 + 16].copy_from_slice(&4096u32.to_le_bytes());

    let mut disk = build_mbr_fat32_disk_ex(8, 0, 0x0C, Some(&rootfs_img), Some(64 * 1024));
    // Protective MBR at LBA 0
    disk[446..510].fill(0);
    disk[446 + 4] = 0xEE;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&8191u32.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // GPT header at LBA 1
    let hdr = &mut disk[512..1024];
    hdr.fill(0);
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // partition array at LBA 2
    hdr[80..84].copy_from_slice(&4u32.to_le_bytes()); // 4 entries
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes()); // 128 bytes/entry

    // GPT entry 0 (empty ESP at LBA 34..2047)
    let e0 = &mut disk[1024..1152];
    e0[0..16].copy_from_slice(&[0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]);
    e0[32..40].copy_from_slice(&34u64.to_le_bytes());
    e0[40..48].copy_from_slice(&2047u64.to_le_bytes());

    // GPT entry 1 (FAT32 volume at LBA 2048..4095)
    let e1 = &mut disk[1152..1280];
    e1[0..16].copy_from_slice(&[0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7]);
    e1[32..40].copy_from_slice(&2048u64.to_le_bytes());
    e1[40..48].copy_from_slice(&4095u64.to_le_bytes());

    let bus = MockSdhciController::new(disk, true);
    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);

    assert_eq!(dev.hw.backing_kind(), RootfsBackingKind::Fat32Image);
    let trace = dev.hw.probe_trace();
    assert_eq!(trace.stage, 13);
    assert_eq!(trace.part_lba, 2048);
    assert_eq!(trace.mbr_ptype0, 0xEE);
    assert_eq!(trace.vbr_spc, 8);
    assert!(trace.boot_log_secs > 0);

    let mut diag_buf = [0u8; 256];
    let n = dev.format_diag(&mut diag_buf);
    let diag_str = core::str::from_utf8(&diag_buf[..n]).expect("valid UTF-8 diag");
    assert!(diag_str.contains("sdmmc live=1"), "diag={diag_str}");
    assert!(diag_str.contains("kind=3 probe=13 part=2048"), "diag={diag_str}");
    assert!(diag_str.contains("pt0=0xee spc=8"), "diag={diag_str}");
    assert!(dev.write_boot_log_mirror(b"[test] gpt part1 mirror ok\n"));
}

#[test]
fn tegra_sdmmc_inherits_tegra_vendor_tap_without_hc2_tuned_clk_bit() {
    // Reproduces exact physical Nintendo Switch 1 v0.2.8 handoff state:
    // pwr=0x0b (1.8V), clk=0x0007, hc=0x02 (4-bit), hc2=0x000b (VDD_180 | UHS_SDR104, bit 7 = 0),
    // with Stage-1's Tegra vendor tap latched in VENDOR_CLOCK_CNTRL / VENTUNCTL0.
    // The kernel MUST inherit the link verbatim with ZERO CMD19 re-tuning!
    let mut rootfs_img = vec![0u8; 64 * 512];
    rootfs_img[8 * 512..8 * 512 + 8].copy_from_slice(b"DINOFS01");
    rootfs_img[8 * 512 + 8..8 * 512 + 12].copy_from_slice(&4u32.to_le_bytes());
    rootfs_img[8 * 512 + 12..8 * 512 + 16].copy_from_slice(&4096u32.to_le_bytes());
    let disk = build_mbr_fat32_disk_ex(8, 0, 0x0C, Some(&rootfs_img), Some(64 * 1024));

    let mut bus = MockSdhciController::new(disk, true);
    bus.pwr_ctrl = 0x0B;
    bus.clk_ctrl = 0x0007;
    bus.host_ctrl = SDHCI_HOST_4BIT;
    bus.host_ctrl2 = SDHCI_CTRL2_VDD_180 | SDHCI_CTRL2_UHS_SDR104; // 0x000b (bit 7 == 0!)
    bus.ven_clk_ctrl = 0x0224_0000; // trim=2, tap=0x24
    bus.ven_tuning_ctrl0 = TEGRA_SDMMC_TUNING_TAP_HW_UPDATED;

    let mut dev: BlockEngine<TegraSdmmcCore<MockSdhciController>, TestCoherentDma> =
        open_tegra_sdmmc_with_bus(TegraSdmmcSlot::MicroSd1, bus, 8192);

    assert_eq!(dev.hw.bus().cmd19_count, 0, "must NOT re-run destructive CMD19 on boot handoff");
    assert_eq!(dev.hw.speed_mode(), SdmmcSpeedMode::UhsSdr104);
    assert_eq!(dev.hw.tuned_tap(), 0x24);
    assert!(
        !dev.hw.tuning_state().tuning_passed,
        "hc2=0x000b has TUNED_CLK=0 and must be reported honestly as untuned"
    );
    assert_eq!(
        (dev.hw.bus().clk_ctrl >> 8) & 0xFF,
        2,
        "untuned SDR104 handoff must step down internal SDCLK divider to safe div=2"
    );
    assert_eq!(dev.hw.backing_kind(), RootfsBackingKind::Fat32Image);
    assert_eq!(dev.hw.probe_trace().stage, 13);
    assert_eq!(dev.hw.diag_state().read_errs, 0);
    assert!(dev.write_boot_log_mirror(b"[test] switch1 hc2=0x000b mirror ok\n"));
}
