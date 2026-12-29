//! Bare-metal Tegra210 `SDMMC1` (`0x700B_0000`) SDHCI driver + zero-alloc MBR/GPT + FAT32 loader.
//!
//! Loads `/EFI/DINOFORGE/STAGE1.BIN` directly from microSD into DRAM at `0x8008_0000` using a
//! single 512-byte IRAM sector buffer (zero heap allocation) and validates the ARM64 `ARMd` header.

use crate::bringup::{
    BOOT_CFG, mmio_read8, mmio_read16, mmio_read32, mmio_write8, mmio_write16, mmio_write32,
    usleep,
};

// SDHCI & Tegra vendor SDMMC register offsets
const SDHCI_BLK_SIZE: u32 = 0x04;
const SDHCI_BLK_CNT: u32 = 0x06;
const SDHCI_ARG: u32 = 0x08;
const SDHCI_XFER_MODE: u32 = 0x0C;
const SDHCI_CMD: u32 = 0x0E;
const SDHCI_RESP0: u32 = 0x10;
const SDHCI_DATA_PORT: u32 = 0x20;
const SDHCI_PRESENT: u32 = 0x24;
const SDHCI_HOST_CTRL: u32 = 0x28;
const SDHCI_PWR_CTRL: u32 = 0x29;
const SDHCI_CLK_CTRL: u32 = 0x2C;
const SDHCI_TIMEOUT: u32 = 0x2E;
const SDHCI_SW_RESET: u32 = 0x2F;
const SDHCI_INT_STATUS: u32 = 0x30;
const SDHCI_INT_ST_EN: u32 = 0x34;
const SDHCI_INT_SIG_EN: u32 = 0x38;
const INT_CMD_DONE: u32 = 1 << 0;
const INT_XFER_DONE: u32 = 1 << 1;
const INT_BRR: u32 = 1 << 5;
const INT_ERR: u32 = 0xFFFF_8000;
const ARM64_IMAGE_MAGIC: u32 = 0x644D_5241; // "ARMd"
const ELF_MAGIC_LE: u32 = 0x464C_457F; // "\x7fELF"
const MAX_STAGE1_BYTES: u32 = 64 * 1024 * 1024;
const GPT_GUID_ESP: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];
const GPT_GUID_BASIC: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

struct Sdmmc1 {
    base: u32,
    sdhc: bool,
    rca: u16,
}

impl Sdmmc1 {
    fn set_clock(&self, div: u16) {
        mmio_write16(self.base + SDHCI_CLK_CTRL, (div << 8) | 0x0001);
        for _ in 0..10_000u32 {
            if (mmio_read16(self.base + SDHCI_CLK_CTRL) & 0x0002) != 0 {
                break;
            }
        }
        mmio_write16(self.base + SDHCI_CLK_CTRL, (div << 8) | 0x0005);
    }

    fn init(base: u32) -> Result<Self, &'static str> {
        let mut sd = Self { base, sdhc: true, rca: 0 };
        mmio_write8(base + SDHCI_SW_RESET, 0x01);
        for _ in 0..10_000u32 {
            if (mmio_read8(base + SDHCI_SW_RESET) & 0x01) == 0 {
                break;
            }
        }
        // Tegra vendor pad/clock calibration registers
        mmio_write32(base + 0x104, 0x0000_0000);
        mmio_write32(base + 0x1E0, 0x0007_0007);
        mmio_write32(base + 0x1E4, 0x2000_0000);
        mmio_write32(base + 0x100, 0x0000_0001);

        mmio_write8(base + SDHCI_PWR_CTRL, 0x0F); // 3.3V bus power
        mmio_write8(base + SDHCI_TIMEOUT, 0x0E);
        sd.set_clock(0x80); // 400 kHz init clock
        mmio_write32(base + SDHCI_INT_ST_EN, 0xFFFF_FFFF);
        mmio_write32(base + SDHCI_INT_SIG_EN, 0x0000_0000);
        usleep(1000);

        sd.cmd(0, 0, 0x00, false)?; // CMD0: GO_IDLE_STATE
        if (sd.cmd(8, 0x0000_01AA, 0x1A, false)? & 0xFFF) != 0x1AA {
            return Err("CMD8 mismatch");
        }
        let mut ocr = 0u32;
        for _ in 0..2000u32 {
            sd.cmd(55, 0, 0x1A, false)?;
            let r41 = sd.cmd(41, 0x4030_0000, 0x02, false)?;
            if (r41 & (1 << 31)) != 0 {
                ocr = r41;
                break;
            }
            usleep(500);
        }
        if (ocr & (1 << 31)) == 0 {
            return Err("ACMD41 timeout");
        }
        sd.sdhc = (ocr & (1 << 30)) != 0;

        let _ = sd.cmd(2, 0, 0x09, false)?; // CMD2: ALL_SEND_CID
        sd.rca = ((sd.cmd(3, 0, 0x1A, false)? >> 16) & 0xFFFF) as u16; // CMD3: RCA
        let rca_arg = (sd.rca as u32) << 16;
        sd.cmd(7, rca_arg, 0x1B, false)?; // CMD7: SELECT_CARD

        let use_4bit = BOOT_CFG.storage.bus_width >= 4;
        if use_4bit {
            sd.cmd(55, rca_arg, 0x1A, false)?;
            sd.cmd(6, 0x02, 0x1A, false)?; // ACMD6: 4-bit bus
        }
        sd.cmd(16, 512, 0x1A, false)?; // CMD16: block size 512
        let hc = (if use_4bit { 2 } else { 0 }) | (if BOOT_CFG.storage.max_khz >= 25_000 { 4 } else { 0 });
        mmio_write8(base + SDHCI_HOST_CTRL, hc);
        sd.set_clock(if BOOT_CFG.storage.max_khz >= 50_000 { 0x02 } else { 0x04 });
        Ok(sd)
    }

    fn wait_int(&self, flag: u32, err: &'static str) -> Result<(), &'static str> {
        for _ in 0..150_000u32 {
            let st = mmio_read32(self.base + SDHCI_INT_STATUS);
            if (st & INT_ERR) != 0 { mmio_write32(self.base + SDHCI_INT_STATUS, st); return Err(err); }
            if (st & flag) != 0 { return Ok(()); }
        }
        Err(err)
    }

    fn cmd(&self, idx: u8, arg: u32, flags: u16, has_data: bool) -> Result<u32, &'static str> {
        let mask = if has_data { 0x03 } else { 0x01 };
        for _ in 0..50_000u32 {
            if (mmio_read32(self.base + SDHCI_PRESENT) & mask) == 0 { break; }
        }
        let stale = mmio_read32(self.base + SDHCI_INT_STATUS);
        if stale != 0 { mmio_write32(self.base + SDHCI_INT_STATUS, stale); }
        mmio_write32(self.base + SDHCI_ARG, arg);
        mmio_write16(self.base + SDHCI_CMD, (((idx as u16) & 0x3F) << 8) | (flags & 0xFF));
        self.wait_int(INT_CMD_DONE, "SD cmd error")?;
        if !has_data { mmio_write32(self.base + SDHCI_INT_STATUS, INT_CMD_DONE); }
        Ok(mmio_read32(self.base + SDHCI_RESP0))
    }

    fn read_sector(&self, lba: u32, buf: &mut [u8; 512]) -> Result<(), &'static str> {
        let arg = if self.sdhc { lba } else { lba.wrapping_mul(512) };
        mmio_write16(self.base + SDHCI_BLK_SIZE, 512);
        mmio_write16(self.base + SDHCI_BLK_CNT, 1);
        mmio_write16(self.base + SDHCI_XFER_MODE, 1 << 4);
        self.cmd(17, arg, 0x3A, true)?; // CMD17
        self.wait_int(INT_BRR, "SD BRR error")?;
        for i in 0..128usize {
            buf[i * 4..i * 4 + 4].copy_from_slice(&mmio_read32(self.base + SDHCI_DATA_PORT).to_le_bytes());
        }
        self.wait_int(INT_XFER_DONE, "SD xfer error")?;
        mmio_write32(self.base + SDHCI_INT_STATUS, INT_CMD_DONE | INT_BRR | INT_XFER_DONE);
        Ok(())
    }

    fn read_sectors_dram(&self, lba: u32, count: u16, mut dst: u32) -> Result<(), &'static str> {
        if count == 0 {
            return Ok(());
        }
        let arg = if self.sdhc { lba } else { lba.wrapping_mul(512) };
        mmio_write16(self.base + SDHCI_BLK_SIZE, 512);
        mmio_write16(self.base + SDHCI_BLK_CNT, count);
        let (op, xfer) = if count == 1 { (17u8, 1u16 << 4) } else { (18u8, 0x0036) };
        mmio_write16(self.base + SDHCI_XFER_MODE, xfer);
        self.cmd(op, arg, 0x3A, true)?; // CMD17 / CMD18 (with Auto-CMD12)
        for _ in 0..count {
            self.wait_int(INT_BRR, "SD BRR error")?;
            // Acknowledge this block before draining it: the controller can raise
            // the next BRR on the final data read of a multi-block transfer.
            mmio_write32(self.base + SDHCI_INT_STATUS, INT_BRR);
            for _ in 0..128usize {
                mmio_write32(dst, mmio_read32(self.base + SDHCI_DATA_PORT));
                dst = dst.wrapping_add(4);
            }
        }
        self.wait_int(INT_XFER_DONE, "SD xfer error")?;
        mmio_write32(self.base + SDHCI_INT_STATUS, INT_CMD_DONE | INT_BRR | INT_XFER_DONE);
        Ok(())
    }
}

struct Fat32 {
    spc: u32,
    fat_lba: u32,
    data_lba: u32,
    root_cluster: u32,
}

struct DirHit {
    is_dir: bool,
    cluster: u32,
    size: u32,
}

#[inline]
fn le16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }

#[inline]
fn le32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }

fn parse_bpb(sec: &[u8; 512], part_lba: u32) -> Option<Fat32> {
    if sec[510] != 0x55 || sec[511] != 0xAA {
        return None;
    }
    let (spc, rsvd, nfats, fat32) = (sec[13] as u32, le16(sec, 14) as u32, sec[16] as u32, le32(sec, 36));
    let root = le32(sec, 44) & 0x0FFF_FFFF;
    if le16(sec, 11) != 512 || spc == 0 || !spc.is_power_of_two() || nfats == 0
        || le16(sec, 17) != 0 || le16(sec, 22) != 0 || fat32 == 0 || root < 2
    {
        return None;
    }
    let fat_lba = part_lba.checked_add(rsvd)?;
    let data_lba = fat_lba.checked_add(nfats.checked_mul(fat32)?)?;
    Some(Fat32 { spc, fat_lba, data_lba, root_cluster: root })
}

fn find_gpt_fat32(sd: &Sdmmc1, sec: &mut [u8; 512]) -> Result<Option<Fat32>, &'static str> {
    sd.read_sector(1, sec)?;
    if &sec[0..8] != b"EFI PART" {
        return Ok(None);
    }
    let (entries_lba, num, esz) = (le32(sec, 72), le32(sec, 80).min(128), le32(sec, 84));
    if esz < 128 || (512 % esz) != 0 {
        return Ok(None);
    }
    let per_sec = 512 / esz;
    let mut cand = 0u32;
    for idx in 0..num {
        if (idx % per_sec) == 0 {
            sd.read_sector(entries_lba + (idx / per_sec), sec)?;
        }
        let off = ((idx % per_sec) * esz) as usize;
        let guid = &sec[off..off + 16];
        if (guid == GPT_GUID_ESP || guid == GPT_GUID_BASIC) && le32(sec, off + 32) != 0 {
            cand = le32(sec, off + 32);
            break;
        }
    }
    if cand == 0 {
        return Ok(None);
    }
    sd.read_sector(cand, sec)?;
    Ok(parse_bpb(sec, cand))
}

fn find_fat32(sd: &Sdmmc1, sec: &mut [u8; 512]) -> Result<Fat32, &'static str> {
    sd.read_sector(0, sec)?;
    if let Some(fs) = parse_bpb(sec, 0) {
        return Ok(fs);
    }
    if sec[510] != 0x55 || sec[511] != 0xAA {
        return Err("missing MBR 0x55AA");
    }
    let mut is_gpt = false;
    let mut mbr_lbas = [0u32; 4];
    for i in 0..4usize {
        let p = 446 + i * 16;
        match sec[p + 4] {
            0xEE => is_gpt = true,
            0x0B | 0x0C | 0xEF => mbr_lbas[i] = le32(sec, p + 8),
            _ => {}
        }
    }
    if is_gpt && let Some(fs) = find_gpt_fat32(sd, sec)? {
        return Ok(fs);
    }
    for &lba in &mbr_lbas {
        if lba != 0 {
            sd.read_sector(lba, sec)?;
            if let Some(fs) = parse_bpb(sec, lba) { return Ok(fs); }
        }
    }
    Err("no FAT32 partition")
}

fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(&x, &y)| x.to_ascii_uppercase() == y.to_ascii_uppercase())
}

fn match_sfn(raw: &[u8], target: &[u8]) -> bool {
    let mut name = [0u8; 12];
    let base = raw[..8].iter().rposition(|&c| c != b' ').map_or(0, |p| p + 1);
    name[..base].copy_from_slice(&raw[..base]);
    let mut n = base;
    let ext = raw[8..11].iter().rposition(|&c| c != b' ').map_or(0, |p| p + 1);
    if ext > 0 {
        name[n] = b'.';
        n += 1;
        name[n..n + ext].copy_from_slice(&raw[8..8 + ext]);
        n += ext;
    }
    eq_ci(&name[..n], target)
}

impl Fat32 {
    fn cluster_lba(&self, c: u32) -> u32 {
        self.data_lba + (c - 2).wrapping_mul(self.spc)
    }

    fn next_cluster(&self, sd: &Sdmmc1, sec: &mut [u8; 512], c: u32) -> Result<Option<u32>, &'static str> {
        sd.read_sector(self.fat_lba + (c >> 7), sec)?;
        let val = le32(sec, ((c & 0x7F) as usize) * 4) & 0x0FFF_FFFF;
        if val >= 0x0FFF_FFF8 { Ok(None) } else if val < 2 || val == 0x0FFF_FFF7 { Err("corrupt FAT32 chain") } else { Ok(Some(val)) }
    }

    fn find_in_dir(&self, sd: &Sdmmc1, sec: &mut [u8; 512], dir: u32, name: &[u8]) -> Result<DirHit, &'static str> {
        const LFN_OFFS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        let mut lfn = [0u8; 64];
        let (mut lfn_len, mut lfn_on, mut cur) = (0usize, false, Some(dir));
        while let Some(cluster) = cur {
            let base = self.cluster_lba(cluster);
            for s in 0..self.spc {
                sd.read_sector(base + s, sec)?;
                for e in sec.chunks_exact(32) {
                    if e[0] == 0x00 { return Err("entry not found"); }
                    if e[0] == 0xE5 { lfn_on = false; continue; }
                    if e[11] == 0x0F {
                        let ord = (e[0] & 0x1F) as usize;
                        if (e[0] & 0x40) != 0 { lfn.fill(0); lfn_len = 0; lfn_on = true; }
                        if lfn_on && ord > 0 {
                            for (k, &o) in LFN_OFFS.iter().enumerate() {
                                let ch = le16(e, o);
                                if ch == 0 || ch == 0xFFFF { break; }
                                let pos = (ord - 1) * 13 + k;
                                if pos < lfn.len() {
                                    lfn[pos] = if ch < 128 { ch as u8 } else { b'?' };
                                    lfn_len = lfn_len.max(pos + 1);
                                }
                            }
                        }
                        continue;
                    }
                    if (e[11] & 0x08) != 0 { lfn_on = false; continue; }
                    let hit = (lfn_on && eq_ci(&lfn[..lfn_len], name)) || match_sfn(&e[0..11], name);
                    lfn_on = false;
                    if hit {
                        return Ok(DirHit {
                            is_dir: (e[11] & 0x10) != 0,
                            cluster: ((le16(e, 20) as u32) << 16) | (le16(e, 26) as u32),
                            size: le32(e, 28),
                        });
                    }
                }
            }
            cur = self.next_cluster(sd, sec, cluster)?;
        }
        Err("entry not found")
    }

    fn stream_to_dram(&self, sd: &Sdmmc1, sec: &mut [u8; 512], e: &DirHit, dst_phys: u32) -> Result<(), &'static str> {
        if e.size < 68 || e.size > MAX_STAGE1_BYTES || e.cluster < 2 {
            return Err("invalid STAGE1.BIN size");
        }
        let (mut cur, mut off) = (Some(e.cluster), 0u32);
        while off < e.size {
            let cluster = cur.ok_or("truncated cluster chain")?;
            let full = ((e.size - off) >> 9).min(self.spc);
            let lba = self.cluster_lba(cluster);
            if full > 0 {
                sd.read_sectors_dram(lba, full as u16, dst_phys + off)?;
                off += full << 9;
            }
            if off < e.size && full < self.spc {
                let tail = (e.size - off) as usize;
                sd.read_sector(lba + full, sec)?;
                let dst = (dst_phys + off) as *mut u8;
                for (i, &b) in sec[..tail].iter().enumerate() {
                    unsafe { core::ptr::write_volatile(dst.add(i), b) };
                }
                off += tail as u32;
            }
            if off < e.size {
                cur = self.next_cluster(sd, sec, cluster)?;
            }
        }
        Ok(())
    }
}

pub fn load_stage1_from_sd(dst_phys: u32) -> Result<u32, &'static str> {
    let sd = Sdmmc1::init(BOOT_CFG.sdmmc_base as u32)?;
    let mut sec = [0u8; 512];
    let fs = find_fat32(&sd, &mut sec)?;
    let efi = fs.find_in_dir(&sd, &mut sec, fs.root_cluster, b"EFI")?;
    if !efi.is_dir || efi.cluster < 2 { return Err("/EFI not a dir"); }
    let df = fs.find_in_dir(&sd, &mut sec, efi.cluster, b"DINOFORGE")?;
    if !df.is_dir || df.cluster < 2 { return Err("/EFI/DINOFORGE not a dir"); }
    let s1 = fs.find_in_dir(&sd, &mut sec, df.cluster, b"STAGE1.BIN")?;
    if s1.is_dir { return Err("STAGE1.BIN is a dir"); }

    fs.stream_to_dram(&sd, &mut sec, &s1, dst_phys)?;

    // Validate ARM64 Linux Image header (`ARMd` @ +0x38, non-zero, non-\x7fELF entry)
    let (w0, magic, entry) = (mmio_read32(dst_phys), mmio_read32(dst_phys + 0x38), mmio_read32(dst_phys + 0x40));
    if magic != ARM64_IMAGE_MAGIC {
        return Err("STAGE1.BIN missing ARMd magic");
    }
    if w0 == 0 || w0 == ELF_MAGIC_LE || entry == 0 || entry == ELF_MAGIC_LE {
        return Err("STAGE1.BIN invalid entry");
    }
    Ok(s1.size)
}
