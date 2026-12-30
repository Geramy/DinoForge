//! Zero-alloc MBR/GPT/raw-VBR FAT32 Stage-1 loader over `Sdmmc1` for BPMP Stage-0.
//!
//! Loads `/EFI/DINOFORGE/STAGE1.BIN` directly from microSD into DRAM at `0x8008_0000` using a
//! single 512-byte IRAM sector buffer (zero heap allocation), handles any legal FAT32 cluster size
//! (`spc = 1, 2, 4, 8, 16, 32, 64, 128`) and any MBR/GPT/raw-VBR layout via multi-block `CMD18`,
//! and validates the ARM64 `ARMd` header.

use crate::bringup::{BOOT_CFG, mmio_read32};
use crate::sdmmc::Sdmmc1;

const ARM64_IMAGE_MAGIC: u32 = 0x644D_5241; // "ARMd"
const ELF_MAGIC_LE: u32 = 0x464C_457F; // "\x7fELF"
const MAX_STAGE1_BYTES: u32 = 64 * 1024 * 1024;
const GPT_GUID_ESP: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];
const GPT_GUID_BASIC: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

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
fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

#[inline]
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn parse_bpb(sec: &[u8; 512], part_lba: u32) -> Option<Fat32> {
    if sec[510] != 0x55 || sec[511] != 0xAA {
        return None;
    }
    let (spc, rsvd, nfats, fat32) = (sec[13] as u32, le16(sec, 14) as u32, sec[16] as u32, le32(sec, 36));
    let root = le32(sec, 44) & 0x0FFF_FFFF;
    if le16(sec, 11) != 512
        || spc == 0
        || spc > 128
        || !spc.is_power_of_two()
        || nfats == 0
        || le16(sec, 17) != 0
        || le16(sec, 22) != 0
        || fat32 == 0
        || root < 2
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
    let (mut esp_lbas, mut basic_lbas, mut other_lbas) = ([0u32; 4], [0u32; 4], [0u32; 4]);
    let (mut n_esp, mut n_basic, mut n_other) = (0usize, 0usize, 0usize);
    for idx in 0..num {
        if (idx % per_sec) == 0 {
            sd.read_sector(entries_lba.wrapping_add(idx / per_sec), sec)?;
        }
        let off = ((idx % per_sec) * esz) as usize;
        let guid = &sec[off..off + 16];
        let start = le32(sec, off + 32);
        if start == 0 || guid.iter().all(|&b| b == 0) {
            continue;
        }
        if guid == GPT_GUID_ESP && n_esp < esp_lbas.len() {
            esp_lbas[n_esp] = start;
            n_esp += 1;
        } else if guid == GPT_GUID_BASIC && n_basic < basic_lbas.len() {
            basic_lbas[n_basic] = start;
            n_basic += 1;
        } else if n_other < other_lbas.len() {
            other_lbas[n_other] = start;
            n_other += 1;
        }
    }
    for group in [&esp_lbas[..n_esp], &basic_lbas[..n_basic], &other_lbas[..n_other]] {
        for &lba in group {
            sd.read_sector(lba, sec)?;
            if let Some(fs) = parse_bpb(sec, lba) {
                return Ok(Some(fs));
            }
        }
    }
    Ok(None)
}

fn find_fat32(sd: &Sdmmc1, sec: &mut [u8; 512]) -> Result<Fat32, &'static str> {
    sd.read_sector(0, sec)?;
    // Support raw-VBR (superfloppy) FAT32 directly at LBA 0
    if let Some(fs) = parse_bpb(sec, 0) {
        return Ok(fs);
    }
    if sec[510] != 0x55 || sec[511] != 0xAA {
        return Err("missing MBR 0x55AA");
    }
    let mut is_gpt = false;
    let (mut prio_lbas, mut other_lbas) = ([0u32; 4], [0u32; 4]);
    for i in 0..4usize {
        let p = 446 + i * 16;
        let lba = le32(sec, p + 8);
        match sec[p + 4] {
            0x00 => {}
            0xEE => is_gpt = true,
            0x0B | 0x0C | 0x0E | 0xEF => prio_lbas[i] = lba,
            _ => other_lbas[i] = lba,
        }
    }
    if is_gpt && let Some(fs) = find_gpt_fat32(sd, sec)? {
        return Ok(fs);
    }
    for group in [&prio_lbas, &other_lbas] {
        for &lba in group {
            if lba != 0 {
                sd.read_sector(lba, sec)?;
                if let Some(fs) = parse_bpb(sec, lba) {
                    return Ok(fs);
                }
            }
        }
    }
    Err("no FAT32 partition")
}

fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(&x, &y)| x.to_ascii_uppercase() == y.to_ascii_uppercase())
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
        self.data_lba.wrapping_add((c - 2).wrapping_mul(self.spc))
    }

    fn next_cluster(&self, sd: &Sdmmc1, sec: &mut [u8; 512], c: u32) -> Result<Option<u32>, &'static str> {
        sd.read_sector(self.fat_lba + (c >> 7), sec)?;
        let val = le32(sec, ((c & 0x7F) as usize) * 4) & 0x0FFF_FFFF;
        if val >= 0x0FFF_FFF8 {
            Ok(None)
        } else if val < 2 || val == 0x0FFF_FFF7 {
            Err("corrupt FAT32 chain")
        } else {
            Ok(Some(val))
        }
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
                sd.read_sectors_dram(lba, full as u16, dst_phys.wrapping_add(off))?;
                off += full << 9;
            }
            if off < e.size && full < self.spc {
                let tail = (e.size - off) as usize;
                sd.read_sector(lba.wrapping_add(full), sec)?;
                let dst = dst_phys.wrapping_add(off) as *mut u8;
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
