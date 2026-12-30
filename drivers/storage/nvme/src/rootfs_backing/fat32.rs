//! Compact `#![no_std]`, zero-`alloc` FAT32 table & LFN/8.3 directory walker for
//! `/EFI/DINOFORGE/ROOTFS.IMG` extent discovery.

use super::{
    BOOT_LOG_BYTES, BOOT_LOG_MARKER, MAX_ROOTFS_EXTENTS, RootfsBacking, RootfsBackingKind,
    RootfsExtent, SECTOR_SIZE,
};
use kernel_hal::HalError;

const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LFN: u8 = 0x0F;
const FAT32_EOC_MIN: u32 = 0x0FFF_FFF8;
const FAT32_BAD_CLUSTER: u32 = 0x0FFF_FFF7;
const FAT32_MASK: u32 = 0x0FFF_FFFF;

struct Fat32Bpb {
    spc: u64,
    fat_start_lba: u64,
    data_start_lba: u64,
    root_cluster: u32,
    total_clusters: u32,
}

impl Fat32Bpb {
    fn parse(part_lba: u64, bpb: &[u8; SECTOR_SIZE]) -> Option<Self> {
        if bpb[510] != 0x55 || bpb[511] != 0xAA {
            return None;
        }
        let bps = u16::from_le_bytes([bpb[11], bpb[12]]) as usize;
        let spc = bpb[13] as u64;
        let reserved = u16::from_le_bytes([bpb[14], bpb[15]]) as u64;
        let num_fats = bpb[16] as u64;
        let root_entries = u16::from_le_bytes([bpb[17], bpb[18]]);
        let fat_sz_16 = u16::from_le_bytes([bpb[22], bpb[23]]);
        let total_16 = u16::from_le_bytes([bpb[19], bpb[20]]) as u64;
        let total_32 = u32::from_le_bytes([bpb[32], bpb[33], bpb[34], bpb[35]]) as u64;
        let fat_sz_32 = u32::from_le_bytes([bpb[36], bpb[37], bpb[38], bpb[39]]) as u64;
        let root_cluster = u32::from_le_bytes([bpb[44], bpb[45], bpb[46], bpb[47]]) & FAT32_MASK;
        if bps != SECTOR_SIZE
            || spc == 0
            || !spc.is_power_of_two()
            || num_fats == 0
            || root_entries != 0
            || fat_sz_16 != 0
            || fat_sz_32 == 0
            || root_cluster < 2
        {
            return None;
        }
        let total_sectors = if total_16 != 0 { total_16 } else { total_32 };
        let fat_start_lba = part_lba.checked_add(reserved)?;
        let data_rel = reserved.checked_add(num_fats.checked_mul(fat_sz_32)?)?;
        if total_sectors <= data_rel {
            return None;
        }
        let data_start_lba = part_lba.checked_add(data_rel)?;
        let total_clusters = ((total_sectors - data_rel) / spc) as u32;
        if total_clusters < 1 || root_cluster >= total_clusters + 2 {
            return None;
        }
        Some(Self {
            spc,
            fat_start_lba,
            data_start_lba,
            root_cluster,
            total_clusters,
        })
    }

    fn cluster_lba(&self, cluster: u32) -> Option<u64> {
        if cluster < 2 || cluster >= self.total_clusters + 2 {
            return None;
        }
        self.data_start_lba
            .checked_add((cluster as u64 - 2).checked_mul(self.spc)?)
    }
}

struct FatCache {
    loaded_lba: u64,
    sec: [u8; SECTOR_SIZE],
}

impl FatCache {
    const fn new() -> Self {
        Self {
            loaded_lba: u64::MAX,
            sec: [0u8; SECTOR_SIZE],
        }
    }

    fn next_cluster<F>(
        &mut self,
        bpb: &Fat32Bpb,
        cluster: u32,
        read_raw: &mut F,
    ) -> Option<Option<u32>>
    where
        F: FnMut(u64, &mut [u8; SECTOR_SIZE]) -> Result<(), HalError>,
    {
        let fat_off = (cluster as u64) * 4;
        let lba = bpb.fat_start_lba + fat_off / (SECTOR_SIZE as u64);
        let boff = (fat_off % (SECTOR_SIZE as u64)) as usize;
        if self.loaded_lba != lba {
            read_raw(lba, &mut self.sec).ok()?;
            self.loaded_lba = lba;
        }
        let raw = u32::from_le_bytes([
            self.sec[boff],
            self.sec[boff + 1],
            self.sec[boff + 2],
            self.sec[boff + 3],
        ]) & FAT32_MASK;
        if raw >= FAT32_EOC_MIN {
            Some(None)
        } else if raw < 2 || raw == FAT32_BAD_CLUSTER || raw >= bpb.total_clusters + 2 {
            None
        } else {
            Some(Some(raw))
        }
    }
}

const BOOT_LOG_SECTORS: u64 = BOOT_LOG_BYTES / SECTOR_SIZE as u64;

pub(super) fn probe_fat32_rootfs_and_log<F>(
    part_lba: u64,
    read_raw: &mut F,
) -> (Option<RootfsBacking>, Option<RootfsExtent>)
where
    F: FnMut(u64, &mut [u8; SECTOR_SIZE]) -> Result<(), HalError>,
{
    let mut vbr = [0u8; SECTOR_SIZE];
    if read_raw(part_lba, &mut vbr).is_err() {
        return (None, None);
    }
    let Some(bpb) = Fat32Bpb::parse(part_lba, &vbr) else {
        return (None, None);
    };
    let mut fat = FatCache::new();

    let Some((efi_cl, _, efi_dir)) =
        find_dir_entry(&bpb, &mut fat, bpb.root_cluster, b"EFI", read_raw)
    else {
        return (None, None);
    };
    if !efi_dir || efi_cl < 2 {
        return (None, None);
    }
    let Some((df_cl, _, df_dir)) = find_dir_entry(&bpb, &mut fat, efi_cl, b"DINOFORGE", read_raw)
    else {
        return (None, None);
    };
    if !df_dir || df_cl < 2 {
        return (None, None);
    }

    // Only a fully allocated, marked BOOT.LOG may be used as the optional mirror.
    let boot_log_extent = probe_boot_log_extent(&bpb, &mut fat, df_cl, read_raw);

    let Some((img_cl, img_size, img_dir)) =
        find_dir_entry(&bpb, &mut fat, df_cl, b"ROOTFS.IMG", read_raw)
    else {
        return (None, boot_log_extent);
    };
    if img_dir || img_cl < 2 {
        return (None, None);
    }
    let target_sectors = (img_size as u64) / (SECTOR_SIZE as u64);
    if target_sectors < 16 {
        return (None, None);
    }

    let mut extents = [RootfsExtent::empty(); MAX_ROOTFS_EXTENTS];
    let mut ext_count = 0usize;
    let mut logical = 0u64;
    let mut cur = Some(img_cl);
    let mut steps = 0u32;

    while logical < target_sectors {
        let Some(cluster) = cur else {
            return (None, None);
        };
        steps += 1;
        if steps > bpb.total_clusters {
            return (None, None);
        }
        let Some(phys) = bpb.cluster_lba(cluster) else {
            return (None, None);
        };
        let take = (target_sectors - logical).min(bpb.spc);
        if ext_count > 0
            && extents[ext_count - 1].phys_lba + extents[ext_count - 1].sector_count == phys
        {
            extents[ext_count - 1].sector_count += take;
        } else {
            if ext_count >= MAX_ROOTFS_EXTENTS {
                return (None, None);
            }
            extents[ext_count] = RootfsExtent {
                logical_lba: logical,
                phys_lba: phys,
                sector_count: take,
            };
            ext_count += 1;
        }
        logical += take;
        if logical < target_sectors {
            cur = match fat.next_cluster(&bpb, cluster, read_raw) {
                Some(next) => next,
                None => return (None, None),
            };
        }
    }

    let boot_log_extent = boot_log_extent.filter(|log| {
        !extents[..ext_count].iter().any(|rootfs| {
            let log_end = log.phys_lba.saturating_add(log.sector_count);
            let rootfs_end = rootfs.phys_lba.saturating_add(rootfs.sector_count);
            log.phys_lba < rootfs_end && rootfs.phys_lba < log_end
        })
    });

    (
        Some(RootfsBacking {
            kind: RootfsBackingKind::Fat32Image,
            lba_offset: extents[0].phys_lba,
            total_sectors: target_sectors,
            extent_count: ext_count,
            extents,
            boot_log_extent,
        }),
        boot_log_extent,
    )
}

fn probe_boot_log_extent<F>(
    bpb: &Fat32Bpb,
    fat: &mut FatCache,
    dir_cluster: u32,
    read_raw: &mut F,
) -> Option<RootfsExtent>
where
    F: FnMut(u64, &mut [u8; SECTOR_SIZE]) -> Result<(), HalError>,
{
    let (start_cl, file_size, is_dir) =
        find_dir_entry(bpb, fat, dir_cluster, b"BOOT.LOG", read_raw)?;
    if is_dir || start_cl < 2 || u64::from(file_size) != BOOT_LOG_BYTES {
        return None;
    }
    let first_phys = bpb.cluster_lba(start_cl)?;
    let mut marker_sector = [0u8; SECTOR_SIZE];
    read_raw(first_phys, &mut marker_sector).ok()?;
    if !marker_sector.starts_with(BOOT_LOG_MARKER) {
        return None;
    }
    let mut covered = BOOT_LOG_SECTORS.min(bpb.spc);
    let mut cur = start_cl;
    while covered < BOOT_LOG_SECTORS {
        let next = fat.next_cluster(bpb, cur, read_raw)??;
        let next_phys = bpb.cluster_lba(next)?;
        if next_phys != first_phys + covered {
            return None;
        }
        covered = (covered + bpb.spc).min(BOOT_LOG_SECTORS);
        cur = next;
    }
    if fat.next_cluster(bpb, cur, read_raw)? != None {
        return None;
    }
    // Check the final mapped sector is readable before any raw write is permitted.
    let mut last_sector = [0u8; SECTOR_SIZE];
    read_raw(first_phys + BOOT_LOG_SECTORS - 1, &mut last_sector).ok()?;
    Some(RootfsExtent {
        logical_lba: 0,
        phys_lba: first_phys,
        sector_count: BOOT_LOG_SECTORS,
    })
}

fn find_dir_entry<F>(
    bpb: &Fat32Bpb,
    fat: &mut FatCache,
    dir_cluster: u32,
    target: &[u8],
    read_raw: &mut F,
) -> Option<(u32, u32, bool)>
where
    F: FnMut(u64, &mut [u8; SECTOR_SIZE]) -> Result<(), HalError>,
{
    let mut sec = [0u8; SECTOR_SIZE];
    let mut lfn_buf = [0u8; 64];
    let mut lfn_valid = false;
    let mut cur = Some(dir_cluster);
    let mut steps = 0u32;

    while let Some(cluster) = cur {
        steps += 1;
        if steps > bpb.total_clusters {
            return None;
        }
        let base_lba = bpb.cluster_lba(cluster)?;
        for s in 0..bpb.spc {
            read_raw(base_lba + s, &mut sec).ok()?;
            for chunk in sec.chunks_exact(32) {
                let first = chunk[0];
                if first == 0x00 {
                    return None;
                }
                if first == 0xE5 {
                    lfn_valid = false;
                    continue;
                }
                let attr = chunk[11];
                if attr == ATTR_LFN {
                    if (first & 0x40) != 0 {
                        lfn_buf.fill(0);
                        lfn_valid = true;
                    }
                    let ord = (first & 0x1F) as usize;
                    if lfn_valid && (1..=4).contains(&ord) {
                        fill_lfn_chunk(&mut lfn_buf, (ord - 1) * 13, chunk);
                    }
                    continue;
                }
                if (attr & ATTR_VOLUME_ID) != 0 {
                    lfn_valid = false;
                    continue;
                }
                let lfn_match = lfn_valid && ascii_eq_nul(&lfn_buf, target);
                lfn_valid = false;
                if lfn_match || short_name_eq(&chunk[0..11], target) {
                    let hi = u16::from_le_bytes([chunk[20], chunk[21]]) as u32;
                    let lo = u16::from_le_bytes([chunk[26], chunk[27]]) as u32;
                    let size = u32::from_le_bytes([chunk[28], chunk[29], chunk[30], chunk[31]]);
                    return Some(((hi << 16) | lo, size, (attr & ATTR_DIRECTORY) != 0));
                }
            }
        }
        cur = fat.next_cluster(bpb, cluster, read_raw)?;
    }
    None
}

fn fill_lfn_chunk(buf: &mut [u8; 64], base: usize, entry: &[u8]) {
    const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (k, &off) in OFFSETS.iter().enumerate() {
        let code = u16::from_le_bytes([entry[off], entry[off + 1]]);
        if code == 0x0000 || code == 0xFFFF {
            break;
        }
        if base + k < buf.len() {
            buf[base + k] = if code < 0x80 { code as u8 } else { b'?' };
        }
    }
}

fn ascii_eq_nul(buf: &[u8], target: &[u8]) -> bool {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    len == target.len() && buf[..len].eq_ignore_ascii_case(target)
}

fn short_name_eq(raw: &[u8], target: &[u8]) -> bool {
    let mut base_end = 8;
    while base_end > 0 && raw[base_end - 1] == b' ' {
        base_end -= 1;
    }
    let mut ext_end = 11;
    while ext_end > 8 && raw[ext_end - 1] == b' ' {
        ext_end -= 1;
    }
    let mut name = [0u8; 12];
    let mut n = 0usize;
    for &b in &raw[..base_end] {
        name[n] = b;
        n += 1;
    }
    if ext_end > 8 {
        name[n] = b'.';
        n += 1;
        for &b in &raw[8..ext_end] {
            name[n] = b;
            n += 1;
        }
    }
    name[..n].eq_ignore_ascii_case(target)
}
