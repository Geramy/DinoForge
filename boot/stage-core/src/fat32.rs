//! Pure `#![no_std]` CRTP FAT32 filesystem reader over [`BlockSource`].

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::board::{PhysSlice, PlatformBootBoard};

const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LFN: u8 = 0x0F;
const FAT32_EOC_MIN: u32 = 0x0FFF_FFF8;
const FAT32_BAD_CLUSTER: u32 = 0x0FFF_FFF7;
const FAT32_MASK: u32 = 0x0FFF_FFFF;

/// Static block-device read interface for FAT32 and partition parsers (zero `dyn`).
pub trait BlockSource {
    fn sector_size(&self) -> usize { 512 }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str>;

    /// Reads `count` contiguous sectors starting at `lba` into `buf` (default: `read_sector` loop).
    fn read_sectors(&mut self, lba: u64, count: u16, buf: &mut [u8]) -> Result<(), &'static str> {
        let sec_size = self.sector_size();
        if buf.len() != (count as usize).saturating_mul(sec_size) {
            return Err("read_sectors buffer length mismatch");
        }
        for s in 0..u64::from(count) {
            let off = (s as usize) * sec_size;
            self.read_sector(lba + s, &mut buf[off..off + sec_size])?;
        }
        Ok(())
    }
}

/// Mounted FAT32 filesystem volume backed by a static generic [`BlockSource`].
pub struct Fat32Volume<S: BlockSource> {
    source: S,
    partition_lba: u64,
    bytes_per_sector: usize,
    sectors_per_cluster: u32,
    fat_start_lba: u64,
    data_start_lba: u64,
    root_cluster: u32,
    total_clusters: u32,
    fat_cache_lba: u64,
    fat_cache_buf: Vec<u8>,
}

#[derive(Debug, Clone)]
struct DirEntryInfo {
    name: String,
    is_dir: bool,
    first_cluster: u32,
    file_size: u32,
}

impl<S: BlockSource> Fat32Volume<S> {
    pub fn mount(mut source: S, partition_lba: u64) -> Result<Self, &'static str> {
        let sector_size = source.sector_size();
        if !(512..=4096).contains(&sector_size) || !sector_size.is_power_of_two() {
            return Err("unsupported FAT32 block sector size");
        }
        let mut bpb = vec![0u8; sector_size];
        source.read_sector(partition_lba, &mut bpb)?;
        if bpb[510] != 0x55 || bpb[511] != 0xAA {
            return Err("FAT32 BPB missing 0x55AA signature");
        }

        let bytes_per_sector = u16::from_le_bytes([bpb[11], bpb[12]]) as usize;
        let sectors_per_cluster = bpb[13] as u32;
        let reserved_sectors = u16::from_le_bytes([bpb[14], bpb[15]]) as u64;
        let num_fats = bpb[16] as u64;
        let root_entries = u16::from_le_bytes([bpb[17], bpb[18]]);
        let fat_sz_16 = u16::from_le_bytes([bpb[22], bpb[23]]);
        let total_sec_16 = u16::from_le_bytes([bpb[19], bpb[20]]) as u64;
        let total_sec_32 = u32::from_le_bytes([bpb[32], bpb[33], bpb[34], bpb[35]]) as u64;
        let fat_sz_32 = u32::from_le_bytes([bpb[36], bpb[37], bpb[38], bpb[39]]) as u64;
        let root_cluster = u32::from_le_bytes([bpb[44], bpb[45], bpb[46], bpb[47]]) & FAT32_MASK;

        if bytes_per_sector != sector_size
            || sectors_per_cluster == 0
            || sectors_per_cluster > 128
            || !sectors_per_cluster.is_power_of_two()
            || num_fats == 0
            || root_entries != 0
            || fat_sz_16 != 0
            || fat_sz_32 == 0
            || root_cluster < 2
        {
            return Err("invalid FAT32 BPB geometry");
        }

        let total_sectors = if total_sec_16 != 0 { total_sec_16 } else { total_sec_32 };
        let fat_start_lba = partition_lba.checked_add(reserved_sectors).ok_or("FAT32 fat_start_lba overflow")?;
        let data_rel_lba = reserved_sectors.checked_add(num_fats.saturating_mul(fat_sz_32)).ok_or("FAT32 data offset overflow")?;
        if total_sectors <= data_rel_lba {
            return Err("FAT32 total sectors smaller than metadata");
        }
        let data_start_lba = partition_lba.checked_add(data_rel_lba).ok_or("FAT32 data_start_lba overflow")?;
        let data_sectors = total_sectors - data_rel_lba;
        let total_clusters = (data_sectors / u64::from(sectors_per_cluster)) as u32;
        if total_clusters < 1 || root_cluster >= total_clusters + 2 {
            return Err("FAT32 root cluster out of range");
        }

        Ok(Self {
            source,
            partition_lba,
            bytes_per_sector,
            sectors_per_cluster,
            fat_start_lba,
            data_start_lba,
            root_cluster,
            total_clusters,
            fat_cache_lba: u64::MAX,
            fat_cache_buf: vec![0u8; bytes_per_sector],
        })
    }

    pub fn into_inner(self) -> S { self.source }
    pub const fn partition_lba(&self) -> u64 { self.partition_lba }
    pub const fn cluster_size(&self) -> usize { self.bytes_per_sector * (self.sectors_per_cluster as usize) }

    fn cluster_to_lba(&self, cluster: u32) -> Result<u64, &'static str> {
        if cluster < 2 || cluster >= self.total_clusters + 2 {
            return Err("FAT32 cluster out of bounds");
        }
        let rel = u64::from(cluster - 2).saturating_mul(u64::from(self.sectors_per_cluster));
        self.data_start_lba.checked_add(rel).ok_or("FAT32 cluster LBA overflow")
    }

    fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>, &'static str> {
        let fat_offset = u64::from(cluster) * 4;
        let lba = self.fat_start_lba + fat_offset / (self.bytes_per_sector as u64);
        let off = (fat_offset % (self.bytes_per_sector as u64)) as usize;
        if self.fat_cache_lba != lba {
            self.source.read_sector(lba, &mut self.fat_cache_buf)?;
            self.fat_cache_lba = lba;
        }
        let b = &self.fat_cache_buf[off..off + 4];
        let raw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & FAT32_MASK;
        if raw >= FAT32_EOC_MIN {
            Ok(None)
        } else if raw < 2 || raw == FAT32_BAD_CLUSTER {
            Err("corrupt or bad FAT32 cluster chain entry")
        } else {
            Ok(Some(raw))
        }
    }

    fn read_cluster_into(&mut self, cluster: u32, dst: &mut [u8]) -> Result<(), &'static str> {
        let mut lba = self.cluster_to_lba(cluster)?;
        let mut remaining = self.sectors_per_cluster;
        let mut off = 0usize;
        while remaining > 0 {
            let chunk = remaining.min(128) as u16;
            let bytes = (chunk as usize) * self.bytes_per_sector;
            self.source.read_sectors(lba, chunk, &mut dst[off..off + bytes])?;
            lba += u64::from(chunk);
            off += bytes;
            remaining -= u32::from(chunk);
        }
        Ok(())
    }

    fn list_dir(&mut self, dir_cluster: u32) -> Result<Vec<DirEntryInfo>, &'static str> {
        let csize = self.cluster_size();
        let mut buf = vec![0u8; csize];
        let mut entries = Vec::new();
        let mut lfn_parts: Vec<(u8, String)> = Vec::new();

        let mut cur = Some(dir_cluster);
        let mut steps = 0u32;
        while let Some(cluster) = cur {
            steps += 1;
            if steps > self.total_clusters {
                return Err("FAT32 directory cluster cycle");
            }
            self.read_cluster_into(cluster, &mut buf)?;
            for chunk in buf.chunks_exact(32) {
                let first = chunk[0];
                if first == 0x00 {
                    return Ok(entries);
                }
                if first == 0xE5 {
                    lfn_parts.clear();
                    continue;
                }
                let attr = chunk[11];
                if attr == ATTR_LFN {
                    let ord = first & 0x1F;
                    if (first & 0x40) != 0 {
                        lfn_parts.clear();
                    }
                    if ord > 0 {
                        lfn_parts.push((ord, decode_lfn_fragment(chunk)));
                    }
                    continue;
                }
                if (attr & ATTR_VOLUME_ID) != 0 {
                    lfn_parts.clear();
                    continue;
                }

                let name = if !lfn_parts.is_empty() {
                    lfn_parts.sort_by_key(|(ord, _)| *ord);
                    let mut full = String::new();
                    for (_, part) in &lfn_parts {
                        full.push_str(part);
                    }
                    lfn_parts.clear();
                    full
                } else {
                    decode_short_name(&chunk[0..11])
                };

                let hi = u16::from_le_bytes([chunk[20], chunk[21]]) as u32;
                let lo = u16::from_le_bytes([chunk[26], chunk[27]]) as u32;
                let first_cluster = (hi << 16) | lo;
                let file_size = u32::from_le_bytes([chunk[28], chunk[29], chunk[30], chunk[31]]);
                entries.push(DirEntryInfo {
                    name,
                    is_dir: (attr & ATTR_DIRECTORY) != 0,
                    first_cluster,
                    file_size,
                });
            }
            cur = self.next_cluster(cluster)?;
        }
        Ok(entries)
    }

    fn lookup_path(&mut self, path: &str) -> Result<DirEntryInfo, &'static str> {
        let components: Vec<&str> = path
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if components.is_empty() {
            return Err("empty FAT32 file path");
        }

        let mut cur_cluster = self.root_cluster;
        for (idx, comp) in components.iter().enumerate() {
            let dir = self.list_dir(cur_cluster)?;
            let entry = dir
                .into_iter()
                .find(|e| e.name.eq_ignore_ascii_case(comp))
                .ok_or("FAT32 path not found")?;
            if idx + 1 == components.len() {
                if entry.is_dir {
                    return Err("FAT32 target path is a directory");
                }
                return Ok(entry);
            }
            if !entry.is_dir || entry.first_cluster < 2 {
                return Err("FAT32 intermediate component is not a directory");
            }
            cur_cluster = entry.first_cluster;
        }
        Err("FAT32 path not found")
    }

    /// Reads an entire file into a newly allocated `Vec<u8>`.
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, &'static str> {
        let entry = self.lookup_path(path)?;
        let size = entry.file_size as usize;
        if size == 0 {
            return Ok(Vec::new());
        }
        if entry.first_cluster < 2 {
            return Err("FAT32 non-empty file has invalid starting cluster");
        }

        let csize = self.cluster_size();
        let mut scratch = vec![0u8; csize];
        let mut out = Vec::with_capacity(size);
        let mut cur = Some(entry.first_cluster);
        let mut remaining = size;
        let mut steps = 0u32;

        while remaining > 0 {
            let cluster = cur.ok_or("FAT32 file cluster chain truncated")?;
            steps += 1;
            if steps > self.total_clusters {
                return Err("FAT32 file cluster cycle");
            }
            self.read_cluster_into(cluster, &mut scratch)?;
            let take = remaining.min(csize);
            out.extend_from_slice(&scratch[..take]);
            remaining -= take;
            if remaining > 0 {
                cur = self.next_cluster(cluster)?;
            }
        }
        Ok(out)
    }

    /// Streams a file directly into contiguous pages allocated from `board`.
    pub fn read_file_into_pages<B: PlatformBootBoard>(
        &mut self,
        board: &mut B,
        path: &str,
    ) -> Result<PhysSlice, &'static str> {
        let entry = self.lookup_path(path)?;
        let size = entry.file_size as usize;
        if size == 0 {
            return Err("FAT32 file is empty");
        }
        if entry.first_cluster < 2 {
            return Err("FAT32 non-empty file has invalid starting cluster");
        }

        let page_size = usize::try_from(board.page_size().max(4096)).unwrap_or(4096);
        let num_pages = size.div_ceil(page_size);
        let phys = board.alloc_zeroed_pages(num_pages)?;

        let csize = self.cluster_size();
        let mut scratch = vec![0u8; csize];
        let mut cur = Some(entry.first_cluster);
        let mut offset = 0usize;
        let mut steps = 0u32;

        while offset < size {
            let cluster = cur.ok_or("FAT32 file cluster chain truncated")?;
            steps += 1;
            if steps > self.total_clusters {
                return Err("FAT32 file cluster cycle");
            }
            self.read_cluster_into(cluster, &mut scratch)?;
            let take = (size - offset).min(csize);
            unsafe {
                let dst = board.phys_to_ptr(phys).add(offset);
                core::ptr::copy_nonoverlapping(scratch.as_ptr(), dst, take);
            }
            offset += take;
            if offset < size {
                cur = self.next_cluster(cluster)?;
            }
        }

        Ok(PhysSlice::new(phys, size))
    }
}

fn decode_short_name(raw: &[u8]) -> String {
    let base = trim_fat_spaces(&raw[0..8]);
    let ext = trim_fat_spaces(&raw[8..11]);
    let mut out = String::new();
    for &b in base {
        out.push(b as char);
    }
    if !ext.is_empty() {
        out.push('.');
        for &b in ext {
            out.push(b as char);
        }
    }
    out
}

fn trim_fat_spaces(s: &[u8]) -> &[u8] {
    let mut end = s.len();
    while end > 0 && s[end - 1] == b' ' {
        end -= 1;
    }
    &s[..end]
}

fn decode_lfn_fragment(entry: &[u8]) -> String {
    let offsets = [
        1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30,
    ];
    let mut out = String::new();
    for off in offsets {
        let code = u16::from_le_bytes([entry[off], entry[off + 1]]);
        if code == 0x0000 || code == 0xFFFF {
            break;
        }
        if let Some(ch) = char::from_u32(u32::from(code)) {
            out.push(ch);
        }
    }
    out
}
