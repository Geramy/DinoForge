//! Pure `#![no_std]` memory-backed block source, MBR/GPT ESP partition locator, and ramdisk/TAR payload reader.

use alloc::vec;

use crate::board::{BootFileId, PhysSlice, PlatformBootBoard};
use crate::fat32::BlockSource;

/// EFI System Partition GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`) in mixed-endian GPT layout.
pub const EFI_SYSTEM_PARTITION_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// In-memory byte-slice adapter implementing [`BlockSource`] for ramdisks and disk images.
pub struct SliceBlockSource<'a> {
    bytes: &'a [u8],
    sector_size: usize,
}

impl<'a> SliceBlockSource<'a> {
    pub const fn new(bytes: &'a [u8], sector_size: usize) -> Self {
        Self { bytes, sector_size }
    }

    pub const fn total_sectors(&self) -> u64 {
        if self.sector_size == 0 {
            0
        } else {
            (self.bytes.len() / self.sector_size) as u64
        }
    }
}

impl BlockSource for SliceBlockSource<'_> {
    fn sector_size(&self) -> usize {
        self.sector_size
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        if buf.len() != self.sector_size {
            return Err("sector buffer length mismatch");
        }
        let off = usize::try_from(lba)
            .ok()
            .and_then(|v| v.checked_mul(self.sector_size))
            .ok_or("ramdisk LBA offset overflow")?;
        let end = off
            .checked_add(self.sector_size)
            .ok_or("ramdisk read end overflow")?;
        let slice = self
            .bytes
            .get(off..end)
            .ok_or("ramdisk LBA out of bounds")?;
        buf.copy_from_slice(slice);
        Ok(())
    }
}

/// Discovered MBR or GPT partition span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveredPartition {
    pub first_lba: u64,
    pub sector_count: u64,
    pub is_efi_system: bool,
}

/// Locates the primary EFI System Partition (or FAT32 MBR partition / superfloppy LBA 0) on `source`.
pub fn find_esp_partition<S: BlockSource>(
    source: &mut S,
) -> Result<DiscoveredPartition, &'static str> {
    let sec_size = source.sector_size();
    if sec_size < 512 {
        return Err("sector size smaller than 512 bytes");
    }
    let mut lba0 = vec![0u8; sec_size];
    source.read_sector(0, &mut lba0)?;
    if lba0[510] != 0x55 || lba0[511] != 0xAA {
        return Err("missing MBR/VBR 0x55AA signature at LBA 0");
    }

    let mut is_gpt = false;
    let mut mbr_fat_fallback: Option<DiscoveredPartition> = None;
    for i in 0..4 {
        let off = 446 + i * 16;
        let ptype = lba0[off + 4];
        let start_lba = u32::from_le_bytes([lba0[off + 8], lba0[off + 9], lba0[off + 10], lba0[off + 11]]) as u64;
        let count = u32::from_le_bytes([lba0[off + 12], lba0[off + 13], lba0[off + 14], lba0[off + 15]]) as u64;
        if ptype == 0xEE {
            is_gpt = true;
            break;
        }
        if start_lba > 0 && count > 0 {
            if ptype == 0xEF {
                return Ok(DiscoveredPartition {
                    first_lba: start_lba,
                    sector_count: count,
                    is_efi_system: true,
                });
            }
            if matches!(ptype, 0x0B | 0x0C) && mbr_fat_fallback.is_none() {
                mbr_fat_fallback = Some(DiscoveredPartition {
                    first_lba: start_lba,
                    sector_count: count,
                    is_efi_system: false,
                });
            }
        }
    }

    if is_gpt {
        let mut gpt_hdr = vec![0u8; sec_size];
        source.read_sector(1, &mut gpt_hdr)?;
        if &gpt_hdr[0..8] == b"EFI PART" {
            let part_lba = u64::from_le_bytes(gpt_hdr[72..80].try_into().unwrap());
            let num_entries = u32::from_le_bytes(gpt_hdr[80..84].try_into().unwrap()) as usize;
            let entry_size = u32::from_le_bytes(gpt_hdr[84..88].try_into().unwrap()) as usize;
            if entry_size >= 128 && sec_size >= entry_size {
                let entries_per_sec = sec_size / entry_size;
                let mut sec = vec![0u8; sec_size];
                let mut first_valid: Option<DiscoveredPartition> = None;
                let mut idx = 0usize;
                while idx < num_entries.min(128) {
                    let cur_lba = part_lba + (idx / entries_per_sec) as u64;
                    source.read_sector(cur_lba, &mut sec)?;
                    for slot in 0..entries_per_sec {
                        if idx >= num_entries {
                            break;
                        }
                        let eoff = slot * entry_size;
                        let type_guid = &sec[eoff..eoff + 16];
                        if type_guid != [0u8; 16] {
                            let first = u64::from_le_bytes(sec[eoff + 32..eoff + 40].try_into().unwrap());
                            let last = u64::from_le_bytes(sec[eoff + 40..eoff + 48].try_into().unwrap());
                            if last >= first {
                                let part = DiscoveredPartition {
                                    first_lba: first,
                                    sector_count: last - first + 1,
                                    is_efi_system: type_guid == EFI_SYSTEM_PARTITION_GUID,
                                };
                                if part.is_efi_system {
                                    return Ok(part);
                                }
                                if first_valid.is_none() {
                                    first_valid = Some(part);
                                }
                            }
                        }
                        idx += 1;
                    }
                }
                if let Some(p) = first_valid {
                    return Ok(p);
                }
            }
        }
    }

    if let Some(part) = mbr_fat_fallback {
        return Ok(part);
    }

    // Superfloppy FAT32 volume directly at LBA 0.
    if &lba0[82..90] == b"FAT32   " {
        return Ok(DiscoveredPartition {
            first_lba: 0,
            sector_count: 0,
            is_efi_system: false,
        });
    }

    Err("no FAT32 or EFI System Partition found")
}

/// Read-only view over a POSIX `ustar` TAR ramdisk payload in memory.
#[derive(Debug, Clone, Copy)]
pub struct RamdiskTarView<'a> {
    bytes: &'a [u8],
}

impl<'a> RamdiskTarView<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Finds a regular file in the TAR archive matching `target_path` (ignoring leading `./` or `/`).
    pub fn find_file(&self, target_path: &str) -> Option<&'a [u8]> {
        let needle = normalize_rel_path(target_path);
        let mut off = 0usize;
        while off + 512 <= self.bytes.len() {
            let hdr = &self.bytes[off..off + 512];
            if hdr.iter().all(|&b| b == 0) {
                break;
            }
            let name = parse_cstr(&hdr[0..100]);
            let prefix = parse_cstr(&hdr[345..500]);
            let size = parse_octal(&hdr[124..136])?;
            let typeflag = hdr[156];
            let data_start = off + 512;
            let data_end = data_start.checked_add(size)?;
            if data_end > self.bytes.len() {
                return None;
            }

            if (typeflag == b'0' || typeflag == 0) && matches_tar_path(prefix, name, needle) {
                return Some(&self.bytes[data_start..data_end]);
            }

            let blocks = size.div_ceil(512);
            off = data_start.checked_add(blocks.checked_mul(512)?)?;
        }
        None
    }

    /// Copies a file from the TAR ramdisk into freshly allocated pages on `board`.
    pub fn load_into_pages<B: PlatformBootBoard>(
        &self,
        board: &mut B,
        path: &str,
    ) -> Result<Option<PhysSlice>, &'static str> {
        let Some(data) = self.find_file(path) else {
            return Ok(None);
        };
        if data.is_empty() {
            return Err("ramdisk TAR file is empty");
        }
        let page_size = usize::try_from(board.page_size().max(4096)).unwrap_or(4096);
        let pages = data.len().div_ceil(page_size);
        let phys = board.alloc_zeroed_pages(pages)?;
        unsafe {
            let dst = board.phys_to_ptr(phys);
            core::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        }
        Ok(Some(PhysSlice::new(phys, data.len())))
    }

    /// Resolves a canonical [`BootFileId`] using either its POSIX or filename-only path.
    pub fn load_boot_file<B: PlatformBootBoard>(
        &self,
        board: &mut B,
        file: BootFileId,
    ) -> Result<Option<PhysSlice>, &'static str> {
        if let Some(hit) = self.load_into_pages(board, file.posix_path())? {
            return Ok(Some(hit));
        }
        let short = file.posix_path().rsplit('/').next().unwrap_or("");
        self.load_into_pages(board, short)
    }
}

fn normalize_rel_path(path: &str) -> &str {
    let mut s = path.trim_start_matches(['/', '\\']);
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s
}

fn parse_cstr(raw: &[u8]) -> &str {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    core::str::from_utf8(&raw[..end]).unwrap_or("")
}

fn parse_octal(raw: &[u8]) -> Option<usize> {
    let mut val = 0usize;
    let mut seen = false;
    for &b in raw {
        if b == 0 || b == b' ' {
            if seen {
                break;
            }
            continue;
        }
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        seen = true;
        val = val.checked_mul(8)?.checked_add((b - b'0') as usize)?;
    }
    Some(val)
}

fn matches_tar_path(prefix: &str, name: &str, needle: &str) -> bool {
    let name_norm = normalize_rel_path(name);
    if prefix.is_empty() {
        return name_norm.eq_ignore_ascii_case(needle);
    }
    let prefix_norm = normalize_rel_path(prefix).trim_end_matches('/');
    let Some(rest) = needle
        .get(..prefix_norm.len())
        .filter(|p| p.eq_ignore_ascii_case(prefix_norm))
        .and_then(|_| needle.get(prefix_norm.len()..))
    else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('/') else {
        return false;
    };
    rest.eq_ignore_ascii_case(name_norm)
}
