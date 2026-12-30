//! `#![no_std]`, zero-`alloc`, zero-`dyn` Rootfs Volume Resolver for Tegra SDMMC storage.
//!
//! Resolves the logical DinoFS backing volume on physical microSD / eMMC media without ever
//! risking corruption of an MBR/GPT/FAT32 SD card:
//! 1. Raw DinoFS volume at physical LBA 0 (superblock at LBA 8/9) -> `RootfsBackingKind::Raw`.
//! 2. Dedicated MBR or GPT partition containing a DinoFS superblock -> `RootfsBackingKind::Partition`.
//! 3. FAT32-hosted `/EFI/DINOFORGE/ROOTFS.IMG` on MBR/GPT Partition 1 (or raw FAT32 VBR) ->
//!    coalesced contiguous cluster-chain extent table (`RootfsBackingKind::Fat32Image`).
//! 4. Protective fallback: any MBR/GPT/FAT32 disk (`0x55AA`) that lacks both a DinoFS partition
//!    and `/EFI/DINOFORGE/ROOTFS.IMG` maps to `RootfsBackingKind::DetachedRam` so `DinoFs::format`
//!    can NEVER overwrite MBR sector 0 or destroy the user's FAT32 SD card.

mod fat32;

use kernel_hal::HalError;

/// Maximum number of coalesced contiguous FAT32 extents tracked for `ROOTFS.IMG`.
pub const MAX_ROOTFS_EXTENTS: usize = 512;

/// Compact zero-`alloc` trace of the last `resolve_rootfs_backing` probe for hardware diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootfsProbeTrace {
    /// 0=unprobed 1=sec0_err 2=raw_dinofs 3=raw_no55aa 4=gpt_dinofs 5=mbr_dinofs
    /// 6=vbr_err 7=bpb_bad 8=no_efi 9=no_df 10=no_rootfs 11=bad_chain 12=max_exts 13=fat32_ok
    pub stage: u8,
    pub mbr_ptype0: u8,
    pub vbr_spc: u8,
    pub fat_cands: u8,
    pub sec0_sig: u16,
    pub rootfs_extents: u16,
    pub part_lba: u64,
    pub boot_log_lba: u64,
    pub boot_log_secs: u16,
}

impl RootfsProbeTrace {
    pub const fn empty() -> Self {
        Self {
            stage: 0, mbr_ptype0: 0, vbr_spc: 0, fat_cands: 0, sec0_sig: 0,
            rootfs_extents: 0, part_lba: 0, boot_log_lba: 0, boot_log_secs: 0,
        }
    }
}

pub(super) const SECTOR_SIZE: usize = 512;
const DINOFS_MAGIC: [u8; 8] = *b"DINOFS01";
const DINOFS_VERSION: u32 = 4;
const DINOFS_BLOCK_SIZE: u32 = 4096;
const DINOFS_SB_A_LBA: u64 = 8;
const DINOFS_SB_B_LBA: u64 = 9;

/// Contiguous logical-to-physical 512-byte sector extent inside a FAT32-hosted image file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootfsExtent {
    pub logical_lba: u64,
    pub phys_lba: u64,
    pub sector_count: u64,
}

impl RootfsExtent {
    pub const fn empty() -> Self {
        Self {
            logical_lba: 0,
            phys_lba: 0,
            sector_count: 0,
        }
    }
}

/// Active backing strategy resolved for a Tegra SDMMC block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootfsBackingKind {
    Unprobed,
    Raw,
    Partition,
    Fat32Image,
    DetachedRam,
}

/// Fixed-capacity logical-to-physical LBA translation table for `TegraSdmmcCore`.
#[derive(Clone, Copy)]
pub struct RootfsBacking {
    pub(super) kind: RootfsBackingKind,
    pub(super) lba_offset: u64,
    pub(super) total_sectors: u64,
    pub(super) extent_count: usize,
    pub(super) extents: [RootfsExtent; MAX_ROOTFS_EXTENTS],
    pub(super) boot_log_extent: Option<RootfsExtent>,
}

impl RootfsBacking {
    pub const fn unprobed(total_sectors: u64) -> Self {
        Self {
            kind: RootfsBackingKind::Unprobed,
            lba_offset: 0,
            total_sectors,
            extent_count: 0,
            extents: [RootfsExtent::empty(); MAX_ROOTFS_EXTENTS],
            boot_log_extent: None,
        }
    }

    pub const fn raw(total_sectors: u64) -> Self {
        Self {
            kind: RootfsBackingKind::Raw,
            lba_offset: 0,
            total_sectors,
            extent_count: 0,
            extents: [RootfsExtent::empty(); MAX_ROOTFS_EXTENTS],
            boot_log_extent: None,
        }
    }

    pub const fn partition(lba_offset: u64, total_sectors: u64) -> Self {
        Self {
            kind: RootfsBackingKind::Partition,
            lba_offset,
            total_sectors,
            extent_count: 0,
            extents: [RootfsExtent::empty(); MAX_ROOTFS_EXTENTS],
            boot_log_extent: None,
        }
    }

    pub const fn detached_ram(total_sectors: u64) -> Self {
        Self {
            kind: RootfsBackingKind::DetachedRam,
            lba_offset: 0,
            total_sectors,
            extent_count: 0,
            extents: [RootfsExtent::empty(); MAX_ROOTFS_EXTENTS],
            boot_log_extent: None,
        }
    }

    pub const fn kind(&self) -> RootfsBackingKind {
        self.kind
    }

    pub const fn lba_offset(&self) -> u64 {
        self.lba_offset
    }

    pub const fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    pub const fn extent_count(&self) -> usize {
        self.extent_count
    }

    pub fn extents(&self) -> &[RootfsExtent] {
        &self.extents[..self.extent_count]
    }

    pub const fn boot_log_extent(&self) -> Option<RootfsExtent> {
        self.boot_log_extent
    }

    /// Translates `logical_lba` to `(phys_lba, contiguous_sectors_available)`.
    /// Returns `None` for `DetachedRam` or out-of-range LBAs.
    pub fn translate(&self, logical_lba: u64) -> Option<(u64, u64)> {
        if logical_lba >= self.total_sectors {
            return None;
        }
        match self.kind {
            RootfsBackingKind::Unprobed | RootfsBackingKind::Raw => {
                Some((logical_lba, self.total_sectors - logical_lba))
            }
            RootfsBackingKind::Partition => Some((
                self.lba_offset.checked_add(logical_lba)?,
                self.total_sectors - logical_lba,
            )),
            RootfsBackingKind::Fat32Image => {
                let slice = &self.extents[..self.extent_count];
                let idx = slice.partition_point(|e| e.logical_lba + e.sector_count <= logical_lba);
                let ext = slice.get(idx)?;
                if logical_lba < ext.logical_lba {
                    return None;
                }
                let delta = logical_lba - ext.logical_lba;
                Some((ext.phys_lba.checked_add(delta)?, ext.sector_count - delta))
            }
            RootfsBackingKind::DetachedRam => None,
        }
    }
}

/// Probes raw SD/eMMC sectors to resolve the safest and most specific DinoFS backing volume.
pub fn resolve_rootfs_backing<F>(total_device_sectors: u64, read_raw: F) -> RootfsBacking
where
    F: FnMut(u64, &mut [u8; SECTOR_SIZE]) -> Result<(), HalError>,
{
    resolve_rootfs_backing_traced(total_device_sectors, read_raw).0
}

/// Like [`resolve_rootfs_backing`], also returning a [`RootfsProbeTrace`] of the exact probe step.
pub fn resolve_rootfs_backing_traced<F>(
    total_device_sectors: u64,
    mut read_raw: F,
) -> (RootfsBacking, RootfsProbeTrace)
where
    F: FnMut(u64, &mut [u8; SECTOR_SIZE]) -> Result<(), HalError>,
{
    let mut trace = RootfsProbeTrace::empty();
    let mut sec0 = [0u8; SECTOR_SIZE];
    if read_raw(0, &mut sec0).is_err() {
        trace.stage = 1;
        return (RootfsBacking::detached_ram(total_device_sectors.max(2048)), trace);
    }
    trace.sec0_sig = u16::from_le_bytes([sec0[510], sec0[511]]);
    trace.mbr_ptype0 = sec0[446 + 4];

    if has_dinofs_at(0, Some(&sec0), &mut read_raw) {
        trace.stage = 2;
        return (RootfsBacking::raw(total_device_sectors), trace);
    }

    if sec0[510] != 0x55 || sec0[511] != 0xAA {
        trace.stage = 3;
        return (RootfsBacking::raw(total_device_sectors), trace);
    }

    let mut fat_candidates = [None::<u64>; 8];
    let mut fat_cand_len = 0usize;

    if sec0[446 + 4] == 0xEE {
        if let Some(backing) =
            probe_gpt_partitions(&mut read_raw, &mut fat_candidates, &mut fat_cand_len)
        {
            trace.stage = 4;
            trace.part_lba = backing.lba_offset;
            return (backing, trace);
        }
    } else {
        for idx in [1usize, 2, 3, 0] {
            let off = 446 + idx * 16;
            let ptype = sec0[off + 4];
            let first_lba = u32::from_le_bytes([sec0[off + 8], sec0[off + 9], sec0[off + 10], sec0[off + 11]]) as u64;
            let count = u32::from_le_bytes([sec0[off + 12], sec0[off + 13], sec0[off + 14], sec0[off + 15]]) as u64;
            if ptype != 0 && first_lba > 0 && count >= 16 && has_dinofs_at(first_lba, None, &mut read_raw) {
                trace.stage = 5;
                trace.part_lba = first_lba;
                return (RootfsBacking::partition(first_lba, count), trace);
            }
        }
        for pass in 0..2 {
            for idx in 0..4usize {
                let off = 446 + idx * 16;
                let ptype = sec0[off + 4];
                let first_lba = u32::from_le_bytes([sec0[off + 8], sec0[off + 9], sec0[off + 10], sec0[off + 11]]) as u64;
                let prefer = idx == 0 || matches!(ptype, 0x0B | 0x0C | 0x0E | 0xEF);
                if ptype != 0 && ptype != 0xEE && first_lba > 0 && (pass == 1 || prefer) {
                    push_unique(&mut fat_candidates, &mut fat_cand_len, first_lba);
                }
            }
        }
    }

    push_unique(&mut fat_candidates, &mut fat_cand_len, 0);
    trace.fat_cands = fat_cand_len as u8;

    let mut fallback_boot_log: Option<RootfsExtent> = None;
    for cand in fat_candidates[..fat_cand_len].iter().flatten() {
        let (rootfs_opt, log_opt, fstage, spc) = fat32::probe_fat32_rootfs_and_log(*cand, &mut read_raw);
        if fstage > trace.stage {
            trace.stage = fstage;
            trace.part_lba = *cand;
            trace.vbr_spc = spc;
        }
        if let Some(ext) = log_opt
            && fallback_boot_log.is_none()
        {
            fallback_boot_log = Some(ext);
            trace.boot_log_lba = ext.phys_lba;
            trace.boot_log_secs = ext.sector_count.min(u16::MAX as u64) as u16;
        }
        if let Some(backing) = rootfs_opt {
            trace.stage = 13;
            trace.part_lba = *cand;
            trace.vbr_spc = spc;
            trace.rootfs_extents = backing.extent_count.min(u16::MAX as usize) as u16;
            if let Some(ext) = backing.boot_log_extent {
                trace.boot_log_lba = ext.phys_lba;
                trace.boot_log_secs = ext.sector_count.min(u16::MAX as u64) as u16;
            }
            return (backing, trace);
        }
    }

    // Safety guarantee: NEVER overwrite an MBR/GPT/FAT32 SD card with DinoFs::format().
    let mut detached = RootfsBacking::detached_ram(total_device_sectors.max(2048));
    detached.boot_log_extent = fallback_boot_log;
    (detached, trace)
}

fn push_unique(arr: &mut [Option<u64>], len: &mut usize, val: u64) {
    if *len >= arr.len() || arr[..*len].iter().any(|v| *v == Some(val)) {
        return;
    }
    arr[*len] = Some(val);
    *len += 1;
}

fn is_dinofs_superblock(sec: &[u8; SECTOR_SIZE]) -> bool {
    sec[0..8] == DINOFS_MAGIC
        && u32::from_le_bytes([sec[8], sec[9], sec[10], sec[11]]) == DINOFS_VERSION
        && u32::from_le_bytes([sec[12], sec[13], sec[14], sec[15]]) == DINOFS_BLOCK_SIZE
}

fn has_dinofs_at<F>(base_lba: u64, first_sec: Option<&[u8; SECTOR_SIZE]>, read_raw: &mut F) -> bool
where
    F: FnMut(u64, &mut [u8; SECTOR_SIZE]) -> Result<(), HalError>,
{
    if let Some(s0) = first_sec
        && &s0[0..6] == b"DINOFS"
    {
        return true;
    }
    let mut sb = [0u8; SECTOR_SIZE];
    if read_raw(base_lba.saturating_add(DINOFS_SB_A_LBA), &mut sb).is_ok()
        && is_dinofs_superblock(&sb)
    {
        return true;
    }
    read_raw(base_lba.saturating_add(DINOFS_SB_B_LBA), &mut sb).is_ok() && is_dinofs_superblock(&sb)
}

fn probe_gpt_partitions<F>(
    read_raw: &mut F,
    fat_candidates: &mut [Option<u64>],
    fat_cand_len: &mut usize,
) -> Option<RootfsBacking>
where
    F: FnMut(u64, &mut [u8; SECTOR_SIZE]) -> Result<(), HalError>,
{
    let mut hdr = [0u8; SECTOR_SIZE];
    read_raw(1, &mut hdr).ok()?;
    if &hdr[0..8] != b"EFI PART" {
        return None;
    }
    let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().ok()?);
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().ok()?).min(128) as usize;
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().ok()?) as usize;
    if entry_size < 128 || entry_size > SECTOR_SIZE || !SECTOR_SIZE.is_multiple_of(entry_size) {
        return None;
    }
    let per_sec = SECTOR_SIZE / entry_size;
    let mut sec = [0u8; SECTOR_SIZE];
    let mut loaded_sec = u64::MAX;

    for idx in 0..num_entries {
        let s_lba = entry_lba + (idx / per_sec) as u64;
        if s_lba != loaded_sec {
            if read_raw(s_lba, &mut sec).is_err() {
                break;
            }
            loaded_sec = s_lba;
        }
        let off = (idx % per_sec) * entry_size;
        let e = &sec[off..off + 128];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = u64::from_le_bytes(e[32..40].try_into().ok()?);
        let last_lba = u64::from_le_bytes(e[40..48].try_into().ok()?);
        if first_lba == 0 || last_lba < first_lba {
            continue;
        }
        let count = last_lba - first_lba + 1;
        // Consider all non-empty GPT partitions (e.g. macOS GPT puts FAT32 at idx 1 after a 200 MiB ESP).
        push_unique(fat_candidates, fat_cand_len, first_lba);
        if count >= 16 && has_dinofs_at(first_lba, None, read_raw) {
            return Some(RootfsBacking::partition(first_lba, count));
        }
    }
    None
}
