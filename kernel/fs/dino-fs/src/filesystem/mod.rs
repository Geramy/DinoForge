//! DinoFS v4 core filesystem instance, mount/format lifecycle, and CoW commit coordination.

mod alloc;
mod dir_ops;
mod extent_plan;
mod metadata;
mod read;
mod snapshot;
mod write;
mod write_range;

pub use extent_plan::{DinoCrc32cStream, DinoExtentPlan};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountPolicy {
    ExistingOnly,
    FormatOnFailure,
}

use ::alloc::boxed::Box;
use ::alloc::vec;
use ::alloc::vec::Vec;
use core::sync::atomic::AtomicU64;
use kernel_hal::{BlockDevice, HalError};

use crate::crypto::{inode_table_checksum, superblock_checksum};
use crate::journal::{
    JOURNAL_BATCH_BLOCKS, commit_cow, commit_cow_flip, read_blocks,
    read_inode_table_from_blocks, recover_latest_superblock, write_blocks,
};
use crate::layout::{
    BLOCK_SIZE, DINOFS_MAGIC, DINOFS_VERSION, DinoInode, DinoSnapshot, DinoSuperblock,
    FIRST_DATA_BLOCK, INLINE_INODES, INODE_DIR, INODES_PER_BLOCK, MAX_INODES, MAX_SNAPSHOTS,
    META_BLOCKS_PER_SLOT, META_SLOT_A_BLOCK, PinnedExtent, SECTORS_PER_BLOCK, SUPERBLOCK_B_LBA,
    alloc_empty_inode_table,
};

pub struct DinoFs {
    pub sb: DinoSuperblock,
    pub inodes: Box<[DinoInode; MAX_INODES]>,
    pub(super) pinned_extents: Vec<PinnedExtent>,
    pub(super) verified_tokens: Box<[AtomicU64; MAX_INODES]>,
}

impl DinoFs {
    /// Opens a volume under an explicit policy; mount-only never writes on failure.
    pub fn open<B: BlockDevice>(
        dev: &mut B,
        alloc_groups: u32,
        policy: MountPolicy,
    ) -> Result<(Self, bool), HalError> {
        match Self::mount(dev) {
            Ok(fs) => Ok((fs, true)),
            Err(error) => match policy {
                MountPolicy::ExistingOnly => Err(error),
                MountPolicy::FormatOnFailure => Self::format(dev, alloc_groups).map(|fs| (fs, false)),
            },
        }
    }

    pub fn format<B: BlockDevice>(dev: &mut B, alloc_groups: u32) -> Result<Self, HalError> {
        let total_blocks = dev.sector_count() / SECTORS_PER_BLOCK;
        if total_blocks < FIRST_DATA_BLOCK + 8 {
            return Err(HalError::OutOfMemory);
        }
        let mut sb = DinoSuperblock {
            magic: DINOFS_MAGIC,
            version: DINOFS_VERSION,
            block_size: BLOCK_SIZE as u32,
            total_blocks,
            alloc_groups: alloc_groups.max(1),
            snapshot_count: 0,
            active_meta_block: META_SLOT_A_BLOCK,
            generation: 1,
            next_free_block: FIRST_DATA_BLOCK,
            write_epoch: 0,
            crc32c: 0,
            _pad: 0,
            snapshots: [DinoSnapshot::empty(); MAX_SNAPSHOTS],
            ext_meta_block: 0,
            ext_meta_blocks: 0,
            max_inodes: MAX_INODES as u32,
            snap_ext_blocks: [0; MAX_SNAPSHOTS],
        };
        sb.crc32c = superblock_checksum(&sb);

        // Invalidate alternate superblock sector B so stale higher-generation superblocks from a
        // previous volume on the same disk can never override this fresh format.
        let zero_sec = [0u8; 512];
        dev.write_sector(SUPERBLOCK_B_LBA, &zero_sec)?;

        let fs = Self {
            sb,
            inodes: alloc_empty_inode_table(),
            pinned_extents: Vec::new(),
            verified_tokens: alloc_verified_tokens(),
        };
        commit_cow(&fs.sb, &fs.inodes, dev)?;
        Ok(fs)
    }

    /// Mounts a DinoFS v4 volume by reading both alternating superblocks (`SUPERBLOCK_A_LBA` and
    /// `SUPERBLOCK_B_LBA`), selecting the highest-generation superblock with valid magic+CRC32C,
    /// loading its active CoW inode table (inline + extended blocks), and pinning all active
    /// snapshot extents.
    pub fn mount<B: BlockDevice>(dev: &mut B) -> Result<Self, HalError> {
        let sb = recover_latest_superblock(dev)?;
        let mut inodes = read_inode_table_from_blocks(dev, sb.active_meta_block)?;
        if sb.ext_meta_blocks > 0 {
            let max_ext_blocks = (MAX_INODES - INLINE_INODES) / INODES_PER_BLOCK;
            if sb.ext_meta_block < FIRST_DATA_BLOCK
                || (sb.ext_meta_blocks as usize) > max_ext_blocks
                || sb.ext_meta_block + (sb.ext_meta_blocks as u64) > sb.total_blocks
            {
                return Err(HalError::Unsupported);
            }
            read_ext_inodes_from_blocks(dev, sb.ext_meta_block, sb.ext_meta_blocks, &mut inodes)?;
        }

        // Rebuild pinned-extent list from every active snapshot's persisted inode table
        let mut pinned_extents = Vec::new();
        for (slot, snap) in sb.snapshots.iter().enumerate() {
            if snap.in_use == 0 {
                continue;
            }
            let snap_ext = sb.snap_ext_blocks[slot] as u64;
            let total_meta_blocks = META_BLOCKS_PER_SLOT + snap_ext;
            if snap.meta_block < FIRST_DATA_BLOCK
                || snap.meta_block + total_meta_blocks > sb.total_blocks
            {
                return Err(HalError::Unsupported);
            }
            let mut snap_inodes = read_inode_table_from_blocks(dev, snap.meta_block)?;
            if snap_ext > 0 {
                let max_ext_blocks = (MAX_INODES - INLINE_INODES) / INODES_PER_BLOCK;
                if (snap_ext as usize) > max_ext_blocks {
                    return Err(HalError::Unsupported);
                }
                read_ext_inodes_from_blocks(
                    dev,
                    snap.meta_block + META_BLOCKS_PER_SLOT,
                    snap_ext as u32,
                    &mut snap_inodes,
                )?;
            }
            if inode_table_checksum(&snap_inodes) != snap.root_crc32c {
                return Err(HalError::Unsupported);
            }
            Self::push_snapshot_pins(
                &mut pinned_extents,
                slot as u8,
                snap.meta_block,
                total_meta_blocks,
                &snap_inodes,
            );
        }

        Ok(Self {
            sb,
            inodes,
            pinned_extents,
            verified_tokens: alloc_verified_tokens(),
        })
    }

    /// Returns the number of extents currently pinned by active snapshots.
    pub fn pinned_extent_count(&self) -> usize {
        self.pinned_extents.len()
    }

    /// Validates that no ancestor prefix of `norm` is an existing regular file (`INODE_FILE`).
    pub(super) fn validate_parent_hierarchy(&self, norm: &str) -> Result<(), HalError> {
        let bytes = norm.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'/' {
                let ancestor = &norm[..idx];
                if let Some(ino) = self
                    .inodes
                    .iter()
                    .find(|i| i.in_use != 0 && i.name_str() == ancestor)
                    && ino.kind != INODE_DIR
                {
                    return Err(HalError::Unsupported);
                }
            }
        }
        Ok(())
    }

    pub(super) fn commit_cow_state<B: BlockDevice>(&mut self, dev: &mut B) -> Result<(), HalError> {
        let needed_ext = needed_ext_meta_blocks(&self.inodes);
        if needed_ext == 0 {
            self.sb.ext_meta_block = 0;
            self.sb.ext_meta_blocks = 0;
        } else {
            let new_ext_block = self
                .alloc_ext_meta_top_down(needed_ext as u64)
                .ok_or(HalError::OutOfMemory)?;
            write_ext_inodes_to_blocks(dev, new_ext_block, needed_ext, &self.inodes)?;
            self.sb.ext_meta_block = new_ext_block;
            self.sb.ext_meta_blocks = needed_ext;
        }
        commit_cow_flip(&mut self.sb, &self.inodes, dev)
    }

    pub(super) fn alloc_inode_id(&self) -> u32 {
        let mut max_id = 0u32;
        for ino in self.inodes.iter().filter(|i| i.in_use != 0) {
            if ino.inode_id > max_id {
                max_id = ino.inode_id;
            }
        }
        if max_id < u32::MAX {
            return max_id + 1;
        }
        for candidate in 1..=u32::MAX {
            if !self
                .inodes
                .iter()
                .any(|i| i.in_use != 0 && i.inode_id == candidate)
            {
                return candidate;
            }
        }
        1
    }
}

#[inline]
pub(super) fn expected_verify_token(ino: &DinoInode) -> u64 {
    (ino.write_epoch ^ (ino.data_crc32c as u64).rotate_left(16)) | 1
}

pub(super) fn alloc_verified_tokens() -> Box<[AtomicU64; MAX_INODES]> {
    let mut v = Vec::with_capacity(MAX_INODES);
    for _ in 0..MAX_INODES {
        v.push(AtomicU64::new(0));
    }
    v.into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

pub(super) fn needed_ext_meta_blocks(inodes: &[DinoInode; MAX_INODES]) -> u32 {
    let highest_ext = inodes[INLINE_INODES..]
        .iter()
        .rposition(|ino| ino.in_use != 0);
    match highest_ext {
        None => 0,
        Some(rel_idx) => ((rel_idx / INODES_PER_BLOCK) + 1) as u32,
    }
}

pub(super) fn read_ext_inodes_from_blocks<B: BlockDevice>(
    dev: &mut B,
    start_block: u64,
    ext_blocks: u32,
    inodes: &mut [DinoInode; MAX_INODES],
) -> Result<(), HalError> {
    let inode_sz = core::mem::size_of::<DinoInode>();
    let total_blocks = ext_blocks as usize;
    let mut batch_buf = vec![0u8; JOURNAL_BATCH_BLOCKS * BLOCK_SIZE];
    let mut blk_idx = 0usize;
    while blk_idx < total_blocks {
        let batch = (total_blocks - blk_idx).min(JOURNAL_BATCH_BLOCKS);
        let slice = &mut batch_buf[..batch * BLOCK_SIZE];
        read_blocks(dev, start_block + blk_idx as u64, slice)?;
        for sub in 0..batch {
            let cur_blk = blk_idx + sub;
            let base = INLINE_INODES + cur_blk * INODES_PER_BLOCK;
            let blk_off = sub * BLOCK_SIZE;
            for j in 0..INODES_PER_BLOCK {
                let idx = base + j;
                if idx < MAX_INODES {
                    let off = blk_off + j * inode_sz;
                    inodes[idx] = unsafe {
                        core::ptr::read_unaligned(slice.as_ptr().add(off) as *const DinoInode)
                    };
                }
            }
        }
        blk_idx += batch;
    }
    Ok(())
}

pub(super) fn write_ext_inodes_to_blocks<B: BlockDevice>(
    dev: &mut B,
    start_block: u64,
    ext_blocks: u32,
    inodes: &[DinoInode; MAX_INODES],
) -> Result<(), HalError> {
    let inode_sz = core::mem::size_of::<DinoInode>();
    let total_blocks = ext_blocks as usize;
    let mut batch_buf = vec![0u8; JOURNAL_BATCH_BLOCKS * BLOCK_SIZE];
    let mut blk_idx = 0usize;
    while blk_idx < total_blocks {
        let batch = (total_blocks - blk_idx).min(JOURNAL_BATCH_BLOCKS);
        let slice = &mut batch_buf[..batch * BLOCK_SIZE];
        slice.fill(0);
        for sub in 0..batch {
            let cur_blk = blk_idx + sub;
            let base = INLINE_INODES + cur_blk * INODES_PER_BLOCK;
            let blk_off = sub * BLOCK_SIZE;
            for j in 0..INODES_PER_BLOCK {
                let idx = base + j;
                if idx < MAX_INODES {
                    let off = blk_off + j * inode_sz;
                    let bytes = unsafe {
                        core::slice::from_raw_parts(
                            (&inodes[idx] as *const DinoInode) as *const u8,
                            inode_sz,
                        )
                    };
                    slice[off..off + inode_sz].copy_from_slice(bytes);
                }
            }
        }
        write_blocks(dev, start_block + blk_idx as u64, slice)?;
        blk_idx += batch;
    }
    Ok(())
}
