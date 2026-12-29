//! Restorable CoW snapshot creation, restoration, deletion, and extent-pinning logic.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use kernel_hal::{BlockDevice, HalError};

use super::{
    DinoFs, needed_ext_meta_blocks, read_ext_inodes_from_blocks, write_ext_inodes_to_blocks,
};
use crate::crypto::inode_table_checksum;
use crate::journal::{read_inode_table_from_blocks, write_inode_table_to_blocks};
use crate::layout::{
    DinoInode, DinoSnapshot, INODE_FILE, MAX_INODES, META_BLOCKS_PER_SLOT, PinnedExtent,
};

impl DinoFs {
    pub(super) fn push_snapshot_pins(
        pinned: &mut Vec<PinnedExtent>,
        snap_slot: u8,
        meta_block: u64,
        meta_block_count: u64,
        snap_inodes: &[DinoInode; MAX_INODES],
    ) {
        pinned.push(PinnedExtent {
            snap_slot,
            start_block: meta_block,
            block_count: meta_block_count as u32,
        });
        for ino in snap_inodes.iter().filter(|i| i.in_use != 0) {
            for ext in &ino.extents {
                let cnt = ext.block_count;
                if cnt > 0 {
                    pinned.push(PinnedExtent {
                        snap_slot,
                        start_block: ext.start_block,
                        block_count: cnt,
                    });
                }
            }
        }
    }

    /// Creates a real restorable CoW snapshot: persists a full copy of the inode table to a
    /// dedicated snapshot metadata area, pins all data extents & snapshot metadata blocks so CoW
    /// reclamation can NEVER overwrite them, and commits atomically.
    pub fn create_snapshot<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        snap_name: &str,
    ) -> Result<u64, HalError> {
        let trimmed = snap_name.trim_matches('/');
        let nb = trimmed.as_bytes();
        if nb.is_empty() || nb.len() > 24 {
            return Err(HalError::InvalidAlignment);
        }
        if self
            .sb
            .snapshots
            .iter()
            .any(|s| s.in_use != 0 && s.name_str() == trimmed)
        {
            return Err(HalError::AlreadyMapped);
        }
        let slot = self
            .sb
            .snapshots
            .iter()
            .position(|s| s.in_use == 0)
            .ok_or(HalError::Exhausted)?;

        let ext_blocks = needed_ext_meta_blocks(&self.inodes);
        let total_meta_blocks = META_BLOCKS_PER_SLOT + (ext_blocks as u64);
        let snap_meta_block = self
            .alloc_contiguous_blocks(total_meta_blocks)
            .ok_or(HalError::OutOfMemory)?;

        write_inode_table_to_blocks(dev, snap_meta_block, &self.inodes)?;
        if ext_blocks > 0 {
            write_ext_inodes_to_blocks(
                dev,
                snap_meta_block + META_BLOCKS_PER_SLOT,
                ext_blocks,
                &self.inodes,
            )?;
        }
        dev.flush()?;

        let end_meta = snap_meta_block + total_meta_blocks;
        if end_meta > self.sb.next_free_block {
            self.sb.next_free_block = end_meta;
        }

        let file_count = self
            .inodes
            .iter()
            .filter(|i| i.in_use != 0 && i.kind == INODE_FILE)
            .count() as u16;
        let root_crc32c = inode_table_checksum(&self.inodes);
        let snap_gen = self.sb.generation + 1;

        let mut name_arr = [0u8; 24];
        name_arr[..nb.len()].copy_from_slice(nb);

        self.sb.snapshots[slot] = DinoSnapshot {
            in_use: 1,
            name_len: nb.len() as u8,
            file_count,
            root_crc32c,
            generation: snap_gen,
            meta_block: snap_meta_block,
            name: name_arr,
        };
        self.sb.snap_ext_blocks[slot] = ext_blocks as u16;
        self.sb.snapshot_count = self
            .sb
            .snapshots
            .iter()
            .filter(|s| s.in_use != 0)
            .count() as u32;

        Self::push_snapshot_pins(
            &mut self.pinned_extents,
            slot as u8,
            snap_meta_block,
            total_meta_blocks,
            &self.inodes,
        );

        self.commit_cow_state(dev)?;
        Ok(snap_gen)
    }

    /// Restores the entire filesystem inode tree back to the exact state captured by snapshot
    /// `snap_name` (verifying snapshot inode-table CRC32C) and commits atomically via CoW.
    pub fn restore_snapshot<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        snap_name: &str,
    ) -> Result<u64, HalError> {
        let trimmed = snap_name.trim_matches('/');
        let (slot, snap) = self
            .sb
            .snapshots
            .iter()
            .enumerate()
            .find(|(_, s)| s.in_use != 0 && s.name_str() == trimmed)
            .map(|(i, s)| (i, *s))
            .ok_or(HalError::NotMapped)?;

        let mut restored_inodes = read_inode_table_from_blocks(dev, snap.meta_block)?;
        let snap_ext = self.sb.snap_ext_blocks[slot];
        if snap_ext > 0 {
            read_ext_inodes_from_blocks(
                dev,
                snap.meta_block + META_BLOCKS_PER_SLOT,
                snap_ext as u32,
                &mut restored_inodes,
            )?;
        }
        if inode_table_checksum(&restored_inodes) != snap.root_crc32c {
            return Err(HalError::Unsupported);
        }

        for tok in self.verified_tokens.iter() {
            tok.store(0, Ordering::Release);
        }
        self.inodes = restored_inodes;
        self.commit_cow_state(dev)?;
        Ok(self.sb.generation)
    }

    /// Deletes snapshot `snap_name`, releasing its snapshot metadata blocks and unpinning all
    /// extents exclusively referenced by that snapshot for future CoW reclamation.
    pub fn delete_snapshot<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        snap_name: &str,
    ) -> Result<(), HalError> {
        let trimmed = snap_name.trim_matches('/');
        let slot = self
            .sb
            .snapshots
            .iter()
            .position(|s| s.in_use != 0 && s.name_str() == trimmed)
            .ok_or(HalError::NotMapped)?;

        self.sb.snapshots[slot] = DinoSnapshot::empty();
        self.sb.snap_ext_blocks[slot] = 0;
        self.sb.snapshot_count = self
            .sb
            .snapshots
            .iter()
            .filter(|s| s.in_use != 0)
            .count() as u32;
        self.pinned_extents.retain(|p| p.snap_slot != slot as u8);

        self.commit_cow_state(dev)
    }
}
