//! Zero-copy extent plans, LBA run translation, and streaming CRC32C verification helpers.

use core::sync::atomic::Ordering;
use kernel_hal::{BlockDevice, HalError};

use super::{DinoFs, expected_verify_token};
use crate::crypto::{apply_fbe, block_fbe_nonce, crc32c, infer_protection_class};
use crate::layout::{
    BLOCK_SIZE, DinoExtent, DinoInode, INODE_FILE, MAX_EXTENTS, MAX_INODES, MAX_NAME_LEN,
    SECTORS_PER_BLOCK, normalize_path,
};

/// Zero-copy extent map and metadata snapshot for a regular file, allowing storage DMA engines
/// (`nvme`, `virtio-blk` via `ZeroCopyDmaChannel`) to read directly into `VmoMapFile` pages
/// without `DinoFs::read_file_range`'s 4 KiB stack bounce buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DinoExtentPlan {
    pub inode_idx: usize,
    pub size_bytes: u32,
    pub data_crc32c: u32,
    pub protection_class: u8,
    pub owner_id: u16,
    pub write_epoch: u64,
    pub nlink: u16,
    pub extents: [DinoExtent; MAX_EXTENTS],
}

impl DinoExtentPlan {
    /// Total 4 KiB blocks allocated across all extents in this plan.
    pub fn total_blocks(&self) -> u64 {
        let mut total = 0u64;
        for ext in &self.extents {
            total += ext.block_count as u64;
        }
        total
    }

    /// Number of non-empty extents in this plan.
    pub fn extent_count(&self) -> usize {
        self.extents.iter().filter(|e| e.block_count > 0).count()
    }

    /// Translates a logical 4 KiB block index into its physical 4 KiB block number.
    pub fn logical_to_physical_block(&self, mut logical_block: u64) -> Option<u64> {
        for ext in &self.extents {
            let count = ext.block_count as u64;
            if count == 0 {
                continue;
            }
            if logical_block < count {
                return Some(ext.start_block + logical_block);
            }
            logical_block -= count;
        }
        None
    }

    /// Translates a logical 4 KiB block index into its physical 512-byte LBA (`block * SECTORS_PER_BLOCK`).
    pub fn logical_to_physical_lba(&self, logical_block: u64) -> Option<u64> {
        self.logical_to_physical_block(logical_block)
            .map(|blk| blk * SECTORS_PER_BLOCK)
    }

    /// Returns `(start_lba, contiguous_block_count)` for the contiguous run starting at
    /// `logical_block`, enabling single-descriptor multi-page DMA transfers.
    pub fn logical_run_lba(&self, mut logical_block: u64) -> Option<(u64, u32)> {
        for ext in &self.extents {
            let count = ext.block_count as u64;
            if count == 0 {
                continue;
            }
            if logical_block < count {
                let phys_block = ext.start_block + logical_block;
                let rem_blocks = (count - logical_block) as u32;
                return Some((phys_block * SECTORS_PER_BLOCK, rem_blocks));
            }
            logical_block -= count;
        }
        None
    }

    /// Returns `true` when the file uses plaintext (`protection_class == 0`) and needs no FBE transform.
    #[inline]
    pub const fn is_fbe_plain(&self) -> bool {
        self.protection_class == 0
    }

    /// Applies 4-class FBE decryption in-place to a DMA-completed buffer at `phys_block`.
    /// Compiles to an immediate no-op when `protection_class == 0`.
    pub fn decrypt_dma_block(&self, phys_block: u64, buf: &mut [u8]) -> Result<(), HalError> {
        apply_fbe(
            self.protection_class,
            self.owner_id,
            block_fbe_nonce(phys_block, self.write_epoch),
            buf,
        )
    }
}

/// Streaming Castagnoli CRC32C accumulator for verifying scatter-gather DMA-completed pages
/// without copying them into a single contiguous buffer.
#[derive(Debug, Clone, Copy)]
pub struct DinoCrc32cStream {
    state: u32,
}

impl DinoCrc32cStream {
    pub const fn new() -> Self {
        Self { state: !0 }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.state = crc32c_update(self.state, data);
    }

    #[inline]
    pub const fn finalize(self) -> u32 {
        !self.state
    }
}

impl Default for DinoCrc32cStream {
    fn default() -> Self {
        Self::new()
    }
}

impl DinoFs {
    /// Returns a zero-copy extent plan for regular file `path` so storage DMA engines
    /// (`nvme`, `virtio-blk`) can transfer file blocks directly into `VmoMapFile` pages.
    pub fn file_extent_plan(&self, path: &str) -> Result<DinoExtentPlan, HalError> {
        let norm = normalize_path(path)?;
        let (inode_idx, ino) = self
            .inodes
            .iter()
            .enumerate()
            .find(|(_, i)| i.in_use != 0 && i.name_str() == norm)
            .ok_or(HalError::NotMapped)?;
        if ino.kind != INODE_FILE {
            return Err(HalError::Unsupported);
        }
        Ok(DinoExtentPlan {
            inode_idx,
            size_bytes: ino.size_bytes,
            data_crc32c: ino.data_crc32c,
            protection_class: ino.protection_class,
            owner_id: ino.owner_id,
            write_epoch: ino.write_epoch,
            nlink: ino.effective_nlink(),
            extents: ino.extents,
        })
    }

    /// Returns `true` if `plan` currently matches the live inode and has a cached verification token.
    pub fn is_plan_verified(&self, plan: &DinoExtentPlan) -> bool {
        if plan.inode_idx >= MAX_INODES {
            return false;
        }
        let ino = &self.inodes[plan.inode_idx];
        if ino.in_use == 0
            || ino.kind != INODE_FILE
            || ino.write_epoch != plan.write_epoch
            || ino.data_crc32c != plan.data_crc32c
            || ino.protection_class == 4
        {
            return false;
        }
        self.verified_tokens[plan.inode_idx].load(Ordering::Acquire) == expected_verify_token(ino)
    }

    /// Verifies a caller/hardware-computed `computed_crc32c` against the live inode referenced by
    /// `plan` and caches the verification token for non-vault (`protection_class != 4`) files.
    pub fn mark_verified_if_crc_matches(
        &self,
        plan: &DinoExtentPlan,
        computed_crc32c: u32,
    ) -> Result<(), HalError> {
        if plan.inode_idx >= MAX_INODES {
            return Err(HalError::InvalidAlignment);
        }
        let ino = &self.inodes[plan.inode_idx];
        if ino.in_use == 0
            || ino.kind != INODE_FILE
            || ino.write_epoch != plan.write_epoch
            || ino.data_crc32c != plan.data_crc32c
        {
            return Err(HalError::NotMapped);
        }
        if computed_crc32c != ino.data_crc32c {
            return Err(HalError::Unsupported);
        }
        if ino.protection_class != 4 {
            self.verified_tokens[plan.inode_idx]
                .store(expected_verify_token(ino), Ordering::Release);
        }
        Ok(())
    }

    /// Computes CRC32C over DMA-completed plaintext `data` (dispatching to any registered HAL
    /// CRC32C accelerator) and marks the inode verified if length and CRC32C match `plan`.
    pub fn verify_and_mark_extent_crc(
        &self,
        plan: &DinoExtentPlan,
        data: &[u8],
    ) -> Result<(), HalError> {
        if data.len() != plan.size_bytes as usize {
            return Err(HalError::InvalidAlignment);
        }
        let computed = crc32c(data);
        self.mark_verified_if_crc_matches(plan, computed)
    }

    /// Allocates Copy-on-Write extents and computes an immutable [`DinoExtentPlan`] + `inode_id`
    /// for a zero-copy `FsWrite` (`protection_class == 0`) without mutating on-disk state yet.
    pub fn prepare_zc_write_plan(
        &mut self,
        path: &str,
        size_bytes: u32,
    ) -> Result<(DinoExtentPlan, u32), HalError> {
        let norm = normalize_path(path)?;
        self.validate_parent_hierarchy(norm)?;
        if size_bytes == 0 {
            return Err(HalError::InvalidAlignment);
        }
        let existing_idx = self
            .inodes
            .iter()
            .position(|ino| ino.in_use != 0 && ino.name_str() == norm);
        if let Some(idx) = existing_idx
            && self.inodes[idx].kind != INODE_FILE
        {
            return Err(HalError::Unsupported);
        }
        let slot_idx = match existing_idx {
            Some(idx) => idx,
            None => self
                .inodes
                .iter()
                .position(|ino| ino.in_use == 0)
                .ok_or(HalError::Exhausted)?,
        };
        let (inode_id, nlink, prot_class, owner_id) = match existing_idx {
            Some(idx) => {
                let id = if self.inodes[idx].inode_id != 0 {
                    self.inodes[idx].inode_id
                } else {
                    self.alloc_inode_id()
                };
                let nl = self.inodes[idx].effective_nlink();
                let (pc, oid) = if nl > 1 {
                    (self.inodes[idx].protection_class, self.inodes[idx].owner_id)
                } else {
                    infer_protection_class(norm)
                };
                (id, nl, pc, oid)
            }
            None => {
                let (pc, oid) = infer_protection_class(norm);
                (self.alloc_inode_id(), 1u16, pc, oid)
            }
        };
        // FBE-encrypted classes transform payload ciphertext via SecurityEngine and fall back
        // to DinoFs::write_file so caller COW-pinned plaintext pages are never mutated in place.
        if prot_class != 0 {
            return Err(HalError::Unsupported);
        }
        let blocks_needed = (size_bytes as usize).div_ceil(BLOCK_SIZE) as u64;
        let extents = self
            .alloc_extents(blocks_needed)
            .ok_or(HalError::OutOfMemory)?;
        let write_epoch = self.sb.write_epoch.wrapping_add(1).max(1);
        Ok((
            DinoExtentPlan {
                inode_idx: slot_idx,
                size_bytes,
                data_crc32c: 0,
                protection_class: 0,
                owner_id,
                write_epoch,
                nlink,
                extents,
            },
            inode_id,
        ))
    }

    /// Commits CoW metadata (`DinoInode`, sibling hardlinks, `next_free_block`, `write_epoch`,
    /// superblock flip) after all payload blocks in `plan` completed zero-copy DMA.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_zc_write_plan<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
        plan: &DinoExtentPlan,
        inode_id: u32,
        data_crc32c: u32,
        aead_tag: [u8; 16],
        explicit_mode: Option<u32>,
    ) -> Result<(), HalError> {
        let norm = normalize_path(path)?;
        let slot_idx = plan.inode_idx;
        if slot_idx >= MAX_INODES {
            return Err(HalError::InvalidAlignment);
        }
        for ext in &plan.extents {
            if ext.block_count > 0 {
                let end = ext.start_block + (ext.block_count as u64);
                if end > self.sb.next_free_block {
                    self.sb.next_free_block = end;
                }
            }
        }
        self.sb.write_epoch = plan.write_epoch;

        let mut name_arr = [0u8; MAX_NAME_LEN];
        let nb = norm.as_bytes();
        name_arr[..nb.len()].copy_from_slice(nb);

        let prev = self.inodes[slot_idx];
        let existing_posix_mode = match explicit_mode {
            Some(m) => ((m & 0o7777) as u16) | 0x8000,
            None => if prev.in_use != 0 { prev.posix_mode } else { 0 },
        };
        self.verified_tokens[slot_idx].store(0, Ordering::Release);
        self.inodes[slot_idx] = DinoInode {
            in_use: 1,
            kind: INODE_FILE,
            name_len: nb.len() as u16,
            protection_class: plan.protection_class,
            _pad0: 0,
            owner_id: plan.owner_id,
            alloc_group: 0,
            nlink: plan.nlink,
            data_crc32c,
            size_bytes: plan.size_bytes,
            inode_id,
            write_epoch: plan.write_epoch,
            extents: plan.extents,
            aead_tag,
            name: name_arr,
            posix_mode: existing_posix_mode,
            _rsvd: [0; 14],
        };

        if plan.nlink > 1 {
            for i in 0..MAX_INODES {
                if i != slot_idx
                    && self.inodes[i].in_use != 0
                    && self.inodes[i].kind == INODE_FILE
                    && self.inodes[i].inode_id == inode_id
                {
                    self.verified_tokens[i].store(0, Ordering::Release);
                    self.inodes[i].protection_class = plan.protection_class;
                    self.inodes[i].owner_id = plan.owner_id;
                    self.inodes[i].nlink = plan.nlink;
                    self.inodes[i].data_crc32c = data_crc32c;
                    self.inodes[i].size_bytes = plan.size_bytes;
                    self.inodes[i].write_epoch = plan.write_epoch;
                    self.inodes[i].extents = plan.extents;
                    self.inodes[i].aead_tag = aead_tag;
                    self.inodes[i].posix_mode = existing_posix_mode;
                }
            }
        }
        self.commit_cow_state(dev)
    }
}

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

#[inline]
pub(super) fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    crc
}
