//! Authenticated full-file and O(1) cached range reads.

use core::sync::atomic::Ordering;
use kernel_hal::{BlockDevice, HalError};

use super::extent_plan::crc32c_update;
use super::{DinoFs, expected_verify_token};
use crate::aead::ct_eq_tag;
use crate::crypto::{apply_fbe, block_fbe_nonce, crc32c, init_file_aead};
use crate::journal::read_block;
use crate::layout::{BLOCK_SIZE, DinoInode, INODE_FILE, normalize_path};

impl DinoFs {
    /// Reads an entire file, authenticating ciphertext + metadata AAD via Poly1305 AEAD
    /// and verifying CRC32C integrity. Zeroizes `out` on authentication failure.
    pub fn read_file<B: BlockDevice>(
        &self,
        dev: &mut B,
        name: &str,
        out: &mut [u8],
    ) -> Result<usize, HalError> {
        let norm = normalize_path(name)?;
        let (inode_idx, ino) = self
            .inodes
            .iter()
            .enumerate()
            .find(|(_, i)| i.in_use != 0 && i.name_str() == norm)
            .ok_or(HalError::NotMapped)?;
        if ino.kind != INODE_FILE {
            return Err(HalError::Unsupported);
        }
        let size = ino.size_bytes as usize;
        if out.len() < size {
            return Err(HalError::OutOfMemory);
        }

        let mut aead = init_file_aead(
            ino.protection_class,
            ino.owner_id,
            ino.start_block(),
            ino.size_bytes,
            ino.write_epoch,
        )?;

        let mut blk_buf = [0u8; BLOCK_SIZE];
        let mut copied = 0usize;
        for ext in &ino.extents {
            let count = ext.block_count as u64;
            let base = ext.start_block;
            for b in 0..count {
                if copied >= size {
                    break;
                }
                let phys_block = base + b;
                read_block(dev, phys_block, &mut blk_buf)?;
                let n = (size - copied).min(BLOCK_SIZE);
                if n > 0 {
                    aead.update_ciphertext(&blk_buf[..n]);
                    if let Err(e) = apply_fbe(
                        ino.protection_class,
                        ino.owner_id,
                        block_fbe_nonce(phys_block, ino.write_epoch),
                        &mut blk_buf[..n],
                    ) {
                        out[..copied].fill(0);
                        return Err(e);
                    }
                    out[copied..copied + n].copy_from_slice(&blk_buf[..n]);
                    copied += n;
                }
            }
        }

        let computed_tag = aead.finalize();
        if !ct_eq_tag(&computed_tag, &ino.aead_tag) {
            out[..copied].fill(0);
            return Err(HalError::Unsupported);
        }
        if crc32c(&out[..copied]) != ino.data_crc32c {
            out[..copied].fill(0);
            return Err(HalError::Unsupported);
        }
        if ino.protection_class != 4 {
            self.verified_tokens[inode_idx].store(expected_verify_token(ino), Ordering::Release);
        }
        Ok(copied)
    }

    /// Reads an authenticated byte range `[offset, offset + out.len())` from a multi-extent file.
    ///
    /// On the first unverified read of an inode, verifies the full-file ChaCha20-Poly1305 AEAD tag
    /// and CRC32C across `[0..size]` in a single pass while extracting `[offset..range_end]`,
    /// zeroizing `out` on any mismatch. Subsequent range reads of non-vault (`protection_class != 4`)
    /// inodes whose `(write_epoch, data_crc32c)` verification token matches seek directly to
    /// `offset / BLOCK_SIZE` via `logical_to_physical` in `O(1)` block reads while still enforcing
    /// per-block 4-class FBE decryption.
    pub fn read_file_range<B: BlockDevice>(
        &self,
        dev: &mut B,
        name: &str,
        offset: usize,
        out: &mut [u8],
    ) -> Result<usize, HalError> {
        let norm = normalize_path(name)?;
        let (inode_idx, ino) = self
            .inodes
            .iter()
            .enumerate()
            .find(|(_, i)| i.in_use != 0 && i.name_str() == norm)
            .ok_or(HalError::NotMapped)?;
        if ino.kind != INODE_FILE {
            return Err(HalError::Unsupported);
        }
        let size = ino.size_bytes as usize;
        if offset >= size || out.is_empty() {
            return Ok(0);
        }
        let range_end = (offset.saturating_add(out.len())).min(size);
        let to_read = range_end - offset;

        let expected_token = expected_verify_token(ino);
        let cache_eligible = ino.protection_class != 4;
        if cache_eligible
            && self.verified_tokens[inode_idx].load(Ordering::Acquire) == expected_token
        {
            return self.read_verified_range_blocks(dev, ino, offset, range_end, out, to_read);
        }

        let mut aead = init_file_aead(
            ino.protection_class,
            ino.owner_id,
            ino.start_block(),
            ino.size_bytes,
            ino.write_epoch,
        )?;

        let mut blk_buf = [0u8; BLOCK_SIZE];
        let mut crc_state: u32 = !0;
        let mut file_pos = 0usize;
        let mut copied = 0usize;

        for ext in &ino.extents {
            let count = ext.block_count as u64;
            let base = ext.start_block;
            for b in 0..count {
                if file_pos >= size {
                    break;
                }
                let phys_block = base + b;
                read_block(dev, phys_block, &mut blk_buf)?;
                let blk_len = (size - file_pos).min(BLOCK_SIZE);
                if blk_len > 0 {
                    aead.update_ciphertext(&blk_buf[..blk_len]);

                    if let Err(e) = apply_fbe(
                        ino.protection_class,
                        ino.owner_id,
                        block_fbe_nonce(phys_block, ino.write_epoch),
                        &mut blk_buf[..blk_len],
                    ) {
                        out[..copied].fill(0);
                        return Err(e);
                    }
                    crc_state = crc32c_update(crc_state, &blk_buf[..blk_len]);

                    let blk_end = file_pos + blk_len;
                    if blk_end > offset && file_pos < range_end {
                        let copy_start = offset.max(file_pos) - file_pos;
                        let copy_end = range_end.min(blk_end) - file_pos;
                        let n = copy_end - copy_start;
                        out[copied..copied + n].copy_from_slice(&blk_buf[copy_start..copy_end]);
                        copied += n;
                    }
                    file_pos += blk_len;
                }
            }
        }

        let computed_tag = aead.finalize();
        if !ct_eq_tag(&computed_tag, &ino.aead_tag) || (!crc_state) != ino.data_crc32c {
            out[..copied].fill(0);
            return Err(HalError::Unsupported);
        }
        if cache_eligible {
            self.verified_tokens[inode_idx].store(expected_token, Ordering::Release);
        }
        Ok(copied.min(to_read))
    }

    fn read_verified_range_blocks<B: BlockDevice>(
        &self,
        dev: &mut B,
        ino: &DinoInode,
        offset: usize,
        range_end: usize,
        out: &mut [u8],
        to_read: usize,
    ) -> Result<usize, HalError> {
        let size = ino.size_bytes as usize;
        let mut blk_buf = [0u8; BLOCK_SIZE];
        let mut copied = 0usize;
        let start_blk = (offset / BLOCK_SIZE) as u64;
        let end_blk = ((range_end - 1) / BLOCK_SIZE) as u64;

        for logical_blk in start_blk..=end_blk {
            let Some(phys_block) = ino.logical_to_physical(logical_blk) else {
                out[..copied].fill(0);
                return Err(HalError::Unsupported);
            };
            read_block(dev, phys_block, &mut blk_buf)?;
            let file_pos = (logical_blk as usize) * BLOCK_SIZE;
            let blk_len = (size - file_pos).min(BLOCK_SIZE);
            if blk_len > 0 {
                if let Err(e) = apply_fbe(
                    ino.protection_class,
                    ino.owner_id,
                    block_fbe_nonce(phys_block, ino.write_epoch),
                    &mut blk_buf[..blk_len],
                ) {
                    out[..copied].fill(0);
                    return Err(e);
                }
                let blk_end = file_pos + blk_len;
                let copy_start = offset.max(file_pos) - file_pos;
                let copy_end = range_end.min(blk_end) - file_pos;
                let n = copy_end - copy_start;
                out[copied..copied + n].copy_from_slice(&blk_buf[copy_start..copy_end]);
                copied += n;
            }
        }
        Ok(copied.min(to_read))
    }
}
