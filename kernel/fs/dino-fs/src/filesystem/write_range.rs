//! Incremental O(chunk) Copy-on-Write range update (`write_range_with_mode`) for DinoFS v4.

use alloc::vec;
use core::sync::atomic::Ordering;
use kernel_hal::{BlockDevice, HalError};

use super::DinoFs;
use super::extent_plan::crc32c_update;
use crate::crypto::{infer_protection_class, init_file_aead};
use crate::journal::{JOURNAL_BATCH_BLOCKS, read_block, read_blocks, write_blocks};
use crate::layout::{
    BLOCK_SIZE, DinoExtent, DinoInode, INODE_FILE, MAX_EXTENTS, MAX_INODES, MAX_NAME_LEN,
    normalize_path,
};

#[inline]
fn fill_dirty_block(
    blk_idx: u64,
    offset: usize,
    data: &[u8],
    head_partial: Option<&[u8; BLOCK_SIZE]>,
    tail_partial: Option<&[u8; BLOCK_SIZE]>,
    first_dirty_blk: u64,
    last_dirty_blk: u64,
    dst: &mut [u8; BLOCK_SIZE],
) {
    dst.fill(0);
    if blk_idx == first_dirty_blk
        && let Some(hp) = head_partial
    {
        dst.copy_from_slice(hp);
    } else if blk_idx == last_dirty_blk
        && let Some(tp) = tail_partial
    {
        dst.copy_from_slice(tp);
    }
    let file_pos = (blk_idx as usize) * BLOCK_SIZE;
    let blk_end = file_pos + BLOCK_SIZE;
    let end = offset + data.len();
    if end > file_pos && offset < blk_end {
        let ov_start = offset.max(file_pos);
        let ov_end = end.min(blk_end);
        let src_start = ov_start - offset;
        let dst_start = ov_start - file_pos;
        let n = ov_end - ov_start;
        dst[dst_start..dst_start + n].copy_from_slice(&data[src_start..src_start + n]);
    }
}

fn logical_to_physical_in(extents: &[DinoExtent; MAX_EXTENTS], mut logical_blk: u64) -> Option<u64> {
    for ext in extents {
        let count = ext.block_count as u64;
        if count == 0 {
            continue;
        }
        if logical_blk < count {
            return Some(ext.start_block + logical_blk);
        }
        logical_blk -= count;
    }
    None
}

impl DinoFs {
    /// Updates `[offset .. offset + data.len())` of `name` using incremental Copy-on-Write:
    /// only the dirty 4 KiB blocks covering the modified range are written to new physical CoW
    /// blocks, leaving unmodified prefix/suffix blocks untouched on disk.
    pub fn write_range_with_mode<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        name: &str,
        offset: usize,
        data: &[u8],
        alloc_group: u32,
        explicit_mode: Option<u32>,
    ) -> Result<(), HalError> {
        let norm = normalize_path(name)?;
        self.validate_parent_hierarchy(norm)?;
        let end = offset.checked_add(data.len()).ok_or(HalError::OutOfMemory)?;
        let _end_u32 = u32::try_from(end).map_err(|_| HalError::OutOfMemory)?;

        let existing_idx = self
            .inodes
            .iter()
            .position(|ino| ino.in_use != 0 && ino.name_str() == norm);
        let Some(slot_idx) = existing_idx else {
            if offset == 0 {
                return self.write_file_with_mode(dev, norm, data, alloc_group, explicit_mode);
            }
            let mut buf = vec![0u8; end];
            buf[offset..end].copy_from_slice(data);
            return self.write_file_with_mode(dev, norm, &buf, alloc_group, explicit_mode);
        };

        let old_ino = self.inodes[slot_idx];
        if old_ino.kind != INODE_FILE {
            return Err(HalError::Unsupported);
        }
        let old_size = old_ino.size_bytes as usize;
        if data.is_empty() && offset <= old_size {
            if let Some(m) = explicit_mode {
                return self.chmod(dev, norm, m);
            }
            return Ok(());
        }
        if offset == 0 && data.len() >= old_size {
            return self.write_file_with_mode(dev, norm, data, alloc_group, explicit_mode);
        }

        let new_size = old_size.max(end);
        let size_u32 = u32::try_from(new_size).map_err(|_| HalError::OutOfMemory)?;
        if old_size == 0 || old_ino.protection_class != 0 {
            let mut buf = vec![0u8; new_size];
            if old_size > 0 {
                self.read_file(dev, norm, &mut buf[..old_size])?;
            }
            buf[offset..end].copy_from_slice(data);
            return self.write_file_with_mode(dev, norm, &buf, alloc_group, explicit_mode);
        }

        let old_blocks = old_size.div_ceil(BLOCK_SIZE) as u64;
        let first_dirty_blk = (offset.min(old_size) / BLOCK_SIZE) as u64;
        let last_dirty_blk = ((end - 1) / BLOCK_SIZE) as u64;

        let Some(new_extents) = self.build_cow_patch_extents(
            &old_ino.extents,
            old_blocks,
            first_dirty_blk,
            last_dirty_blk,
        ) else {
            let mut buf = vec![0u8; new_size];
            self.read_file(dev, norm, &mut buf[..old_size])?;
            buf[offset..end].copy_from_slice(data);
            return self.write_file_with_mode(dev, norm, &buf, alloc_group, explicit_mode);
        };

        let mut head_buf = [0u8; BLOCK_SIZE];
        let mut head_partial: Option<&[u8; BLOCK_SIZE]> = None;
        if first_dirty_blk < old_blocks && !offset.min(old_size).is_multiple_of(BLOCK_SIZE) {
            let phys = old_ino
                .logical_to_physical(first_dirty_blk)
                .ok_or(HalError::Unsupported)?;
            read_block(dev, phys, &mut head_buf)?;
            head_partial = Some(&head_buf);
        }

        let mut tail_buf = [0u8; BLOCK_SIZE];
        let mut tail_partial: Option<&[u8; BLOCK_SIZE]> = None;
        if last_dirty_blk < old_blocks
            && (last_dirty_blk != first_dirty_blk || head_partial.is_none())
        {
            let tail_blk_start = (last_dirty_blk as usize) * BLOCK_SIZE;
            let old_tail_end = old_size.min(tail_blk_start + BLOCK_SIZE);
            if end < old_tail_end {
                let phys = old_ino
                    .logical_to_physical(last_dirty_blk)
                    .ok_or(HalError::Unsupported)?;
                read_block(dev, phys, &mut tail_buf)?;
                tail_partial = Some(&tail_buf);
            }
        }

        let write_epoch = self.sb.write_epoch.wrapping_add(1).max(1);
        let inode_id = if old_ino.inode_id != 0 {
            old_ino.inode_id
        } else {
            self.alloc_inode_id()
        };
        let nlink = old_ino.effective_nlink();
        let (prot_class, owner_id) = if nlink > 1 {
            (old_ino.protection_class, old_ino.owner_id)
        } else {
            infer_protection_class(norm)
        };

        // Write ONLY the dirty blocks `[first_dirty_blk..=last_dirty_blk]` in 32 KiB bursts.
        let mut batch_buf = vec![0u8; JOURNAL_BATCH_BLOCKS * BLOCK_SIZE];
        let mut blk_scratch = [0u8; BLOCK_SIZE];
        let mut cur_blk = first_dirty_blk;
        while cur_blk <= last_dirty_blk {
            let run_phys = logical_to_physical_in(&new_extents, cur_blk)
                .ok_or(HalError::OutOfMemory)?;
            let mut batch_cnt = 0usize;
            while cur_blk + (batch_cnt as u64) <= last_dirty_blk
                && batch_cnt < JOURNAL_BATCH_BLOCKS
            {
                let next_blk = cur_blk + (batch_cnt as u64);
                let next_phys = logical_to_physical_in(&new_extents, next_blk)
                    .ok_or(HalError::OutOfMemory)?;
                if next_phys != run_phys + (batch_cnt as u64) {
                    break;
                }
                fill_dirty_block(
                    next_blk,
                    offset,
                    data,
                    head_partial,
                    tail_partial,
                    first_dirty_blk,
                    last_dirty_blk,
                    &mut blk_scratch,
                );
                let dst_off = batch_cnt * BLOCK_SIZE;
                batch_buf[dst_off..dst_off + BLOCK_SIZE].copy_from_slice(&blk_scratch);
                batch_cnt += 1;
            }
            write_blocks(dev, run_phys, &batch_buf[..batch_cnt * BLOCK_SIZE])?;
            cur_blk += batch_cnt as u64;
        }

        // Authenticate full `[0..new_size]` via AEAD + CRC32C without rewriting prefix/suffix.
        let start_block = new_extents[0].start_block;
        let mut aead = init_file_aead(prot_class, owner_id, start_block, size_u32, write_epoch)?;
        let mut crc_state: u32 = !0;
        let new_blocks = new_size.div_ceil(BLOCK_SIZE) as u64;
        let mut lblk = 0u64;
        while lblk < new_blocks {
            if lblk >= first_dirty_blk && lblk <= last_dirty_blk {
                fill_dirty_block(
                    lblk,
                    offset,
                    data,
                    head_partial,
                    tail_partial,
                    first_dirty_blk,
                    last_dirty_blk,
                    &mut blk_scratch,
                );
                let file_pos = (lblk as usize) * BLOCK_SIZE;
                let n = (new_size - file_pos).min(BLOCK_SIZE);
                aead.update_ciphertext(&blk_scratch[..n]);
                crc_state = crc32c_update(crc_state, &blk_scratch[..n]);
                lblk += 1;
                continue;
            }
            let stop_blk = if lblk < first_dirty_blk {
                first_dirty_blk
            } else {
                new_blocks
            };
            let run_phys = logical_to_physical_in(&new_extents, lblk)
                .ok_or(HalError::Unsupported)?;
            let mut batch_cnt = 1usize;
            while lblk + (batch_cnt as u64) < stop_blk && batch_cnt < JOURNAL_BATCH_BLOCKS {
                let next_phys = logical_to_physical_in(&new_extents, lblk + (batch_cnt as u64))
                    .ok_or(HalError::Unsupported)?;
                if next_phys != run_phys + (batch_cnt as u64) {
                    break;
                }
                batch_cnt += 1;
            }
            read_blocks(dev, run_phys, &mut batch_buf[..batch_cnt * BLOCK_SIZE])?;
            let run_start_pos = (lblk as usize) * BLOCK_SIZE;
            let run_bytes = (new_size - run_start_pos).min(batch_cnt * BLOCK_SIZE);
            aead.update_ciphertext(&batch_buf[..run_bytes]);
            crc_state = crc32c_update(crc_state, &batch_buf[..run_bytes]);
            lblk += batch_cnt as u64;
        }

        let aead_tag = aead.finalize();
        let stored_crc = if offset == old_size {
            !crc32c_update(!old_ino.data_crc32c, data)
        } else {
            !crc_state
        };

        for ext in &new_extents {
            if ext.block_count > 0 {
                let ext_end = ext.start_block + (ext.block_count as u64);
                if ext_end > self.sb.next_free_block {
                    self.sb.next_free_block = ext_end;
                }
            }
        }
        self.sb.write_epoch = write_epoch;

        let mut name_arr = [0u8; MAX_NAME_LEN];
        let nb = norm.as_bytes();
        name_arr[..nb.len()].copy_from_slice(nb);

        let existing_posix_mode = match explicit_mode {
            Some(m) => ((m & 0o7777) as u16) | 0x8000,
            None => old_ino.posix_mode,
        };
        self.verified_tokens[slot_idx].store(0, Ordering::Release);
        self.inodes[slot_idx] = DinoInode {
            in_use: 1,
            kind: INODE_FILE,
            name_len: nb.len() as u16,
            protection_class: prot_class,
            _pad0: 0,
            owner_id,
            alloc_group: alloc_group as u16,
            nlink,
            data_crc32c: stored_crc,
            size_bytes: size_u32,
            inode_id,
            write_epoch,
            extents: new_extents,
            aead_tag,
            name: name_arr,
            posix_mode: existing_posix_mode,
            _rsvd: [0; 14],
        };

        if nlink > 1 {
            for i in 0..MAX_INODES {
                if i != slot_idx
                    && self.inodes[i].in_use != 0
                    && self.inodes[i].kind == INODE_FILE
                    && self.inodes[i].inode_id == inode_id
                {
                    self.verified_tokens[i].store(0, Ordering::Release);
                    self.inodes[i].protection_class = prot_class;
                    self.inodes[i].owner_id = owner_id;
                    self.inodes[i].alloc_group = alloc_group as u16;
                    self.inodes[i].nlink = nlink;
                    self.inodes[i].data_crc32c = stored_crc;
                    self.inodes[i].size_bytes = size_u32;
                    self.inodes[i].write_epoch = write_epoch;
                    self.inodes[i].extents = new_extents;
                    self.inodes[i].aead_tag = aead_tag;
                    self.inodes[i].posix_mode = existing_posix_mode;
                }
            }
        }

        self.commit_cow_state(dev)
    }
}
