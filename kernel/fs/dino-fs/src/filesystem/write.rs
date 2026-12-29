//! Authenticated CoW file write, append, and truncate operations.

use alloc::vec;
use core::sync::atomic::Ordering;
use kernel_hal::{BlockDevice, HalError};

use super::DinoFs;
use crate::crypto::{apply_fbe, block_fbe_nonce, crc32c, infer_protection_class, init_file_aead};
use crate::journal::{JOURNAL_BATCH_BLOCKS, write_block, write_blocks};
use crate::layout::{BLOCK_SIZE, DinoInode, INODE_FILE, MAX_INODES, MAX_NAME_LEN, normalize_path};

impl DinoFs {
    /// Writes a file using Copy-on-Write multi-extent allocation + persistent monotonic
    /// `write_epoch` ChaCha20-Poly1305 AEAD authentication + CRC32C integrity + dual-superblock
    /// flush-barrier CoW commit.
    pub fn write_file<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        name: &str,
        data: &[u8],
        alloc_group: u32,
    ) -> Result<(), HalError> {
        self.write_file_with_mode(dev, name, data, alloc_group, None)
    }

    /// Same as [`Self::write_file`], optionally setting or updating explicit POSIX permission bits.
    pub fn write_file_with_mode<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        name: &str,
        data: &[u8],
        alloc_group: u32,
        explicit_mode: Option<u32>,
    ) -> Result<(), HalError> {
        let norm = normalize_path(name)?;
        self.validate_parent_hierarchy(norm)?;
        let size_u32 = u32::try_from(data.len()).map_err(|_| HalError::OutOfMemory)?;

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

        let blocks_needed = if data.is_empty() {
            0u64
        } else {
            data.len().div_ceil(BLOCK_SIZE) as u64
        };
        let extents = self
            .alloc_extents(blocks_needed)
            .ok_or(HalError::OutOfMemory)?;

        // Increment persistent monotonic write_epoch BEFORE deriving nonces
        let write_epoch = self.sb.write_epoch.wrapping_add(1).max(1);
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
        let start_block = extents[0].start_block;
        let mut aead = init_file_aead(prot_class, owner_id, start_block, size_u32, write_epoch)?;

        let mut blk_buf = [0u8; BLOCK_SIZE];
        let mut batch_buf = vec![0u8; JOURNAL_BATCH_BLOCKS * BLOCK_SIZE];
        let mut written = 0usize;
        for ext in &extents {
            let count = ext.block_count as u64;
            let base = ext.start_block;
            let mut b = 0u64;
            while b < count {
                if prot_class == 0 {
                    let batch = ((count - b) as usize).min(JOURNAL_BATCH_BLOCKS);
                    let slice = &mut batch_buf[..batch * BLOCK_SIZE];
                    slice.fill(0);
                    let avail = data.len() - written;
                    let take = avail.min(batch * BLOCK_SIZE);
                    if take > 0 {
                        slice[..take].copy_from_slice(&data[written..written + take]);
                        aead.update_ciphertext(&slice[..take]);
                        written += take;
                    }
                    write_blocks(dev, base + b, slice)?;
                    b += batch as u64;
                } else {
                    let phys_block = base + b;
                    blk_buf.fill(0);
                    let n = (data.len() - written).min(BLOCK_SIZE);
                    if n > 0 {
                        blk_buf[..n].copy_from_slice(&data[written..written + n]);
                        apply_fbe(
                            prot_class,
                            owner_id,
                            block_fbe_nonce(phys_block, write_epoch),
                            &mut blk_buf[..n],
                        )?;
                        aead.update_ciphertext(&blk_buf[..n]);
                        written += n;
                    }
                    write_block(dev, phys_block, &blk_buf)?;
                    b += 1;
                }
            }
        }

        let aead_tag = aead.finalize();
        let stored_crc = crc32c(data);

        for ext in &extents {
            if ext.block_count > 0 {
                let end = ext.start_block + (ext.block_count as u64);
                if end > self.sb.next_free_block {
                    self.sb.next_free_block = end;
                }
            }
        }
        self.sb.write_epoch = write_epoch;

        let mut name_arr = [0u8; MAX_NAME_LEN];
        let nb = norm.as_bytes();
        name_arr[..nb.len()].copy_from_slice(nb);

        let existing_posix_mode = match explicit_mode {
            Some(m) => ((m & 0o7777) as u16) | 0x8000,
            None => existing_idx.map(|i| self.inodes[i].posix_mode).unwrap_or(0),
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
            extents,
            aead_tag,
            name: name_arr,
            posix_mode: existing_posix_mode,
            _rsvd: [0; 14],
        };

        // Propagate metadata/extents to all sibling hardlinks sharing `inode_id`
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
                    self.inodes[i].extents = extents;
                    self.inodes[i].aead_tag = aead_tag;
                    self.inodes[i].posix_mode = existing_posix_mode;
                }
            }
        }

        self.commit_cow_state(dev)
    }

    /// Appends `data` to an existing file (or creates the file if it does not yet exist) via an
    /// atomic CoW write with a fresh `write_epoch`.
    pub fn append_file<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        name: &str,
        data: &[u8],
    ) -> Result<(), HalError> {
        let norm = normalize_path(name)?;
        let existing = self
            .inodes
            .iter()
            .find(|i| i.in_use != 0 && i.name_str() == norm)
            .copied();
        match existing {
            None => self.write_file(dev, norm, data, 0),
            Some(ino) => {
                if ino.kind != INODE_FILE {
                    return Err(HalError::Unsupported);
                }
                if data.is_empty() {
                    return Ok(());
                }
                self.write_range_with_mode(
                    dev,
                    norm,
                    ino.size_bytes as usize,
                    data,
                    ino.alloc_group as u32,
                    None,
                )
            }
        }
    }

    /// Resizes an existing file to `new_len` bytes (truncating or zero-extending) atomically via
    /// Copy-on-Write.
    pub fn truncate_file<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        name: &str,
        new_len: usize,
    ) -> Result<(), HalError> {
        let norm = normalize_path(name)?;
        let ino = self
            .inodes
            .iter()
            .find(|i| i.in_use != 0 && i.name_str() == norm)
            .copied()
            .ok_or(HalError::NotMapped)?;
        if ino.kind != INODE_FILE {
            return Err(HalError::Unsupported);
        }
        let old_size = ino.size_bytes as usize;
        if new_len == old_size {
            return Ok(());
        }
        let mut buf = vec![0u8; old_size];
        if old_size > 0 {
            self.read_file(dev, norm, &mut buf)?;
        }
        buf.resize(new_len, 0);
        self.write_file(dev, norm, &buf, ino.alloc_group as u32)
    }
}
