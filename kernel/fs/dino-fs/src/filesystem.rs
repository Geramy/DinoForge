use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use kernel_hal::{BlockDevice, HalError};

use crate::aead::ct_eq_tag;
use crate::crypto::{
    apply_fbe, block_fbe_nonce, crc32c, infer_protection_class, init_file_aead,
    inode_table_checksum, superblock_checksum,
};
use crate::journal::{
    commit_cow, commit_cow_flip, read_block, read_inode_table_from_blocks,
    recover_latest_superblock, write_block, write_inode_table_to_blocks,
};
use crate::layout::{
    BLOCK_SIZE, DINOFS_MAGIC, DINOFS_VERSION, DinoExtent, DinoInode, DinoSnapshot, DinoSuperblock,
    FIRST_DATA_BLOCK, INODE_DIR, INODE_FILE, MAX_EXTENTS, MAX_INODES, MAX_NAME_LEN, MAX_SNAPSHOTS,
    META_BLOCKS_PER_SLOT, META_SLOT_A_BLOCK, PinnedExtent, SECTORS_PER_BLOCK, SUPERBLOCK_B_LBA,
    alloc_empty_inode_table, normalize_path,
};

pub struct DinoFs {
    pub sb: DinoSuperblock,
    pub inodes: Box<[DinoInode; MAX_INODES]>,
    pinned_extents: Vec<PinnedExtent>,
}

impl DinoFs {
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
        };
        commit_cow(&fs.sb, &fs.inodes, dev)?;
        Ok(fs)
    }

    /// Mounts a DinoFS v3 volume by reading both alternating superblocks (`SUPERBLOCK_A_LBA` and
    /// `SUPERBLOCK_B_LBA`), selecting the highest-generation superblock with valid magic+CRC32C,
    /// loading its active CoW inode table, and pinning all active snapshot extents.
    pub fn mount<B: BlockDevice>(dev: &mut B) -> Result<Self, HalError> {
        let sb = recover_latest_superblock(dev)?;
        let inodes = read_inode_table_from_blocks(dev, sb.active_meta_block)?;

        // Rebuild pinned-extent list from every active snapshot's persisted inode table
        let mut pinned_extents = Vec::new();
        for (slot, snap) in sb.snapshots.iter().enumerate() {
            if snap.in_use == 0 {
                continue;
            }
            if snap.meta_block < FIRST_DATA_BLOCK
                || snap.meta_block + META_BLOCKS_PER_SLOT > sb.total_blocks
            {
                return Err(HalError::Unsupported);
            }
            let snap_inodes = read_inode_table_from_blocks(dev, snap.meta_block)?;
            if inode_table_checksum(&snap_inodes) != snap.root_crc32c {
                return Err(HalError::Unsupported);
            }
            Self::push_snapshot_pins(&mut pinned_extents, slot as u8, snap.meta_block, &snap_inodes);
        }

        Ok(Self {
            sb,
            inodes,
            pinned_extents,
        })
    }

    /// Returns the number of extents currently pinned by active snapshots.
    pub fn pinned_extent_count(&self) -> usize {
        self.pinned_extents.len()
    }

    fn push_snapshot_pins(
        pinned: &mut Vec<PinnedExtent>,
        snap_slot: u8,
        meta_block: u64,
        snap_inodes: &[DinoInode; MAX_INODES],
    ) {
        // Pin the snapshot's own metadata table blocks
        pinned.push(PinnedExtent {
            snap_slot,
            start_block: meta_block,
            block_count: META_BLOCKS_PER_SLOT as u32,
        });
        // Pin every data extent referenced by any inode in the snapshot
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

    /// Validates that no ancestor prefix of `norm` is an existing regular file (`INODE_FILE`).
    fn validate_parent_hierarchy(&self, norm: &str) -> Result<(), HalError> {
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
        let (prot_class, owner_id) = infer_protection_class(norm);
        let start_block = extents[0].start_block;
        let mut aead = init_file_aead(prot_class, owner_id, start_block, size_u32, write_epoch)?;

        let mut blk_buf = [0u8; BLOCK_SIZE];
        let mut written = 0usize;
        for ext in &extents {
            let count = ext.block_count as u64;
            let base = ext.start_block;
            for b in 0..count {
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
            }
        }

        let aead_tag = aead.finalize();
        let stored_crc = crc32c(data);

        // Advance bump pointer past any newly allocated extents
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

        self.inodes[slot_idx] = DinoInode {
            in_use: 1,
            kind: INODE_FILE,
            name_len: nb.len() as u8,
            protection_class: prot_class,
            owner_id,
            alloc_group: alloc_group as u16,
            data_crc32c: stored_crc,
            size_bytes: size_u32,
            write_epoch,
            extents,
            aead_tag,
            name: name_arr,
            _rsvd: [0; 72],
        };

        commit_cow_flip(&mut self.sb, &self.inodes, dev)
    }

    /// Reads an entire file, authenticating ciphertext + metadata AAD via Poly1305 AEAD
    /// and verifying CRC32C integrity. Zeroizes `out` on authentication failure.
    pub fn read_file<B: BlockDevice>(
        &self,
        dev: &mut B,
        name: &str,
        out: &mut [u8],
    ) -> Result<usize, HalError> {
        let norm = normalize_path(name)?;
        let ino = self
            .inodes
            .iter()
            .find(|i| i.in_use != 0 && i.name_str() == norm)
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
        Ok(copied)
    }

    /// Reads an authenticated byte range `[offset, offset + out.len())` from a multi-extent file.
    /// Verifies the full-file ChaCha20-Poly1305 AEAD tag BEFORE returning any bytes and zeroizes
    /// `out` if authentication fails so unauthenticated ciphertext is NEVER returned.
    pub fn read_file_range<B: BlockDevice>(
        &self,
        dev: &mut B,
        name: &str,
        offset: usize,
        out: &mut [u8],
    ) -> Result<usize, HalError> {
        let norm = normalize_path(name)?;
        let ino = self
            .inodes
            .iter()
            .find(|i| i.in_use != 0 && i.name_str() == norm)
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

        let mut aead = init_file_aead(
            ino.protection_class,
            ino.owner_id,
            ino.start_block(),
            ino.size_bytes,
            ino.write_epoch,
        )?;

        let mut blk_buf = [0u8; BLOCK_SIZE];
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
                    // Authenticate every raw ciphertext byte in the file
                    aead.update_ciphertext(&blk_buf[..blk_len]);

                    // Decrypt & stage only the slice overlapping `[offset, range_end)`
                    let blk_end = file_pos + blk_len;
                    if blk_end > offset && file_pos < range_end {
                        if let Err(e) = apply_fbe(
                            ino.protection_class,
                            ino.owner_id,
                            block_fbe_nonce(phys_block, ino.write_epoch),
                            &mut blk_buf[..blk_len],
                        ) {
                            out[..copied].fill(0);
                            return Err(e);
                        }
                        let copy_start = offset.max(file_pos) - file_pos;
                        let copy_end = range_end.min(blk_end) - file_pos;
                        let n = copy_end - copy_start;
                        out[copied..copied + n]
                            .copy_from_slice(&blk_buf[copy_start..copy_end]);
                        copied += n;
                    }
                    file_pos += blk_len;
                }
            }
        }

        let computed_tag = aead.finalize();
        if !ct_eq_tag(&computed_tag, &ino.aead_tag) {
            out[..copied].fill(0);
            return Err(HalError::Unsupported);
        }
        Ok(copied.min(to_read))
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
                let old_size = ino.size_bytes as usize;
                let mut combined = vec![0u8; old_size + data.len()];
                if old_size > 0 {
                    self.read_file(dev, norm, &mut combined[..old_size])?;
                }
                combined[old_size..].copy_from_slice(data);
                self.write_file(dev, norm, &combined, ino.alloc_group as u32)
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

    /// Creates a directory inode at `path`, validating that no ancestor is a regular file.
    pub fn mkdir<B: BlockDevice>(&mut self, dev: &mut B, path: &str) -> Result<(), HalError> {
        let norm = normalize_path(path)?;
        self.validate_parent_hierarchy(norm)?;
        if self
            .inodes
            .iter()
            .any(|ino| ino.in_use != 0 && ino.name_str() == norm)
        {
            return Err(HalError::AlreadyMapped);
        }
        let slot_idx = self
            .inodes
            .iter()
            .position(|ino| ino.in_use == 0)
            .ok_or(HalError::Exhausted)?;

        let (prot_class, owner_id) = infer_protection_class(norm);
        let mut name_arr = [0u8; MAX_NAME_LEN];
        let nb = norm.as_bytes();
        name_arr[..nb.len()].copy_from_slice(nb);

        self.inodes[slot_idx] = DinoInode {
            in_use: 1,
            kind: INODE_DIR,
            name_len: nb.len() as u8,
            protection_class: prot_class,
            owner_id,
            alloc_group: 0,
            data_crc32c: 0,
            size_bytes: 0,
            write_epoch: 0,
            extents: [DinoExtent::empty(); MAX_EXTENTS],
            aead_tag: [0; 16],
            name: name_arr,
            _rsvd: [0; 72],
        };

        commit_cow_flip(&mut self.sb, &self.inodes, dev)
    }

    /// Removes a file or empty directory at `path`.
    /// Data extents shared with CoW clones or pinned by snapshots remain intact.
    pub fn unlink<B: BlockDevice>(&mut self, dev: &mut B, path: &str) -> Result<(), HalError> {
        let norm = normalize_path(path)?;
        let idx = self
            .inodes
            .iter()
            .position(|ino| ino.in_use != 0 && ino.name_str() == norm)
            .ok_or(HalError::NotMapped)?;

        if self.inodes[idx].kind == INODE_DIR {
            for (i, other) in self.inodes.iter().enumerate() {
                if i != idx && other.in_use != 0 {
                    let oname = other.name_str();
                    if oname.len() > norm.len()
                        && oname.starts_with(norm)
                        && oname.as_bytes()[norm.len()] == b'/'
                    {
                        return Err(HalError::AlreadyMapped);
                    }
                }
            }
        }

        self.inodes[idx] = DinoInode::empty();
        commit_cow_flip(&mut self.sb, &self.inodes, dev)
    }

    /// Atomically renames a file or directory (updating child paths when renaming a directory).
    /// Because the AEAD AAD excludes the path, file renames are O(1) metadata-only CoW commits.
    pub fn rename<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        old_path: &str,
        new_path: &str,
    ) -> Result<(), HalError> {
        let old_norm = normalize_path(old_path)?;
        let new_norm = normalize_path(new_path)?;
        self.validate_parent_hierarchy(new_norm)?;

        let src_idx = self
            .inodes
            .iter()
            .position(|ino| ino.in_use != 0 && ino.name_str() == old_norm)
            .ok_or(HalError::NotMapped)?;

        if old_norm == new_norm {
            return Ok(());
        }

        let src_kind = self.inodes[src_idx].kind;
        let dst_idx = self
            .inodes
            .iter()
            .position(|ino| ino.in_use != 0 && ino.name_str() == new_norm);

        if let Some(didx) = dst_idx
            && (src_kind == INODE_DIR || self.inodes[didx].kind == INODE_DIR)
        {
            return Err(HalError::AlreadyMapped);
        }

        if src_kind == INODE_DIR {
            for (i, ino) in self.inodes.iter().enumerate() {
                if i != src_idx && ino.in_use != 0 {
                    let cur = ino.name_str();
                    if cur.len() > old_norm.len()
                        && cur.starts_with(old_norm)
                        && cur.as_bytes()[old_norm.len()] == b'/'
                    {
                        let suffix_len = cur.len() - old_norm.len();
                        if new_norm.len() + suffix_len > MAX_NAME_LEN {
                            return Err(HalError::InvalidAlignment);
                        }
                    }
                }
            }
            for i in 0..MAX_INODES {
                if i != src_idx && self.inodes[i].in_use != 0 {
                    let cur_len = (self.inodes[i].name_len as usize).min(MAX_NAME_LEN);
                    let cur_buf = self.inodes[i].name;
                    let cur_str = core::str::from_utf8(&cur_buf[..cur_len]).unwrap_or("");
                    if cur_str.len() > old_norm.len()
                        && cur_str.starts_with(old_norm)
                        && cur_str.as_bytes()[old_norm.len()] == b'/'
                    {
                        let suffix = &cur_buf[old_norm.len()..cur_len];
                        let mut updated = [0u8; MAX_NAME_LEN];
                        let nb = new_norm.as_bytes();
                        updated[..nb.len()].copy_from_slice(nb);
                        updated[nb.len()..nb.len() + suffix.len()].copy_from_slice(suffix);
                        self.inodes[i].name = updated;
                        self.inodes[i].name_len = (nb.len() + suffix.len()) as u8;
                    }
                }
            }
        } else if let Some(didx) = dst_idx {
            self.inodes[didx] = DinoInode::empty();
        }

        let mut new_name = [0u8; MAX_NAME_LEN];
        let nb = new_norm.as_bytes();
        new_name[..nb.len()].copy_from_slice(nb);
        self.inodes[src_idx].name = new_name;
        self.inodes[src_idx].name_len = nb.len() as u8;

        commit_cow_flip(&mut self.sb, &self.inodes, dev)
    }

    /// APFS-style O(1) instant zero-copy CoW file clone.
    /// Copies extent descriptors, `write_epoch`, AEAD tag, CRC32C, and protection class without
    /// copying data blocks. Subsequent overwrites allocate fresh extents via CoW.
    pub fn clone_file<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        src: &str,
        dst: &str,
    ) -> Result<(), HalError> {
        let src_norm = normalize_path(src)?;
        let dst_norm = normalize_path(dst)?;
        self.validate_parent_hierarchy(dst_norm)?;
        if src_norm == dst_norm {
            return Err(HalError::AlreadyMapped);
        }

        let src_idx = self
            .inodes
            .iter()
            .position(|ino| ino.in_use != 0 && ino.name_str() == src_norm)
            .ok_or(HalError::NotMapped)?;
        if self.inodes[src_idx].kind != INODE_FILE {
            return Err(HalError::Unsupported);
        }

        let dst_slot = match self
            .inodes
            .iter()
            .position(|ino| ino.in_use != 0 && ino.name_str() == dst_norm)
        {
            Some(idx) => {
                if self.inodes[idx].kind != INODE_FILE {
                    return Err(HalError::Unsupported);
                }
                idx
            }
            None => self
                .inodes
                .iter()
                .position(|ino| ino.in_use == 0)
                .ok_or(HalError::Exhausted)?,
        };

        let mut cloned = self.inodes[src_idx];
        let mut name_arr = [0u8; MAX_NAME_LEN];
        let nb = dst_norm.as_bytes();
        name_arr[..nb.len()].copy_from_slice(nb);
        cloned.name = name_arr;
        cloned.name_len = nb.len() as u8;

        self.inodes[dst_slot] = cloned;
        commit_cow_flip(&mut self.sb, &self.inodes, dev)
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

        let snap_meta_block = self
            .alloc_contiguous_blocks(META_BLOCKS_PER_SLOT)
            .ok_or(HalError::OutOfMemory)?;

        write_inode_table_to_blocks(dev, snap_meta_block, &self.inodes)?;
        dev.flush()?;

        let end_meta = snap_meta_block + META_BLOCKS_PER_SLOT;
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
            &self.inodes,
        );

        commit_cow_flip(&mut self.sb, &self.inodes, dev)?;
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
        let snap = self
            .sb
            .snapshots
            .iter()
            .find(|s| s.in_use != 0 && s.name_str() == trimmed)
            .copied()
            .ok_or(HalError::NotMapped)?;

        let restored_inodes = read_inode_table_from_blocks(dev, snap.meta_block)?;
        if inode_table_checksum(&restored_inodes) != snap.root_crc32c {
            return Err(HalError::Unsupported);
        }

        self.inodes = restored_inodes;
        commit_cow_flip(&mut self.sb, &self.inodes, dev)?;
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
        self.sb.snapshot_count = self
            .sb
            .snapshots
            .iter()
            .filter(|s| s.in_use != 0)
            .count() as u32;
        self.pinned_extents.retain(|p| p.snap_slot != slot as u8);

        commit_cow_flip(&mut self.sb, &self.inodes, dev)
    }

    /// Scans both live inodes and all snapshot-pinned extents to locate the next occupied boundary
    /// relative to `cursor`.
    fn next_occupied_bounds(&self, cursor: u64) -> (Option<u64>, u64) {
        let mut jump_to: Option<u64> = None;
        let mut next_occ = self.sb.total_blocks;

        for ino in self.inodes.iter().filter(|i| i.in_use != 0) {
            for ext in &ino.extents {
                let cnt = ext.block_count as u64;
                if cnt == 0 {
                    continue;
                }
                let s = ext.start_block;
                let e = s + cnt;
                if cursor >= s && cursor < e {
                    jump_to = Some(jump_to.map_or(e, |cur| cur.max(e)));
                } else if s > cursor && s < next_occ {
                    next_occ = s;
                }
            }
        }

        for pin in &self.pinned_extents {
            let cnt = pin.block_count as u64;
            if cnt == 0 {
                continue;
            }
            let s = pin.start_block;
            let e = s + cnt;
            if cursor >= s && cursor < e {
                jump_to = Some(jump_to.map_or(e, |cur| cur.max(e)));
            } else if s > cursor && s < next_occ {
                next_occ = s;
            }
        }

        (jump_to, next_occ)
    }

    fn alloc_contiguous_blocks(&self, blocks_needed: u64) -> Option<u64> {
        if blocks_needed == 0 {
            return Some(FIRST_DATA_BLOCK);
        }
        if self.sb.next_free_block + blocks_needed <= self.sb.total_blocks {
            return Some(self.sb.next_free_block);
        }
        let mut cursor = FIRST_DATA_BLOCK;
        while cursor + blocks_needed <= self.sb.total_blocks {
            let (jump_to, next_occ) = self.next_occupied_bounds(cursor);
            if let Some(end) = jump_to {
                cursor = end;
                continue;
            }
            if next_occ - cursor >= blocks_needed {
                return Some(cursor);
            }
            cursor = next_occ;
        }
        None
    }

    /// Allocates up to `MAX_EXTENTS` (4) extents totaling `blocks_needed` blocks.
    /// Prefers a single contiguous bump-allocated extent; falls back to reclaiming unreferenced
    /// CoW free runs while strictly skipping ALL extents pinned by active snapshots!
    fn alloc_extents(&self, blocks_needed: u64) -> Option<[DinoExtent; MAX_EXTENTS]> {
        let mut out = [DinoExtent::empty(); MAX_EXTENTS];
        if blocks_needed == 0 {
            return Some(out);
        }

        // Fast O(1) bump path
        if self.sb.next_free_block + blocks_needed <= self.sb.total_blocks
            && let Ok(cnt) = u32::try_from(blocks_needed)
        {
            out[0] = DinoExtent {
                start_block: self.sb.next_free_block,
                block_count: cnt,
            };
            return Some(out);
        }

        // Multi-extent reclamation pass over unreferenced, non-snapshot-pinned CoW regions
        let mut remaining = blocks_needed;
        let mut ext_idx = 0usize;
        let mut cursor = FIRST_DATA_BLOCK;

        while remaining > 0 && ext_idx < MAX_EXTENTS && cursor < self.sb.total_blocks {
            let (jump_to, next_occ) = self.next_occupied_bounds(cursor);
            if let Some(end) = jump_to {
                cursor = end;
                continue;
            }

            let run_len = next_occ - cursor;
            let take = run_len.min(remaining).min(u32::MAX as u64);
            if take == 0 {
                break;
            }
            out[ext_idx] = DinoExtent {
                start_block: cursor,
                block_count: take as u32,
            };
            ext_idx += 1;
            remaining -= take;
            cursor += take;
        }

        if remaining == 0 { Some(out) } else { None }
    }

    pub fn stat_file(&self, name: &str) -> Option<(u64, u32, u8)> {
        let norm = normalize_path(name).ok()?;
        let ino = self
            .inodes
            .iter()
            .find(|i| i.in_use != 0 && i.name_str() == norm)?;
        Some((ino.size_bytes as u64, ino.data_crc32c, ino.kind))
    }

    /// Writes newline-separated filenames into `out` and returns the byte count written.
    pub fn list_files(&self, out: &mut [u8]) -> usize {
        let mut pos = 0usize;
        for ino in self.inodes.iter().filter(|i| i.in_use != 0) {
            let nb = ino.name_str().as_bytes();
            if pos + nb.len() + 1 > out.len() {
                break;
            }
            out[pos..pos + nb.len()].copy_from_slice(nb);
            pos += nb.len();
            out[pos] = b'\n';
            pos += 1;
        }
        pos
    }

    /// Lists direct child entries under directory `prefix` (empty or `"/"` for root), writing
    /// newline-separated unique child names into `out`. Rejects listing a regular file as a dir.
    pub fn list_dir(&self, prefix: &str, out: &mut [u8]) -> Result<usize, HalError> {
        let trimmed = prefix.trim_matches('/');
        if !trimmed.is_empty() {
            let norm = normalize_path(trimmed)?;
            if let Some(ino) = self
                .inodes
                .iter()
                .find(|i| i.in_use != 0 && i.name_str() == norm)
                && ino.kind != INODE_DIR
            {
                return Err(HalError::Unsupported);
            }
        }

        let mut seen: Vec<&str> = Vec::new();
        let mut pos = 0usize;

        for ino in self.inodes.iter().filter(|i| i.in_use != 0) {
            let full = ino.name_str();
            let rel = if trimmed.is_empty() {
                full
            } else if full.len() > trimmed.len()
                && full.starts_with(trimmed)
                && full.as_bytes()[trimmed.len()] == b'/'
            {
                &full[trimmed.len() + 1..]
            } else {
                continue;
            };
            let child = match rel.find('/') {
                Some(idx) => &rel[..idx],
                None => rel,
            };
            if child.is_empty() || seen.contains(&child) {
                continue;
            }
            seen.push(child);
            let cb = child.as_bytes();
            if pos + cb.len() + 1 > out.len() {
                break;
            }
            out[pos..pos + cb.len()].copy_from_slice(cb);
            pos += cb.len();
            out[pos] = b'\n';
            pos += 1;
        }
        Ok(pos)
    }
}
