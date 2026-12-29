//! Directory, hardlink, unlink, rename, and CoW file clone operations.

use core::sync::atomic::Ordering;
use kernel_hal::{BlockDevice, HalError};

use super::DinoFs;
use crate::crypto::infer_protection_class;
use crate::layout::{
    DinoExtent, DinoInode, INODE_DIR, INODE_FILE, MAX_EXTENTS, MAX_INODES, MAX_NAME_LEN,
    normalize_path,
};

impl DinoFs {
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

        let new_id = self.alloc_inode_id();
        self.verified_tokens[slot_idx].store(0, Ordering::Release);
        self.inodes[slot_idx] = DinoInode {
            in_use: 1,
            kind: INODE_DIR,
            name_len: nb.len() as u16,
            protection_class: prot_class,
            _pad0: 0,
            owner_id,
            alloc_group: 0,
            nlink: 1,
            data_crc32c: 0,
            size_bytes: 0,
            inode_id: new_id,
            write_epoch: 0,
            extents: [DinoExtent::empty(); MAX_EXTENTS],
            aead_tag: [0; 16],
            name: name_arr,
            posix_mode: 0,
            _rsvd: [0; 14],
        };

        self.commit_cow_state(dev)
    }

    /// Creates a POSIX hardlink at `dst` pointing to existing regular file `src`.
    ///
    /// Increments `nlink` on the underlying inode (`inode_id`) across all active directory
    /// entries so file data blocks and inode metadata remain alive until the final link is
    /// unlinked (`nlink == 0`), and all read/write/truncate operations alias across links.
    /// Rejects missing source/parent (`NotMapped`), directories (`Unsupported`), and existing
    /// destination (`AlreadyMapped`).
    pub fn link<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        src: &str,
        dst: &str,
    ) -> Result<(), HalError> {
        let src_norm = normalize_path(src)?;
        let dst_norm = normalize_path(dst)?;

        let src_idx = self
            .inodes
            .iter()
            .position(|ino| ino.in_use != 0 && ino.name_str() == src_norm)
            .ok_or(HalError::NotMapped)?;

        if self.inodes[src_idx].kind != INODE_FILE {
            return Err(HalError::Unsupported);
        }

        if self
            .inodes
            .iter()
            .any(|ino| ino.in_use != 0 && ino.name_str() == dst_norm)
        {
            return Err(HalError::AlreadyMapped);
        }

        self.validate_parent_hierarchy(dst_norm)?;
        if let Some(slash) = dst_norm.rfind('/') {
            let parent = &dst_norm[..slash];
            let parent_exists = self.inodes.iter().any(|ino| {
                if ino.in_use == 0 {
                    return false;
                }
                let n = ino.name_str();
                (ino.kind == INODE_DIR && n == parent)
                    || (n.len() > parent.len()
                        && n.starts_with(parent)
                        && n.as_bytes()[parent.len()] == b'/')
            });
            if !parent_exists {
                return Err(HalError::NotMapped);
            }
        }

        let dst_slot = self
            .inodes
            .iter()
            .position(|ino| ino.in_use == 0)
            .ok_or(HalError::Exhausted)?;

        let shared_id = if self.inodes[src_idx].inode_id != 0 {
            self.inodes[src_idx].inode_id
        } else {
            self.alloc_inode_id()
        };
        let cur_nlink = self.inodes[src_idx].effective_nlink();
        let new_nlink = cur_nlink.checked_add(1).ok_or(HalError::Exhausted)?;

        self.inodes[src_idx].inode_id = shared_id;
        self.inodes[src_idx].nlink = new_nlink;
        for i in 0..MAX_INODES {
            if self.inodes[i].in_use != 0
                && self.inodes[i].kind == INODE_FILE
                && self.inodes[i].inode_id == shared_id
            {
                self.inodes[i].nlink = new_nlink;
            }
        }

        let mut linked = self.inodes[src_idx];
        let mut name_arr = [0u8; MAX_NAME_LEN];
        let nb = dst_norm.as_bytes();
        name_arr[..nb.len()].copy_from_slice(nb);
        linked.name = name_arr;
        linked.name_len = nb.len() as u16;
        linked.inode_id = shared_id;
        linked.nlink = new_nlink;

        self.verified_tokens[dst_slot].store(0, Ordering::Release);
        self.inodes[dst_slot] = linked;
        self.commit_cow_state(dev)
    }

    /// Removes a file or empty directory at `path`.
    /// When removing a hardlinked file (`nlink > 1`), decrements `nlink` on remaining links and
    /// preserves the underlying inode metadata and data extents until `nlink` reaches `0`.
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

        let shared_id = self.inodes[idx].inode_id;
        let old_nlink = self.inodes[idx].effective_nlink();
        let is_file = self.inodes[idx].kind == INODE_FILE;

        self.verified_tokens[idx].store(0, Ordering::Release);
        self.inodes[idx] = DinoInode::empty();

        if is_file && shared_id != 0 && old_nlink > 1 {
            self.decrement_sibling_nlink(shared_id, old_nlink - 1);
        }

        self.commit_cow_state(dev)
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

        if let Some(didx) = dst_idx {
            if src_kind == INODE_DIR || self.inodes[didx].kind == INODE_DIR {
                return Err(HalError::AlreadyMapped);
            }
            // POSIX rename(2): if old and new refer to the same hardlinked inode, do nothing.
            let src_id = self.inodes[src_idx].inode_id;
            if src_id != 0 && src_id == self.inodes[didx].inode_id {
                return Ok(());
            }
        }

        if src_kind == INODE_DIR {
            self.rename_dir_children(src_idx, old_norm, new_norm)?;
        } else if let Some(didx) = dst_idx {
            let dst_id = self.inodes[didx].inode_id;
            let dst_nlink = self.inodes[didx].effective_nlink();
            self.verified_tokens[didx].store(0, Ordering::Release);
            self.inodes[didx] = DinoInode::empty();
            if dst_id != 0 && dst_nlink > 1 {
                self.decrement_sibling_nlink(dst_id, dst_nlink - 1);
            }
        }

        let mut new_name = [0u8; MAX_NAME_LEN];
        let nb = new_norm.as_bytes();
        new_name[..nb.len()].copy_from_slice(nb);
        self.verified_tokens[src_idx].store(0, Ordering::Release);
        self.inodes[src_idx].name = new_name;
        self.inodes[src_idx].name_len = nb.len() as u16;

        self.commit_cow_state(dev)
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
        cloned.name_len = nb.len() as u16;
        cloned.inode_id = self.alloc_inode_id();
        cloned.nlink = 1;

        self.verified_tokens[dst_slot].store(0, Ordering::Release);
        self.inodes[dst_slot] = cloned;
        self.commit_cow_state(dev)
    }

    fn decrement_sibling_nlink(&mut self, shared_id: u32, new_nlink: u16) {
        for i in 0..MAX_INODES {
            if self.inodes[i].in_use != 0
                && self.inodes[i].kind == INODE_FILE
                && self.inodes[i].inode_id == shared_id
            {
                self.inodes[i].nlink = new_nlink;
            }
        }
    }

    fn rename_dir_children(
        &mut self,
        src_idx: usize,
        old_norm: &str,
        new_norm: &str,
    ) -> Result<(), HalError> {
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
                    self.verified_tokens[i].store(0, Ordering::Release);
                    self.inodes[i].name = updated;
                    self.inodes[i].name_len = (nb.len() + suffix.len()) as u16;
                }
            }
        }
        Ok(())
    }
}
