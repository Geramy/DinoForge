//! Inode metadata queries (`stat`, `chmod`, `nlink`) and directory listing operations.

use alloc::vec::Vec;
use kernel_hal::{BlockDevice, HalError};

use super::DinoFs;
use crate::layout::{INODE_DIR, normalize_path};

impl DinoFs {
    pub fn stat_file(&self, name: &str) -> Option<(u64, u32, u8)> {
        let norm = normalize_path(name).ok()?;
        let ino = self
            .inodes
            .iter()
            .find(|i| i.in_use != 0 && i.name_str() == norm)?;
        Some((ino.size_bytes as u64, ino.data_crc32c, ino.kind))
    }

    /// Returns stored explicit POSIX permission bits (`Some(0..=0o7777)`) if set, or `None` if default.
    pub fn explicit_mode(&self, name: &str) -> Option<u32> {
        let norm = normalize_path(name).ok()?;
        let ino = self
            .inodes
            .iter()
            .find(|i| i.in_use != 0 && i.name_str() == norm)?;
        ino.explicit_posix_mode()
    }

    /// Returns effective POSIX permission bits (`0o755` when unset).
    pub fn file_mode(&self, name: &str) -> Option<u32> {
        let norm = normalize_path(name).ok()?;
        let ino = self
            .inodes
            .iter()
            .find(|i| i.in_use != 0 && i.name_str() == norm)?;
        Some(ino.effective_posix_mode())
    }

    /// Updates POSIX permission bits (`mode & 0o7777`) on `path` and any hardlink siblings.
    pub fn chmod<B: BlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
        mode: u32,
    ) -> Result<(), HalError> {
        let norm = normalize_path(path)?;
        let idx = self
            .inodes
            .iter()
            .position(|i| i.in_use != 0 && i.name_str() == norm)
            .ok_or(HalError::NotMapped)?;
        let encoded = ((mode & 0o7777) as u16) | 0x8000;
        let inode_id = self.inodes[idx].inode_id;
        let nlink = self.inodes[idx].effective_nlink();
        self.inodes[idx].posix_mode = encoded;
        if nlink > 1 && inode_id != 0 {
            for ino in self.inodes.iter_mut() {
                if ino.in_use != 0 && ino.inode_id == inode_id {
                    ino.posix_mode = encoded;
                }
            }
        }
        self.commit_cow_state(dev)
    }

    /// Extended stat returning `(size_bytes, data_crc32c, kind, nlink, inode_id)`.
    pub fn stat_file_ex(&self, name: &str) -> Option<(u64, u32, u8, u16, u32)> {
        let norm = normalize_path(name).ok()?;
        let (idx, ino) = self
            .inodes
            .iter()
            .enumerate()
            .find(|(_, i)| i.in_use != 0 && i.name_str() == norm)?;
        let id = if ino.inode_id != 0 {
            ino.inode_id
        } else {
            (idx as u32) + 1
        };
        Some((
            ino.size_bytes as u64,
            ino.data_crc32c,
            ino.kind,
            ino.effective_nlink(),
            id,
        ))
    }

    /// Returns the POSIX hardlink reference count (`nlink`) for `name`.
    pub fn nlink(&self, name: &str) -> Option<u16> {
        self.stat_file_ex(name).map(|(_, _, _, nl, _)| nl)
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
