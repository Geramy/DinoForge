//! Kernel write-back cache for open small/regular DinoFS files.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use crate::sync::SpinLock;

pub(super) const WRITE_CACHE_MAX_FILES: usize = 32;
pub(super) const WRITE_CACHE_MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
pub(super) const WRITE_CACHE_MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;

pub(super) struct CachedFileEntry {
    pub(super) data: Vec<u8>,
    pub(super) dirty: bool,
    pub(super) crc_dirty: bool,
    pub(super) cached_crc: u32,
    pub(super) mode: Option<u32>,
    pub(super) seq: u64,
}

impl CachedFileEntry {
    pub(super) fn new(data: Vec<u8>, dirty: bool, mode: Option<u32>, seq: u64) -> Self {
        Self {
            data,
            dirty,
            crc_dirty: true,
            cached_crc: 0,
            mode: mode.map(|m| m & 0o7777),
            seq,
        }
    }

    fn crc32c(&mut self) -> u32 {
        if self.crc_dirty {
            self.cached_crc = kernel_dino_fs::crc32c(&self.data);
            self.crc_dirty = false;
        }
        self.cached_crc
    }
}

pub(super) struct FileWriteCache {
    pub(super) entries: BTreeMap<String, CachedFileEntry>,
    pub(super) total_bytes: usize,
    pub(super) next_seq: u64,
    pub(super) dinofs_ptr: usize,
    pub(super) last_known_gen: u64,
}

impl FileWriteCache {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            total_bytes: 0,
            next_seq: 1,
            dinofs_ptr: 0,
            last_known_gen: 0,
        }
    }

    pub(super) fn publish_dvfs_pending_hint(&self) {
        let mut pending_ops = 0u32;
        let mut pending_bytes = 0u32;
        for entry in self.entries.values() {
            if entry.dirty {
                pending_ops = pending_ops.saturating_add(1);
                pending_bytes = pending_bytes
                    .saturating_add(entry.data.len().min(u32::MAX as usize) as u32);
            }
        }
        kernel_driver_kit::power_crtp::record_pending_queue_hint(
            kernel_driver_kit::power_crtp::ClockDomain::Storage,
            pending_ops,
            pending_bytes,
        );
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
        self.dinofs_ptr = 0;
        self.last_known_gen = 0;
        self.publish_dvfs_pending_hint();
    }

    pub(super) fn sync_mount(&mut self, fs_ptr: usize, fs_gen: u64) {
        if fs_ptr == 0 {
            if !self.entries.is_empty() || self.dinofs_ptr != 0 {
                self.clear();
            }
            return;
        }
        if self.dinofs_ptr != fs_ptr || fs_gen < self.last_known_gen {
            self.entries.clear();
            self.total_bytes = 0;
            self.dinofs_ptr = fs_ptr;
            self.publish_dvfs_pending_hint();
        }
        self.last_known_gen = fs_gen;
    }

    fn bump_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        s
    }

    pub(super) fn contains(&self, path: &str) -> bool {
        self.entries.contains_key(path)
    }

    pub(super) fn entry_len(&self, path: &str) -> Option<usize> {
        self.entries.get(path).map(|e| e.data.len())
    }

    pub(super) fn stat(&mut self, path: &str) -> Option<(u64, u32, Option<u32>)> {
        let entry = self.entries.get_mut(path)?;
        let sz = entry.data.len() as u64;
        let crc = entry.crc32c();
        Some((sz, crc, entry.mode))
    }

    pub(super) fn set_mode(&mut self, path: &str, mode: u32, mark_dirty: bool) -> bool {
        let Some(entry) = self.entries.get_mut(path) else {
            return false;
        };
        entry.mode = Some(mode & 0o7777);
        if mark_dirty {
            entry.dirty = true;
            self.publish_dvfs_pending_hint();
        }
        true
    }

    pub(super) fn read_range(&mut self, path: &str, offset: usize, dst: &mut [u8]) -> Option<usize> {
        let seq = self.bump_seq();
        let entry = self.entries.get_mut(path)?;
        entry.seq = seq;
        let avail = entry.data.len().saturating_sub(offset);
        let n = avail.min(dst.len());
        if n > 0 {
            dst[..n].copy_from_slice(&entry.data[offset..offset + n]);
        }
        Some(n)
    }

    pub(super) fn insert_new(&mut self, path: &str, data: Vec<u8>, dirty: bool, mode: Option<u32>) {
        let seq = self.bump_seq();
        let new_len = data.len();
        if let Some(old) = self.entries.insert(
            String::from(path),
            CachedFileEntry::new(data, dirty, mode, seq),
        ) {
            self.total_bytes = self.total_bytes.saturating_sub(old.data.len());
        }
        self.total_bytes = self.total_bytes.saturating_add(new_len);
        self.publish_dvfs_pending_hint();
    }

    pub(super) fn write_into_existing(&mut self, path: &str, pos: usize, data: &[u8]) -> bool {
        let Some(end) = pos.checked_add(data.len()) else {
            return false;
        };
        let seq = self.bump_seq();
        let Some(entry) = self.entries.get_mut(path) else {
            return false;
        };
        let old_len = entry.data.len();
        if end > old_len {
            entry.data.resize(end, 0);
            self.total_bytes = self.total_bytes.saturating_add(end - old_len);
        }
        entry.data[pos..end].copy_from_slice(data);
        entry.dirty = true;
        entry.crc_dirty = true;
        entry.seq = seq;
        self.publish_dvfs_pending_hint();
        true
    }

    pub(super) fn truncate_existing(&mut self, path: &str, new_len: usize, force_dirty: bool) -> bool {
        let seq = self.bump_seq();
        let Some(entry) = self.entries.get_mut(path) else {
            return false;
        };
        let old_len = entry.data.len();
        if new_len != old_len {
            entry.data.resize(new_len, 0);
            if new_len > old_len {
                self.total_bytes = self.total_bytes.saturating_add(new_len - old_len);
            } else {
                self.total_bytes = self.total_bytes.saturating_sub(old_len - new_len);
            }
            entry.dirty = true;
            entry.crc_dirty = true;
        } else if force_dirty {
            entry.dirty = true;
        }
        entry.seq = seq;
        self.publish_dvfs_pending_hint();
        true
    }

    pub(super) fn remove(&mut self, path: &str) -> Option<CachedFileEntry> {
        let entry = self.entries.remove(path)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.data.len());
        self.publish_dvfs_pending_hint();
        Some(entry)
    }

    pub(super) fn evict_clean_lru(&mut self, keep_path: Option<&str>) -> bool {
        let victim = self
            .entries
            .iter()
            .filter(|(k, e)| !e.dirty && keep_path != Some(k.as_str()))
            .min_by_key(|(_, e)| e.seq)
            .map(|(k, _)| k.clone());
        if let Some(k) = victim {
            self.remove(&k);
            true
        } else {
            false
        }
    }

    pub(super) fn take_dirty_lru(
        &mut self,
        keep_path: Option<&str>,
    ) -> Option<(String, CachedFileEntry)> {
        let victim = self
            .entries
            .iter()
            .filter(|(k, e)| e.dirty && keep_path != Some(k.as_str()))
            .min_by_key(|(_, e)| e.seq)
            .map(|(k, _)| k.clone())?;
        let entry = self.remove(&victim)?;
        Some((victim, entry))
    }
}

pub(super) static FILE_WRITE_CACHE: SpinLock<FileWriteCache> =
    SpinLock::new(FileWriteCache::new());

/// Clears the kernel file writeback cache between host unit tests.
pub fn clear_write_cache_for_test() {
    FILE_WRITE_CACHE.lock().clear();
}
