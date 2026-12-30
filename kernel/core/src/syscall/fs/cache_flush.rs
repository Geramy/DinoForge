//! Writeback cache flush, LRU eviction, and mount-generation synchronization helpers.

use super::fs_io::{fs_mount_tag, with_fs_blk};
use super::write_cache::{
    FILE_WRITE_CACHE, WRITE_CACHE_MAX_FILES, WRITE_CACHE_MAX_TOTAL_BYTES,
};
use alloc::string::String;
use alloc::vec::Vec;
use kernel_hal::{HalError, PlatformDevices};

#[inline]
pub(crate) fn sync_write_cache_mount() {
    let (fs_ptr, fs_gen) = fs_mount_tag();
    FILE_WRITE_CACHE.lock().sync_mount(fs_ptr, fs_gen);
}

fn flush_single_to_dinofs<P: PlatformDevices>(
    path: &str,
    data: &[u8],
    explicit_mode: Option<u32>,
) -> Result<(), HalError> {
    kernel_driver_kit::power_crtp::record_driver_activity(
        kernel_driver_kit::power_crtp::ClockDomain::Storage,
        data.len().min(u32::MAX as usize) as u32,
        1,
    );
    with_fs_blk::<P, _>(0, |fs_opt, blk_opt| {
        let Some(fs) = fs_opt else {
            return Err(HalError::NotMapped);
        };
        let Some(blk) = blk_opt else {
            return Err(HalError::NotMapped);
        };
        let alloc_group = fs
            .inodes
            .iter()
            .find(|i| i.in_use != 0 && i.name_str() == path)
            .map(|i| i.alloc_group as u32)
            .unwrap_or(0);
        fs.write_file_with_mode(blk, path, data, alloc_group, explicit_mode)
    })
}

pub(crate) fn make_cache_room<P: PlatformDevices>(
    keep_path: Option<&str>,
    needed_extra: usize,
    need_new_slot: bool,
) -> Result<(), HalError> {
    loop {
        let (fs_ptr, fs_gen) = fs_mount_tag();
        let victim = {
            let mut cache = FILE_WRITE_CACHE.lock();
            cache.sync_mount(fs_ptr, fs_gen);
            loop {
                let slots_ok = !need_new_slot || cache.entries.len() < WRITE_CACHE_MAX_FILES;
                let bytes_ok =
                    cache.total_bytes.saturating_add(needed_extra) <= WRITE_CACHE_MAX_TOTAL_BYTES;
                if slots_ok && bytes_ok {
                    return Ok(());
                }
                if !cache.evict_clean_lru(keep_path) {
                    break;
                }
            }
            cache.take_dirty_lru(keep_path)
        };
        let Some((victim_path, victim_entry)) = victim else {
            return Err(HalError::OutOfMemory);
        };
        if let Err(e) =
            flush_single_to_dinofs::<P>(&victim_path, &victim_entry.data, victim_entry.mode)
        {
            let mut cache = FILE_WRITE_CACHE.lock();
            cache.total_bytes = cache.total_bytes.saturating_add(victim_entry.data.len());
            cache.entries.insert(victim_path, victim_entry);
            return Err(e);
        }
        // Keep `last_known_gen` in sync after successful flush.
        sync_write_cache_mount();
    }
}

pub(crate) fn flush_path_from_cache<P: PlatformDevices>(
    path: &str,
    remove_entry: bool,
) -> Result<(), HalError> {
    let (fs_ptr, fs_gen) = fs_mount_tag();
    let taken = {
        let mut cache = FILE_WRITE_CACHE.lock();
        cache.sync_mount(fs_ptr, fs_gen);
        let Some(entry) = cache.entries.get(path) else {
            return Ok(());
        };
        if !entry.dirty {
            if remove_entry {
                cache.remove(path);
            }
            return Ok(());
        }
        cache.remove(path)
    };
    let Some(entry) = taken else {
        return Ok(());
    };
    if let Err(e) = flush_single_to_dinofs::<P>(path, &entry.data, entry.mode) {
        let mut cache = FILE_WRITE_CACHE.lock();
        cache.total_bytes = cache.total_bytes.saturating_add(entry.data.len());
        cache.entries.insert(String::from(path), entry);
        return Err(e);
    }
    sync_write_cache_mount();
    Ok(())
}

pub(crate) fn flush_prefix_from_cache<P: PlatformDevices>(prefix: &str) -> Result<(), HalError> {
    let (fs_ptr, fs_gen) = fs_mount_tag();
    let keys: Vec<String> = {
        let mut cache = FILE_WRITE_CACHE.lock();
        cache.sync_mount(fs_ptr, fs_gen);
        cache
            .entries
            .keys()
            .filter(|k| {
                k.as_str() == prefix
                    || (k.len() > prefix.len()
                        && k.starts_with(prefix)
                        && k.as_bytes()[prefix.len()] == b'/')
            })
            .cloned()
            .collect()
    };
    for key in keys {
        flush_path_from_cache::<P>(&key, true)?;
    }
    Ok(())
}

/// Flushes any dirty cached writeback state for `path` into `DinoFs` before external subsystems
/// (`VmoMapFile`, `TaskSpawn*`, `DmaFileToGpu`) inspect `DinoFs` directly.
pub(crate) fn flush_path_for_external<P: PlatformDevices>(path: &str) -> Result<(), HalError> {
    flush_path_from_cache::<P>(path, false)
}

pub(crate) fn flush_all_dirty_from_cache<P: PlatformDevices>() -> Result<(), HalError> {
    let (fs_ptr, fs_gen) = fs_mount_tag();
    let keys: Vec<String> = {
        let mut cache = FILE_WRITE_CACHE.lock();
        cache.sync_mount(fs_ptr, fs_gen);
        cache
            .entries
            .iter()
            .filter(|(_, e)| e.dirty)
            .map(|(k, _)| k.clone())
            .collect()
    };
    for key in keys {
        flush_path_from_cache::<P>(&key, true)?;
    }
    Ok(())
}
