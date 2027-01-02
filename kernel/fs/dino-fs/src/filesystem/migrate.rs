//! Resumable migration of offline-packed protected files to live FBE.

use alloc::{string::String, vec, vec::Vec};
use kernel_hal::{BlockDevice, HalError};

use super::DinoFs;
use crate::crypto::{clear_fbe_cipher, set_fbe_cipher};
use crate::layout::INODE_FILE;

/// Re-encrypts protected files that were packed before the live FBE cipher was available.
///
/// Each inode is checked independently. A reboot after any CoW commit can therefore resume
/// migration without treating the already-encrypted first inode as proof that all are complete.
/// Files that fail either read or write remain untouched for a later boot. The live cipher is
/// restored before every write and remains active when this function returns. Call this only
/// during boot, before other threads can access the filesystem: the cipher is global.
pub fn migrate_offline_fbe_files<B: BlockDevice>(
    fs: &mut DinoFs,
    blk: &mut B,
    live_cipher: fn(u8, u16, u64, &mut [u8]) -> Result<(), HalError>,
) -> usize {
    let targets: Vec<(String, usize, u32, Option<u32>)> = fs
        .inodes
        .iter()
        .filter(|ino| {
            ino.in_use != 0
                && ino.kind == INODE_FILE
                && ino.protection_class != 0
                && ino.size_bytes > 0
                && ino.size_bytes <= 4 * 1024 * 1024
        })
        .map(|ino| {
            (
                String::from(ino.name_str()),
                ino.size_bytes as usize,
                ino.alloc_group as u32,
                ino.explicit_posix_mode(),
            )
        })
        .collect();

    set_fbe_cipher(live_cipher);
    let mut migrated = 0usize;
    for (name, size, alloc_group, mode) in targets {
        let mut data = vec![0u8; size];
        if fs.read_file(blk, &name, &mut data).is_ok() {
            continue;
        }

        clear_fbe_cipher();
        let plain_read = fs.read_file(blk, &name, &mut data);
        set_fbe_cipher(live_cipher);
        let Ok(n) = plain_read else {
            continue;
        };

        data.truncate(n);
        if fs
            .write_file_with_mode(blk, &name, &data, alloc_group, mode)
            .is_ok()
        {
            migrated += 1;
        }
    }
    migrated
}
