use kernel_dino_fs::{
    BLOCK_SIZE, DinoFs, FIRST_DATA_BLOCK, INODE_FILE, SECTORS_PER_BLOCK,
};
use kernel_hal::{BlockDevice, HalError};

struct RamBlockDevice {
    sectors: Vec<[u8; 512]>,
    flushes: u64,
}

impl RamBlockDevice {
    fn new_blocks(blocks: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; blocks * (SECTORS_PER_BLOCK as usize)],
            flushes: 0,
        }
    }
}

impl BlockDevice for RamBlockDevice {
    fn sector_size(&self) -> u32 {
        512
    }

    fn sector_count(&self) -> u64 {
        self.sectors.len() as u64
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::OutOfMemory);
        }
        buf[..512].copy_from_slice(&self.sectors[idx]);
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::OutOfMemory);
        }
        self.sectors[idx].copy_from_slice(&buf[..512]);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), HalError> {
        self.flushes += 1;
        Ok(())
    }
}

#[test]
fn hardlink_cross_dir_nlink_and_remount_persistence() {
    let mut dev = RamBlockDevice::new_blocks(256);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    fs.mkdir(&mut dev, "repo").unwrap();
    fs.mkdir(&mut dev, "repo/.git").unwrap();
    fs.mkdir(&mut dev, "repo/.git/objects").unwrap();
    fs.mkdir(&mut dev, "repo/.git/objects/tmp").unwrap();
    fs.mkdir(&mut dev, "repo/.git/objects/pack").unwrap();

    let src = "repo/.git/objects/tmp/tmp_pack_01";
    let dst1 = "repo/.git/objects/pack/pack-abc123.pack";
    let dst2 = "repo/backup.pack";
    let payload = b"PACK\x00\x00\x00\x02\x00\x00\x00\x01git-object-data";

    fs.write_file(&mut dev, src, payload, 0).unwrap();
    assert_eq!(fs.nlink(src), Some(1));

    fs.link(&mut dev, src, dst1).unwrap();
    let st_src = fs.stat_file_ex(src).unwrap();
    let st_dst1 = fs.stat_file_ex(dst1).unwrap();
    assert_eq!(st_src, st_dst1);
    assert_eq!(st_src.2, INODE_FILE);
    assert_eq!(st_src.3, 2); // nlink == 2
    assert_ne!(st_src.4, 0); // valid inode_id

    fs.link(&mut dev, dst1, dst2).unwrap();
    assert_eq!(fs.nlink(src), Some(3));
    assert_eq!(fs.nlink(dst1), Some(3));
    assert_eq!(fs.nlink(dst2), Some(3));

    // Remount and confirm nlink, inode_id, and payload persist cleanly
    let mut mounted = DinoFs::mount(&mut dev).unwrap();
    assert_eq!(mounted.stat_file_ex(src), mounted.stat_file_ex(dst1));
    assert_eq!(mounted.stat_file_ex(dst1), mounted.stat_file_ex(dst2));
    assert_eq!(mounted.nlink(dst1), Some(3));

    let mut out = [0u8; 64];
    let n = mounted.read_file(&mut dev, dst1, &mut out).unwrap();
    assert_eq!(&out[..n], payload);

    // Unlink original tmp name -> remaining 2 links survive with nlink == 2
    mounted.unlink(&mut dev, src).unwrap();
    assert!(mounted.stat_file(src).is_none());
    assert_eq!(mounted.nlink(dst1), Some(2));
    assert_eq!(mounted.nlink(dst2), Some(2));

    let mounted2 = DinoFs::mount(&mut dev).unwrap();
    assert_eq!(mounted2.nlink(dst1), Some(2));
    assert_eq!(mounted2.nlink(dst2), Some(2));
    let n2 = mounted2.read_file(&mut dev, dst2, &mut out).unwrap();
    assert_eq!(&out[..n2], payload);
}

#[test]
fn hardlink_read_write_append_truncate_and_range_cache_aliasing() {
    let mut dev = RamBlockDevice::new_blocks(256);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    fs.mkdir(&mut dev, "dir_a").unwrap();
    fs.mkdir(&mut dev, "dir_b").unwrap();
    fs.write_file(&mut dev, "dir_a/alpha", b"initial-", 0).unwrap();
    fs.link(&mut dev, "dir_a/alpha", "dir_b/beta").unwrap();

    // Warm read_file_range cache on beta
    let mut slice = [0u8; 16];
    let rn1 = fs.read_file_range(&mut dev, "dir_b/beta", 0, &mut slice).unwrap();
    assert_eq!(&slice[..rn1], b"initial-");

    // Append via beta -> alpha must see appended bytes and invalidated range cache
    fs.append_file(&mut dev, "dir_b/beta", b"aliased-payload!")
        .unwrap();
    let mut buf = [0u8; 64];
    let n_a = fs.read_file(&mut dev, "dir_a/alpha", &mut buf).unwrap();
    assert_eq!(&buf[..n_a], b"initial-aliased-payload!");
    let rn2 = fs
        .read_file_range(&mut dev, "dir_a/alpha", 8, &mut slice)
        .unwrap();
    assert_eq!(&slice[..rn2], b"aliased-payload!");

    // Overwrite via alpha -> beta must reflect new payload & updated range read
    fs.write_file(&mut dev, "dir_a/alpha", b"overwritten-v2", 0)
        .unwrap();
    let n_b = fs.read_file(&mut dev, "dir_b/beta", &mut buf).unwrap();
    assert_eq!(&buf[..n_b], b"overwritten-v2");
    let rn3 = fs
        .read_file_range(&mut dev, "dir_b/beta", 0, &mut slice)
        .unwrap();
    assert_eq!(&slice[..rn3], b"overwritten-v2");

    // Truncate via beta -> alpha sees truncated file
    fs.truncate_file(&mut dev, "dir_b/beta", 11).unwrap();
    let n_a2 = fs.read_file(&mut dev, "dir_a/alpha", &mut buf).unwrap();
    assert_eq!(&buf[..n_a2], b"overwritten");
    assert_eq!(fs.nlink("dir_a/alpha"), Some(2));
    assert_eq!(fs.nlink("dir_b/beta"), Some(2));
}

#[test]
fn hardlink_blocks_retained_until_final_unlink_reaches_nlink_zero() {
    // Tight 8-block data area so reclamation requires blocks to actually become free
    let mut dev = RamBlockDevice::new_blocks(FIRST_DATA_BLOCK as usize + 8);
    let mut fs = DinoFs::format(&mut dev, 1).unwrap();

    let payload_a = vec![0xAAu8; 4 * BLOCK_SIZE];
    let payload_c = vec![0xCCu8; 4 * BLOCK_SIZE];
    let payload_d = vec![0xDDu8; 4 * BLOCK_SIZE];

    fs.write_file(&mut dev, "a.bin", &payload_a, 0).unwrap();
    fs.link(&mut dev, "a.bin", "b.bin").unwrap();
    assert_eq!(fs.nlink("a.bin"), Some(2));

    // Unlink original a.bin -> b.bin keeps nlink == 1 and protects the 4 data blocks!
    fs.unlink(&mut dev, "a.bin").unwrap();
    assert_eq!(fs.nlink("b.bin"), Some(1));

    // Writing c.bin takes the remaining 4 free blocks, leaving b.bin untouched.
    fs.write_file(&mut dev, "c.bin", &payload_c, 0).unwrap();
    let mut check = vec![0u8; 4 * BLOCK_SIZE];
    assert_eq!(fs.read_file(&mut dev, "b.bin", &mut check).unwrap(), payload_a.len());
    assert_eq!(check, payload_a);

    // Unlink final hardlink b.bin -> nlink reaches 0, freeing those 4 blocks for d.bin!
    fs.unlink(&mut dev, "b.bin").unwrap();
    fs.write_file(&mut dev, "d.bin", &payload_d, 0)
        .expect("reclaiming blocks after final hardlink unlink must succeed");
    assert_eq!(fs.read_file(&mut dev, "d.bin", &mut check).unwrap(), payload_d.len());
    assert_eq!(check, payload_d);
    assert_eq!(fs.read_file(&mut dev, "c.bin", &mut check).unwrap(), payload_c.len());
    assert_eq!(check, payload_c);
}

#[test]
fn hardlink_atomic_replace_rename_and_posix_same_inode_rename() {
    let mut dev = RamBlockDevice::new_blocks(256);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    fs.write_file(&mut dev, "orig", b"version-1", 0).unwrap();
    fs.link(&mut dev, "orig", "alias").unwrap();

    // POSIX rename(orig, alias) on same inode is a no-op keeping both links & nlink == 2
    fs.rename(&mut dev, "orig", "alias").unwrap();
    assert_eq!(fs.nlink("orig"), Some(2));
    assert_eq!(fs.nlink("alias"), Some(2));

    // Atomic replace of `alias` with `new_tmp`: `orig` stays intact with nlink == 1!
    fs.write_file(&mut dev, "new_tmp", b"version-2", 0).unwrap();
    fs.rename(&mut dev, "new_tmp", "alias").unwrap();
    assert!(fs.stat_file("new_tmp").is_none());
    assert_eq!(fs.nlink("orig"), Some(1));
    assert_eq!(fs.nlink("alias"), Some(1));

    let mut out = [0u8; 32];
    let n_orig = fs.read_file(&mut dev, "orig", &mut out).unwrap();
    assert_eq!(&out[..n_orig], b"version-1");
    let n_alias = fs.read_file(&mut dev, "alias", &mut out).unwrap();
    assert_eq!(&out[..n_alias], b"version-2");
}

#[test]
fn hardlink_error_cases_and_legacy_zero_nlink_upgrade() {
    let mut dev = RamBlockDevice::new_blocks(256);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    fs.mkdir(&mut dev, "dir1").unwrap();
    fs.write_file(&mut dev, "file1", b"data1", 0).unwrap();
    fs.write_file(&mut dev, "existing", b"data2", 0).unwrap();

    // AlreadyExists -> HalError::AlreadyMapped
    assert_eq!(fs.link(&mut dev, "file1", "existing"), Err(HalError::AlreadyMapped));
    assert_eq!(fs.link(&mut dev, "file1", "file1"), Err(HalError::AlreadyMapped));
    assert_eq!(fs.link(&mut dev, "file1", "dir1"), Err(HalError::AlreadyMapped));

    // Directory hardlink rejection -> HalError::Unsupported
    assert_eq!(fs.link(&mut dev, "dir1", "dir1_link"), Err(HalError::Unsupported));

    // Missing source / missing parent -> HalError::NotMapped
    assert_eq!(fs.link(&mut dev, "missing", "dst"), Err(HalError::NotMapped));
    assert_eq!(
        fs.link(&mut dev, "file1", "missing_dir/dst"),
        Err(HalError::NotMapped)
    );

    // Non-directory ancestor -> HalError::Unsupported
    assert_eq!(
        fs.link(&mut dev, "file1", "existing/child"),
        Err(HalError::Unsupported)
    );

    // Invalid paths -> HalError::InvalidAlignment
    assert_eq!(fs.link(&mut dev, "file1", ""), Err(HalError::InvalidAlignment));
    assert_eq!(
        fs.link(&mut dev, "file1", "../escape"),
        Err(HalError::InvalidAlignment)
    );

    // Legacy offline-packed inode (`nlink == 0, inode_id == 0`) upgrades cleanly on link()
    let idx = fs
        .inodes
        .iter()
        .position(|i| i.in_use != 0 && i.name_str() == "file1")
        .unwrap();
    fs.inodes[idx].nlink = 0;
    fs.inodes[idx].inode_id = 0;
    assert_eq!(fs.nlink("file1"), Some(1));

    fs.link(&mut dev, "file1", "dir1/file1_hl").unwrap();
    assert_eq!(fs.nlink("file1"), Some(2));
    assert_eq!(fs.nlink("dir1/file1_hl"), Some(2));
    assert_ne!(fs.stat_file_ex("file1").unwrap().4, 0);
}

#[test]
fn hardlink_persists_across_extended_inode_table_slots() {
    let mut dev = RamBlockDevice::new_blocks(2048);
    let mut fs = DinoFs::format(&mut dev, 4).unwrap();

    fs.mkdir(&mut dev, "ext").unwrap();
    for i in 0..135usize {
        fs.write_file(&mut dev, &format!("ext/f_{i:03}"), b"x", 0)
            .unwrap();
    }

    // Slot > 128 lives in ext_meta_block!
    fs.link(&mut dev, "ext/f_134", "ext/f_134_hl").unwrap();
    assert_eq!(fs.nlink("ext/f_134"), Some(2));
    assert_eq!(fs.nlink("ext/f_134_hl"), Some(2));

    let mut mounted = DinoFs::mount(&mut dev).unwrap();
    assert_eq!(mounted.nlink("ext/f_134"), Some(2));
    assert_eq!(mounted.nlink("ext/f_134_hl"), Some(2));
    mounted.unlink(&mut dev, "ext/f_134").unwrap();
    assert_eq!(mounted.nlink("ext/f_134_hl"), Some(1));

    let mounted2 = DinoFs::mount(&mut dev).unwrap();
    assert_eq!(mounted2.nlink("ext/f_134_hl"), Some(1));
    let mut out = [0u8; 8];
    let n = mounted2.read_file(&mut dev, "ext/f_134_hl", &mut out).unwrap();
    assert_eq!(&out[..n], b"x");
}
