use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use kernel_dino_fs::aead::{
    self, Poly1305, chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, poly1305_key_gen,
    poly1305_mac,
};
use kernel_dino_fs::{
    BLOCK_SIZE, DINOFS_VERSION, DinoFs, FIRST_DATA_BLOCK, INODE_FILE, MAX_NAME_LEN,
    META_SLOT_A_BLOCK, META_SLOT_B_BLOCK, SECTORS_PER_BLOCK, SUPERBLOCK_A_LBA, build_aead_nonce,
    clear_fbe_cipher, clear_volume_key, crc32c, set_fbe_cipher, set_volume_key,
};
use kernel_hal::{BlockDevice, HalError};

static FBE_TEST_LOCK: Mutex<()> = Mutex::new(());
static VAULT_LOCKED: AtomicBool = AtomicBool::new(false);

struct FbeGuard;
impl Drop for FbeGuard {
    fn drop(&mut self) {
        clear_fbe_cipher();
        VAULT_LOCKED.store(false, AtomicOrdering::Release);
        clear_volume_key();
    }
}

fn mock_fbe_cipher(
    class: u8,
    owner_id: u16,
    file_nonce: u64,
    buf: &mut [u8],
) -> Result<(), HalError> {
    if class == 4 && VAULT_LOCKED.load(AtomicOrdering::Acquire) {
        return Err(HalError::Unsupported);
    }
    let mut key = [0x42u8; 32];
    key[0] = class;
    key[1..3].copy_from_slice(&owner_id.to_le_bytes());
    let mut nonce = [0u8; 12];
    nonce[0] = class;
    nonce[1..3].copy_from_slice(&owner_id.to_le_bytes());
    nonce[4..12].copy_from_slice(&file_nonce.to_le_bytes());
    aead::chacha20_xor(&key, 1, &nonce, buf);
    Ok(())
}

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

    fn flip_byte_in_block(&mut self, block: u64, offset_in_block: usize) {
        let lba = (block * SECTORS_PER_BLOCK) as usize + (offset_in_block / 512);
        let off = offset_in_block % 512;
        self.sectors[lba][off] ^= 0x80;
    }

    fn corrupt_sector(&mut self, lba: u64) {
        self.sectors[lba as usize][16] ^= 0xFF;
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
fn rfc8439_poly1305_test_vector() {
    let key: [u8; 32] = [
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06,
        0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49,
        0xf5, 0x1b,
    ];
    let msg = b"Cryptographic Forum Research Group";
    let expected: [u8; 16] = [
        0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27,
        0xa9,
    ];
    assert_eq!(poly1305_mac(&key, msg), expected);

    // Verify streaming byte-by-byte produces the exact same tag
    let mut streaming = Poly1305::new(&key);
    for chunk in msg.chunks(3) {
        streaming.update(chunk);
    }
    assert_eq!(streaming.finalize(), expected);
}

#[test]
fn rfc8439_poly1305_keygen_test_vector() {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = 0x80 + i as u8;
    }
    let nonce: [u8; 12] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    ];
    let expected_otk: [u8; 32] = [
        0x8a, 0xd5, 0xa0, 0x8b, 0x90, 0x5f, 0x81, 0xcc, 0x81, 0x50, 0x40, 0x27, 0x4a, 0xb2, 0x94,
        0x71, 0xa8, 0x33, 0xb6, 0x37, 0xe3, 0xfd, 0x0d, 0xa5, 0x08, 0xdb, 0xb8, 0xe2, 0xfd, 0xd1,
        0xa6, 0x46,
    ];
    assert_eq!(poly1305_key_gen(&key, &nonce), expected_otk);
}

#[test]
fn rfc8439_aead_chacha20_poly1305_test_vector() {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = 0x80 + i as u8;
    }
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_tag: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];

    let mut buf = *plaintext;
    let tag = chacha20_poly1305_encrypt(&key, &nonce, &aad, &mut buf);
    assert_eq!(tag, expected_tag);

    // Tamper 1 bit -> must fail
    buf[10] ^= 0x01;
    assert!(!chacha20_poly1305_decrypt(&key, &nonce, &aad, &mut buf, &tag));
    buf[10] ^= 0x01;

    // Valid decrypt restores original plaintext
    assert!(chacha20_poly1305_decrypt(&key, &nonce, &aad, &mut buf, &tag));
    assert_eq!(&buf, plaintext);
}

#[test]
fn format_and_mount_persistence_and_long_paths_256_inodes() {
    let _lock = FBE_TEST_LOCK.lock().unwrap();
    let _guard = FbeGuard;
    let mut dev = RamBlockDevice::new_blocks(256);
    let mut fs = DinoFs::format(&mut dev, 4).expect("format failed");
    assert_eq!(fs.sb.version, DINOFS_VERSION);
    assert_eq!(fs.sb.active_meta_block, META_SLOT_A_BLOCK);
    assert_eq!(fs.sb.next_free_block, FIRST_DATA_BLOCK);
    assert!(dev.flushes >= 2);

    // Test 80-byte path (> old 48-byte cap, within new 96-byte MAX_NAME_LEN)
    let long_path = "users/geramy/projects/dinoforge-os/kernel/subsystems/storage/manifest_v3.toml";
    assert!(long_path.len() > 48 && long_path.len() <= MAX_NAME_LEN);
    let payload = b"DinoFS v3 hierarchical persistent storage!";
    fs.write_file(&mut dev, long_path, payload, 0)
        .expect("write failed");

    let mounted = DinoFs::mount(&mut dev).expect("mount failed");
    assert_eq!(mounted.sb.generation, 2);
    assert_eq!(mounted.sb.active_meta_block, META_SLOT_B_BLOCK);
    assert_eq!(mounted.sb.alloc_groups, 4);

    let (sz, crc, kind) = mounted.stat_file(long_path).expect("stat failed");
    assert_eq!(sz, payload.len() as u64);
    assert_eq!(crc, crc32c(payload));
    assert_eq!(kind, INODE_FILE);

    let mut out = vec![0u8; payload.len()];
    let n = mounted.read_file(&mut dev, long_path, &mut out).unwrap();
    assert_eq!(&out[..n], payload);
}

#[test]
fn dual_superblock_crash_recovery_falls_back_to_prior_generation() {
    let _lock = FBE_TEST_LOCK.lock().unwrap();
    let _guard = FbeGuard;
    let mut dev = RamBlockDevice::new_blocks(128);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    // Gen 2 -> written to SUPERBLOCK_B_LBA
    fs.write_file(&mut dev, "state.txt", b"generation-2", 0).unwrap();
    assert_eq!(fs.sb.generation, 2);
    // Gen 3 -> written to SUPERBLOCK_A_LBA
    fs.write_file(&mut dev, "state.txt", b"generation-3", 0).unwrap();
    assert_eq!(fs.sb.generation, 3);

    // Simulate torn write corrupting SUPERBLOCK_A_LBA (gen 3)!
    dev.corrupt_sector(SUPERBLOCK_A_LBA);

    // Mount MUST cleanly recover generation 2 from SUPERBLOCK_B_LBA + its untouched CoW metadata!
    let recovered = DinoFs::mount(&mut dev).expect("dual-SB recovery failed");
    assert_eq!(recovered.sb.generation, 2);
    let mut buf = [0u8; 32];
    let n = recovered.read_file(&mut dev, "state.txt", &mut buf).unwrap();
    assert_eq!(&buf[..n], b"generation-2");
}

#[test]
fn multi_block_and_non_contiguous_multi_extent_io() {
    let _lock = FBE_TEST_LOCK.lock().unwrap();
    let _guard = FbeGuard;
    // FIRST_DATA_BLOCK (34) + 18 data blocks = 52 blocks total
    let mut dev = RamBlockDevice::new_blocks(FIRST_DATA_BLOCK as usize + 18);
    let mut fs = DinoFs::format(&mut dev, 2).expect("format failed");

    let big: Vec<u8> = (0..14_000usize).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
    fs.write_file(&mut dev, "volumes/nvme0/weights.bin", &big, 1)
        .expect("write >12KiB failed");

    let mut read_back = vec![0u8; big.len()];
    let n = fs
        .read_file(&mut dev, "volumes/nvme0/weights.bin", &mut read_back)
        .expect("read >12KiB failed");
    assert_eq!(n, big.len());
    assert_eq!(read_back, big);

    let mut slice_buf = [0u8; 500];
    let rn = fs
        .read_file_range(&mut dev, "volumes/nvme0/weights.bin", 3900, &mut slice_buf)
        .expect("range read failed");
    assert_eq!(rn, 500);
    assert_eq!(&slice_buf[..], &big[3900..4400]);

    let chunk_4b = vec![0xAAu8; 4 * BLOCK_SIZE];
    let chunk_3b = vec![0xBBu8; 3 * BLOCK_SIZE];
    fs.write_file(&mut dev, "frag_a", &chunk_4b, 0).unwrap();
    fs.write_file(&mut dev, "frag_b", &chunk_3b, 0).unwrap();
    fs.write_file(&mut dev, "frag_c", &chunk_3b, 0).unwrap();
    fs.unlink(&mut dev, "volumes/nvme0/weights.bin").unwrap();
    fs.unlink(&mut dev, "frag_b").unwrap();

    let multi: Vec<u8> = (0..36_000usize).map(|i| ((i * 17 + 3) & 0xff) as u8).collect();
    fs.write_file(&mut dev, "volumes/nvme0/model.gguf", &multi, 0)
        .expect("multi-extent write failed");

    let ino = fs
        .inodes
        .iter()
        .find(|i| i.in_use != 0 && i.name_str() == "volumes/nvme0/model.gguf")
        .unwrap();
    assert!(ino.extent_count() >= 2);

    let mut multi_out = vec![0u8; multi.len()];
    let mn = fs
        .read_file(&mut dev, "volumes/nvme0/model.gguf", &mut multi_out)
        .expect("multi-extent read failed");
    assert_eq!(mn, multi.len());
    assert_eq!(multi_out, multi);

    let mut cross = [0u8; 256];
    let cn = fs
        .read_file_range(
            &mut dev,
            "volumes/nvme0/model.gguf",
            4 * BLOCK_SIZE - 100,
            &mut cross,
        )
        .expect("cross-extent range read failed");
    assert_eq!(cn, 256);
    assert_eq!(
        &cross[..],
        &multi[4 * BLOCK_SIZE - 100..4 * BLOCK_SIZE + 156]
    );
}

#[test]
fn real_snapshot_pins_extents_and_restores_after_overwrite_unlink_and_reclamation() {
    let _lock = FBE_TEST_LOCK.lock().unwrap();
    let _guard = FbeGuard;
    // Tight disk to force CoW block reclamation AFTER snapshot creation!
    let mut dev = RamBlockDevice::new_blocks(FIRST_DATA_BLOCK as usize + 30);
    let mut fs = DinoFs::format(&mut dev, 4).unwrap();

    let alpha_v1 = vec![0x11u8; 2 * BLOCK_SIZE];
    let beta_v1 = b"original-beta-contents";
    fs.write_file(&mut dev, "alpha.bin", &alpha_v1, 0).unwrap();
    fs.write_file(&mut dev, "beta.txt", beta_v1, 0).unwrap();

    let snap_gen = fs
        .create_snapshot(&mut dev, "pre-upgrade")
        .expect("create_snapshot failed");
    assert_eq!(snap_gen, fs.sb.generation);
    assert_eq!(fs.sb.snapshot_count, 1);

    // Overwrite alpha, unlink beta, and write new data forcing reclamation!
    let alpha_v2 = vec![0x99u8; 2 * BLOCK_SIZE];
    fs.write_file(&mut dev, "alpha.bin", &alpha_v2, 0).unwrap();
    fs.unlink(&mut dev, "beta.txt").unwrap();
    fs.write_file(&mut dev, "gamma.bin", &vec![0x77u8; 4 * BLOCK_SIZE], 0)
        .unwrap();
    fs.unlink(&mut dev, "gamma.bin").unwrap();
    // Force allocation pass that must NOT reclaim snapshot-pinned blocks of alpha_v1/beta_v1!
    fs.write_file(&mut dev, "delta.bin", &vec![0x55u8; 4 * BLOCK_SIZE], 0)
        .unwrap();

    // Remount from raw disk, restore snapshot, and verify exact v1 files returned intact!
    let mut mounted = DinoFs::mount(&mut dev).unwrap();
    assert_eq!(mounted.sb.snapshot_count, 1);
    mounted
        .restore_snapshot(&mut dev, "pre-upgrade")
        .expect("restore_snapshot failed");

    let mut got_alpha = vec![0u8; alpha_v1.len()];
    let na = mounted
        .read_file(&mut dev, "alpha.bin", &mut got_alpha)
        .expect("read restored alpha");
    assert_eq!(na, alpha_v1.len());
    assert_eq!(got_alpha, alpha_v1);

    let mut got_beta = [0u8; 64];
    let nb = mounted
        .read_file(&mut dev, "beta.txt", &mut got_beta)
        .expect("read restored beta");
    assert_eq!(&got_beta[..nb], beta_v1);
    assert!(mounted.stat_file("delta.bin").is_none());

    // Delete snapshot releases pins cleanly
    mounted
        .delete_snapshot(&mut dev, "pre-upgrade")
        .expect("delete_snapshot failed");
    assert_eq!(mounted.sb.snapshot_count, 0);
    assert_eq!(mounted.pinned_extent_count(), 0);
}

#[test]
fn nonce_uniqueness_across_block_reclamation_and_volume_key_binding() {
    let _lock = FBE_TEST_LOCK.lock().unwrap();
    let _guard = FbeGuard;
    set_fbe_cipher(mock_fbe_cipher);
    set_volume_key([0x7Au8; 32]);

    // Tiny data area (4 blocks) so unlinking + rewriting reuses the EXACT same physical block!
    let mut dev = RamBlockDevice::new_blocks(FIRST_DATA_BLOCK as usize + 8);
    let mut fs = DinoFs::format(&mut dev, 1).unwrap();

    let p1 = vec![0x41u8; 4 * BLOCK_SIZE];
    fs.write_file(&mut dev, "users/geramy/vault/reclaim.bin", &p1, 0)
        .unwrap();
    let ino1 = fs
        .inodes
        .iter()
        .find(|i| i.in_use != 0 && i.name_str() == "users/geramy/vault/reclaim.bin")
        .copied()
        .unwrap();
    let nonce1 = build_aead_nonce(
        ino1.protection_class,
        ino1.owner_id,
        ino1.start_block(),
        ino1.write_epoch,
    );

    // Fill remaining 4 blocks, unlink first file, then write again -> MUST reclaim start_block!
    fs.write_file(&mut dev, "filler.bin", &vec![0x01u8; 4 * BLOCK_SIZE], 0)
        .unwrap();
    fs.unlink(&mut dev, "users/geramy/vault/reclaim.bin")
        .unwrap();
    fs.write_file(&mut dev, "users/geramy/vault/reclaim.bin", &p1, 0)
        .unwrap();
    let ino2 = fs
        .inodes
        .iter()
        .find(|i| i.in_use != 0 && i.name_str() == "users/geramy/vault/reclaim.bin")
        .copied()
        .unwrap();
    assert_eq!(ino1.start_block(), ino2.start_block());
    assert!(ino2.write_epoch > ino1.write_epoch);

    let nonce2 = build_aead_nonce(
        ino2.protection_class,
        ino2.owner_id,
        ino2.start_block(),
        ino2.write_epoch,
    );
    // Same physical block, same path, same protection class -> STRICTLY DIFFERENT nonce & tag!
    assert_ne!(nonce1, nonce2);
    assert_ne!(ino1.aead_tag, ino2.aead_tag);

    // Changing volume key causes AEAD authentication to reject!
    set_volume_key([0x99u8; 32]);
    let mut out = vec![0u8; p1.len()];
    assert_eq!(
        fs.read_file(&mut dev, "users/geramy/vault/reclaim.bin", &mut out),
        Err(HalError::Unsupported)
    );
}

#[test]
fn authenticated_read_file_range_rejects_tampering_and_zeroizes_output() {
    let _lock = FBE_TEST_LOCK.lock().unwrap();
    let _guard = FbeGuard;
    set_fbe_cipher(mock_fbe_cipher);

    let mut dev = RamBlockDevice::new_blocks(128);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    let secret: Vec<u8> = (0..10_000usize).map(|i| (i & 0xFF) as u8).collect();
    fs.write_file(&mut dev, "users/geramy/vault/keys.sec", &secret, 0)
        .expect("vault write failed");

    let ino = fs
        .inodes
        .iter()
        .find(|i| i.in_use != 0 && i.name_str() == "users/geramy/vault/keys.sec")
        .copied()
        .unwrap();
    let blk0 = ino.logical_to_physical(0).unwrap();
    let blk2 = ino.logical_to_physical(2).unwrap();

    // Valid range read works
    let mut slice = [0u8; 256];
    let n = fs
        .read_file_range(&mut dev, "users/geramy/vault/keys.sec", 4000, &mut slice)
        .expect("valid range read");
    assert_eq!(n, 256);
    assert_eq!(&slice[..], &secret[4000..4256]);

    // Tamper 1 bit in block 2 (OUTSIDE the range read of block 0!) -> MUST reject & zeroize!
    dev.flip_byte_in_block(blk2, 10);
    let mut out = [0xAAu8; 128];
    assert_eq!(
        fs.read_file_range(&mut dev, "users/geramy/vault/keys.sec", 0, &mut out),
        Err(HalError::Unsupported)
    );
    assert!(out.iter().all(|&b| b == 0));

    // Restore block 2, tamper block 0 -> full read_file also rejects & zeroizes
    dev.flip_byte_in_block(blk2, 10);
    dev.flip_byte_in_block(blk0, 12);
    let mut full = vec![0xFFu8; secret.len()];
    assert_eq!(
        fs.read_file(&mut dev, "users/geramy/vault/keys.sec", &mut full),
        Err(HalError::Unsupported)
    );
    assert!(full.iter().all(|&b| b == 0));

    // Restore block 0 -> succeeds again
    dev.flip_byte_in_block(blk0, 12);
    let n2 = fs
        .read_file(&mut dev, "users/geramy/vault/keys.sec", &mut full)
        .unwrap();
    assert_eq!(n2, secret.len());
    assert_eq!(full, secret);
}

#[test]
fn append_truncate_list_dir_and_hierarchy_validation() {
    let _lock = FBE_TEST_LOCK.lock().unwrap();
    let _guard = FbeGuard;
    let mut dev = RamBlockDevice::new_blocks(128);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    fs.mkdir(&mut dev, "apps").unwrap();
    fs.mkdir(&mut dev, "apps/shell").unwrap();
    fs.write_file(&mut dev, "apps/shell/log.txt", b"hello", 0)
        .unwrap();
    // Cannot create child beneath a regular file!
    assert_eq!(
        fs.write_file(&mut dev, "apps/shell/log.txt/child", b"bad", 0),
        Err(HalError::Unsupported)
    );
    assert_eq!(
        fs.mkdir(&mut dev, "apps/shell/log.txt/sub"),
        Err(HalError::Unsupported)
    );

    // Append & truncate
    fs.append_file(&mut dev, "apps/shell/log.txt", b" world!")
        .expect("append");
    let mut buf = [0u8; 32];
    let n = fs.read_file(&mut dev, "apps/shell/log.txt", &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello world!");

    fs.truncate_file(&mut dev, "apps/shell/log.txt", 5)
        .expect("truncate shrink");
    let n2 = fs.read_file(&mut dev, "apps/shell/log.txt", &mut buf).unwrap();
    assert_eq!(&buf[..n2], b"hello");

    fs.truncate_file(&mut dev, "apps/shell/log.txt", 8)
        .expect("truncate zero-extend");
    let n3 = fs.read_file(&mut dev, "apps/shell/log.txt", &mut buf).unwrap();
    assert_eq!(&buf[..n3], b"hello\0\0\0");

    // list_dir lists direct children and rejects regular files
    fs.write_file(&mut dev, "apps/editor/cfg.toml", b"k=1", 0)
        .unwrap();
    let mut listing = [0u8; 256];
    let ln = fs.list_dir("apps", &mut listing).expect("list_dir apps");
    let text = core::str::from_utf8(&listing[..ln]).unwrap();
    assert!(text.contains("shell\n"));
    assert!(text.contains("editor\n"));
    assert!(!text.contains("log.txt"));
    assert_eq!(
        fs.list_dir("apps/shell/log.txt", &mut listing),
        Err(HalError::Unsupported)
    );
}

#[test]
fn mkdir_rename_unlink_clone_and_vault_lock() {
    let _lock = FBE_TEST_LOCK.lock().unwrap();
    let _guard = FbeGuard;
    set_fbe_cipher(mock_fbe_cipher);

    let mut dev = RamBlockDevice::new_blocks(128);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    fs.mkdir(&mut dev, "apps/hello-app").expect("mkdir failed");
    fs.write_file(&mut dev, "apps/hello-app/config.toml", b"port=8080", 0)
        .unwrap();
    assert_eq!(
        fs.unlink(&mut dev, "apps/hello-app"),
        Err(HalError::AlreadyMapped)
    );
    fs.rename(&mut dev, "apps/hello-app", "apps/dino-app")
        .unwrap();
    fs.clone_file(
        &mut dev,
        "apps/dino-app/config.toml",
        "apps/dino-app/config.bak",
    )
    .unwrap();

    // Vault lock/unlock test
    VAULT_LOCKED.store(false, AtomicOrdering::Release);
    fs.write_file(&mut dev, "users/geramy/vault/seed.bin", b"secret-seed", 0)
        .unwrap();
    VAULT_LOCKED.store(true, AtomicOrdering::Release);
    let mut out = [0u8; 64];
    assert_eq!(
        fs.read_file(&mut dev, "users/geramy/vault/seed.bin", &mut out),
        Err(HalError::Unsupported)
    );
    VAULT_LOCKED.store(false, AtomicOrdering::Release);
    let n = fs
        .read_file(&mut dev, "users/geramy/vault/seed.bin", &mut out)
        .unwrap();
    assert_eq!(&out[..n], b"secret-seed");
}
