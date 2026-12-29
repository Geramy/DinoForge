use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use kernel_dino_fs::aead;
use kernel_dino_fs::{
    BLOCK_SIZE, DinoCrc32cStream, DinoFs, FIRST_DATA_BLOCK, SECTORS_PER_BLOCK, clear_fbe_cipher,
    crc32c, set_fbe_cipher,
};
use kernel_hal::{BlockDevice, HalError};

static FBE_LOCK: Mutex<()> = Mutex::new(());
static VAULT_LOCKED: AtomicBool = AtomicBool::new(false);

struct FbeGuard;
impl Drop for FbeGuard {
    fn drop(&mut self) {
        clear_fbe_cipher();
        VAULT_LOCKED.store(false, AtomicOrdering::Release);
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
    let mut key = [0x53u8; 32];
    key[0] = class;
    key[1..3].copy_from_slice(&owner_id.to_le_bytes());
    let mut nonce = [0u8; 12];
    nonce[0] = class;
    nonce[1..3].copy_from_slice(&owner_id.to_le_bytes());
    nonce[4..12].copy_from_slice(&file_nonce.to_le_bytes());
    aead::chacha20_xor(&key, 1, &nonce, buf);
    Ok(())
}

struct CountingBlockDevice {
    sectors: Vec<[u8; 512]>,
    sector_reads: u64,
}

impl CountingBlockDevice {
    fn new_blocks(blocks: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; blocks * (SECTORS_PER_BLOCK as usize)],
            sector_reads: 0,
        }
    }
}

impl BlockDevice for CountingBlockDevice {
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
        self.sector_reads += 1;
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
}

#[test]
fn file_extent_plan_resolves_multi_extent_lbas_and_runs_zero_copy() {
    let _lock = FBE_LOCK.lock().unwrap();
    let _guard = FbeGuard;

    let mut dev = CountingBlockDevice::new_blocks(FIRST_DATA_BLOCK as usize + 20);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    fs.mkdir(&mut dev, "apps").unwrap();
    fs.write_file(&mut dev, "apps/a", &vec![0x11u8; 3 * BLOCK_SIZE], 0)
        .unwrap();
    fs.write_file(&mut dev, "apps/b", &vec![0x22u8; 2 * BLOCK_SIZE], 0)
        .unwrap();
    fs.write_file(&mut dev, "apps/c", &vec![0x33u8; 4 * BLOCK_SIZE], 0)
        .unwrap();
    fs.write_file(&mut dev, "apps/d", &vec![0x44u8; 2 * BLOCK_SIZE], 0)
        .unwrap();
    // Fill bump space then free `a` (3 blk) and `c` (4 blk) so `libxul.so` (7 blk) splits across 2 extents.
    let rem = (fs.sb.total_blocks - fs.sb.next_free_block) as usize;
    fs.write_file(&mut dev, "apps/tail", &vec![0x55u8; rem * BLOCK_SIZE], 0)
        .unwrap();
    fs.unlink(&mut dev, "apps/a").unwrap();
    fs.unlink(&mut dev, "apps/c").unwrap();

    let payload: Vec<u8> = (0..(7 * BLOCK_SIZE - 123))
        .map(|i| ((i * 29 + 3) & 0xFF) as u8)
        .collect();
    fs.write_file(&mut dev, "apps/libxul.so", &payload, 1)
        .unwrap();
    fs.link(&mut dev, "apps/libxul.so", "apps/libxul.so.1")
        .unwrap();

    // Error cases
    assert_eq!(fs.file_extent_plan("apps/missing"), Err(HalError::NotMapped));
    assert_eq!(fs.file_extent_plan("apps"), Err(HalError::Unsupported));
    assert_eq!(fs.file_extent_plan("../bad"), Err(HalError::InvalidAlignment));

    let plan = fs.file_extent_plan("apps/libxul.so").unwrap();
    assert_eq!(plan.size_bytes as usize, payload.len());
    assert_eq!(plan.data_crc32c, crc32c(&payload));
    assert_eq!(plan.nlink, 2);
    assert!(plan.is_fbe_plain());
    assert_eq!(plan.extent_count(), 2);
    assert_eq!(plan.total_blocks(), 7);

    // Check run-level LBA resolution across both extents
    let (lba0, run0) = plan.logical_run_lba(0).unwrap();
    assert_eq!(run0, 3);
    assert_eq!(lba0, plan.logical_to_physical_lba(0).unwrap());
    let (lba3, run1) = plan.logical_run_lba(3).unwrap();
    assert_eq!(run1, 4);
    assert_eq!(lba3, plan.logical_to_physical_lba(3).unwrap());
    assert_ne!(lba0 + 3 * SECTORS_PER_BLOCK, lba3);
    assert!(plan.logical_run_lba(7).is_none());

    // Simulate direct zero-copy DMA sector reads into caller's VMO pages using `DinoExtentPlan`
    let mut dma_pages = vec![0u8; 7 * BLOCK_SIZE];
    let mut l_blk = 0u64;
    while l_blk < plan.total_blocks() {
        let (start_lba, run_blocks) = plan.logical_run_lba(l_blk).unwrap();
        let start_byte = (l_blk as usize) * BLOCK_SIZE;
        let run_sectors = (run_blocks as u64) * SECTORS_PER_BLOCK;
        for s in 0..run_sectors {
            let off = start_byte + (s as usize) * 512;
            dev.read_sector(start_lba + s, &mut dma_pages[off..off + 512])
                .unwrap();
        }
        l_blk += run_blocks as u64;
    }
    let dma_slice = &dma_pages[..plan.size_bytes as usize];
    assert_eq!(dma_slice, payload.as_slice());

    // Streaming CRC32C verification across scatter-gather chunks + direct verification
    let mut stream = DinoCrc32cStream::new();
    for chunk in dma_slice.chunks(BLOCK_SIZE) {
        stream.update(chunk);
    }
    assert_eq!(stream.finalize(), plan.data_crc32c);

    assert!(!fs.is_plan_verified(&plan));
    fs.verify_and_mark_extent_crc(&plan, dma_slice).unwrap();
    assert!(fs.is_plan_verified(&plan));

    // Subsequent read_file_range hits cached token -> O(1) (8 sectors)!
    let mut one_page = [0u8; BLOCK_SIZE];
    dev.sector_reads = 0;
    let n = fs
        .read_file_range(&mut dev, "apps/libxul.so", 5 * BLOCK_SIZE, &mut one_page)
        .unwrap();
    assert_eq!(n, BLOCK_SIZE);
    assert_eq!(dev.sector_reads, SECTORS_PER_BLOCK);
    assert_eq!(&one_page[..], &payload[5 * BLOCK_SIZE..6 * BLOCK_SIZE]);
}

#[test]
fn extent_plan_crc_validation_rejects_mismatch_and_stale_epoch() {
    let _lock = FBE_LOCK.lock().unwrap();
    let _guard = FbeGuard;

    let mut dev = CountingBlockDevice::new_blocks(128);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    let v1 = vec![0x7Au8; 4 * BLOCK_SIZE];
    fs.write_file(&mut dev, "bin/ld-dino.so", &v1, 0).unwrap();
    let plan_v1 = fs.file_extent_plan("bin/ld-dino.so").unwrap();

    // Bad CRC does not mark verified
    assert_eq!(
        fs.mark_verified_if_crc_matches(&plan_v1, plan_v1.data_crc32c ^ 1),
        Err(HalError::Unsupported)
    );
    assert!(!fs.is_plan_verified(&plan_v1));

    // Wrong slice length rejected
    assert_eq!(
        fs.verify_and_mark_extent_crc(&plan_v1, &v1[..BLOCK_SIZE]),
        Err(HalError::InvalidAlignment)
    );

    // Valid mark_verified_if_crc_matches succeeds
    fs.mark_verified_if_crc_matches(&plan_v1, plan_v1.data_crc32c)
        .unwrap();
    assert!(fs.is_plan_verified(&plan_v1));

    // Overwriting bumps write_epoch -> old plan is stale!
    let v2 = vec![0x8Bu8; 4 * BLOCK_SIZE];
    fs.write_file(&mut dev, "bin/ld-dino.so", &v2, 0).unwrap();
    assert!(!fs.is_plan_verified(&plan_v1));
    assert_eq!(
        fs.mark_verified_if_crc_matches(&plan_v1, plan_v1.data_crc32c),
        Err(HalError::NotMapped)
    );
}

#[test]
fn extent_plan_preserves_fbe_protection_classes_and_decrypts_dma_blocks() {
    let _lock = FBE_LOCK.lock().unwrap();
    let _guard = FbeGuard;
    set_fbe_cipher(mock_fbe_cipher);

    let mut dev = CountingBlockDevice::new_blocks(256);
    let mut fs = DinoFs::format(&mut dev, 2).unwrap();

    let cfg_data = b"device-config-class-d";
    let svc_data = b"sessiond-state-class-s";
    let usr_data = b"user-profile-class-c";
    let vault_data: Vec<u8> = (0..(2 * BLOCK_SIZE + 77))
        .map(|i| ((i * 13) & 0xFF) as u8)
        .collect();

    fs.write_file(&mut dev, "config/devices.toml", cfg_data, 0)
        .unwrap();
    fs.write_file(&mut dev, "data/services/sessiond/state.bin", svc_data, 0)
        .unwrap();
    fs.write_file(&mut dev, "users/admin/prefs.toml", usr_data, 0)
        .unwrap();
    fs.write_file(&mut dev, "users/admin/vault/master.key", &vault_data, 0)
        .unwrap();

    assert_eq!(
        fs.file_extent_plan("config/devices.toml")
            .unwrap()
            .protection_class,
        1
    );
    let svc_plan = fs
        .file_extent_plan("data/services/sessiond/state.bin")
        .unwrap();
    assert_eq!(svc_plan.protection_class, 2);
    assert_eq!(svc_plan.owner_id, 2);
    assert_eq!(
        fs.file_extent_plan("users/admin/prefs.toml")
            .unwrap()
            .protection_class,
        3
    );

    let vault_plan = fs
        .file_extent_plan("users/admin/vault/master.key")
        .unwrap();
    assert_eq!(vault_plan.protection_class, 4);
    assert_eq!(vault_plan.owner_id, 1000);
    assert!(!vault_plan.is_fbe_plain());

    // DMA-read raw ciphertext blocks and decrypt in-place via `DinoExtentPlan::decrypt_dma_block`
    let total_sz = vault_plan.size_bytes as usize;
    let mut dma_buf = vec![0u8; 3 * BLOCK_SIZE];
    for blk_idx in 0..vault_plan.total_blocks() {
        let phys_blk = vault_plan.logical_to_physical_block(blk_idx).unwrap();
        let lba = vault_plan.logical_to_physical_lba(blk_idx).unwrap();
        let off = (blk_idx as usize) * BLOCK_SIZE;
        for s in 0..SECTORS_PER_BLOCK {
            let soff = off + (s as usize) * 512;
            dev.read_sector(lba + s, &mut dma_buf[soff..soff + 512])
                .unwrap();
        }
        let valid_len = (total_sz - off).min(BLOCK_SIZE);
        vault_plan
            .decrypt_dma_block(phys_blk, &mut dma_buf[off..off + valid_len])
            .unwrap();
    }
    assert_eq!(&dma_buf[..total_sz], vault_data.as_slice());

    // Class 4 Vault verifies CRC cleanly and NEVER caches `is_plan_verified`
    fs.verify_and_mark_extent_crc(&vault_plan, &dma_buf[..total_sz])
        .unwrap();
    assert!(!fs.is_plan_verified(&vault_plan));

    // When Vault locks, `decrypt_dma_block` enforces Class A denial!
    VAULT_LOCKED.store(true, AtomicOrdering::Release);
    let phys0 = vault_plan.logical_to_physical_block(0).unwrap();
    assert_eq!(
        vault_plan.decrypt_dma_block(phys0, &mut dma_buf[..BLOCK_SIZE]),
        Err(HalError::Unsupported)
    );
}
