use kernel_dino_fs::{
    DinoFs, SECTORS_PER_BLOCK, clear_fbe_cipher, clear_volume_key, migrate_offline_fbe_files,
    set_fbe_cipher,
};
use kernel_hal::{BlockDevice, HalError};

struct RamBlockDevice {
    sectors: Vec<[u8; 512]>,
    fail_next_write: bool,
}

impl RamBlockDevice {
    fn new(blocks: usize) -> Self {
        Self {
            sectors: vec![[0; 512]; blocks * SECTORS_PER_BLOCK as usize],
            fail_next_write: false,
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

    fn read_sector(&mut self, lba: u64, out: &mut [u8]) -> Result<(), HalError> {
        let sector = self
            .sectors
            .get(lba as usize)
            .ok_or(HalError::OutOfMemory)?;
        out[..512].copy_from_slice(sector);
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, data: &[u8]) -> Result<(), HalError> {
        if self.fail_next_write {
            self.fail_next_write = false;
            return Err(HalError::Unsupported);
        }
        let sector = self
            .sectors
            .get_mut(lba as usize)
            .ok_or(HalError::OutOfMemory)?;
        sector.copy_from_slice(&data[..512]);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), HalError> {
        Ok(())
    }
}

fn test_cipher(class: u8, owner: u16, nonce: u64, data: &mut [u8]) -> Result<(), HalError> {
    let seed = class.wrapping_add(owner as u8).wrapping_add(nonce as u8);
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= seed.wrapping_add(i as u8);
    }
    Ok(())
}

struct CipherReset;
impl Drop for CipherReset {
    fn drop(&mut self) {
        clear_fbe_cipher();
        clear_volume_key();
    }
}

#[test]
fn interrupted_migration_resumes_and_keeps_live_cipher_after_write_failure() {
    let _reset = CipherReset;
    clear_fbe_cipher();
    clear_volume_key();
    let mut blk = RamBlockDevice::new(256);
    let mut fs = DinoFs::format(&mut blk, 1).expect("format");
    fs.mkdir(&mut blk, "config").expect("config directory");
    fs.write_file(&mut blk, "config/first.toml", b"first=1", 0)
        .expect("offline first file");
    fs.write_file(&mut blk, "config/second.toml", b"second=2", 0)
        .expect("offline second file");

    // Model a power loss after the first CoW migration commit.
    set_fbe_cipher(test_cipher);
    fs.write_file(&mut blk, "config/first.toml", b"first=1", 0)
        .expect("first file migrated");
    let mut fs = DinoFs::mount(&mut blk).expect("remount after interruption");
    let mut first = [0u8; 7];
    let mut second = [0u8; 8];
    assert_eq!(
        fs.read_file(&mut blk, "config/first.toml", &mut first),
        Ok(7)
    );
    assert!(
        fs.read_file(&mut blk, "config/second.toml", &mut second)
            .is_err()
    );

    blk.fail_next_write = true;
    assert_eq!(migrate_offline_fbe_files(&mut fs, &mut blk, test_cipher), 0);
    assert_eq!(
        fs.read_file(&mut blk, "config/first.toml", &mut first),
        Ok(7)
    );

    assert_eq!(migrate_offline_fbe_files(&mut fs, &mut blk, test_cipher), 1);
    assert_eq!(
        fs.read_file(&mut blk, "config/second.toml", &mut second),
        Ok(8)
    );
    assert_eq!(&second, b"second=2");
    let mut remounted = DinoFs::mount(&mut blk).expect("remount after recovery");
    assert_eq!(
        migrate_offline_fbe_files(&mut remounted, &mut blk, test_cipher),
        0
    );
}
