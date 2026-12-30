use kernel_core::boot::{
    DINOFS_BOOT_LOG_PATH, DINOFS_BOOT_LOG_PREV_PATH, persist_boot_log_on_mount,
};
use kernel_dino_fs::DinoFs;
use kernel_hal::{BlockDevice, HalError, boot_log};

struct MemBlock {
    sectors: Vec<[u8; 512]>,
    mirrored: Vec<u8>,
}

impl MemBlock {
    fn new(count: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; count],
            mirrored: Vec::new(),
        }
    }
}

impl BlockDevice for MemBlock {
    fn sector_size(&self) -> u32 {
        512
    }

    fn sector_count(&self) -> u64 {
        self.sectors.len() as u64
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        buf[..512].copy_from_slice(&self.sectors[idx]);
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        self.sectors[idx].copy_from_slice(&buf[..512]);
        Ok(())
    }

    fn write_boot_log_mirror(&mut self, bytes: &[u8]) -> bool {
        self.mirrored = bytes.to_vec();
        true
    }
}

#[test]
fn persists_boot_log_to_dinofs_rotates_prev_and_mirrors() {
    let mut blk = MemBlock::new(4096);
    let mut fs = DinoFs::format(&mut blk, 1).expect("format DinoFs");

    // Boot 1
    boot_log::reset_for_test();
    boot_log::import_early(b"[DINOBOOT-BPMP] boot1\n", 0);
    boot_log::append_kernel(b"[kernel] boot1 online\n");

    let r1 = persist_boot_log_on_mount(&mut fs, &mut blk);
    assert!(r1.persisted);
    assert!(!r1.prev_rotated);
    assert!(r1.fat32_mirror);
    assert_eq!(r1.early_bytes, 22);
    assert_eq!(r1.kernel_bytes, 22);
    assert_eq!(
        core::str::from_utf8(&blk.mirrored).unwrap(),
        "[DINOBOOT-BPMP] boot1\n[kernel] boot1 online\n"
    );

    let mut read_buf = vec![0u8; 256];
    let n1 = fs
        .read_file(&mut blk, DINOFS_BOOT_LOG_PATH, &mut read_buf)
        .expect("read boot.log");
    assert_eq!(
        core::str::from_utf8(&read_buf[..n1]).unwrap(),
        "[DINOBOOT-BPMP] boot1\n[kernel] boot1 online\n"
    );

    // Boot 2: remount and verify rotation to var/log/boot.prev.log
    let mut fs2 = DinoFs::mount(&mut blk).expect("remount DinoFs");
    boot_log::reset_for_test();
    boot_log::import_early(b"[DINOBOOT-STAGE1] boot2\n", 0);
    boot_log::append_kernel(b"[kernel] boot2 online\n");

    let r2 = persist_boot_log_on_mount(&mut fs2, &mut blk);
    assert!(r2.persisted);
    assert!(r2.prev_rotated);
    assert!(r2.fat32_mirror);

    let n_prev = fs2
        .read_file(&mut blk, DINOFS_BOOT_LOG_PREV_PATH, &mut read_buf)
        .expect("read boot.prev.log");
    assert_eq!(
        core::str::from_utf8(&read_buf[..n_prev]).unwrap(),
        "[DINOBOOT-BPMP] boot1\n[kernel] boot1 online\n"
    );

    let n2 = fs2
        .read_file(&mut blk, DINOFS_BOOT_LOG_PATH, &mut read_buf)
        .expect("read boot2 log");
    assert_eq!(
        core::str::from_utf8(&read_buf[..n2]).unwrap(),
        "[DINOBOOT-STAGE1] boot2\n[kernel] boot2 online\n"
    );

    boot_log::append_diag(b"[bootdiag] dinofs ok=true pre_pop=true\n");
    let mut diag_buf = [0u8; 128];
    let dn = boot_log::snapshot_diag(&mut diag_buf);
    assert_eq!(
        core::str::from_utf8(&diag_buf[..dn]).unwrap(),
        "[bootdiag] dinofs ok=true pre_pop=true\n"
    );
}
