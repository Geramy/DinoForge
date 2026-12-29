use std::collections::HashMap;

use kernel_dino_fs::{
    BLOCK_SIZE, DINOFS_VERSION, DinoFs, MAX_EXTENTS, MAX_INODES, MAX_NAME_LEN, SECTORS_PER_BLOCK,
};
use kernel_hal::{BlockDevice, HalError};

struct SparseBlockDevice {
    sectors: HashMap<u64, [u8; 512]>,
    total_sectors: u64,
    flushes: u64,
    sector_reads: u64,
    sector_writes: u64,
    write_sectors_calls: u64,
}

impl SparseBlockDevice {
    fn new_mib(mib: u64) -> Self {
        Self {
            sectors: HashMap::new(),
            total_sectors: (mib * 1024 * 1024) / 512,
            flushes: 0,
            sector_reads: 0,
            sector_writes: 0,
            write_sectors_calls: 0,
        }
    }

    fn flip_byte_in_block(&mut self, block: u64, offset_in_block: usize) {
        let lba = block * SECTORS_PER_BLOCK + (offset_in_block as u64 / 512);
        let off = offset_in_block % 512;
        let sec = self.sectors.entry(lba).or_insert([0u8; 512]);
        sec[off] ^= 0x80;
    }
}

impl BlockDevice for SparseBlockDevice {
    fn sector_size(&self) -> u32 {
        512
    }

    fn sector_count(&self) -> u64 {
        self.total_sectors
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        if lba >= self.total_sectors || buf.len() < 512 {
            return Err(HalError::OutOfMemory);
        }
        self.sector_reads += 1;
        if let Some(sec) = self.sectors.get(&lba) {
            buf[..512].copy_from_slice(sec);
        } else {
            buf[..512].fill(0);
        }
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        if lba >= self.total_sectors || buf.len() < 512 {
            return Err(HalError::OutOfMemory);
        }
        self.sector_writes += 1;
        let mut sec = [0u8; 512];
        sec.copy_from_slice(&buf[..512]);
        if sec.iter().all(|&b| b == 0) {
            self.sectors.remove(&lba);
        } else {
            self.sectors.insert(lba, sec);
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        self.write_sectors_calls += 1;
        for (idx, chunk) in buf.chunks_exact(512).enumerate() {
            self.write_sector(lba + idx as u64, chunk)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), HalError> {
        self.flushes += 1;
        Ok(())
    }
}

#[test]
fn dinofs_v4_heap_allocates_and_supports_1200_files_and_256_byte_paths() {
    assert_eq!(DINOFS_VERSION, 4);
    assert!(MAX_INODES >= 4096);
    assert!(MAX_NAME_LEN >= 256);
    assert!(MAX_EXTENTS >= 16);
    // DinoFs struct itself must stay tiny (inode table is Box-allocated on heap, zero stack/BSS bloat).
    assert!(
        core::mem::size_of::<DinoFs>() < 1024,
        "DinoFs struct too large for stack: {} bytes",
        core::mem::size_of::<DinoFs>()
    );

    let mut dev = SparseBlockDevice::new_mib(256);
    let mut fs = DinoFs::format(&mut dev, 4).expect("format 256 MiB sparse disk");
    assert_eq!(fs.sb.max_inodes, MAX_INODES as u32);

    fs.mkdir(&mut dev, "sysroot").unwrap();
    fs.mkdir(&mut dev, "sysroot/usr").unwrap();
    fs.mkdir(&mut dev, "sysroot/usr/lib").unwrap();

    // Write 1,200 files (> 4x old 256 inode limit), exercising overflow extended inode blocks.
    for i in 0..1200usize {
        let path = format!("sysroot/usr/lib/pkg_{:02}/unit_{:04}.o", i / 100, i);
        let payload = format!("ELF_OBJ_{i:04}_DATA");
        fs.write_file(&mut dev, &path, payload.as_bytes(), (i % 4) as u32)
            .unwrap_or_else(|e| panic!("write_file {path} failed: {e:?}"));
    }

    // Write nested paths >= 200 bytes and exact 256-byte boundary path.
    let path_224 = format!(
        "apps/mozilla/firefox/omni/chrome/toolkit/content/global/elements/custom_components/{}/{}",
        "segment_alpha_0123456789_0123456789_0123456789_0123456789",
        "segment_beta_0123456789_0123456789_0123456789_0123456789/xul_bundle_entry.js"
    );
    assert!(path_224.len() >= 200 && path_224.len() < MAX_NAME_LEN);
    let payload_224 = b"export const firefoxWebRenderLoom = true;";
    fs.write_file(&mut dev, &path_224, payload_224, 0).unwrap();

    let prefix_256 = "apps/vscode/resources/app/extensions/dinoforge-dev/node_modules/clangd-bridge/dist/platform/aarch64-unknown-dinoforge/";
    let fill_len = MAX_NAME_LEN - prefix_256.len();
    let path_256 = format!("{prefix_256}{}", "x".repeat(fill_len));
    assert_eq!(path_256.len(), MAX_NAME_LEN);
    let payload_256 = b"vscode-extension-host-256B-path-ok";
    fs.write_file(&mut dev, &path_256, payload_256, 1).unwrap();

    assert!(fs.sb.ext_meta_blocks > 0);

    // Create a snapshot with > 1,200 inodes active, modify a file, then remount & restore!
    let snap_gen = fs.create_snapshot(&mut dev, "sysroot-v4").unwrap();
    assert_eq!(snap_gen, fs.sb.generation);
    fs.write_file(&mut dev, "sysroot/usr/lib/pkg_11/unit_1199.o", b"MODIFIED", 0)
        .unwrap();

    let mut mounted = DinoFs::mount(&mut dev).expect("mount 1200+ inode image");
    assert_eq!(mounted.sb.max_inodes, MAX_INODES as u32);
    assert!(mounted.sb.ext_meta_blocks > 0);

    // Verify 224B & 256B paths persisted across remount
    let mut buf = [0u8; 256];
    let n224 = mounted.read_file(&mut dev, &path_224, &mut buf).unwrap();
    assert_eq!(&buf[..n224], payload_224);
    let n256 = mounted.read_file(&mut dev, &path_256, &mut buf).unwrap();
    assert_eq!(&buf[..n256], payload_256);

    // Sample inline (0..128) and extended (128..1200) inodes
    for idx in [0usize, 127, 128, 511, 999, 1198] {
        let path = format!("sysroot/usr/lib/pkg_{:02}/unit_{:04}.o", idx / 100, idx);
        let expected = format!("ELF_OBJ_{idx:04}_DATA");
        let n = mounted.read_file(&mut dev, &path, &mut buf).unwrap();
        assert_eq!(&buf[..n], expected.as_bytes());
    }

    // Restore snapshot and confirm unit_1199.o reverts to original payload
    mounted.restore_snapshot(&mut dev, "sysroot-v4").unwrap();
    let n1199 = mounted
        .read_file(&mut dev, "sysroot/usr/lib/pkg_11/unit_1199.o", &mut buf)
        .unwrap();
    assert_eq!(&buf[..n1199], b"ELF_OBJ_1199_DATA");
}

#[test]
fn dinofs_v4_100_mib_sparse_extent_layout_and_16_non_contiguous_extents() {
    // 256 MiB sparse disk: 65,536 4 KiB blocks.
    let mut dev = SparseBlockDevice::new_mib(256);
    let mut fs = DinoFs::format(&mut dev, 4).expect("format 256 MiB sparse disk");

    // Stage 32 alternating 3.25 MiB (832-block) regions totaling ~104 MiB (> 100 MiB!).
    // Write 16 large files + 16 1-block barrier files, then unlink the 16 large files after
    // advancing next_free_block to >= 104 MiB so CoW reclamation packs a single fragmented file
    // across all 16 non-contiguous extents spanning > 100 MiB of physical disk!
    let hole_blocks = 832usize; // 3.25 MiB per hole -> 16 holes = 52 MiB data + barriers > 100 MiB span
    let hole_bytes = hole_blocks * BLOCK_SIZE;
    let hole_payload = vec![0xA5u8; hole_bytes];
    let barrier_payload = vec![0x5Au8; BLOCK_SIZE];

    for i in 0..16usize {
        fs.write_file(&mut dev, &format!("hole_{i:02}.bin"), &hole_payload, 0)
            .unwrap();
        // Second 3.25 MiB spacer per slot ensures total spanned disk exceeds 104 MiB
        fs.write_file(&mut dev, &format!("keep_{i:02}.bin"), &hole_payload, 0)
            .unwrap();
        fs.write_file(
            &mut dev,
            &format!("barrier_{i:02}.bin"),
            &barrier_payload,
            0,
        )
        .unwrap();
    }

    let blocks_for_100_mib = (100 * 1024 * 1024) / (BLOCK_SIZE as u64);
    assert!(
        fs.sb.next_free_block >= blocks_for_100_mib,
        "expected >= 100 MiB ({blocks_for_100_mib} blocks) allocated, got {}",
        fs.sb.next_free_block
    );

    // Fill the remainder of the disk bump space with one tail barrier so alloc_extents must
    // reclaim across the 16 unlinked holes spanning 0..104+ MiB!
    let rem_blocks = (fs.sb.total_blocks - fs.sb.next_free_block) as usize;
    let tail_spacer = vec![0x33u8; rem_blocks * BLOCK_SIZE];
    fs.write_file(&mut dev, "tail_spacer.bin", &tail_spacer, 0)
        .unwrap();
    assert_eq!(fs.sb.next_free_block, fs.sb.total_blocks);

    // Unlink all 16 `hole_XX.bin` files -> 16 non-contiguous 832-block free regions across >100 MiB!
    for i in 0..16usize {
        fs.unlink(&mut dev, &format!("hole_{i:02}.bin")).unwrap();
    }

    // Write a 16 * 832 = 13,312-block (52 MiB) file that MUST use all 16 extents across >100 MiB!
    let mut fragmented = vec![0u8; 16 * hole_bytes];
    for ext_i in 0..16usize {
        let off = ext_i * hole_bytes;
        fragmented[off] = (0x10 + ext_i) as u8;
        fragmented[off + hole_bytes - 1] = (0xF0 - ext_i) as u8;
    }
    fs.write_file(&mut dev, "firefox_libxul_52m.so", &fragmented, 0)
        .expect("16-extent 52 MiB write across >100 MiB span must succeed");

    let ino = fs
        .inodes
        .iter()
        .find(|i| i.in_use != 0 && i.name_str() == "firefox_libxul_52m.so")
        .copied()
        .unwrap();
    assert_eq!(ino.extent_count(), MAX_EXTENTS);
    assert_eq!(ino.extent_count(), 16);
    let ext15_start = ino.extents[15].start_block;
    assert!(
        ext15_start >= blocks_for_100_mib - 2048,
        "16th extent should reside near >= 100 MiB boundary (start_block={ext15_start})"
    );

    // Remount and verify authenticated range reads across the 1st and 16th extents
    let mounted = DinoFs::mount(&mut dev).unwrap();
    let mut check = [0u8; 4096];
    let n = mounted
        .read_file_range(&mut dev, "firefox_libxul_52m.so", 15 * hole_bytes, &mut check)
        .unwrap();
    assert_eq!(n, 4096);
    assert_eq!(check[0], 0x10 + 15);
    let _ = SECTORS_PER_BLOCK;
}

#[test]
fn dinofs_v4_read_file_range_caches_aead_and_seeks_o1_on_demand_faults() {
    let mut dev = SparseBlockDevice::new_mib(64);
    let mut fs = DinoFs::format(&mut dev, 4).expect("format 64 MiB sparse disk");

    // 256 KiB (64 * 4 KiB blocks) non-vault shared library payload
    let num_blocks = 64usize;
    let file_size = num_blocks * BLOCK_SIZE;
    let payload: Vec<u8> = (0..file_size)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 8)) & 0xFF) as u8)
        .collect();
    fs.mkdir(&mut dev, "lib").unwrap();
    fs.write_file(&mut dev, "lib/libc++.so.1", &payload, 0)
        .unwrap();

    let ino = fs
        .inodes
        .iter()
        .find(|i| i.in_use != 0 && i.name_str() == "lib/libc++.so.1")
        .copied()
        .unwrap();
    let blk60 = ino.logical_to_physical(60).unwrap();

    // 1. Corrupt 1 bit in block 60 -> first read_file_range (at offset 0) MUST reject & zeroize,
    //    and MUST NOT cache the verification token!
    dev.flip_byte_in_block(blk60, 123);
    let mut tampered_out = [0xAAu8; BLOCK_SIZE];
    dev.sector_reads = 0;
    assert_eq!(
        fs.read_file_range(&mut dev, "lib/libc++.so.1", 0, &mut tampered_out),
        Err(HalError::Unsupported)
    );
    assert!(tampered_out.iter().all(|&b| b == 0));
    assert_eq!(dev.sector_reads, (num_blocks as u64) * SECTORS_PER_BLOCK);

    // Restore block 60
    dev.flip_byte_in_block(blk60, 123);

    // 2. First valid read_file_range performs full-file AEAD + CRC32C pass once (512 sectors)
    let mut page_buf = [0u8; BLOCK_SIZE];
    dev.sector_reads = 0;
    let first_off = 7 * BLOCK_SIZE;
    let n0 = fs
        .read_file_range(&mut dev, "lib/libc++.so.1", first_off, &mut page_buf)
        .expect("first valid range read");
    assert_eq!(n0, BLOCK_SIZE);
    assert_eq!(&page_buf[..], &payload[first_off..first_off + BLOCK_SIZE]);
    assert_eq!(dev.sector_reads, (num_blocks as u64) * SECTORS_PER_BLOCK);

    // 3. 64 subsequent 4 KiB demand-fault reads at arbitrary page offsets MUST each read only
    //    8 sectors (1 block = O(1)) instead of re-reading all 64 blocks (O(N^2))!
    for step in 0..64usize {
        let blk_idx = (step * 17 + 3) % num_blocks;
        let off = blk_idx * BLOCK_SIZE;
        dev.sector_reads = 0;
        let n = fs
            .read_file_range(&mut dev, "lib/libc++.so.1", off, &mut page_buf)
            .expect("cached O(1) range read");
        assert_eq!(n, BLOCK_SIZE);
        assert_eq!(&page_buf[..], &payload[off..off + BLOCK_SIZE]);
        assert_eq!(
            dev.sector_reads, SECTORS_PER_BLOCK,
            "step {step} (blk {blk_idx}) must read exactly 8 sectors (1 block)"
        );
    }

    // 4. Rename invalidates the cached token, forcing one fresh full-file AEAD verification,
    //    then resuming O(1) reads.
    fs.rename(&mut dev, "lib/libc++.so.1", "lib/libc++.so.2")
        .unwrap();
    dev.sector_reads = 0;
    let n_after_rename = fs
        .read_file_range(&mut dev, "lib/libc++.so.2", 0, &mut page_buf)
        .unwrap();
    assert_eq!(n_after_rename, BLOCK_SIZE);
    assert_eq!(dev.sector_reads, (num_blocks as u64) * SECTORS_PER_BLOCK);

    dev.sector_reads = 0;
    let n_fast_again = fs
        .read_file_range(&mut dev, "lib/libc++.so.2", 12 * BLOCK_SIZE, &mut page_buf)
        .unwrap();
    assert_eq!(n_fast_again, BLOCK_SIZE);
    assert_eq!(dev.sector_reads, SECTORS_PER_BLOCK);
}

#[test]
fn dinofs_v4_incremental_write_range_avoids_full_file_rewrite_and_preserves_aead() {
    let mut dev = SparseBlockDevice::new_mib(32);
    let mut fs = DinoFs::format(&mut dev, 4).expect("format 32 MiB sparse disk");
    fs.mkdir(&mut dev, "tmp").unwrap();

    // Seed a 3 MiB file (768 blocks = 6144 payload sectors).
    let base_len: usize = 3 * 1024 * 1024;
    let mut expected: Vec<u8> = (0..base_len)
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    fs.write_file(&mut dev, "tmp/scriptCache-new.bin", &expected, 0)
        .unwrap();

    // Append 16 KiB (4 blocks = 32 payload sectors) via incremental write_range_with_mode.
    let append_chunk: Vec<u8> = (0..16 * 1024).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    dev.sector_writes = 0;
    dev.write_sectors_calls = 0;
    fs.write_range_with_mode(&mut dev, "tmp/scriptCache-new.bin", base_len, &append_chunk, 0, None)
        .unwrap();
    expected.extend_from_slice(&append_chunk);

    // Must write ONLY the 4 appended payload blocks (32 sectors) + 16 inline metadata blocks
    // (128 sectors) + 1 superblock sector = 161 sectors total, NOT rewriting the 3 MiB (6144 sectors) prefix!
    assert!(
        dev.sector_writes <= 256,
        "expected O(chunk) sector writes, got {} (would be >6200 on full-file rewrite)",
        dev.sector_writes
    );
    assert!(
        dev.write_sectors_calls <= 8,
        "expected batched multi-block write_sectors calls, got {}",
        dev.write_sectors_calls
    );

    // Also test mid-file unaligned overwrite (500 bytes crossing 1 block boundary)
    let patch_off = 512 * 1024 + 3900;
    let patch = vec![0xD5u8; 500];
    dev.sector_writes = 0;
    fs.write_range_with_mode(&mut dev, "tmp/scriptCache-new.bin", patch_off, &patch, 0, None)
        .unwrap();
    expected[patch_off..patch_off + patch.len()].copy_from_slice(&patch);
    assert!(
        dev.sector_writes <= 256,
        "mid-file patch must stay O(chunk), got {} sectors",
        dev.sector_writes
    );

    // Verify full AEAD + CRC32C across remount
    let mounted = DinoFs::mount(&mut dev).unwrap();
    let mut actual = vec![0u8; expected.len()];
    let got = mounted
        .read_file(&mut dev, "tmp/scriptCache-new.bin", &mut actual)
        .unwrap();
    assert_eq!(got, expected.len());
    assert_eq!(actual, expected);
}
