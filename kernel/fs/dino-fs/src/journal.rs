use alloc::boxed::Box;
use kernel_hal::{BlockDevice, HalError};

use crate::crypto::superblock_checksum;
use crate::layout::{
    BLOCK_SIZE, DINOFS_MAGIC, DINOFS_VERSION, DinoInode, DinoSuperblock, MAX_INODES,
    META_BLOCKS_PER_SLOT, META_SLOT_A_BLOCK, META_SLOT_B_BLOCK, SECTORS_PER_BLOCK,
    SUPERBLOCK_A_LBA, SUPERBLOCK_B_LBA, alloc_empty_inode_table,
};

pub(crate) fn read_block<B: BlockDevice>(
    dev: &mut B,
    block: u64,
    buf: &mut [u8; BLOCK_SIZE],
) -> Result<(), HalError> {
    let base_lba = block * SECTORS_PER_BLOCK;
    for s in 0..SECTORS_PER_BLOCK {
        let off = (s as usize) * 512;
        dev.read_sector(base_lba + s, &mut buf[off..off + 512])?;
    }
    Ok(())
}

pub(crate) fn write_block<B: BlockDevice>(
    dev: &mut B,
    block: u64,
    buf: &[u8; BLOCK_SIZE],
) -> Result<(), HalError> {
    let base_lba = block * SECTORS_PER_BLOCK;
    for s in 0..SECTORS_PER_BLOCK {
        let off = (s as usize) * 512;
        dev.write_sector(base_lba + s, &buf[off..off + 512])?;
    }
    Ok(())
}

pub(crate) fn read_inode_table_from_blocks<B: BlockDevice>(
    dev: &mut B,
    start_block: u64,
) -> Result<Box<[DinoInode; MAX_INODES]>, HalError> {
    let mut inodes = alloc_empty_inode_table();
    let inode_sz = core::mem::size_of::<DinoInode>();
    let inodes_per_block = BLOCK_SIZE / inode_sz;
    let mut meta_buf = [0u8; BLOCK_SIZE];

    for blk_idx in 0..META_BLOCKS_PER_SLOT {
        read_block(dev, start_block + blk_idx, &mut meta_buf)?;
        let base = (blk_idx as usize) * inodes_per_block;
        for j in 0..inodes_per_block {
            let idx = base + j;
            if idx < MAX_INODES {
                let off = j * inode_sz;
                inodes[idx] = unsafe {
                    core::ptr::read_unaligned(meta_buf.as_ptr().add(off) as *const DinoInode)
                };
            }
        }
    }
    Ok(inodes)
}

pub(crate) fn write_inode_table_to_blocks<B: BlockDevice>(
    dev: &mut B,
    start_block: u64,
    inodes: &[DinoInode; MAX_INODES],
) -> Result<(), HalError> {
    let inode_sz = core::mem::size_of::<DinoInode>();
    let inodes_per_block = BLOCK_SIZE / inode_sz;
    let mut meta_buf = [0u8; BLOCK_SIZE];

    for blk_idx in 0..META_BLOCKS_PER_SLOT {
        meta_buf.fill(0);
        let base = (blk_idx as usize) * inodes_per_block;
        for j in 0..inodes_per_block {
            let idx = base + j;
            if idx < MAX_INODES {
                let off = j * inode_sz;
                let bytes = unsafe {
                    core::slice::from_raw_parts(
                        (&inodes[idx] as *const DinoInode) as *const u8,
                        inode_sz,
                    )
                };
                meta_buf[off..off + inode_sz].copy_from_slice(bytes);
            }
        }
        write_block(dev, start_block + blk_idx, &meta_buf)?;
    }
    Ok(())
}

pub(crate) fn read_valid_superblock<B: BlockDevice>(
    dev: &mut B,
    lba: u64,
) -> Option<DinoSuperblock> {
    let mut sec = [0u8; 512];
    dev.read_sector(lba, &mut sec).ok()?;
    let sb = unsafe { core::ptr::read_unaligned(sec.as_ptr() as *const DinoSuperblock) };
    if sb.magic != DINOFS_MAGIC || sb.version != DINOFS_VERSION {
        return None;
    }
    if sb.block_size != BLOCK_SIZE as u32 {
        return None;
    }
    if sb.active_meta_block != META_SLOT_A_BLOCK && sb.active_meta_block != META_SLOT_B_BLOCK {
        return None;
    }
    if superblock_checksum(&sb) != sb.crc32c {
        return None;
    }
    Some(sb)
}

/// Selects the highest-generation superblock with valid magic and CRC32C across both alternating
/// superblock sectors (`SUPERBLOCK_A_LBA` and `SUPERBLOCK_B_LBA`).
pub(crate) fn recover_latest_superblock<B: BlockDevice>(
    dev: &mut B,
) -> Result<DinoSuperblock, HalError> {
    let sb_a = read_valid_superblock(dev, SUPERBLOCK_A_LBA);
    let sb_b = read_valid_superblock(dev, SUPERBLOCK_B_LBA);
    match (sb_a, sb_b) {
        (Some(a), Some(b)) => Ok(if b.generation > a.generation { b } else { a }),
        (Some(a), None) => Ok(a),
        (None, Some(b)) => Ok(b),
        (None, None) => Err(HalError::Unsupported),
    }
}

/// Flips the active 16-block CoW metadata slot (`A <-> B`), bumps generation,
/// updates superblock CRC32C, and commits with dual alternating superblocks + flush barriers.
pub(crate) fn commit_cow_flip<B: BlockDevice>(
    sb: &mut DinoSuperblock,
    inodes: &[DinoInode; MAX_INODES],
    dev: &mut B,
) -> Result<(), HalError> {
    sb.active_meta_block = if sb.active_meta_block == META_SLOT_A_BLOCK {
        META_SLOT_B_BLOCK
    } else {
        META_SLOT_A_BLOCK
    };
    sb.generation += 1;
    sb.crc32c = superblock_checksum(sb);
    commit_cow(sb, inodes, dev)
}

/// Atomically persists the active CoW inode table followed by a flush barrier, then writes the
/// alternating superblock sector and issues a final durability flush.
pub(crate) fn commit_cow<B: BlockDevice>(
    sb: &DinoSuperblock,
    inodes: &[DinoInode; MAX_INODES],
    dev: &mut B,
) -> Result<(), HalError> {
    // 1. Write new CoW metadata slot blocks FIRST
    write_inode_table_to_blocks(dev, sb.active_meta_block, inodes)?;
    // 2. Barrier flush before updating superblock pointer
    dev.flush()?;

    // 3. Write alternate superblock sector (`A` for odd generations, `B` for even generations)
    let mut sb_sec = [0u8; 512];
    let sb_bytes = unsafe {
        core::slice::from_raw_parts(
            (sb as *const DinoSuperblock) as *const u8,
            core::mem::size_of::<DinoSuperblock>(),
        )
    };
    sb_sec[..sb_bytes.len()].copy_from_slice(sb_bytes);
    let sb_lba = if (sb.generation & 1) == 1 {
        SUPERBLOCK_A_LBA
    } else {
        SUPERBLOCK_B_LBA
    };
    dev.write_sector(sb_lba, &sb_sec)?;
    // 4. Final durability flush
    dev.flush()
}
