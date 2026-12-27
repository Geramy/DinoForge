use alloc::boxed::Box;
use alloc::vec;
use core::fmt;
use kernel_hal::HalError;

pub const DINOFS_MAGIC: [u8; 8] = *b"DINOFS01";
pub const DINOFS_VERSION: u32 = 3;
pub const BLOCK_SIZE: usize = 4096;
pub const SECTORS_PER_BLOCK: u64 = 8;

/// Dual alternating atomic superblock LBAs inside Block 1 (LBA 0..7 reserved for GPT/boot).
pub const SUPERBLOCK_A_LBA: u64 = 8;
pub const SUPERBLOCK_B_LBA: u64 = 9;

pub const MAX_INODES: usize = 256; // 256 * 256B = 65536B = 16 full CoW metadata blocks
pub const MAX_NAME_LEN: usize = 96;
pub const MAX_EXTENTS: usize = 4;
pub const MAX_SNAPSHOTS: usize = 8;

pub const META_BLOCKS_PER_SLOT: u64 = 16;
pub const META_SLOT_A_BLOCK: u64 = 2; // Blocks 2..18
pub const META_SLOT_B_BLOCK: u64 = META_SLOT_A_BLOCK + META_BLOCKS_PER_SLOT; // Blocks 18..34
pub const FIRST_DATA_BLOCK: u64 = META_SLOT_B_BLOCK + META_BLOCKS_PER_SLOT; // Block 34

pub const INODE_FILE: u8 = 1;
pub const INODE_DIR: u8 = 2;
pub const INODE_SNAPSHOT_REF: u8 = 3;

/// Contiguous extent descriptor (`start_block`, `block_count`).
#[repr(C, packed(4))]
#[derive(Clone, Copy)]
pub struct DinoExtent {
    pub start_block: u64,
    pub block_count: u32,
}

const _: () = assert!(core::mem::size_of::<DinoExtent>() == 12);

impl DinoExtent {
    pub const fn empty() -> Self {
        Self {
            start_block: 0,
            block_count: 0,
        }
    }
}

impl PartialEq for DinoExtent {
    fn eq(&self, other: &Self) -> bool {
        let s1 = self.start_block;
        let s2 = other.start_block;
        let c1 = self.block_count;
        let c2 = other.block_count;
        s1 == s2 && c1 == c2
    }
}

impl Eq for DinoExtent {}

impl fmt::Debug for DinoExtent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.start_block;
        let c = self.block_count;
        f.debug_struct("DinoExtent")
            .field("start_block", &s)
            .field("block_count", &c)
            .finish()
    }
}

/// Restorable CoW snapshot descriptor stored inside `DinoSuperblock`, referencing its persisted
/// `META_BLOCKS_PER_SLOT`-block inode table copy at `meta_block`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DinoSnapshot {
    pub in_use: u8,
    pub name_len: u8,
    pub file_count: u16,
    pub root_crc32c: u32,
    pub generation: u64,
    pub meta_block: u64,
    pub name: [u8; 24],
}

const _: () = assert!(core::mem::size_of::<DinoSnapshot>() == 48);

impl DinoSnapshot {
    pub const fn empty() -> Self {
        Self {
            in_use: 0,
            name_len: 0,
            file_count: 0,
            root_crc32c: 0,
            generation: 0,
            meta_block: 0,
            name: [0; 24],
        }
    }

    pub fn name_str(&self) -> &str {
        let len = (self.name_len as usize).min(self.name.len());
        core::str::from_utf8(&self.name[..len]).unwrap_or("")
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DinoSuperblock {
    pub magic: [u8; 8],
    pub version: u32,
    pub block_size: u32,
    pub total_blocks: u64,
    pub alloc_groups: u32,
    pub snapshot_count: u32,
    pub active_meta_block: u64,
    pub generation: u64,
    pub next_free_block: u64,
    pub write_epoch: u64,
    pub crc32c: u32,
    pub _pad: u32,
    pub snapshots: [DinoSnapshot; MAX_SNAPSHOTS],
}

const _: () = assert!(core::mem::size_of::<DinoSuperblock>() == 456);
const _: () = assert!(core::mem::size_of::<DinoSuperblock>() <= 512);

/// 256-byte DinoFS v3 inode supporting 96-byte hierarchical paths, 4 non-contiguous extents,
/// 4-class FBE metadata, monotonic `write_epoch`, and 16-byte Poly1305 AEAD authentication tag.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DinoInode {
    pub in_use: u8,
    pub kind: u8,             // 1 = file, 2 = dir, 3 = snapshot_ref
    pub name_len: u8,
    pub protection_class: u8, // 0=Plain, 1=ClassD, 2=ClassS, 3=ClassC, 4=ClassA(Vault)
    pub owner_id: u16,
    pub alloc_group: u16,
    pub data_crc32c: u32,
    pub size_bytes: u32,
    pub write_epoch: u64,
    pub extents: [DinoExtent; MAX_EXTENTS],
    pub aead_tag: [u8; 16],
    pub name: [u8; MAX_NAME_LEN],
    pub _rsvd: [u8; 72],
}

const _: () = assert!(core::mem::size_of::<DinoInode>() == 256);
const _: () = assert!(
    MAX_INODES * core::mem::size_of::<DinoInode>()
        == (META_BLOCKS_PER_SLOT as usize) * BLOCK_SIZE
);

impl DinoInode {
    pub const fn empty() -> Self {
        Self {
            in_use: 0,
            kind: 0,
            name_len: 0,
            protection_class: 0,
            owner_id: 0,
            alloc_group: 0,
            data_crc32c: 0,
            size_bytes: 0,
            write_epoch: 0,
            extents: [DinoExtent::empty(); MAX_EXTENTS],
            aead_tag: [0; 16],
            name: [0; MAX_NAME_LEN],
            _rsvd: [0; 72],
        }
    }

    pub fn name_str(&self) -> &str {
        let len = (self.name_len as usize).min(self.name.len());
        core::str::from_utf8(&self.name[..len]).unwrap_or("")
    }

    /// Returns the starting physical block of the first extent (or `0` if empty).
    #[inline]
    pub fn start_block(&self) -> u64 {
        self.extents[0].start_block
    }

    /// Returns the total number of blocks allocated across all extents.
    pub fn total_blocks(&self) -> u64 {
        let mut total = 0u64;
        for ext in &self.extents {
            total += ext.block_count as u64;
        }
        total
    }

    /// Returns the number of active (non-empty) extents.
    pub fn extent_count(&self) -> usize {
        self.extents.iter().filter(|e| e.block_count > 0).count()
    }

    /// Translates a logical file block index to its physical block number.
    pub fn logical_to_physical(&self, mut logical_block: u64) -> Option<u64> {
        for ext in &self.extents {
            let count = ext.block_count as u64;
            if count == 0 {
                continue;
            }
            if logical_block < count {
                return Some(ext.start_block + logical_block);
            }
            logical_block -= count;
        }
        None
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PinnedExtent {
    pub(crate) snap_slot: u8,
    pub(crate) start_block: u64,
    pub(crate) block_count: u32,
}

pub(crate) fn alloc_empty_inode_table() -> Box<[DinoInode; MAX_INODES]> {
    let v = vec![DinoInode::empty(); MAX_INODES];
    v.into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

pub(crate) fn normalize_path(path: &str) -> Result<&str, HalError> {
    let trimmed = path.trim_matches('/');
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
        return Err(HalError::InvalidAlignment);
    }
    // Reject empty segments ("//") or traversal components ("." / "..")
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(HalError::InvalidAlignment);
        }
    }
    Ok(trimmed)
}
