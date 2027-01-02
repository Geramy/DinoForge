#![no_std]

//! DinoFS v3 — NVMe-native Pure Rust Copy-on-Write filesystem.
//!
//! 4 KiB blocks, dual alternating atomic superblocks with flush barriers, 256 inodes across
//! 16-block CoW metadata slots, restorable pinned snapshots, and RFC 8439 ChaCha20-Poly1305 AEAD
//! with 4-class FBE protection.

extern crate alloc;

pub mod aead;
pub mod crypto;
pub mod filesystem;
pub mod journal;
pub mod layout;

pub use aead::poly1305_mac;
pub use crypto::{
    build_aead_aad, build_aead_nonce, clear_fbe_cipher, clear_volume_key, crc32c,
    infer_protection_class, set_crc32c_accelerator, set_fbe_cipher, set_volume_key, volume_key,
};
pub use filesystem::{DinoCrc32cStream, DinoExtentPlan, DinoFs, migrate_offline_fbe_files};
pub use layout::{
    BLOCK_SIZE, DINOFS_MAGIC, DINOFS_VERSION, DinoExtent, DinoInode, DinoSnapshot, DinoSuperblock,
    FIRST_DATA_BLOCK, INODE_DIR, INODE_FILE, INODE_SNAPSHOT_REF, MAX_EXTENTS, MAX_INODES,
    MAX_NAME_LEN, MAX_SNAPSHOTS, META_BLOCKS_PER_SLOT, META_SLOT_A_BLOCK, META_SLOT_B_BLOCK,
    SECTORS_PER_BLOCK, SUPERBLOCK_A_LBA, SUPERBLOCK_B_LBA,
};
