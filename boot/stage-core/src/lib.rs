//! Arch-neutral `#![no_std]` DinoBoot `stage-core` library.
//!
//! Provides the CRTP [`PlatformBootBoard`] trait, profile-driven [`BootStageConfig`] POD types,
//! [`BootStageCore`] orchestrator, FDT/DTB parser, FAT32 & ramdisk readers, Tier-0 PKI
//! `.dinoforge.sig` verifier, ELF64 loader, 4-level page-table builder, and `BootInfo` handoff.

#![no_std]

extern crate alloc;

pub mod board;
pub mod config;
pub mod core;
pub mod elf_load;
pub mod fat32;
pub mod fdt;
pub mod handoff;
pub mod hhdm;
pub mod paging;
pub mod pki_verify;
pub mod ramdisk;
pub mod sig_envelope;

pub use board::{
    BoardMemoryRegion, BootFileId, DEFAULT_HHDM_OFFSET, DEFAULT_PAGE_SIZE, KernelJumpArgs,
    PhysSlice, PlatformBootBoard,
};
pub use config::{
    BootDisplayConfig, BootMemoryTrainingConfig, BootPmicConfig, BootStageConfig,
    BootStorageConfig, BootStorageKind, DramType, DramVendor, GpioPinEntry, PinmuxEntry,
    PmicRegWrite, RamProfile, RegWrite32, SocRevision,
};
pub use core::{
    BootExitSummary, BootStageCore, BootStageOutcome, blake3_digest, derive_boot_volume_guid,
    derive_hw_fingerprint, parse_manifest_fingerprint,
};
pub use elf_load::{
    EM_AARCH64, EM_RISCV, EM_X86_64, Elf64Ehdr, Elf64Phdr, ElfLoadLayout, PF_R, PF_W, PF_X,
    PT_LOAD, ParsedElf, load_elf64_segments,
};
pub use fat32::{BlockSource, Fat32Volume};
pub use fdt::{FDT_MAGIC, FdtHeader, FdtMemoryRange, FdtUartInfo, FdtView};
pub use handoff::{
    BootInfoParams, build_and_write_boot_info, jump_to_kernel_entry, stage_boot_log_handoff,
    stage_dram_opp_handoff, stage_verify_handoff, write_exit_memory_map,
};
pub use paging::{
    FramePool, PTE_DEVICE, PTE_NO_EXECUTE, PTE_WC, PTE_WRITABLE, PageTableBuilder,
    PageTableDialect, PageTableRoots, classify_chunk_as_device, map_hhdm_and_framebuffer,
};
pub use pki_verify::{
    ARM64_IMAGE_MAGIC, ARM64_IMAGE_MAGIC_OFFSET, BOOT_MONOTONIC_FLOOR_UNIX,
    BOOT_VERIFY_HANDOFF_MAGIC, BOOT_VERIFY_HANDOFF_VADDR, BootVerifyError, BootVerifyHandoff,
    BootVerifyOutcome, BootVerifyPolicy, BootVerifyStatus, DINO_SIG_END_MAGIC,
    DINO_SIG_FLAG_TIER0_CA_SIGNER, DINO_SIG_FOOTER_LEN, DINO_SIG_HEADER_LEN,
    DINO_SIG_HEADER_MAGIC, DINO_SIG_MAX_ENVELOPE_BYTES, DINO_SIG_VERSION, DinoSigHeader,
    PINNED_ROOT_CA_PEM, PINNED_TIER0_CA_PEM, ParsedDinoSig, encode_envelope, parse_boot_policy,
    parse_envelope, pinned_tier0_verifier, split_attached_trailer, verify_arm64_image,
    verify_arm64_image_with_verifier, verify_kernel_image, verify_kernel_image_early,
    verify_kernel_with_verifier,
};
pub use ramdisk::{
    DiscoveredPartition, EFI_SYSTEM_PARTITION_GUID, RamdiskTarView, SliceBlockSource,
    find_esp_partition,
};
