//! Multi-Arch (`x86_64` / `aarch64` / `riscv64`) Zero-Alloc ELF64 Static Analyzer
//! & `.dinoforge.sig` ECDSA P-384 Verification Engine (`#![no_std]`, zero `#[cfg(target_arch)]`).

mod arch_profile;
mod report;
mod sched_profile;
mod sha384;
mod sig_stream;
mod sig_verify;
mod syscall_scan;
mod x86_decode;

pub use report::{
    DEV_HINT_BLK0, DEV_HINT_GPU0, DEV_HINT_NET0, DEV_HINT_NPU0, DEV_HINT_NVME0, DEV_HINT_TOUCH0,
    StaticAuditReport, scan_rodata_literals,
};
pub use sched_profile::{
    DEFAULT_EXEC_SCAN_BUDGET_BYTES, MAX_INFERRED_CRIT_RANGES, StaticSchedProfile,
    StaticWorkloadProfile, WorkingSetTier, audit_and_profile_elf64, find_and_parse_sched_section,
    profile_elf64, profile_elf64_with_budget,
};
pub use sha384::{
    EXEC_MONOTONIC_FLOOR_UNIX, ElfTrustVerdict, MAX_EAGER_SIG_VERIFY_BYTES, Sha384Hasher,
    compute_publisher_spki_sha256, pinned_exec_pki_verifier,
};
pub use sig_stream::verify_elf64_signature_streaming;
pub use sig_verify::verify_elf64_signature_bytes;
pub use syscall_scan::{
    analyze_elf64, scan_aarch64_code, scan_riscv64_code, scan_x86_64_code,
};

pub(super) const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub(super) const ELFCLASS64: u8 = 2;
pub(super) const PT_LOAD: u32 = 1;
pub(super) const PF_X: u32 = 1;
pub(super) const PF_R: u32 = 4;
pub(super) const SHT_NOBITS: u32 = 8;
pub(super) const MAX_ELF64_PHDRS: usize = 64;
pub(super) const MAX_ELF64_SHDRS: usize = 512;

pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;

/// Public PEM of the pinned `DinoForgeOS Tier-0 Kernel CA` (zero private keys).
pub const PINNED_TIER0_CA_PEM: &str =
    include_str!("../../../../config/certs/dinoforge-tier0-kernel-ca.crt");
/// Public PEM of the pinned `DinoForgeOS Tier-1 Driver & SysConfig CA` (zero private keys).
pub const PINNED_TIER1_CA_PEM: &str =
    include_str!("../../../../config/certs/dinoforge-tier1-driver-ca.crt");
/// Public PEM of the pinned `DinoForgeOS Tier-2 System CA` (zero private keys).
pub const PINNED_TIER2_CA_PEM: &str =
    include_str!("../../../../config/certs/dinoforge-tier2-system-ca.crt");
/// Public PEM of the pinned `DinoForgeOS Tier-3 App & Package CA` (zero private keys).
pub const PINNED_TIER3_CA_PEM: &str =
    include_str!("../../../../config/certs/dinoforge-tier3-pkg-ca.crt");

#[inline]
pub(super) fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
pub(super) fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
pub(super) fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}
