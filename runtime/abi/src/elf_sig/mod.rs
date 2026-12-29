//! Shared ELF64 `.dinoforge.sig` envelope format, `TrustTier` ABI, canonical ELF64
//! covered-payload helper, `auxv` trust keys, and `BootVerifyHandoff` ABI (`#![no_std]`).

mod elf64;
mod envelope;
mod types;

pub use elf64::{
    find_elf64_dinoforge_sig_section, find_elf64_signature, visit_elf64_covered_payload,
};
pub use envelope::{
    encode_envelope_into, parse_envelope, required_envelope_len, split_attached_trailer,
};
pub use types::{
    AT_DINO_BOOT_CAP, AT_DINO_BOOT_STATUS, AT_DINO_TRUST_TIER, AT_DINO_VERIFY_POLICY,
    BOOT_VERIFY_HANDOFF_MAGIC, BOOT_VERIFY_HANDOFF_VADDR, BootVerifyHandoff, BootVerifyStatus,
    DINO_ELF_PT_LOAD_COVERAGE_DOMAIN, DINO_SIG_END_MAGIC, DINO_SIG_FLAG_DIGEST_SHA384,
    DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE, DINO_SIG_FLAG_TIER0_CA_SIGNER, DINO_SIG_FLAGS_VALID_MASK,
    DINO_SIG_FOOTER_LEN, DINO_SIG_HEADER_LEN, DINO_SIG_HEADER_MAGIC, DINO_SIG_MAX_ENVELOPE_BYTES,
    DINO_SIG_VERSION, DINOFORGE_SIG_SECTION_NAME, DinoSigHeader, DinoSigParseError, ElfSigLocation,
    ElfVerifyPolicy, ParsedDinoSig, TrustTier,
};
