//! Embedded `DFSTUB01` payload container for `dinoforge-android-stub`.

extern crate alloc;

use alloc::vec::Vec;
use boot_stage_core::{EM_AARCH64, ParsedElf};

/// Magic identifying the `DFSTUB01` payload bundle embedded inside `dinoforge-android-stub`.
pub const STUB_PAYLOAD_MAGIC: [u8; 8] = *b"DFSTUB01";
pub const STUB_PAYLOAD_VERSION: u32 = 1;
pub const STUB_PAYLOAD_HEADER_SIZE: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadError {
    Truncated,
    BadMagic,
    UnsupportedVersion,
    OutOfBounds,
    DigestMismatch,
    InvalidElf(&'static str),
    EmptyKernel,
}

/// Borrowed inputs used to encode a `DFSTUB01` payload bundle.
#[derive(Debug, Clone, Copy)]
pub struct StubPayloadInputs<'a> {
    pub kernel_elf: &'a [u8],
    pub kernel_sig: Option<&'a [u8]>,
    pub init_elf: Option<&'a [u8]>,
    pub binfs_pack: Option<&'a [u8]>,
    pub sysconfig: Option<&'a [u8]>,
    pub boot_policy: Option<&'a [u8]>,
}

/// Parsed view over a `DFSTUB01` bundle.
#[derive(Debug, Clone, Copy)]
pub struct ParsedStubPayload<'a> {
    pub kernel_elf: &'a [u8],
    pub kernel_sig: Option<&'a [u8]>,
    pub init_elf: Option<&'a [u8]>,
    pub binfs_pack: Option<&'a [u8]>,
    pub sysconfig: Option<&'a [u8]>,
    pub boot_policy: Option<&'a [u8]>,
    pub payload_blake3: [u8; 32],
}

/// Encodes `DFSTUB01` (96-byte header + concatenated payload sections with BLAKE3 digest).
pub fn encode_stub_payload(inputs: &StubPayloadInputs<'_>) -> Result<Vec<u8>, PayloadError> {
    if inputs.kernel_elf.is_empty() {
        return Err(PayloadError::EmptyKernel);
    }
    ParsedElf::parse_for_machine(inputs.kernel_elf, Some(EM_AARCH64))
        .map_err(PayloadError::InvalidElf)?;

    let sig = inputs.kernel_sig.unwrap_or(&[]);
    let init = inputs.init_elf.unwrap_or(&[]);
    let binfs = inputs.binfs_pack.unwrap_or(&[]);
    let syscfg = inputs.sysconfig.unwrap_or(&[]);
    let policy = inputs.boot_policy.unwrap_or(&[]);

    let body_len = inputs
        .kernel_elf
        .len()
        .checked_add(sig.len())
        .and_then(|v| v.checked_add(init.len()))
        .and_then(|v| v.checked_add(binfs.len()))
        .and_then(|v| v.checked_add(syscfg.len()))
        .and_then(|v| v.checked_add(policy.len()))
        .ok_or(PayloadError::OutOfBounds)?;
    let total_len = STUB_PAYLOAD_HEADER_SIZE
        .checked_add(body_len)
        .ok_or(PayloadError::OutOfBounds)?;

    let mut out = Vec::with_capacity(total_len);
    out.resize(STUB_PAYLOAD_HEADER_SIZE, 0);
    out.extend_from_slice(inputs.kernel_elf);
    out.extend_from_slice(sig);
    out.extend_from_slice(init);
    out.extend_from_slice(binfs);
    out.extend_from_slice(syscfg);
    out.extend_from_slice(policy);

    let digest = *blake3::hash(&out[STUB_PAYLOAD_HEADER_SIZE..]).as_bytes();

    out[0..8].copy_from_slice(&STUB_PAYLOAD_MAGIC);
    out[8..12].copy_from_slice(&STUB_PAYLOAD_VERSION.to_le_bytes());
    out[12..16].copy_from_slice(&(STUB_PAYLOAD_HEADER_SIZE as u32).to_le_bytes());
    out[16..24].copy_from_slice(&(total_len as u64).to_le_bytes());
    out[24..32].copy_from_slice(&(inputs.kernel_elf.len() as u64).to_le_bytes());
    out[32..40].copy_from_slice(&(sig.len() as u64).to_le_bytes());
    out[40..48].copy_from_slice(&(init.len() as u64).to_le_bytes());
    out[48..56].copy_from_slice(&(binfs.len() as u64).to_le_bytes());
    out[56..60].copy_from_slice(&(syscfg.len() as u32).to_le_bytes());
    out[60..64].copy_from_slice(&(policy.len() as u32).to_le_bytes());
    out[64..96].copy_from_slice(&digest);
    Ok(out)
}

/// Parses and verifies the BLAKE3 integrity of a `DFSTUB01` payload bundle.
pub fn parse_stub_payload(bytes: &[u8]) -> Result<ParsedStubPayload<'_>, PayloadError> {
    if bytes.len() < STUB_PAYLOAD_HEADER_SIZE {
        return Err(PayloadError::Truncated);
    }
    if bytes[0..8] != STUB_PAYLOAD_MAGIC {
        return Err(PayloadError::BadMagic);
    }
    let version = read_le_u32(bytes, 8);
    if version != STUB_PAYLOAD_VERSION {
        return Err(PayloadError::UnsupportedVersion);
    }
    let header_size = read_le_u32(bytes, 12) as usize;
    if header_size != STUB_PAYLOAD_HEADER_SIZE {
        return Err(PayloadError::OutOfBounds);
    }
    let total_len = read_le_u64(bytes, 16) as usize;
    if total_len < STUB_PAYLOAD_HEADER_SIZE || total_len > bytes.len() {
        return Err(PayloadError::Truncated);
    }
    let k_len = read_le_u64(bytes, 24) as usize;
    let sig_len = read_le_u64(bytes, 32) as usize;
    let init_len = read_le_u64(bytes, 40) as usize;
    let binfs_len = read_le_u64(bytes, 48) as usize;
    let syscfg_len = read_le_u32(bytes, 56) as usize;
    let policy_len = read_le_u32(bytes, 60) as usize;

    let sum = STUB_PAYLOAD_HEADER_SIZE
        .checked_add(k_len)
        .and_then(|v| v.checked_add(sig_len))
        .and_then(|v| v.checked_add(init_len))
        .and_then(|v| v.checked_add(binfs_len))
        .and_then(|v| v.checked_add(syscfg_len))
        .and_then(|v| v.checked_add(policy_len))
        .ok_or(PayloadError::OutOfBounds)?;
    if sum != total_len {
        return Err(PayloadError::OutOfBounds);
    }

    let mut expected_digest = [0u8; 32];
    expected_digest.copy_from_slice(&bytes[64..96]);
    let actual_digest = *blake3::hash(&bytes[STUB_PAYLOAD_HEADER_SIZE..total_len]).as_bytes();
    if actual_digest != expected_digest {
        return Err(PayloadError::DigestMismatch);
    }

    let mut cur = STUB_PAYLOAD_HEADER_SIZE;
    let kernel_elf = &bytes[cur..cur + k_len];
    cur += k_len;
    let kernel_sig = non_empty(&bytes[cur..cur + sig_len]);
    cur += sig_len;
    let init_elf = non_empty(&bytes[cur..cur + init_len]);
    cur += init_len;
    let binfs_pack = non_empty(&bytes[cur..cur + binfs_len]);
    cur += binfs_len;
    let sysconfig = non_empty(&bytes[cur..cur + syscfg_len]);
    cur += syscfg_len;
    let boot_policy = non_empty(&bytes[cur..cur + policy_len]);

    if kernel_elf.is_empty() {
        return Err(PayloadError::EmptyKernel);
    }
    Ok(ParsedStubPayload {
        kernel_elf,
        kernel_sig,
        init_elf,
        binfs_pack,
        sysconfig,
        boot_policy,
        payload_blake3: expected_digest,
    })
}

fn non_empty(s: &[u8]) -> Option<&[u8]> {
    if s.is_empty() { None } else { Some(s) }
}

fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}
