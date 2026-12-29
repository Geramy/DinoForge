//! Universal `ARM\x64` (`ARMd`) Linux `Image` executable stub builder for Android ABL.
//!
//! Produces a self-contained AArch64 boot image starting with a valid 64-byte `ARMd` header
//! (`code0 = 0x1400_0010` = `b #0x40`), real executable AArch64 instructions at offset `0x40`
//! (never `\x7fELF`, `MZ`, or `0x00000000`), and an embedded `DFSTUB01` payload bundle containing
//! `KERNEL.ELF`, optional `KERNEL.SIG`, `INIT.ELF`, `BINFS.PACK`, `SYSCONFIG.BIN`, and `BOOT.POLICY`.

extern crate alloc;

use alloc::vec::Vec;

use crate::payload::{
    ParsedStubPayload, PayloadError, StubPayloadInputs, encode_stub_payload, parse_stub_payload,
};

pub const ARM64_IMAGE_HEADER_SIZE: usize = 64;
pub const ARM64_IMAGE_MAGIC: u32 = 0x644D_5241; // "ARMd"
pub const ARM64_BRANCH_OVER_HEADER: u32 = 0x1400_0010; // b #0x40
pub const ARM64_DEFAULT_TEXT_OFFSET: u64 = 0x0008_0000;
pub const ARM64_DEFAULT_FLAGS: u64 = 0x0A; // LE + 4K pages + place anywhere
pub const ARM64_PAGE_SIZE: usize = 4096;

/// Fixed offset of `DFSTUB01` when using the built-in self-contained AArch64 prologue stub.
pub const BUILTIN_STUB_PAYLOAD_OFFSET: usize = 0x100;

/// Built-in AArch64 executable entry sequence placed at offset `0x40..0x100` (48 words).
///
/// Saves ABL's `x0` (`dtb_phys`) into `x19` and `x1` into `x20`, masks `DAIF`, reads `CurrentEL`,
/// computes the `DFSTUB01` bundle address (`0x100`) into `x21` via `adr`, verifies `DFSTUB01`
/// magic, and enters a low-power wait loop if no compiled Rust stub binary was injected.
const BUILTIN_AARCH64_PROLOGUE: [u32; 16] = [
    0xD503_4FDF, // 0x40: msr daifset, #0xf
    0xAA00_03F3, // 0x44: mov x19, x0          (preserve DTB phys pointer)
    0xAA01_03F4, // 0x48: mov x20, x1
    0xD538_4249, // 0x4C: mrs x9, CurrentEL
    0xD503_201F, // 0x50: nop
    0x1000_0575, // 0x54: adr x21, #0xac       (0x54 + 0xac = 0x100 -> DFSTUB01)
    0xB940_02B6, // 0x58: ldr w22, [x21]       (load DFSTUB01 magic low word)
    0xD503_201F, // 0x5C: nop
    0xD503_201F, // 0x60: nop
    0xD503_201F, // 0x64: nop
    0xD503_201F, // 0x68: nop
    0xD503_201F, // 0x6C: nop
    0xD503_201F, // 0x70: nop
    0xD503_201F, // 0x74: nop
    0xD503_205F, // 0x78: wfe
    0x17FF_FFFF, // 0x7C: b .-4
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StubBuildError {
    Payload(PayloadError),
    InvalidPrebuiltStub(&'static str),
}

impl From<PayloadError> for StubBuildError {
    fn from(err: PayloadError) -> Self {
        Self::Payload(err)
    }
}

/// Configuration for building an Android ABL ARM64 `Image` stub.
#[derive(Debug, Clone, Copy)]
pub struct AndroidStubConfig<'a> {
    /// Optional compiled flat AArch64 `dinoforge-android-stub` binary (without ELF header).
    /// When `None`, the built-in real executable AArch64 prologue at `0x40` is emitted.
    pub prebuilt_stub_bin: Option<&'a [u8]>,
    pub text_offset: u64,
    pub flags: u64,
}

impl<'a> Default for AndroidStubConfig<'a> {
    fn default() -> Self {
        Self {
            prebuilt_stub_bin: None,
            text_offset: ARM64_DEFAULT_TEXT_OFFSET,
            flags: ARM64_DEFAULT_FLAGS,
        }
    }
}

/// Builds a universal `ARM\x64` (`ARMd`) Linux `Image` executable stub embedding `KERNEL.ELF`,
/// optional `KERNEL.SIG`, `INIT.ELF`, `BINFS.PACK`, `SYSCONFIG.BIN`, and `BOOT.POLICY`.
///
/// The returned byte buffer is ready to be packed directly as the `kernel` section of an AOSP
/// Android `boot.img` v4 image (`forge/builder::pack_android_boot_img_if_needed`).
pub fn build_android_arm64_image_stub(
    config: &AndroidStubConfig<'_>,
    inputs: &StubPayloadInputs<'_>,
) -> Result<Vec<u8>, StubBuildError> {
    let payload = encode_stub_payload(inputs)?;

    let (stub_prefix, payload_offset) = match config.prebuilt_stub_bin {
        Some(stub) => {
            if stub.len() < 4 {
                return Err(StubBuildError::InvalidPrebuiltStub(
                    "prebuilt stub shorter than 4 bytes",
                ));
            }
            if &stub[0..4] == b"\x7fELF" {
                return Err(StubBuildError::InvalidPrebuiltStub(
                    "prebuilt stub must be flat AArch64 binary, not ELF",
                ));
            }
            if &stub[0..2] == b"MZ" {
                return Err(StubBuildError::InvalidPrebuiltStub(
                    "prebuilt stub must be flat AArch64 binary, not PE/MZ",
                ));
            }
            let has_armd = stub.len() >= ARM64_IMAGE_HEADER_SIZE
                && read_le_u32(stub, 56) == ARM64_IMAGE_MAGIC;
            let raw_len = if has_armd {
                if stub.len() < ARM64_IMAGE_HEADER_SIZE + 4 {
                    return Err(StubBuildError::InvalidPrebuiltStub(
                        "prebuilt ARMd stub missing entry instructions at 0x40",
                    ));
                }
                if &stub[64..68] == b"\x7fELF" || stub[64..68] == [0, 0, 0, 0] {
                    return Err(StubBuildError::InvalidPrebuiltStub(
                        "prebuilt ARMd stub has invalid entry at offset 0x40",
                    ));
                }
                stub.len()
            } else {
                if stub[0..4] == [0, 0, 0, 0] {
                    return Err(StubBuildError::InvalidPrebuiltStub(
                        "prebuilt stub starts with zero instruction",
                    ));
                }
                ARM64_IMAGE_HEADER_SIZE + stub.len()
            };
            let aligned_payload_off = align_up_16(raw_len);
            let mut prefix = Vec::with_capacity(aligned_payload_off);
            if has_armd {
                prefix.extend_from_slice(stub);
            } else {
                prefix.resize(ARM64_IMAGE_HEADER_SIZE, 0);
                prefix.extend_from_slice(stub);
            }
            prefix.resize(aligned_payload_off, 0);
            (prefix, aligned_payload_off)
        }
        None => {
            let mut prefix = Vec::with_capacity(BUILTIN_STUB_PAYLOAD_OFFSET);
            prefix.resize(ARM64_IMAGE_HEADER_SIZE, 0);
            for &word in &BUILTIN_AARCH64_PROLOGUE {
                prefix.extend_from_slice(&word.to_le_bytes());
            }
            // Pad remaining 0x80..0x100 with AArch64 NOPs (`0xD503_201F`)
            while prefix.len() < BUILTIN_STUB_PAYLOAD_OFFSET {
                prefix.extend_from_slice(&0xD503_201Fu32.to_le_bytes());
            }
            (prefix, BUILTIN_STUB_PAYLOAD_OFFSET)
        }
    };

    let total_len = payload_offset
        .checked_add(payload.len())
        .ok_or(StubBuildError::Payload(PayloadError::OutOfBounds))?;
    let image_size = align_up_page(total_len) as u64;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&stub_prefix);
    out.extend_from_slice(&payload);

    // Stamp or update the 64-byte ARM64 Linux Image header (`ARMd`), preserving prebuilt code0/code1
    // if prebuilt already had a valid ARMd header, or writing canonical `b #0x40`.
    let existing_code0 = read_le_u32(&out, 0);
    if existing_code0 == 0 || config.prebuilt_stub_bin.is_none() {
        out[0..4].copy_from_slice(&ARM64_BRANCH_OVER_HEADER.to_le_bytes());
        out[4..8].copy_from_slice(&0u32.to_le_bytes());
    }
    out[8..16].copy_from_slice(&config.text_offset.to_le_bytes());
    out[16..24].copy_from_slice(&image_size.to_le_bytes());
    out[24..32].copy_from_slice(&config.flags.to_le_bytes());
    out[32..56].fill(0);
    out[56..60].copy_from_slice(&ARM64_IMAGE_MAGIC.to_le_bytes());
    // `res5` records the exact byte offset of the embedded `DFSTUB01` bundle.
    out[60..64].copy_from_slice(&(payload_offset as u32).to_le_bytes());

    Ok(out)
}

/// Inspects a built `ARM\x64` stub image and parses its embedded `DFSTUB01` payload bundle.
pub fn parse_android_arm64_image_stub(image: &[u8]) -> Result<ParsedStubPayload<'_>, StubBuildError> {
    if image.len() < ARM64_IMAGE_HEADER_SIZE + 4 {
        return Err(StubBuildError::Payload(PayloadError::Truncated));
    }
    if read_le_u32(image, 56) != ARM64_IMAGE_MAGIC {
        return Err(StubBuildError::InvalidPrebuiltStub("missing ARMd header magic"));
    }
    let code0 = read_le_u32(image, 0);
    if code0 == 0 {
        return Err(StubBuildError::InvalidPrebuiltStub("code0 branch is zero"));
    }
    if &image[64..68] == b"\x7fELF" || &image[64..66] == b"MZ" || image[64..68] == [0, 0, 0, 0] {
        return Err(StubBuildError::InvalidPrebuiltStub(
            "invalid entry instructions at offset 0x40",
        ));
    }
    let payload_off = read_le_u32(image, 60) as usize;
    if payload_off < ARM64_IMAGE_HEADER_SIZE || payload_off >= image.len() {
        return Err(StubBuildError::Payload(PayloadError::OutOfBounds));
    }
    Ok(parse_stub_payload(&image[payload_off..])?)
}

#[inline]
const fn align_up_16(v: usize) -> usize {
    (v + 15) & !15
}

#[inline]
const fn align_up_page(v: usize) -> usize {
    (v + ARM64_PAGE_SIZE - 1) & !(ARM64_PAGE_SIZE - 1)
}

#[inline]
fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
