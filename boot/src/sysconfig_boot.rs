//! UEFI bootloader `SYSCONFIG.BIN` verification, dirty-boot watchdog, and A/B `SYSCONFIG.LKG` fallback.

use runtime_abi::sysconfig::{SYSCONFIG_FLAG_SIGNED, SysConfigBlob};

pub use crate::ed25519::ed25519_verify_strict;

pub const BOOT_MAX_DIRTY_BOOTS: u8 = 2;
pub const SYSCONFIG_HANDOFF_MAGIC: [u8; 8] = *b"DFSBHO\0\0";
pub const SYSCONFIG_PKI_ATTACHED_MAGIC: [u8; 8] = *b"DFSPKI1\0";

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysConfigBootHandoff {
    pub magic: [u8; 8],
    pub usable_ram_bytes: u64,
    pub fallback_used: u8,
    pub dirty_boot_count: u8,
    pub signed_verified: u8,
    pub _pad: [u8; 5],
    pub _reserved: [u8; 40],
    pub blob: SysConfigBlob,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysConfigBootSelection {
    pub blob: SysConfigBlob,
    pub fallback_used: bool,
    pub signed_verified: bool,
    pub dirty_boot_count: u8,
}

pub fn parse_dirty_boot_count(raw: &[u8]) -> u8 {
    if raw.len() >= 5 && &raw[..4] == b"DFBS" {
        return raw[4];
    }
    raw.first().copied().unwrap_or(0)
}

pub fn encode_dirty_boot_state(next_count: u8) -> [u8; 8] {
    [b'D', b'F', b'B', b'S', next_count, 0, 0, 0]
}

/// Parses a 32-byte raw or 64-hex-char Ed25519 verifying public key from `\EFI\DINOFORGE\SYSCONFIG.PUB`.
pub fn parse_root_verifying_key(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        return Some(out);
    }
    let text = core::str::from_utf8(raw).ok()?;
    let mut nibs = [0u8; 64];
    let mut count = 0usize;
    for b in text.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if count >= 64 {
            return None;
        }
        nibs[count] = hex_nib(b)?;
        count += 1;
    }
    if count != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (nibs[i * 2] << 4) | nibs[i * 2 + 1];
    }
    Some(out)
}

fn hex_nib(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_blob_bytes(raw: &[u8]) -> Result<SysConfigBlob, &'static str> {
    let expected = core::mem::size_of::<SysConfigBlob>();
    if raw.len() == expected {
        // Plain 384-byte container.
    } else if raw.len() >= expected + 16
        && raw[expected..expected + 8] == SYSCONFIG_PKI_ATTACHED_MAGIC
    {
        let json_len = u32::from_le_bytes([
            raw[expected + 8],
            raw[expected + 9],
            raw[expected + 10],
            raw[expected + 11],
        ]) as usize;
        if (expected + 16).checked_add(json_len) != Some(raw.len()) {
            return Err("invalid DFSPKI1 SysConfig trailer length");
        }
        if core::str::from_utf8(&raw[expected + 16..]).is_err() {
            return Err("invalid DFSPKI1 SysConfig trailer UTF-8");
        }
    } else {
        return Err("invalid SysConfigBlob byte length");
    }
    let mut uninit = core::mem::MaybeUninit::<SysConfigBlob>::uninit();
    unsafe {
        core::ptr::copy_nonoverlapping(raw.as_ptr(), uninit.as_mut_ptr() as *mut u8, expected);
        Ok(uninit.assume_init())
    }
}

pub fn verify_boot_blob(
    raw: &[u8],
    root_vk: Option<&[u8; 32]>,
    usable_ram_bytes: u64,
    release_mode: bool,
) -> Result<(SysConfigBlob, bool), &'static str> {
    let blob = parse_blob_bytes(raw)?;
    if blob
        .validate_bounds_and_ram_with_release(usable_ram_bytes, release_mode)
        .is_err()
    {
        return Err("SysConfigBlob failed bounds/RAM/security validation");
    }
    if blob.verify_payload_sha256().is_err() {
        return Err("SysConfigBlob payload SHA-256 mismatch");
    }

    let is_signed = (blob.header.flags & SYSCONFIG_FLAG_SIGNED) != 0;
    let unsigned_allowed = !release_mode && blob.security.allow_unsigned_blob != 0;

    let mut signed_verified = false;
    if let Some(vk) = root_vk {
        if !is_signed {
            if !unsigned_allowed {
                return Err("unsigned SysConfigBlob rejected by boot policy");
            }
        } else {
            let msg = signing_transcript(&blob);
            if !ed25519_verify_strict(vk, &msg, &blob.header.ed25519_sig) {
                return Err("SysConfigBlob Ed25519 signature invalid");
            }
            signed_verified = true;
        }
    } else if release_mode && is_signed {
        return Err("signed SysConfigBlob requires SYSCONFIG.PUB root key");
    }

    Ok((blob, signed_verified))
}

/// Selects and verifies the active boot `SysConfigBlob` with automatic A/B fallback to
/// `SYSCONFIG.LKG` whenever `dirty_boot_count >= BOOT_MAX_DIRTY_BOOTS` or `SYSCONFIG.BIN`
/// fails integrity/signature/bounds checks.
pub fn select_boot_sysconfig(
    primary: Option<&[u8]>,
    lkg: Option<&[u8]>,
    root_vk: Option<&[u8; 32]>,
    usable_ram_bytes: u64,
    dirty_boot_count: u8,
    release_mode: bool,
) -> Result<SysConfigBootSelection, &'static str> {
    if dirty_boot_count < BOOT_MAX_DIRTY_BOOTS
        && let Some(raw) = primary
        && let Ok((blob, signed_verified)) =
            verify_boot_blob(raw, root_vk, usable_ram_bytes, release_mode)
    {
        return Ok(SysConfigBootSelection {
            blob,
            fallback_used: false,
            signed_verified,
            dirty_boot_count,
        });
    }

    if let Some(raw) = lkg
        && let Ok((blob, signed_verified)) =
            verify_boot_blob(raw, root_vk, usable_ram_bytes, release_mode)
    {
        return Ok(SysConfigBootSelection {
            blob,
            fallback_used: true,
            signed_verified,
            dirty_boot_count,
        });
    }

    Err("neither primary SYSCONFIG.BIN nor fallback SYSCONFIG.LKG verified")
}

fn signing_transcript(blob: &SysConfigBlob) -> [u8; 112] {
    let mut msg = [0u8; 112];
    msg[0..16].copy_from_slice(b"DFSCFG-SIG-V1\0\0\0");
    msg[16..20].copy_from_slice(&blob.header.abi_version.to_le_bytes());
    msg[20..28].copy_from_slice(&blob.header.generation.to_le_bytes());
    msg[28..32].copy_from_slice(&blob.header.flags.to_le_bytes());
    msg[32..40].copy_from_slice(&blob.header.min_ram_bytes.to_le_bytes());
    msg[40..48].copy_from_slice(&blob.header.estimated_ram_bytes.to_le_bytes());
    msg[48..80].copy_from_slice(&blob.header.profile_id);
    msg[80..112].copy_from_slice(&blob.header.payload_sha256);
    msg
}
