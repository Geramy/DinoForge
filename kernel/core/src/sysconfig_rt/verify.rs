use super::ed25519::ed25519_verify_strict;
use super::types::{BootFallbackReport, SYSCONFIG_MAX_DIRTY_BOOTS, SysConfigVerifyError};
use runtime_abi::sysconfig::{SYSCONFIG_FLAG_SIGNED, SysConfigBlob, SysConfigError};

/// Returns `true` when transitioning from `prev` to `next` alters a reboot-only kernel
/// parameter (allocator reserves, page-table/stack sizing, task/fd limits, KASLR/IOMMU).
pub const fn detect_reboot_required(prev: &SysConfigBlob, next: &SysConfigBlob) -> bool {
    prev.mm.mmap_min_addr != next.mm.mmap_min_addr
        || prev.mm.kernel_stack_kb != next.mm.kernel_stack_kb
        || prev.mm.max_vmo_count != next.mm.max_vmo_count
        || prev.mm.page_alloc_reserve_kb != next.mm.page_alloc_reserve_kb
        || prev.mm.hugepages_enabled != next.mm.hugepages_enabled
        || prev.sched.max_threads != next.sched.max_threads
        || prev.sched.max_tasks != next.sched.max_tasks
        || prev.fs.max_open_fds != next.fs.max_open_fds
        || prev.fs.max_mounts != next.fs.max_mounts
        || prev.security.enforce_kaslr != next.security.enforce_kaslr
        || prev.security.enforce_iommu != next.security.enforce_iommu
        || prev.security.min_aslr_entropy_bits != next.security.min_aslr_entropy_bits
}

/// Verifies `blob` against schema bounds, RAM budget, SHA-256 payload digest,
/// Ed25519 signature (strict RFC 8032), and anti-rollback against `current` (if provided).
pub fn verify_candidate_blob(
    blob: &SysConfigBlob,
    current: Option<&SysConfigBlob>,
    ram_bytes: u64,
    release_mode: bool,
    trusted_vk: Option<&[u8; 32]>,
) -> Result<bool, SysConfigVerifyError> {
    if let Err(e) = blob.validate_bounds_and_ram_with_release(ram_bytes, release_mode) {
        return Err(SysConfigVerifyError::SchemaOrBounds(e));
    }
    if blob.verify_payload_sha256().is_err() {
        return Err(SysConfigVerifyError::PayloadShaMismatch);
    }

    if let Some(cur) = current
        && let Err(e) = blob.validate_upgrade_from(cur)
    {
        return Err(match e {
            SysConfigError::GenerationRollback => SysConfigVerifyError::GenerationRollback,
            other => SysConfigVerifyError::SchemaOrBounds(other),
        });
    }

    let is_signed = (blob.header.flags & SYSCONFIG_FLAG_SIGNED) != 0;
    let unsigned_allowed = !release_mode && blob.security.allow_unsigned_blob != 0;

    let mut signed_verified = false;
    if let Some(vk) = trusted_vk {
        if !is_signed {
            if !unsigned_allowed {
                return Err(SysConfigVerifyError::SignatureMissing);
            }
        } else {
            let msg = signing_transcript(blob);
            if !ed25519_verify_strict(vk, &msg, &blob.header.ed25519_sig) {
                return Err(SysConfigVerifyError::SignatureInvalid);
            }
            signed_verified = true;
        }
    } else if release_mode && is_signed {
        return Err(SysConfigVerifyError::SignatureMissing);
    }

    Ok(signed_verified)
}

/// Evaluates boot-time `sysconfig.bin` with automatic verified A/B fallback to `sysconfig.lkg`
/// if `dirty_boot_count >= SYSCONFIG_MAX_DIRTY_BOOTS` or primary verification fails.
pub fn select_boot_sysconfig_from_bytes(
    primary_bytes: Option<&[u8]>,
    lkg_bytes: Option<&[u8]>,
    trusted_vk: Option<&[u8; 32]>,
    ram_bytes: u64,
    dirty_boot_count: u8,
    release_mode: bool,
) -> Result<BootFallbackReport, SysConfigVerifyError> {
    if dirty_boot_count < SYSCONFIG_MAX_DIRTY_BOOTS
        && let Some(raw) = primary_bytes
        && let Ok(blob) = parse_blob_bytes(raw)
        && let Ok(signed_verified) =
            verify_candidate_blob(&blob, None, ram_bytes, release_mode, trusted_vk)
    {
        return Ok(BootFallbackReport {
            blob,
            fallback_to_lkg: false,
            signed_verified,
        });
    }

    if let Some(raw) = lkg_bytes
        && let Ok(blob) = parse_blob_bytes(raw)
        && let Ok(signed_verified) =
            verify_candidate_blob(&blob, None, ram_bytes, release_mode, trusted_vk)
    {
        return Ok(BootFallbackReport {
            blob,
            fallback_to_lkg: true,
            signed_verified,
        });
    }

    Err(SysConfigVerifyError::BootFallbackExhausted)
}

/// Parses a raw 384-byte `SysConfigBlob` slice cleanly without assuming caller alignment.
pub fn parse_blob_bytes(raw: &[u8]) -> Result<SysConfigBlob, SysConfigVerifyError> {
    let expected = core::mem::size_of::<SysConfigBlob>();
    if raw.len() != expected {
        return Err(SysConfigVerifyError::InvalidLength);
    }
    let mut uninit = core::mem::MaybeUninit::<SysConfigBlob>::uninit();
    unsafe {
        core::ptr::copy_nonoverlapping(raw.as_ptr(), uninit.as_mut_ptr() as *mut u8, expected);
        Ok(uninit.assume_init())
    }
}

/// Parses a 32-byte raw or 64-hex-char Ed25519 verifying key (`sysconfig.pub`).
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
        let nib = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        nibs[count] = nib;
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

/// Canonical 112-byte signing transcript matching `user/dinocfgc/src/signing.rs`.
pub fn signing_transcript(blob: &SysConfigBlob) -> [u8; 112] {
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
