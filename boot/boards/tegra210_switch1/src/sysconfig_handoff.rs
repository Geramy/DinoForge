//! `SYSCONFIG.BIN` / `SYSCONFIG.LKG` validation and read-only (`R--`) handoff page staging.

use boot_stage_core::board::{BootFileId, PlatformBootBoard};
use boot_stage_core::paging::{PTE_NO_EXECUTE, PageTableBuilder};
use boot_stage_core::pki_verify::{BootVerifyOutcome, BootVerifyPolicy};
use runtime_abi::sysconfig::SysConfigBlob;

pub const SYSCONFIG_HANDOFF_VADDR: u64 = 0xFFFF_D000_0000_0000;
pub const SYSCONFIG_HANDOFF_MAGIC: [u8; 8] = *b"DFSBHO\0\0";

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

fn parse_sysconfig_blob(raw: &[u8], usable_ram_bytes: u64, release: bool) -> Result<SysConfigBlob, &'static str> {
    let expected = core::mem::size_of::<SysConfigBlob>();
    if raw.len() < expected {
        return Err("SysConfigBlob truncated");
    }
    let mut uninit = core::mem::MaybeUninit::<SysConfigBlob>::uninit();
    let blob = unsafe {
        core::ptr::copy_nonoverlapping(raw.as_ptr(), uninit.as_mut_ptr() as *mut u8, expected);
        uninit.assume_init()
    };
    blob.validate_bounds_and_ram_with_release(usable_ram_bytes, release)
        .map_err(|_| "SysConfigBlob failed bounds/RAM validation")?;
    blob.verify_payload_sha256()
        .map_err(|_| "SysConfigBlob SHA-256 mismatch")?;
    Ok(blob)
}

/// Loads `SYSCONFIG.BIN` (falling back to `SYSCONFIG.LKG`), validates it, and maps the
/// read-only handoff page at [`SYSCONFIG_HANDOFF_VADDR`].
pub fn stage_sysconfig_handoff<B: PlatformBootBoard>(
    board: &mut B,
    pt: &mut PageTableBuilder,
    usable_ram_bytes: u64,
    verify_outcome: &BootVerifyOutcome,
) -> Result<(), &'static str> {
    let primary = board.load_boot_file(BootFileId::SysConfigPrimary)?;
    let lkg = board.load_boot_file(BootFileId::SysConfigLkg)?;
    if primary.is_none() && lkg.is_none() {
        return Ok(());
    }
    let release = verify_outcome.policy == BootVerifyPolicy::Enforcing;

    let mut chosen: Option<(SysConfigBlob, bool)> = None;
    if let Some(s) = primary {
        let bytes = unsafe { core::slice::from_raw_parts(board.phys_to_ptr(s.phys_addr), s.len) };
        if let Ok(blob) = parse_sysconfig_blob(bytes, usable_ram_bytes, release) {
            chosen = Some((blob, false));
        }
    }
    if chosen.is_none()
        && let Some(s) = lkg
    {
        let bytes = unsafe { core::slice::from_raw_parts(board.phys_to_ptr(s.phys_addr), s.len) };
        if let Ok(blob) = parse_sysconfig_blob(bytes, usable_ram_bytes, release) {
            chosen = Some((blob, true));
        }
    }
    let (blob, fallback_used) = chosen.ok_or("both SYSCONFIG.BIN and SYSCONFIG.LKG invalid")?;

    let handoff_phys = board.alloc_zeroed_pages(1)?;
    let handoff = SysConfigBootHandoff {
        magic: SYSCONFIG_HANDOFF_MAGIC,
        usable_ram_bytes,
        fallback_used: u8::from(fallback_used),
        dirty_boot_count: 0,
        signed_verified: 0,
        _pad: [0; 5],
        _reserved: [0; 40],
        blob,
    };
    unsafe {
        let ptr = board.phys_to_ptr(handoff_phys) as *mut SysConfigBootHandoff;
        core::ptr::write(ptr, handoff);
    }
    pt.map_4k(SYSCONFIG_HANDOFF_VADDR, handoff_phys, PTE_NO_EXECUTE)?;
    Ok(())
}
