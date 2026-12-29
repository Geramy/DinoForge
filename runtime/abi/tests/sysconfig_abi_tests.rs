//! Fixed-ABI layout, bounds, RAM-cost evaluation, and security invariant tests for `SysConfigBlob`.

use core::mem::{align_of, offset_of, size_of};
use runtime_abi::sysconfig::{
    FsSysConfig, MmSysConfig, NetSysConfig, SYSCONFIG_ABI_VERSION, SYSCONFIG_ALIGN,
    SYSCONFIG_FLAG_DEV_UNSIGNED_OK, SYSCONFIG_FLAG_RELEASE, SYSCONFIG_MAGIC,
    SYSCONFIG_SCHEMA_FIELDS, SchedSysConfig, SecuritySysConfig, SysConfigBlob, SysConfigError,
    SysConfigHeader, SysConfigSection,
};

const COMPILE_TIME_2G_BLOB: SysConfigBlob = SysConfigBlob::baseline_2g();
const _: () = {
    assert!(COMPILE_TIME_2G_BLOB.header.estimated_ram_bytes > 0);
    assert!(COMPILE_TIME_2G_BLOB
        .validate_bounds_and_ram_with_release(2 * 1024 * 1024 * 1024, true)
        .is_ok());
};

#[test]
fn fixed_abi_layout_alignment_and_offsets_match_spec() {
    assert_eq!(SYSCONFIG_MAGIC, *b"DFSCFG\0\0");
    assert_eq!(SYSCONFIG_ABI_VERSION, 1);
    assert_eq!(SYSCONFIG_ALIGN, 64);

    assert_eq!(size_of::<SysConfigHeader>(), 192);
    assert_eq!(align_of::<SysConfigHeader>(), 8);
    assert_eq!(offset_of!(SysConfigHeader, magic), 0);
    assert_eq!(offset_of!(SysConfigHeader, abi_version), 8);
    assert_eq!(offset_of!(SysConfigHeader, struct_size), 12);
    assert_eq!(offset_of!(SysConfigHeader, generation), 16);
    assert_eq!(offset_of!(SysConfigHeader, flags), 24);
    assert_eq!(offset_of!(SysConfigHeader, min_ram_bytes), 32);
    assert_eq!(offset_of!(SysConfigHeader, estimated_ram_bytes), 40);
    assert_eq!(offset_of!(SysConfigHeader, payload_sha256), 48);
    assert_eq!(offset_of!(SysConfigHeader, ed25519_sig), 80);
    assert_eq!(offset_of!(SysConfigHeader, profile_id), 144);

    assert_eq!(size_of::<NetSysConfig>(), 40);
    assert_eq!(align_of::<NetSysConfig>(), 4);
    assert_eq!(size_of::<MmSysConfig>(), 48);
    assert_eq!(align_of::<MmSysConfig>(), 8);
    assert_eq!(size_of::<SchedSysConfig>(), 40);
    assert_eq!(align_of::<SchedSysConfig>(), 8);
    assert_eq!(size_of::<FsSysConfig>(), 32);
    assert_eq!(align_of::<FsSysConfig>(), 4);
    assert_eq!(size_of::<SecuritySysConfig>(), 24);
    assert_eq!(align_of::<SecuritySysConfig>(), 4);

    assert_eq!(size_of::<SysConfigBlob>(), 384);
    assert_eq!(align_of::<SysConfigBlob>(), 64);
    assert_eq!(offset_of!(SysConfigBlob, header), 0);
    assert_eq!(offset_of!(SysConfigBlob, net), 192);
    assert_eq!(offset_of!(SysConfigBlob, mm), 232);
    assert_eq!(offset_of!(SysConfigBlob, sched), 280);
    assert_eq!(offset_of!(SysConfigBlob, fs), 320);
    assert_eq!(offset_of!(SysConfigBlob, security), 352);
    assert_eq!(offset_of!(SysConfigBlob, _tail_pad), 376);
}

#[test]
fn schema_metadata_covers_all_sections_with_valid_offsets() {
    let mut seen_net = 0usize;
    let mut seen_mm = 0usize;
    let mut seen_sched = 0usize;
    let mut seen_fs = 0usize;
    let mut seen_sec = 0usize;

    for meta in SYSCONFIG_SCHEMA_FIELDS {
        assert!(meta.offset_in_blob >= size_of::<SysConfigHeader>());
        assert!(meta.offset_in_blob < size_of::<SysConfigBlob>());
        assert!(meta.min <= meta.max);
        match meta.section {
            SysConfigSection::Net => seen_net += 1,
            SysConfigSection::Mm => seen_mm += 1,
            SysConfigSection::Sched => seen_sched += 1,
            SysConfigSection::Fs => seen_fs += 1,
            SysConfigSection::Security => seen_sec += 1,
        }
    }

    assert!(seen_net >= 10);
    assert!(seen_mm >= 10);
    assert!(seen_sched >= 9);
    assert!(seen_fs >= 8);
    assert!(seen_sec >= 11);
}

#[test]
fn payload_sha256_sealing_and_tamper_detection() {
    let mut blob = SysConfigBlob::baseline_2g();
    blob.set_profile_id(b"qemu-x86_64");
    blob.seal_payload_sha256();
    assert_eq!(blob.verify_payload_sha256(), Ok(()));
    assert_ne!(blob.header.payload_sha256, [0u8; 32]);

    // Mutating any payload field must invalidate the payload SHA-256.
    blob.net.max_sockets += 1;
    assert_eq!(
        blob.verify_payload_sha256(),
        Err(SysConfigError::PayloadHashMismatch)
    );
}

#[test]
fn bounds_validation_rejects_out_of_range_and_relational_violations() {
    let ram_2g = 2 * 1024 * 1024 * 1024;
    let base = SysConfigBlob::baseline_2g();
    assert_eq!(base.validate_bounds_and_ram_with_release(ram_2g, true), Ok(()));

    // Bad magic / version / struct size / dirty padding
    let mut b = base;
    b.header.magic = *b"BADMAGIC";
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::InvalidMagic)
    );

    let mut b = base;
    b.header.abi_version = 99;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::UnsupportedAbiVersion)
    );

    let mut b = base;
    b.header.struct_size = 128;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::InvalidStructSize)
    );

    let mut b = base;
    b._tail_pad[0] = 1;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::DirtyPadding)
    );

    // Out-of-bounds fields across subsystems
    let mut b = base;
    b.net.max_sockets = 4;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::OutOfBounds("net.max_sockets"))
    );

    let mut b = base;
    b.mm.zram_max_pct = 90;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::OutOfBounds("mm.zram_max_pct"))
    );

    let mut b = base;
    b.sched.grace_window_ns = 10;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::OutOfBounds("sched.grace_window_ns"))
    );

    let mut b = base;
    b.fs.max_open_fds = 1;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::OutOfBounds("fs.max_open_fds"))
    );

    // Relational invariants
    let mut b = base;
    b.sched.max_threads = 64;
    b.sched.max_tasks = 128;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::RelationalInvariant(
            "sched.max_threads < sched.max_tasks"
        ))
    );

    let mut b = base;
    b.sched.timeslice_us = 1000;
    b.sched.min_granularity_us = 2000;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::RelationalInvariant(
            "sched.min_granularity_us > sched.timeslice_us"
        ))
    );

    // Invalid boolean value
    let mut b = base;
    b.net.vpp_enabled = 2;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::InvalidBoolean("net.vpp_enabled"))
    );
}

#[test]
fn ram_budget_evaluator_rejects_oversubscription_and_header_mismatch() {
    let base = SysConfigBlob::baseline_2g();
    let ram_2g = 2 * 1024 * 1024 * 1024u64;

    // Below min_system_ram
    assert_eq!(
        base.validate_bounds_and_ram(128 * 1024 * 1024),
        Err(SysConfigError::InsufficientSystemRam)
    );

    // Below blob.header.min_ram_bytes (512 MiB)
    assert_eq!(
        base.validate_bounds_and_ram(384 * 1024 * 1024),
        Err(SysConfigError::RamOversubscription)
    );

    // Header lying about estimated_ram_bytes
    let mut b = base;
    b.header.estimated_ram_bytes = 1024;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::HeaderRamMismatch)
    );

    // Huge page cache exceeding 65% of 2 GiB
    let mut b = base;
    b.fs.page_cache_mb = 1536;
    b.seal_payload_sha256();
    b.header.min_ram_bytes = b.header.estimated_ram_bytes;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::RamOversubscription)
    );

    // Huge network socket allocation exceeding 65% of 2 GiB
    let mut b = base;
    b.net.max_sockets = 4096;
    b.net.tcp_rx_buf_bytes = 1024 * 1024;
    b.seal_payload_sha256();
    b.header.min_ram_bytes = b.header.estimated_ram_bytes;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::RamOversubscription)
    );
}

#[test]
fn security_invariants_cannot_be_downgraded() {
    let ram_2g = 2 * 1024 * 1024 * 1024u64;
    let base = SysConfigBlob::baseline_2g();

    let mut b = base;
    b.security.enforce_wx = 0;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::SecurityDowngrade("enforce_wx must be true"))
    );

    let mut b = base;
    b.security.enforce_sandbox_consent = 0;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::SecurityDowngrade(
            "enforce_sandbox_consent must be true"
        ))
    );

    let mut b = base;
    b.security.enforce_iommu = 0;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::SecurityDowngrade(
            "enforce_iommu must be true"
        ))
    );

    let mut b = base;
    b.security.allow_unsigned_blob = 1;
    assert_eq!(
        b.validate_bounds_and_ram_with_release(ram_2g, true),
        Err(SysConfigError::SecurityDowngrade(
            "allow_unsigned_blob forbidden in release/enforced mode"
        ))
    );
    // Even with dev flag set, release_build=true must still reject allow_unsigned_blob=1.
    b.header.flags = SYSCONFIG_FLAG_DEV_UNSIGNED_OK;
    assert_eq!(
        b.validate_bounds_and_ram_with_release(ram_2g, true),
        Err(SysConfigError::SecurityDowngrade(
            "allow_unsigned_blob forbidden in release/enforced mode"
        ))
    );
    // In non-release with explicit dev override and RELEASE flag cleared, unsigned dev blob works.
    assert_eq!(b.validate_bounds_and_ram_with_release(ram_2g, false), Ok(()));
    // With SYSCONFIG_FLAG_RELEASE set, even non-release validation rejects unsigned blobs.
    b.header.flags = SYSCONFIG_FLAG_RELEASE | SYSCONFIG_FLAG_DEV_UNSIGNED_OK;
    assert_eq!(
        b.validate_bounds_and_ram_with_release(ram_2g, false),
        Err(SysConfigError::SecurityDowngrade(
            "allow_unsigned_blob forbidden in release/enforced mode"
        ))
    );

    let mut b = base;
    b.security.min_aslr_entropy_bits = 16;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::SecurityDowngrade(
            "min_aslr_entropy_bits out of secure range"
        ))
    );

    let mut b = base;
    b.mm.mmap_min_addr = 0;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::SecurityDowngrade(
            "mm.mmap_min_addr below minimum guard"
        ))
    );

    let mut b = base;
    b.fs.fbe_required = 0;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::SecurityDowngrade(
            "fs.fbe_required must be true"
        ))
    );

    let mut b = base;
    b.fs.aead_verify_reads = 0;
    assert_eq!(
        b.validate_bounds_and_ram(ram_2g),
        Err(SysConfigError::SecurityDowngrade(
            "fs.aead_verify_reads must be true"
        ))
    );
}

#[test]
fn upgrade_monotonicity_rejects_rollback_and_weakening() {
    let mut current = SysConfigBlob::baseline_2g();
    current.header.generation = 5;
    current.security.min_aslr_entropy_bits = 32;
    current.mm.mmap_min_addr = 65_536;

    // Rollback rejected
    let mut next = current;
    next.header.generation = 4;
    assert_eq!(
        next.validate_upgrade_from(&current),
        Err(SysConfigError::GenerationRollback)
    );

    // Lowering ASLR entropy rejected
    let mut next = current;
    next.header.generation = 6;
    next.security.min_aslr_entropy_bits = 24;
    assert_eq!(
        next.validate_upgrade_from(&current),
        Err(SysConfigError::SecurityDowngrade(
            "cannot lower min_aslr_entropy_bits"
        ))
    );

    // Lowering mmap_min_addr rejected
    let mut next = current;
    next.header.generation = 6;
    next.mm.mmap_min_addr = 4096;
    assert_eq!(
        next.validate_upgrade_from(&current),
        Err(SysConfigError::SecurityDowngrade(
            "cannot lower mm.mmap_min_addr"
        ))
    );

    // Valid monotonic hardening upgrade succeeds
    let mut next = current;
    next.header.generation = 6;
    next.security.min_aslr_entropy_bits = 36;
    next.mm.mmap_min_addr = 131_072;
    assert_eq!(next.validate_upgrade_from(&current), Ok(()));
}

#[test]
fn baseline_for_ram_scales_and_validates() {
    let four_gib = 4u64 * 1024 * 1024 * 1024;
    let b4 = SysConfigBlob::baseline_for_ram(four_gib);
    assert_eq!(b4.sched.max_tasks, 1024);
    assert_eq!(b4.sched.max_threads, 2048);
    assert_eq!(b4.sched.runqueue_depth_limit, 512);
    assert_eq!(b4.fs.max_open_fds, 4096);
    assert_eq!(b4.net.max_sockets, 512);
    assert_eq!(b4.mm.max_vmo_count, 8192);
    assert_eq!(b4.header.estimated_ram_bytes, b4.estimate_ram_bytes());
    assert_eq!(b4.validate_bounds_and_ram(four_gib), Ok(()));

    let two_gib = 2u64 * 1024 * 1024 * 1024;
    let b2 = SysConfigBlob::baseline_for_ram(two_gib);
    assert_eq!(b2.sched.max_tasks, 512);
    assert_eq!(b2.sched.max_threads, 1024);
    assert_eq!(b2.sched.runqueue_depth_limit, 256);
    assert_eq!(b2.fs.max_open_fds, 2048);
    assert_eq!(b2.net.max_sockets, 256);
    assert_eq!(b2.header.estimated_ram_bytes, b2.estimate_ram_bytes());
    assert_eq!(b2.validate_bounds_and_ram(two_gib), Ok(()));

    let half_gib = 512u64 * 1024 * 1024;
    let b512 = SysConfigBlob::baseline_for_ram(half_gib);
    assert_eq!(b512, SysConfigBlob::baseline_2g());
    assert_eq!(b512.validate_bounds_and_ram(half_gib), Ok(()));

    let min_ram = 256u64 * 1024 * 1024;
    let b256 = SysConfigBlob::baseline_for_ram(min_ram);
    assert_eq!(b256.header.min_ram_bytes, min_ram);
    assert_eq!(b256.fs.page_cache_mb, 32);
    assert_eq!(b256.sched.max_tasks, 64);
    assert_eq!(b256.sched.max_threads, 128);
    assert_eq!(b256.header.estimated_ram_bytes, b256.estimate_ram_bytes());
    assert_eq!(b256.validate_bounds_and_ram(min_ram), Ok(()));
}
