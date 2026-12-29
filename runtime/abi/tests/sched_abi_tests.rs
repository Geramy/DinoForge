//! ABI layout, syscall, `PreemptControlPage`, and `.dinoforge.sched` parser/validator tests.

use core::mem::{align_of, offset_of, size_of};
use runtime_abi::sched::{
    DINOFORGE_SCHED_SECTION_NAME, PREEMPT_CONTROL_PAGE_SIZE, PREEMPT_CONTROL_VERSION,
    PREEMPT_CTL_ENABLED, PREEMPT_CTL_HAS_SCHED_SECTION, PREEMPT_REQ_NONE, PREEMPT_REQ_YIELD,
    PREEMPT_USER_COOP_RUNTIME, PreemptControlPage, SCHED_CRIT_ALLOCATOR, SCHED_CRIT_SPINLOCK,
    SCHED_CRITICAL_RANGE_SIZE, SCHED_FLAG_COOP_YIELD, SCHED_FLAG_CRITICAL_SECTIONS,
    SCHED_FLAG_HAS_SAFE_POINTS, SCHED_FLAG_PIE_RELATIVE, SCHED_HEADER_SIZE,
    SCHED_HINT_SPIN_WAIT, SCHED_SAFE_POINT_SIZE, SCHED_SECTION_MAGIC, SCHED_SECTION_MAGIC_BYTES,
    SCHED_SECTION_VERSION, SCHED_SP_CALL_RETURN, SCHED_SP_LOOP_BACKEDGE, SchedCriticalRange,
    SchedEncodeError, SchedParseError, SchedSafePoint, SchedSectionHeader, SchedSectionView,
    SchedWorkloadClass, YIELD_SAFE_POINT_ACK_PREEMPT, YIELD_SAFE_POINT_COOPERATIVE,
    YIELD_SAFE_POINT_EXIT_CRITICAL, encode_sched_section_into, patch_sched_checksum,
    sched_crc32c,
};
use runtime_abi::syscall::SyscallNr;

fn write_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn sched_structs_exact_sizes_alignments_and_offsets() {
    assert_eq!(DINOFORGE_SCHED_SECTION_NAME, ".dinoforge.sched");
    assert_eq!(&SCHED_SECTION_MAGIC_BYTES, b"DFSC");
    assert_eq!(SCHED_SECTION_MAGIC, 0x4353_4644);
    assert_eq!(SCHED_SECTION_VERSION, 1);

    // SchedSectionHeader: 64 bytes, 8-byte aligned, zero implicit padding.
    assert_eq!(size_of::<SchedSectionHeader>(), SCHED_HEADER_SIZE);
    assert_eq!(size_of::<SchedSectionHeader>(), 64);
    assert_eq!(align_of::<SchedSectionHeader>(), 8);
    assert_eq!(offset_of!(SchedSectionHeader, magic), 0);
    assert_eq!(offset_of!(SchedSectionHeader, version), 4);
    assert_eq!(offset_of!(SchedSectionHeader, header_size), 6);
    assert_eq!(offset_of!(SchedSectionHeader, flags), 8);
    assert_eq!(offset_of!(SchedSectionHeader, workload_class), 12);
    assert_eq!(offset_of!(SchedSectionHeader, crit_range_offset), 16);
    assert_eq!(offset_of!(SchedSectionHeader, crit_range_count), 20);
    assert_eq!(offset_of!(SchedSectionHeader, safe_point_offset), 24);
    assert_eq!(offset_of!(SchedSectionHeader, safe_point_count), 28);
    assert_eq!(offset_of!(SchedSectionHeader, section_size), 32);
    assert_eq!(offset_of!(SchedSectionHeader, checksum), 36);
    assert_eq!(offset_of!(SchedSectionHeader, base_vaddr), 40);
    assert_eq!(offset_of!(SchedSectionHeader, grace_hint_ns), 48);
    assert_eq!(offset_of!(SchedSectionHeader, _reserved0), 52);
    assert_eq!(offset_of!(SchedSectionHeader, _reserved1), 56);

    // SchedCriticalRange: 24 bytes, 8-byte aligned.
    assert_eq!(size_of::<SchedCriticalRange>(), SCHED_CRITICAL_RANGE_SIZE);
    assert_eq!(size_of::<SchedCriticalRange>(), 24);
    assert_eq!(align_of::<SchedCriticalRange>(), 8);
    assert_eq!(offset_of!(SchedCriticalRange, start_pc), 0);
    assert_eq!(offset_of!(SchedCriticalRange, end_pc), 8);
    assert_eq!(offset_of!(SchedCriticalRange, flags), 16);
    assert_eq!(offset_of!(SchedCriticalRange, max_cycles_hint), 20);

    // SchedSafePoint: 16 bytes, 8-byte aligned.
    assert_eq!(size_of::<SchedSafePoint>(), SCHED_SAFE_POINT_SIZE);
    assert_eq!(size_of::<SchedSafePoint>(), 16);
    assert_eq!(align_of::<SchedSafePoint>(), 8);
    assert_eq!(offset_of!(SchedSafePoint, pc), 0);
    assert_eq!(offset_of!(SchedSafePoint, cost_hint), 8);
    assert_eq!(offset_of!(SchedSafePoint, flags), 12);

    // PreemptControlPage: 128 bytes, 64-byte aligned, split across two 64B cache lines.
    assert_eq!(size_of::<PreemptControlPage>(), PREEMPT_CONTROL_PAGE_SIZE);
    assert_eq!(size_of::<PreemptControlPage>(), 128);
    assert_eq!(align_of::<PreemptControlPage>(), 64);

    // Cache line 0 (0..64): kernel-authoritative hot fields.
    assert_eq!(offset_of!(PreemptControlPage, preempt_requested), 0);
    assert_eq!(offset_of!(PreemptControlPage, cpu_id), 4);
    assert_eq!(offset_of!(PreemptControlPage, preempt_seq), 8);
    assert_eq!(offset_of!(PreemptControlPage, grace_deadline_ns), 16);
    assert_eq!(offset_of!(PreemptControlPage, abuse_strikes), 24);
    assert_eq!(offset_of!(PreemptControlPage, flags), 28);
    assert_eq!(offset_of!(PreemptControlPage, version), 32);
    assert_eq!(offset_of!(PreemptControlPage, struct_size), 36);
    assert_eq!(offset_of!(PreemptControlPage, _k_reserved), 40);

    // Cache line 1 (64..128): userspace-hint fields.
    assert_eq!(offset_of!(PreemptControlPage, in_critical_section), 64);
    assert_eq!(offset_of!(PreemptControlPage, user_flags), 68);
    assert_eq!(offset_of!(PreemptControlPage, crit_pc_hint), 72);
    assert_eq!(offset_of!(PreemptControlPage, yield_seq_hint), 80);
    assert_eq!(offset_of!(PreemptControlPage, _u_reserved), 88);
}

#[test]
fn yield_safe_point_syscall_number_and_flags() {
    assert_eq!(SyscallNr::YieldSafePoint as u64, 127);
    assert_eq!(SyscallNr::from_u64(127), Some(SyscallNr::YieldSafePoint));
    assert_eq!(SyscallNr::try_from(127), Ok(SyscallNr::YieldSafePoint));
    // Existing adjacent syscall untouched.
    assert_eq!(SyscallNr::MmapAnon as u64, 125);
    assert_eq!(SyscallNr::PreemptCtlMap as u64, 126);
    assert_eq!(SyscallNr::from_u64(126), Some(SyscallNr::PreemptCtlMap));

    assert_eq!(YIELD_SAFE_POINT_COOPERATIVE, 0);
    assert_eq!(YIELD_SAFE_POINT_EXIT_CRITICAL, 1);
    assert_eq!(YIELD_SAFE_POINT_ACK_PREEMPT, 2);
}

#[test]
fn preempt_control_page_v1_and_atomic_accessors() {
    let mut page = PreemptControlPage::new_v1();
    assert!(page.is_valid_v1());
    assert_eq!(page.version, PREEMPT_CONTROL_VERSION);
    assert_eq!(page.struct_size as usize, size_of::<PreemptControlPage>());
    assert_eq!(page.preempt_requested, PREEMPT_REQ_NONE);

    page.cpu_id = 3;
    page.preempt_seq = 42;
    page.grace_deadline_ns = 9_000_000;
    page.abuse_strikes = 1;
    page.flags = PREEMPT_CTL_ENABLED | PREEMPT_CTL_HAS_SCHED_SECTION;
    page.user_flags = PREEMPT_USER_COOP_RUNTIME;

    let ptr = &raw mut page;
    unsafe {
        assert_eq!(PreemptControlPage::atomic_load_preempt_requested(ptr), 0);
        PreemptControlPage::atomic_store_preempt_requested(ptr, PREEMPT_REQ_YIELD);
        assert_eq!(
            PreemptControlPage::atomic_load_preempt_requested(ptr),
            PREEMPT_REQ_YIELD
        );

        PreemptControlPage::atomic_store_in_critical_section(ptr, 2);
        assert_eq!(PreemptControlPage::atomic_load_in_critical_section(ptr), 2);
        assert_eq!(PreemptControlPage::atomic_load_preempt_seq(ptr), 42);
        assert_eq!(
            PreemptControlPage::atomic_load_grace_deadline_ns(ptr),
            9_000_000
        );
        assert_eq!(PreemptControlPage::atomic_load_cpu_id(ptr), 3);
        assert_eq!(PreemptControlPage::atomic_load_abuse_strikes(ptr), 1);
    }

    page.version = 99;
    assert!(!page.is_valid_v1());
}

#[test]
fn crc32c_matches_castagnoli_test_vector() {
    assert_eq!(sched_crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn encode_parse_and_binary_search_positive_cases() {
    let mut empty_buf = [0u8; 64];
    let n = encode_sched_section_into(
        &mut empty_buf,
        SCHED_FLAG_COOP_YIELD,
        SchedWorkloadClass::Interactive,
        0,
        50_000,
        &[],
        &[],
    )
    .expect("empty valid section");
    assert_eq!(n, 64);

    let view = SchedSectionView::parse(&empty_buf).expect("parse empty valid section");
    assert_eq!(view.workload_class(), SchedWorkloadClass::Interactive);
    assert_eq!(view.critical_range_count(), 0);
    assert_eq!(view.safe_point_count(), 0);
    assert!(!view.is_in_critical_section(0x1000));
    assert!(!view.is_safe_point(0x1000));
    assert_eq!(view.next_safe_point(0x1000), None);

    // Adjacent half-open critical sections `[0x1000, 0x1040)` and `[0x1040, 0x1080)`,
    // plus `[0x2000, 0x2050)`. Safe point right at `0x1040` (outside `[0x1000, 0x1040)`?
    // Wait: `0x1040` is inside `[0x1040, 0x1080)`, so `0x1080` is the boundary right after!).
    let crits = [
        SchedCriticalRange::new(0x1000, 0x1040, SCHED_CRIT_SPINLOCK, 200),
        SchedCriticalRange::new(0x1040, 0x1080, SCHED_CRIT_ALLOCATOR, 500),
        SchedCriticalRange::new(0x2000, 0x2050, SCHED_CRIT_SPINLOCK, 120),
    ];
    let sps = [
        SchedSafePoint::new(0x0FF0, 1, SCHED_SP_CALL_RETURN),
        SchedSafePoint::new(0x1080, 0, SCHED_SP_LOOP_BACKEDGE),
        SchedSafePoint::new(0x2050, 2, SCHED_SP_CALL_RETURN),
    ];

    // Put inside an unaligned subslice with trailing section alignment padding.
    let mut backing = [0xAAu8; 512];
    let unaligned = &mut backing[1..];
    let flags = SCHED_FLAG_COOP_YIELD
        | SCHED_FLAG_CRITICAL_SECTIONS
        | SCHED_FLAG_PIE_RELATIVE
        | SCHED_FLAG_HAS_SAFE_POINTS;
    let written = encode_sched_section_into(
        unaligned,
        flags,
        SchedWorkloadClass::LatencyCritical,
        0x40_0000,
        25_000,
        &crits,
        &sps,
    )
    .expect("encode non-empty section");
    assert_eq!(written, 64 + 3 * 24 + 3 * 16);

    let parsed = SchedSectionView::parse(&unaligned[..written + 16])
        .expect("parse unaligned slice with trailing padding");
    assert_eq!(parsed.workload_class(), SchedWorkloadClass::LatencyCritical);
    assert_eq!(parsed.header().base_vaddr, 0x40_0000);
    assert_eq!(parsed.header().grace_hint_ns, 25_000);
    assert_eq!(parsed.critical_range_count(), 3);
    assert_eq!(parsed.safe_point_count(), 3);

    // Iterators
    let parsed_crits: [SchedCriticalRange; 3] = [
        parsed.critical_ranges().nth(0).unwrap(),
        parsed.critical_ranges().nth(1).unwrap(),
        parsed.critical_ranges().nth(2).unwrap(),
    ];
    assert_eq!(parsed_crits, crits);
    let parsed_sps: [SchedSafePoint; 3] = [
        parsed.safe_points().nth(0).unwrap(),
        parsed.safe_points().nth(1).unwrap(),
        parsed.safe_points().nth(2).unwrap(),
    ];
    assert_eq!(parsed_sps, sps);

    // Binary search checks
    assert!(!parsed.is_in_critical_section(0x0FFF));
    assert_eq!(parsed.find_critical_range(0x1000), Some(crits[0]));
    assert_eq!(parsed.find_critical_range(0x103F), Some(crits[0]));
    assert_eq!(parsed.find_critical_range(0x1040), Some(crits[1]));
    assert!(!parsed.is_in_critical_section(0x1080));
    assert_eq!(parsed.find_critical_range(0x204F), Some(crits[2]));
    assert!(!parsed.is_in_critical_section(0x2050));

    assert!(parsed.is_safe_point(0x0FF0));
    assert!(parsed.is_safe_point(0x1080));
    assert!(parsed.is_safe_point(0x2050));
    assert!(!parsed.is_safe_point(0x1040));

    assert_eq!(parsed.next_safe_point(0x1000), Some(sps[1]));
    assert_eq!(parsed.next_safe_point(0x1080), Some(sps[1]));
    assert_eq!(parsed.next_safe_point(0x1081), Some(sps[2]));
    assert_eq!(parsed.next_safe_point(0x3000), None);
}

#[test]
fn parser_rejects_all_malformed_and_invalid_inputs() {
    // 1. TooSmall
    assert_eq!(SchedSectionView::parse(&[0u8; 63]), Err(SchedParseError::TooSmall));

    // Base valid section with 2 crits and 2 safe points for surgical mutation tests.
    let mut base = [0u8; 256];
    let crits = [
        SchedCriticalRange::new(0x1000, 0x1020, SCHED_CRIT_SPINLOCK, 100),
        SchedCriticalRange::new(0x2000, 0x2020, SCHED_CRIT_ALLOCATOR, 100),
    ];
    let sps = [
        SchedSafePoint::new(0x1020, 0, SCHED_SP_CALL_RETURN),
        SchedSafePoint::new(0x2020, 1, SCHED_SP_LOOP_BACKEDGE),
    ];
    let len = encode_sched_section_into(
        &mut base,
        SCHED_FLAG_COOP_YIELD | SCHED_FLAG_CRITICAL_SECTIONS | SCHED_FLAG_HAS_SAFE_POINTS,
        SchedWorkloadClass::ThroughputCompute,
        0,
        0,
        &crits,
        &sps,
    )
    .unwrap();

    // 2. BadMagic
    let mut buf = base;
    write_u32(&mut buf, 0, 0xDEAD_BEEF);
    assert_eq!(SchedSectionView::parse(&buf[..len]), Err(SchedParseError::BadMagic));

    // 3. UnsupportedVersion
    let mut buf = base;
    write_u16(&mut buf, 4, 2);
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::UnsupportedVersion)
    );

    // 4. InvalidHeaderSize
    let mut buf = base;
    write_u16(&mut buf, 6, 48);
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidHeaderSize)
    );

    // 5. InvalidSectionSize (too small and larger than slice)
    let mut buf = base;
    write_u32(&mut buf, 32, 32);
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidSectionSize)
    );
    let mut buf = base;
    write_u32(&mut buf, 32, (len as u32) + 8);
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidSectionSize)
    );

    // 6. InvalidReservedFields
    let mut buf = base;
    write_u32(&mut buf, 52, 1);
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidReservedFields)
    );
    let mut buf = base;
    write_u64(&mut buf, 56, 1);
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidReservedFields)
    );

    // 7. InvalidFlags
    let mut buf = base;
    write_u32(&mut buf, 8, 1u32 << 31);
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidFlags)
    );

    // 8. InvalidWorkloadClass
    let mut buf = base;
    write_u32(&mut buf, 12, 99);
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidWorkloadClass)
    );

    // 9. ChecksumMismatch
    let mut buf = base;
    buf[len - 1] ^= 0xFF;
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::ChecksumMismatch)
    );

    // 10. UnalignedTable
    let mut buf = base;
    write_u32(&mut buf, 16, 68);
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::UnalignedTable)
    );

    // 11. TableOutOfBounds (offset < header_size, past section_size, integer overflow)
    let mut buf = base;
    write_u32(&mut buf, 16, 32);
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::TableOutOfBounds)
    );

    let mut buf = base;
    write_u32(&mut buf, 20, 100);
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::TableOutOfBounds)
    );

    let mut buf = base;
    write_u32(&mut buf, 28, u32::MAX);
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::TableOutOfBounds)
    );

    // 12. OverlappingTables (safe_point_offset overlaps crit_range table)
    let mut buf = base;
    write_u32(&mut buf, 24, 64 + 24); // inside 48-byte crit_range table [64..112)
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::OverlappingTables)
    );

    // 13. InvalidCriticalRange (empty start == end, inverted start > end, bad flag)
    let mut buf = base;
    write_u64(&mut buf, 64 + 8, 0x1000); // end_pc == start_pc
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidCriticalRange)
    );

    let mut buf = base;
    write_u64(&mut buf, 64 + 8, 0x0FFF); // end_pc < start_pc
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidCriticalRange)
    );

    let mut buf = base;
    write_u32(&mut buf, 64 + 16, 1u32 << 20); // invalid crit flag
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidCriticalRange)
    );

    // 14. UnsortedOrOverlappingCriticalRange (overlapping & unsorted)
    let mut buf = base;
    // crit[1].start_pc = 0x101F < crit[0].end_pc (0x1020)
    write_u64(&mut buf, 64 + 24, 0x101F);
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::UnsortedOrOverlappingCriticalRange)
    );

    // 15. InvalidSafePoint (bad flag)
    let mut buf = base;
    let sp_off = 64 + 2 * 24;
    write_u32(&mut buf, sp_off + 12, 1u32 << 16);
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::InvalidSafePoint)
    );

    // 16. UnsortedOrDuplicateSafePoint
    let mut buf = base;
    write_u64(&mut buf, sp_off + 16, 0x1020); // duplicate PC
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::UnsortedOrDuplicateSafePoint)
    );

    let mut buf = base;
    write_u64(&mut buf, sp_off + 16, 0x0900); // unsorted PC < prev
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::UnsortedOrDuplicateSafePoint)
    );

    // 17. SafePointInsideCriticalSection
    let mut buf = base;
    write_u64(&mut buf, sp_off, 0x1010); // strictly inside [0x1000, 0x1020)
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::SafePointInsideCriticalSection)
    );

    let mut buf = base;
    write_u64(&mut buf, sp_off, 0x1000); // at start_pc (inclusive) -> rejected!
    patch_sched_checksum(&mut buf).unwrap();
    assert_eq!(
        SchedSectionView::parse(&buf[..len]),
        Err(SchedParseError::SafePointInsideCriticalSection)
    );

    // 18. Encoder rejects buffer too small & invalid inputs
    let mut tiny = [0u8; 32];
    assert_eq!(
        encode_sched_section_into(
            &mut tiny,
            0,
            SchedWorkloadClass::Unspecified,
            0,
            0,
            &[],
            &[]
        ),
        Err(SchedEncodeError::BufferTooSmall)
    );
}

#[test]
fn sched_hint_spin_wait_flag_roundtrips_cleanly() {
    let mut buf = [0u8; 64];
    let n = encode_sched_section_into(
        &mut buf,
        SCHED_FLAG_COOP_YIELD | SCHED_HINT_SPIN_WAIT,
        SchedWorkloadClass::IdleBackground,
        0x10_0000,
        15_000,
        &[],
        &[],
    )
    .expect("encode with SCHED_HINT_SPIN_WAIT");
    assert_eq!(n, 64);
    let view = SchedSectionView::parse(&buf[..n]).expect("parse SCHED_HINT_SPIN_WAIT");
    assert_ne!(view.header().flags & SCHED_HINT_SPIN_WAIT, 0);
}
