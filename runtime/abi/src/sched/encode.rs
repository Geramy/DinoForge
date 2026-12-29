use super::crc32c::{patch_sched_checksum, write_u16_le, write_u32_le, write_u64_le};
use super::section::SchedSectionView;
use super::types::{
    SCHED_CRITICAL_RANGE_SIZE, SCHED_HEADER_SIZE, SCHED_SAFE_POINT_SIZE, SCHED_SECTION_MAGIC,
    SCHED_SECTION_VERSION, SchedCriticalRange, SchedEncodeError, SchedSafePoint,
    SchedWorkloadClass,
};

/// Encodes and validates a `.dinoforge.sched` v1 section into `buf`, returning the written byte length.
pub fn encode_sched_section_into(
    buf: &mut [u8],
    flags: u32,
    workload_class: SchedWorkloadClass,
    base_vaddr: u64,
    grace_hint_ns: u32,
    crit_ranges: &[SchedCriticalRange],
    safe_points: &[SchedSafePoint],
) -> Result<usize, SchedEncodeError> {
    let crit_count = u32::try_from(crit_ranges.len()).map_err(|_| SchedEncodeError::TooManyEntries)?;
    let sp_count = u32::try_from(safe_points.len()).map_err(|_| SchedEncodeError::TooManyEntries)?;

    let crit_offset = if crit_count > 0 { SCHED_HEADER_SIZE } else { 0 };
    let crit_bytes = crit_ranges
        .len()
        .checked_mul(SCHED_CRITICAL_RANGE_SIZE)
        .ok_or(SchedEncodeError::TooManyEntries)?;
    let sp_offset = if sp_count > 0 {
        SCHED_HEADER_SIZE
            .checked_add(crit_bytes)
            .ok_or(SchedEncodeError::TooManyEntries)?
    } else {
        0
    };
    let sp_bytes = safe_points
        .len()
        .checked_mul(SCHED_SAFE_POINT_SIZE)
        .ok_or(SchedEncodeError::TooManyEntries)?;
    let total_size = SCHED_HEADER_SIZE
        .checked_add(crit_bytes)
        .and_then(|v| v.checked_add(sp_bytes))
        .ok_or(SchedEncodeError::TooManyEntries)?;
    let total_size_u32 = u32::try_from(total_size).map_err(|_| SchedEncodeError::TooManyEntries)?;

    if buf.len() < total_size {
        return Err(SchedEncodeError::BufferTooSmall);
    }

    let header_slice = &mut buf[..total_size];
    header_slice.fill(0);

    write_u32_le(header_slice, 0, SCHED_SECTION_MAGIC);
    write_u16_le(header_slice, 4, SCHED_SECTION_VERSION);
    write_u16_le(header_slice, 6, SCHED_HEADER_SIZE as u16);
    write_u32_le(header_slice, 8, flags);
    write_u32_le(header_slice, 12, workload_class as u32);
    write_u32_le(header_slice, 16, crit_offset as u32);
    write_u32_le(header_slice, 20, crit_count);
    write_u32_le(header_slice, 24, sp_offset as u32);
    write_u32_le(header_slice, 28, sp_count);
    write_u32_le(header_slice, 32, total_size_u32);
    write_u32_le(header_slice, 36, 0);
    write_u64_le(header_slice, 40, base_vaddr);
    write_u32_le(header_slice, 48, grace_hint_ns);
    write_u32_le(header_slice, 52, 0);
    write_u64_le(header_slice, 56, 0);

    for (idx, r) in crit_ranges.iter().enumerate() {
        let base = crit_offset + idx * SCHED_CRITICAL_RANGE_SIZE;
        write_u64_le(header_slice, base, r.start_pc);
        write_u64_le(header_slice, base + 8, r.end_pc);
        write_u32_le(header_slice, base + 16, r.flags);
        write_u32_le(header_slice, base + 20, r.max_cycles_hint);
    }

    for (idx, sp) in safe_points.iter().enumerate() {
        let base = sp_offset + idx * SCHED_SAFE_POINT_SIZE;
        write_u64_le(header_slice, base, sp.pc);
        write_u32_le(header_slice, base + 8, sp.cost_hint);
        write_u32_le(header_slice, base + 12, sp.flags);
    }

    patch_sched_checksum(header_slice).map_err(SchedEncodeError::InvalidInput)?;
    SchedSectionView::parse(header_slice).map_err(SchedEncodeError::InvalidInput)?;
    Ok(total_size)
}
