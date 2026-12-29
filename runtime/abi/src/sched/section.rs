use super::crc32c::{compute_sched_section_checksum, read_u16_le, read_u32_le, read_u64_le};
use super::types::{
    SCHED_CRIT_FLAGS_VALID_MASK, SCHED_CRITICAL_RANGE_SIZE, SCHED_FLAGS_VALID_MASK,
    SCHED_HEADER_SIZE, SCHED_SAFE_POINT_SIZE, SCHED_SECTION_MAGIC, SCHED_SECTION_VERSION,
    SCHED_SP_FLAGS_VALID_MASK, SchedCriticalRange, SchedParseError, SchedSafePoint,
    SchedSectionHeader, SchedWorkloadClass,
};

fn validate_table_bounds(
    offset: u32,
    count: u32,
    entry_size: usize,
    section_size: usize,
) -> Result<(usize, usize), SchedParseError> {
    let off = offset as usize;
    let cnt = count as usize;
    if cnt == 0 {
        if off == 0 || (off >= SCHED_HEADER_SIZE && off <= section_size) {
            return Ok((off, off));
        }
        return Err(SchedParseError::TableOutOfBounds);
    }
    if off < SCHED_HEADER_SIZE {
        return Err(SchedParseError::TableOutOfBounds);
    }
    if (off & 7) != 0 {
        return Err(SchedParseError::UnalignedTable);
    }
    let byte_len = cnt
        .checked_mul(entry_size)
        .ok_or(SchedParseError::TableOutOfBounds)?;
    let end = off
        .checked_add(byte_len)
        .ok_or(SchedParseError::TableOutOfBounds)?;
    if end > section_size {
        return Err(SchedParseError::TableOutOfBounds);
    }
    Ok((off, end))
}

/// Zero-allocation, endian-safe, strictly validated view over a `.dinoforge.sched` ELF64 section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedSectionView<'a> {
    bytes: &'a [u8],
    header: SchedSectionHeader,
    workload_class: SchedWorkloadClass,
}

impl<'a> SchedSectionView<'a> {
    /// Strictly parses and validates a raw `.dinoforge.sched` byte slice.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, SchedParseError> {
        if bytes.len() < SCHED_HEADER_SIZE {
            return Err(SchedParseError::TooSmall);
        }

        let header = SchedSectionHeader {
            magic: read_u32_le(bytes, 0),
            version: read_u16_le(bytes, 4),
            header_size: read_u16_le(bytes, 6),
            flags: read_u32_le(bytes, 8),
            workload_class: read_u32_le(bytes, 12),
            crit_range_offset: read_u32_le(bytes, 16),
            crit_range_count: read_u32_le(bytes, 20),
            safe_point_offset: read_u32_le(bytes, 24),
            safe_point_count: read_u32_le(bytes, 28),
            section_size: read_u32_le(bytes, 32),
            checksum: read_u32_le(bytes, 36),
            base_vaddr: read_u64_le(bytes, 40),
            grace_hint_ns: read_u32_le(bytes, 48),
            _reserved0: read_u32_le(bytes, 52),
            _reserved1: read_u64_le(bytes, 56),
        };

        if header.magic != SCHED_SECTION_MAGIC {
            return Err(SchedParseError::BadMagic);
        }
        if header.version != SCHED_SECTION_VERSION {
            return Err(SchedParseError::UnsupportedVersion);
        }
        if header.header_size as usize != SCHED_HEADER_SIZE {
            return Err(SchedParseError::InvalidHeaderSize);
        }
        let section_size = header.section_size as usize;
        if section_size < SCHED_HEADER_SIZE || section_size > bytes.len() {
            return Err(SchedParseError::InvalidSectionSize);
        }
        if header._reserved0 != 0 || header._reserved1 != 0 {
            return Err(SchedParseError::InvalidReservedFields);
        }
        if (header.flags & !SCHED_FLAGS_VALID_MASK) != 0 {
            return Err(SchedParseError::InvalidFlags);
        }
        let workload_class = SchedWorkloadClass::from_u32(header.workload_class)
            .ok_or(SchedParseError::InvalidWorkloadClass)?;

        let expected_crc = compute_sched_section_checksum(bytes, section_size)
            .ok_or(SchedParseError::InvalidSectionSize)?;
        if header.checksum != expected_crc {
            return Err(SchedParseError::ChecksumMismatch);
        }

        let (crit_start, crit_end) = validate_table_bounds(
            header.crit_range_offset,
            header.crit_range_count,
            SCHED_CRITICAL_RANGE_SIZE,
            section_size,
        )?;
        let (sp_start, sp_end) = validate_table_bounds(
            header.safe_point_offset,
            header.safe_point_count,
            SCHED_SAFE_POINT_SIZE,
            section_size,
        )?;

        if header.crit_range_count > 0
            && header.safe_point_count > 0
            && crit_start < sp_end
            && sp_start < crit_end
        {
            return Err(SchedParseError::OverlappingTables);
        }

        let view = Self {
            bytes: &bytes[..section_size],
            header,
            workload_class,
        };

        let mut prev_crit_end: Option<u64> = None;
        for i in 0..(header.crit_range_count as usize) {
            let r = view.read_crit_unchecked(i);
            if r.start_pc >= r.end_pc || (r.flags & !SCHED_CRIT_FLAGS_VALID_MASK) != 0 {
                return Err(SchedParseError::InvalidCriticalRange);
            }
            if let Some(prev_end) = prev_crit_end
                && r.start_pc < prev_end
            {
                return Err(SchedParseError::UnsortedOrOverlappingCriticalRange);
            }
            prev_crit_end = Some(r.end_pc);
        }

        let mut prev_sp_pc: Option<u64> = None;
        for i in 0..(header.safe_point_count as usize) {
            let sp = view.read_sp_unchecked(i);
            if (sp.flags & !SCHED_SP_FLAGS_VALID_MASK) != 0 {
                return Err(SchedParseError::InvalidSafePoint);
            }
            if let Some(prev_pc) = prev_sp_pc
                && sp.pc <= prev_pc
            {
                return Err(SchedParseError::UnsortedOrDuplicateSafePoint);
            }
            prev_sp_pc = Some(sp.pc);
        }

        let mut ri = 0usize;
        let mut si = 0usize;
        let crit_cnt = header.crit_range_count as usize;
        let sp_cnt = header.safe_point_count as usize;
        while ri < crit_cnt && si < sp_cnt {
            let r = view.read_crit_unchecked(ri);
            let sp = view.read_sp_unchecked(si);
            if sp.pc < r.start_pc {
                si += 1;
            } else if sp.pc < r.end_pc {
                return Err(SchedParseError::SafePointInsideCriticalSection);
            } else {
                ri += 1;
            }
        }

        Ok(view)
    }

    #[inline]
    pub const fn header(&self) -> SchedSectionHeader {
        self.header
    }

    #[inline]
    pub const fn workload_class(&self) -> SchedWorkloadClass {
        self.workload_class
    }

    #[inline]
    pub const fn critical_range_count(&self) -> usize {
        self.header.crit_range_count as usize
    }

    #[inline]
    pub const fn safe_point_count(&self) -> usize {
        self.header.safe_point_count as usize
    }

    #[inline]
    fn read_crit_unchecked(&self, index: usize) -> SchedCriticalRange {
        let base = (self.header.crit_range_offset as usize) + index * SCHED_CRITICAL_RANGE_SIZE;
        SchedCriticalRange {
            start_pc: read_u64_le(self.bytes, base),
            end_pc: read_u64_le(self.bytes, base + 8),
            flags: read_u32_le(self.bytes, base + 16),
            max_cycles_hint: read_u32_le(self.bytes, base + 20),
        }
    }

    #[inline]
    fn read_sp_unchecked(&self, index: usize) -> SchedSafePoint {
        let base = (self.header.safe_point_offset as usize) + index * SCHED_SAFE_POINT_SIZE;
        SchedSafePoint {
            pc: read_u64_le(self.bytes, base),
            cost_hint: read_u32_le(self.bytes, base + 8),
            flags: read_u32_le(self.bytes, base + 12),
        }
    }

    pub fn critical_range(&self, index: usize) -> Option<SchedCriticalRange> {
        (index < self.critical_range_count()).then(|| self.read_crit_unchecked(index))
    }

    pub fn safe_point(&self, index: usize) -> Option<SchedSafePoint> {
        (index < self.safe_point_count()).then(|| self.read_sp_unchecked(index))
    }

    pub fn critical_ranges(&self) -> SchedCriticalRangeIter<'a> {
        SchedCriticalRangeIter { view: *self, index: 0 }
    }

    pub fn safe_points(&self) -> SchedSafePointIter<'a> {
        SchedSafePointIter { view: *self, index: 0 }
    }

    /// O(log N) binary search returning the enclosing critical-section range for `pc`, if any.
    pub fn find_critical_range(&self, pc: u64) -> Option<SchedCriticalRange> {
        let mut lo = 0usize;
        let mut hi = self.critical_range_count();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let r = self.read_crit_unchecked(mid);
            if pc < r.start_pc {
                hi = mid;
            } else if pc >= r.end_pc {
                lo = mid + 1;
            } else {
                return Some(r);
            }
        }
        None
    }

    /// O(log N) check whether `pc` lies inside any declared `[start_pc, end_pc)` critical section.
    #[inline]
    pub fn is_in_critical_section(&self, pc: u64) -> bool {
        self.find_critical_range(pc).is_some()
    }

    /// O(log N) exact lookup for a safe point at `pc`.
    pub fn is_safe_point(&self, pc: u64) -> bool {
        let mut lo = 0usize;
        let mut hi = self.safe_point_count();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let sp = self.read_sp_unchecked(mid);
            if pc < sp.pc {
                hi = mid;
            } else if pc > sp.pc {
                lo = mid + 1;
            } else {
                return true;
            }
        }
        false
    }

    /// O(log N) lower-bound search returning the nearest safe point at or after `pc`.
    pub fn next_safe_point(&self, pc: u64) -> Option<SchedSafePoint> {
        let count = self.safe_point_count();
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let sp = self.read_sp_unchecked(mid);
            if sp.pc < pc {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        (lo < count).then(|| self.read_sp_unchecked(lo))
    }
}

/// Iterator over validated [`SchedCriticalRange`] entries inside a [`SchedSectionView`].
#[derive(Debug, Clone, Copy)]
pub struct SchedCriticalRangeIter<'a> {
    view: SchedSectionView<'a>,
    index: usize,
}

impl<'a> Iterator for SchedCriticalRangeIter<'a> {
    type Item = SchedCriticalRange;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.view.critical_range(self.index)?;
        self.index += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.view.critical_range_count().saturating_sub(self.index);
        (rem, Some(rem))
    }
}

impl<'a> ExactSizeIterator for SchedCriticalRangeIter<'a> {}

/// Iterator over validated [`SchedSafePoint`] entries inside a [`SchedSectionView`].
#[derive(Debug, Clone, Copy)]
pub struct SchedSafePointIter<'a> {
    view: SchedSectionView<'a>,
    index: usize,
}

impl<'a> Iterator for SchedSafePointIter<'a> {
    type Item = SchedSafePoint;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.view.safe_point(self.index)?;
        self.index += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.view.safe_point_count().saturating_sub(self.index);
        (rem, Some(rem))
    }
}

impl<'a> ExactSizeIterator for SchedSafePointIter<'a> {}
