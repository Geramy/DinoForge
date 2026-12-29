use super::types::{SCHED_HEADER_SIZE, SchedParseError};

const SCHED_CHECKSUM_OFFSET: usize = 36;

const fn build_crc32c_table() -> [u32; 256] {
    let poly: u32 = 0x82F6_3B78;
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Computes Castagnoli CRC32C over an arbitrary byte slice.
pub const fn sched_crc32c(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0usize;
    while i < bytes.len() {
        let idx = ((crc ^ (bytes[i] as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
        i += 1;
    }
    crc ^ 0xFFFF_FFFFu32
}

/// Computes `.dinoforge.sched` CRC32C over `bytes[..section_size]` treating `checksum` as zero.
pub fn compute_sched_section_checksum(bytes: &[u8], section_size: usize) -> Option<u32> {
    if section_size < SCHED_HEADER_SIZE || section_size > bytes.len() {
        return None;
    }
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0usize;
    while i < section_size {
        let b = if i >= SCHED_CHECKSUM_OFFSET && i < SCHED_CHECKSUM_OFFSET + 4 {
            0u8
        } else {
            bytes[i]
        };
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
        i += 1;
    }
    Some(crc ^ 0xFFFF_FFFFu32)
}

/// Recomputes and writes the header CRC32C checksum in place inside a mutable `.dinoforge.sched` buffer.
pub fn patch_sched_checksum(buf: &mut [u8]) -> Result<u32, SchedParseError> {
    if buf.len() < SCHED_HEADER_SIZE {
        return Err(SchedParseError::TooSmall);
    }
    let section_size = read_u32_le(buf, 32) as usize;
    if section_size < SCHED_HEADER_SIZE || section_size > buf.len() {
        return Err(SchedParseError::InvalidSectionSize);
    }
    let sum = compute_sched_section_checksum(buf, section_size)
        .ok_or(SchedParseError::InvalidSectionSize)?;
    write_u32_le(buf, SCHED_CHECKSUM_OFFSET, sum);
    Ok(sum)
}

#[inline]
pub(super) const fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
pub(super) const fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
pub(super) const fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
pub(super) fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub(super) fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub(super) fn write_u64_le(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
