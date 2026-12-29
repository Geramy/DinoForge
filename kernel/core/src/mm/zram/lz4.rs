use core::ptr;

use crate::sync::{SpinLock, SpinLockGuard};

use super::simd::ZramSimdBackend;
use super::{
    CompressOutcome, ZRAM_MAX_COMPRESSED_BYTES, ZRAM_MAX_SCRATCH_BYTES, ZRAM_PAGE_SIZE, ZramError,
};

const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MF_LIMIT: usize = 12;
const HASH_LOG: usize = 10;
const HASH_TABLE_LEN: usize = 1 << HASH_LOG; // 1024 x u16 = 2048 bytes <= 4 KiB
const LZ4_PRIME: u32 = 2_654_435_761;
const SKIP_STRENGTH: usize = 6;

const _: () = assert!(core::mem::size_of::<Lz4Scratch>() <= ZRAM_MAX_SCRATCH_BYTES);

/// Bounded (`2048 <= 4096` bytes) per-CPU LZ4 hash dictionary scratch space.
#[repr(C, align(64))]
pub struct Lz4Scratch {
    hash_table: [u16; HASH_TABLE_LEN],
}

impl Lz4Scratch {
    /// Creates a zero-initialized 2 KiB compression scratch table.
    pub const fn new() -> Self {
        Self {
            hash_table: [0u16; HASH_TABLE_LEN],
        }
    }

    #[inline]
    fn reset(&mut self) {
        self.hash_table.fill(0);
    }
}

impl Default for Lz4Scratch {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed-size per-CPU scratch pool ensuring zero heap allocations on kernel MM compression paths.
pub struct PerCpuZramScratch<const MAX_CPUS: usize> {
    slots: [SpinLock<Lz4Scratch>; MAX_CPUS],
}

impl<const MAX_CPUS: usize> PerCpuZramScratch<MAX_CPUS> {
    /// Creates a statically initialized per-CPU scratch array.
    pub const fn new() -> Self {
        assert!(MAX_CPUS > 0, "PerCpuZramScratch requires MAX_CPUS > 0");
        Self {
            slots: [const { SpinLock::new(Lz4Scratch::new()) }; MAX_CPUS],
        }
    }

    /// Acquires the scratch table for `cpu_id` (modulo `MAX_CPUS` if out of bounds).
    pub fn lock_cpu(&self, cpu_id: usize) -> SpinLockGuard<'_, Lz4Scratch> {
        let idx = cpu_id % MAX_CPUS;
        self.slots[idx].lock()
    }
}

impl<const MAX_CPUS: usize> Default for PerCpuZramScratch<MAX_CPUS> {
    fn default() -> Self {
        Self::new()
    }
}

#[inline(always)]
fn hash_u32(seq: u32) -> usize {
    (seq.wrapping_mul(LZ4_PRIME) >> (32 - HASH_LOG)) as usize
}

#[inline(always)]
fn read_u32_le(src: &[u8; ZRAM_PAGE_SIZE], idx: usize) -> u32 {
    debug_assert!(idx + 4 <= ZRAM_PAGE_SIZE);
    let val = unsafe { ptr::read_unaligned(src.as_ptr().add(idx) as *const u32) };
    u32::from_le(val)
}

#[inline]
fn encode_ext_len(dst: &mut [u8], mut op: usize, mut extra: usize) -> usize {
    while extra >= 255 {
        dst[op] = 255;
        op += 1;
        extra -= 255;
    }
    dst[op] = extra as u8;
    op + 1
}

#[inline]
const fn ext_len_bytes(len: usize) -> usize {
    if len >= 15 {
        1 + (len - 15) / 255
    } else {
        0
    }
}

/// Compresses a single 4 KiB page using LZ4-class encoding and the static SIMD backend `B`.
pub fn compress_page<B: ZramSimdBackend>(
    src: &[u8; ZRAM_PAGE_SIZE],
    dst: &mut [u8],
    scratch: &mut Lz4Scratch,
) -> CompressOutcome {
    if B::is_zero_page(src) {
        return CompressOutcome::Zero;
    }

    let dst_limit = dst.len().min(ZRAM_MAX_COMPRESSED_BYTES);
    if dst_limit < 1 + LAST_LITERALS {
        return CompressOutcome::Incompressible;
    }

    scratch.reset();
    scratch.hash_table[hash_u32(read_u32_le(src, 0))] = 0;

    let mf_limit = ZRAM_PAGE_SIZE - MF_LIMIT;
    let match_limit = ZRAM_PAGE_SIZE - LAST_LITERALS;

    let mut ip: usize = 1;
    let mut anchor: usize = 0;
    let mut op: usize = 0;

    'main: loop {
        let mut step: usize = 1;
        let mut search_match_nb: usize = 1 << SKIP_STRENGTH;
        let mut match_idx: usize;

        loop {
            if ip > mf_limit {
                break 'main;
            }
            let seq = read_u32_le(src, ip);
            let h = hash_u32(seq);
            match_idx = scratch.hash_table[h] as usize;
            scratch.hash_table[h] = ip as u16;
            if match_idx < ip && read_u32_le(src, match_idx) == seq {
                break;
            }
            ip += step;
            step = search_match_nb >> SKIP_STRENGTH;
            search_match_nb += 1;
        }

        while ip > anchor && match_idx > 0 && src[ip - 1] == src[match_idx - 1] {
            ip -= 1;
            match_idx -= 1;
        }

        let lit_len = ip - anchor;
        let offset = ip - match_idx;

        let max_ext = match_limit - (ip + MIN_MATCH);
        let ext = unsafe {
            B::common_prefix_len(
                src.as_ptr().add(ip + MIN_MATCH),
                src.as_ptr().add(match_idx + MIN_MATCH),
                max_ext,
            )
        };
        let match_len = MIN_MATCH + ext;
        let match_code = match_len - MIN_MATCH;

        let seq_bytes = 1 + ext_len_bytes(lit_len) + lit_len + 2 + ext_len_bytes(match_code);
        if op + seq_bytes + 1 + LAST_LITERALS > dst_limit {
            return CompressOutcome::Incompressible;
        }

        let lit_nibble = if lit_len >= 15 { 15 } else { lit_len };
        let match_nibble = if match_code >= 15 { 15 } else { match_code };
        dst[op] = ((lit_nibble as u8) << 4) | (match_nibble as u8);
        op += 1;

        if lit_len >= 15 {
            op = encode_ext_len(dst, op, lit_len - 15);
        }
        if lit_len > 0 {
            unsafe {
                B::copy_nonoverlapping(dst.as_mut_ptr().add(op), src.as_ptr().add(anchor), lit_len);
            }
            op += lit_len;
        }

        let off_le = (offset as u16).to_le_bytes();
        dst[op] = off_le[0];
        dst[op + 1] = off_le[1];
        op += 2;

        if match_code >= 15 {
            op = encode_ext_len(dst, op, match_code - 15);
        }

        ip += match_len;
        anchor = ip;
        if ip > mf_limit {
            break 'main;
        }
        if ip >= 2 {
            let h_prev = hash_u32(read_u32_le(src, ip - 2));
            scratch.hash_table[h_prev] = (ip - 2) as u16;
        }
    }

    let last_lit_len = ZRAM_PAGE_SIZE - anchor;
    let tail_bytes = 1 + ext_len_bytes(last_lit_len) + last_lit_len;
    if op + tail_bytes > dst_limit {
        return CompressOutcome::Incompressible;
    }

    let lit_nibble = if last_lit_len >= 15 { 15 } else { last_lit_len };
    dst[op] = (lit_nibble as u8) << 4;
    op += 1;
    if last_lit_len >= 15 {
        op = encode_ext_len(dst, op, last_lit_len - 15);
    }
    unsafe {
        B::copy_nonoverlapping(
            dst.as_mut_ptr().add(op),
            src.as_ptr().add(anchor),
            last_lit_len,
        );
    }
    op += last_lit_len;

    CompressOutcome::Compressed(op)
}

/// Decompresses an LZ4-class compressed chunk into an exact 4 KiB page using SIMD backend `B`.
pub fn decompress_page<B: ZramSimdBackend>(
    src: &[u8],
    dst: &mut [u8; ZRAM_PAGE_SIZE],
) -> Result<(), ZramError> {
    if src.is_empty() || src.len() > ZRAM_MAX_COMPRESSED_BYTES {
        return Err(ZramError::CorruptStream);
    }

    let mut sp: usize = 0;
    let mut dp: usize = 0;

    loop {
        if sp >= src.len() {
            return Err(ZramError::CorruptStream);
        }
        let token = src[sp];
        sp += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if sp >= src.len() {
                    return Err(ZramError::CorruptStream);
                }
                let extra = src[sp] as usize;
                sp += 1;
                lit_len = lit_len
                    .checked_add(extra)
                    .ok_or(ZramError::CorruptStream)?;
                if lit_len > ZRAM_PAGE_SIZE - dp {
                    return Err(ZramError::CorruptStream);
                }
                if extra != 255 {
                    break;
                }
            }
        }

        if lit_len > src.len() - sp || lit_len > ZRAM_PAGE_SIZE - dp {
            return Err(ZramError::CorruptStream);
        }
        if lit_len > 0 {
            unsafe {
                B::copy_nonoverlapping(dst.as_mut_ptr().add(dp), src.as_ptr().add(sp), lit_len);
            }
            sp += lit_len;
            dp += lit_len;
        }

        if sp == src.len() {
            return if dp == ZRAM_PAGE_SIZE {
                Ok(())
            } else {
                Err(ZramError::CorruptStream)
            };
        }

        if src.len() - sp < 2 {
            return Err(ZramError::CorruptStream);
        }
        let offset = u16::from_le_bytes([src[sp], src[sp + 1]]) as usize;
        sp += 2;
        if offset == 0 || offset > dp {
            return Err(ZramError::CorruptStream);
        }

        let mut match_len = MIN_MATCH + ((token & 0x0F) as usize);
        if (token & 0x0F) == 15 {
            loop {
                if sp >= src.len() {
                    return Err(ZramError::CorruptStream);
                }
                let extra = src[sp] as usize;
                sp += 1;
                match_len = match_len
                    .checked_add(extra)
                    .ok_or(ZramError::CorruptStream)?;
                if match_len > ZRAM_PAGE_SIZE - dp {
                    return Err(ZramError::CorruptStream);
                }
                if extra != 255 {
                    break;
                }
            }
        }

        if match_len > ZRAM_PAGE_SIZE - dp {
            return Err(ZramError::CorruptStream);
        }
        unsafe {
            B::copy_match(dst.as_mut_ptr().add(dp), offset, match_len);
        }
        dp += match_len;
    }
}
