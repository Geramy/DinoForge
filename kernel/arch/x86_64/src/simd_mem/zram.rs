//! SIMD-accelerated zero-page scan and LZ4/zram prefix/match helpers.

#[cfg(target_arch = "x86_64")]
use core::sync::atomic::Ordering;

#[cfg(target_arch = "x86_64")]
use super::{
    ACTIVE_SIMD_WIDTH, SIMD_TIER_AVX2, df_common_prefix_len_avx2, df_common_prefix_len_sse2,
    df_is_zero_4k_avx2, df_is_zero_4k_sse2,
};
use super::fast_copy;

/// Dispatches to widest available hardware vector zero-page check (AVX2 64B -> SSE2 64B).
pub fn simd_is_zero_4k(page: &[u8; 4096]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let width = ACTIVE_SIMD_WIDTH.load(Ordering::Acquire);
        let res = if width >= SIMD_TIER_AVX2 {
            unsafe { df_is_zero_4k_avx2(page.as_ptr()) }
        } else {
            unsafe { df_is_zero_4k_sse2(page.as_ptr()) }
        };
        res != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let ptr = page.as_ptr();
        let mut offset = 0usize;
        while offset < 4096 {
            let acc = unsafe {
                let p = ptr.add(offset) as *const u64;
                p.read_unaligned()
                    | p.add(1).read_unaligned()
                    | p.add(2).read_unaligned()
                    | p.add(3).read_unaligned()
                    | p.add(4).read_unaligned()
                    | p.add(5).read_unaligned()
                    | p.add(6).read_unaligned()
                    | p.add(7).read_unaligned()
            };
            if acc != 0 {
                return false;
            }
            offset += 64;
        }
        true
    }
}

/// Dispatches to widest available hardware vector prefix match (AVX2 32B -> SSE2 16B).
///
/// # Safety
/// Both `a` and `b` must be valid for reads of at least `max_len` bytes.
pub unsafe fn simd_common_prefix_len(a: *const u8, b: *const u8, max_len: usize) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        let width = ACTIVE_SIMD_WIDTH.load(Ordering::Acquire);
        if width >= SIMD_TIER_AVX2 {
            unsafe { df_common_prefix_len_avx2(a, b, max_len) }
        } else {
            unsafe { df_common_prefix_len_sse2(a, b, max_len) }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let mut i = 0usize;
        while i + 8 <= max_len {
            let va = u64::from_le(unsafe { core::ptr::read_unaligned(a.add(i) as *const u64) });
            let vb = u64::from_le(unsafe { core::ptr::read_unaligned(b.add(i) as *const u64) });
            let diff = va ^ vb;
            if diff != 0 {
                return i + ((diff.trailing_zeros() as usize) >> 3);
            }
            i += 8;
        }
        while i < max_len {
            if unsafe { *a.add(i) != *b.add(i) } {
                return i;
            }
            i += 1;
        }
        max_len
    }
}

/// SIMD-accelerated overlapping LZ4 match copy (`dst - offset` -> `dst`, `len` bytes).
///
/// # Safety
/// `dst - offset` through `dst + len` must lie within a single valid writable buffer,
/// and `offset >= 1`.
pub unsafe fn simd_copy_match(mut dst: *mut u8, offset: usize, mut len: usize) {
    if offset >= len {
        unsafe { fast_copy(dst, dst.sub(offset), len) };
        return;
    }
    if offset == 1 {
        let byte = unsafe { *dst.sub(1) };
        unsafe { core::ptr::write_bytes(dst, byte, len) };
        return;
    }
    if offset == 2 {
        let pat16 =
            u16::from_le(unsafe { core::ptr::read_unaligned(dst.sub(2) as *const u16) }) as u64;
        let pat64 = u64::to_le(pat16 * 0x0001_0001_0001_0001);
        while len >= 8 {
            unsafe { core::ptr::write_unaligned(dst as *mut u64, pat64) };
            dst = unsafe { dst.add(8) };
            len -= 8;
        }
        for _ in 0..len {
            unsafe {
                *dst = *dst.sub(2);
                dst = dst.add(1);
            }
        }
        return;
    }
    if offset == 4 {
        let pat32 =
            u32::from_le(unsafe { core::ptr::read_unaligned(dst.sub(4) as *const u32) }) as u64;
        let pat64 = u64::to_le(pat32 | (pat32 << 32));
        while len >= 8 {
            unsafe { core::ptr::write_unaligned(dst as *mut u64, pat64) };
            dst = unsafe { dst.add(8) };
            len -= 8;
        }
        for _ in 0..len {
            unsafe {
                *dst = *dst.sub(4);
                dst = dst.add(1);
            }
        }
        return;
    }
    let orig_src = unsafe { dst.sub(offset) };
    let mut cur_off = offset;
    while cur_off < 8 && len > 0 {
        let chunk = len.min(cur_off);
        unsafe { core::ptr::copy_nonoverlapping(orig_src, dst, chunk) };
        dst = unsafe { dst.add(chunk) };
        len -= chunk;
        cur_off += chunk;
    }
    let mut src = orig_src;
    while len >= 8 {
        let v = unsafe { core::ptr::read_unaligned(src as *const u64) };
        unsafe { core::ptr::write_unaligned(dst as *mut u64, v) };
        src = unsafe { src.add(8) };
        dst = unsafe { dst.add(8) };
        len -= 8;
    }
    while len > 0 {
        unsafe {
            *dst = *src;
            dst = dst.add(1);
            src = src.add(1);
        }
        len -= 1;
    }
}
