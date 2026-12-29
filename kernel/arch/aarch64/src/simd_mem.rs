//! Widest-width AArch64 NEON Quad-Vector Memory Engine (64B / 512-bit per iteration).
//!
//! Uses `ldp`/`stp` over four 128-bit NEON registers (`q0..q3` = 64 bytes per iteration) and
//! `stnp` non-temporal streaming stores for large DMA / framebuffer staging copies.

use core::arch::asm;

pub const SIMD_WIDTH_BYTES: usize = 64;

/// 64-byte (4 × 128-bit NEON) non-overlapping vector copy with Smart Prologue-Align.
/// Aligns `dst` to a 64B cache-line boundary when `len >= 128`, eliminating cache-line store splits
/// even for unaligned buffers (zero wasted padding required on small objects!).
///
/// # Safety
/// `dst` and `src` must be valid for `len` bytes and non-overlapping.
pub unsafe fn fast_copy(mut dst: *mut u8, mut src: *const u8, mut len: usize) {
    if len >= 128 && ((dst as usize) & 63) != 0 {
        unsafe {
            asm!(
                "ldp q0, q1, [{s}]",
                "ldp q2, q3, [{s}, #32]",
                "stp q0, q1, [{d}]",
                "stp q2, q3, [{d}, #32]",
                s = in(reg) src,
                d = in(reg) dst,
                out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                options(nostack)
            );
            let adv = 64 - ((dst as usize) & 63);
            dst = dst.add(adv);
            src = src.add(adv);
            len -= adv;
        }
    }
    while len >= 64 {
        unsafe {
            asm!(
                "ldp q0, q1, [{s}], #32",
                "ldp q2, q3, [{s}], #32",
                "stp q0, q1, [{d}], #32",
                "stp q2, q3, [{d}], #32",
                s = inout(reg) src,
                d = inout(reg) dst,
                out("v0") _,
                out("v1") _,
                out("v2") _,
                out("v3") _,
                options(nostack)
            );
        }
        len -= 64;
    }
    while len >= 16 {
        unsafe {
            asm!(
                "ldr q0, [{s}], #16",
                "str q0, [{d}], #16",
                s = inout(reg) src,
                d = inout(reg) dst,
                out("v0") _,
                options(nostack)
            );
        }
        len -= 16;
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

/// 64-byte (4 × 128-bit NEON) overlapping move.
///
/// # Safety
/// `dst` and `src` must be valid for `len` bytes.
pub unsafe fn fast_move(dst: *mut u8, src: *const u8, len: usize) {
    let d = dst as usize;
    let s = src as usize;
    if d == s || len == 0 {
        return;
    }
    if d < s || d >= s.saturating_add(len) {
        unsafe { fast_copy(dst, src, len) };
        return;
    }
    let mut rem = len;
    while rem >= 64 {
        rem -= 64;
        unsafe {
            let sp = src.add(rem);
            let dp = dst.add(rem);
            asm!(
                "ldp q0, q1, [{s}]",
                "ldp q2, q3, [{s}, #32]",
                "stp q0, q1, [{d}]",
                "stp q2, q3, [{d}, #32]",
                s = in(reg) sp,
                d = in(reg) dp,
                out("v0") _,
                out("v1") _,
                out("v2") _,
                out("v3") _,
                options(nostack)
            );
        }
    }
    while rem > 0 {
        rem -= 1;
        unsafe { *dst.add(rem) = *src.add(rem) };
    }
}

/// 64-byte (4 × 128-bit NEON) zero-fill.
///
/// # Safety
/// `dst` must be valid for `len` writable bytes.
pub unsafe fn fast_zero(mut dst: *mut u8, mut len: usize) {
    while len >= 64 {
        unsafe {
            asm!(
                "movi v0.16b, #0",
                "stp q0, q0, [{d}], #32",
                "stp q0, q0, [{d}], #32",
                d = inout(reg) dst,
                out("v0") _,
                options(nostack)
            );
        }
        len -= 64;
    }
    while len >= 16 {
        unsafe {
            asm!(
                "movi v0.16b, #0",
                "str q0, [{d}], #16",
                d = inout(reg) dst,
                out("v0") _,
                options(nostack)
            );
        }
        len -= 16;
    }
    while len > 0 {
        unsafe {
            *dst = 0;
            dst = dst.add(1);
        }
        len -= 1;
    }
}

/// 64-byte non-temporal streaming copy (`stnp q0, q1` + `dsb ishst`) for DMA / framebuffer staging.
///
/// # Safety
/// `dst` and `src` must be valid for `len` bytes and non-overlapping.
pub unsafe fn fast_stream_copy(mut dst: *mut u8, mut src: *const u8, mut len: usize) {
    while len >= 64 {
        unsafe {
            asm!(
                "ldp q0, q1, [{s}], #32",
                "ldp q2, q3, [{s}], #32",
                "stnp q0, q1, [{d}]",
                "stnp q2, q3, [{d}, #32]",
                s = inout(reg) src,
                d = in(reg) dst,
                out("v0") _,
                out("v1") _,
                out("v2") _,
                out("v3") _,
                options(nostack)
            );
            dst = dst.add(64);
        }
        len -= 64;
    }
    unsafe { asm!("dsb ishst", options(nostack)) };
    if len > 0 {
        unsafe { fast_copy(dst, src, len) };
    }
}

/// 64-byte (4 × 128-bit NEON) OR-reduction + `umaxp` zero-page check for 4 KiB pages.
pub fn simd_is_zero_4k(page: &[u8; 4096]) -> bool {
    let mut ptr = page.as_ptr();
    let end = unsafe { ptr.add(4096) };
    while ptr < end {
        let acc: u64;
        unsafe {
            asm!(
                "ldp q0, q1, [{p}], #32",
                "ldp q2, q3, [{p}], #32",
                "orr v0.16b, v0.16b, v1.16b",
                "orr v2.16b, v2.16b, v3.16b",
                "orr v0.16b, v0.16b, v2.16b",
                "umaxp v0.4s, v0.4s, v0.4s",
                "fmov {acc:x}, d0",
                p = inout(reg) ptr,
                acc = out(reg) acc,
                out("v0") _,
                out("v1") _,
                out("v2") _,
                out("v3") _,
                options(nostack, readonly)
            );
        }
        if acc != 0 {
            return false;
        }
    }
    true
}

/// 128-bit NEON `cmeq` + `shrn` nibble-bitmask match-length extension for LZ4.
///
/// # Safety
/// Both `a` and `b` must be valid for reads of at least `max_len` bytes.
pub unsafe fn simd_common_prefix_len(a: *const u8, b: *const u8, max_len: usize) -> usize {
    let mut i = 0usize;
    while i + 16 <= max_len {
        let mask: u64;
        unsafe {
            let pa = a.add(i);
            let pb = b.add(i);
            asm!(
                "ldr q0, [{pa}]",
                "ldr q1, [{pb}]",
                "cmeq v0.16b, v0.16b, v1.16b",
                "mvn v0.16b, v0.16b",
                "shrn v0.8b, v0.8h, #4",
                "fmov {mask:x}, d0",
                pa = in(reg) pa,
                pb = in(reg) pb,
                mask = out(reg) mask,
                out("v0") _,
                out("v1") _,
                options(nostack, readonly)
            );
        }
        if mask != 0 {
            return i + ((mask.trailing_zeros() as usize) >> 2);
        }
        i += 16;
    }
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

/// NEON-accelerated overlapping LZ4 match copy (`dst - offset` -> `dst`, `len` bytes).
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
        let byte = unsafe { *dst.sub(1) } as u32;
        let qwords = len >> 4;
        if qwords > 0 {
            let count = qwords;
            unsafe {
                asm!(
                    "dup v0.16b, {b:w}",
                    "2:",
                    "str q0, [{d}], #16",
                    "subs {cnt}, {cnt}, #1",
                    "b.ne 2b",
                    b = in(reg) byte,
                    d = inout(reg) dst,
                    cnt = inout(reg) count => _,
                    out("v0") _,
                    options(nostack)
                );
            }
            len &= 15;
        }
        let b = byte as u8;
        while len > 0 {
            unsafe {
                *dst = b;
                dst = dst.add(1);
            }
            len -= 1;
        }
        return;
    }

    let orig_src = unsafe { dst.sub(offset) };
    let mut cur_off = offset;
    while cur_off < 16 && len > 0 {
        let chunk = len.min(cur_off);
        unsafe { core::ptr::copy_nonoverlapping(orig_src, dst, chunk) };
        dst = unsafe { dst.add(chunk) };
        len -= chunk;
        cur_off += chunk;
    }

    let mut src = orig_src;
    while len >= 16 {
        unsafe {
            asm!(
                "ldr q0, [{s}], #16",
                "str q0, [{d}], #16",
                s = inout(reg) src,
                d = inout(reg) dst,
                out("v0") _,
                options(nostack)
            );
        }
        len -= 16;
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
