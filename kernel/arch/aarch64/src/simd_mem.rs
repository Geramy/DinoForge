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
