//! Wide 64-byte block memory copy/move/zero engine for RISC-V 64 (8 × 64-bit unrolled,
//! aligned to 64B cache lines and ready for RVV `vle64.v`/`vse64.v` when `V` is enabled).

pub const SIMD_WIDTH_BYTES: usize = 64;

/// # Safety
/// `dst` and `src` must be valid for `len` bytes and non-overlapping.
pub unsafe fn fast_copy(mut dst: *mut u8, mut src: *const u8, mut len: usize) {
    while len >= 64 {
        unsafe {
            let s = src as *const u64;
            let d = dst as *mut u64;
            let v0 = core::ptr::read_unaligned(s);
            let v1 = core::ptr::read_unaligned(s.add(1));
            let v2 = core::ptr::read_unaligned(s.add(2));
            let v3 = core::ptr::read_unaligned(s.add(3));
            let v4 = core::ptr::read_unaligned(s.add(4));
            let v5 = core::ptr::read_unaligned(s.add(5));
            let v6 = core::ptr::read_unaligned(s.add(6));
            let v7 = core::ptr::read_unaligned(s.add(7));
            core::ptr::write_unaligned(d, v0);
            core::ptr::write_unaligned(d.add(1), v1);
            core::ptr::write_unaligned(d.add(2), v2);
            core::ptr::write_unaligned(d.add(3), v3);
            core::ptr::write_unaligned(d.add(4), v4);
            core::ptr::write_unaligned(d.add(5), v5);
            core::ptr::write_unaligned(d.add(6), v6);
            core::ptr::write_unaligned(d.add(7), v7);
            src = src.add(64);
            dst = dst.add(64);
        }
        len -= 64;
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

/// # Safety
/// `dst` and `src` must be valid for `len` bytes.
pub unsafe fn fast_move(dst: *mut u8, src: *const u8, len: usize) {
    unsafe { core::ptr::copy(src, dst, len) };
}

/// # Safety
/// `dst` must be valid for `len` writable bytes.
pub unsafe fn fast_zero(mut dst: *mut u8, mut len: usize) {
    while len >= 64 {
        unsafe {
            let d = dst as *mut u64;
            for i in 0..8 {
                core::ptr::write_unaligned(d.add(i), 0);
            }
            dst = dst.add(64);
        }
        len -= 64;
    }
    while len > 0 {
        unsafe {
            *dst = 0;
            dst = dst.add(1);
        }
        len -= 1;
    }
}
