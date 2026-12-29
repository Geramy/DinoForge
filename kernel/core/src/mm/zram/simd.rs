use core::marker::PhantomData;
use core::ptr;

use kernel_hal::Arch;

use super::ZRAM_PAGE_SIZE;

/// Static-dispatch SIMD primitive contract for 4 KiB page compression and decompression.
pub trait ZramSimdBackend {
    /// Human-readable identifier of the active SIMD/SWAR backend.
    const ENGINE_NAME: &'static str;

    /// Returns `true` iff every byte in `page` is zero.
    fn is_zero_page(page: &[u8; ZRAM_PAGE_SIZE]) -> bool;

    /// Returns the length of the common prefix between `a` and `b`, up to `max_len` bytes.
    ///
    /// # Safety
    /// Both `a` and `b` must be valid for reads of at least `max_len` bytes.
    unsafe fn common_prefix_len(a: *const u8, b: *const u8, max_len: usize) -> usize;

    /// Copies `len` non-overlapping bytes from `src` to `dst`.
    ///
    /// # Safety
    /// `dst` and `src` must be valid for `len` bytes and non-overlapping.
    unsafe fn copy_nonoverlapping(dst: *mut u8, src: *const u8, len: usize);

    /// Copies an LZ4 match of `len` bytes from `dst - offset` to `dst`.
    /// Handles overlapping RLE matches (`offset < len`) strictly in-bounds.
    ///
    /// # Safety
    /// `dst - offset` through `dst + len` must lie within a single valid writable buffer,
    /// and `offset >= 1`.
    unsafe fn copy_match(dst: *mut u8, offset: usize, len: usize);

    /// Zeroes an entire 4 KiB page at `dst`.
    ///
    /// # Safety
    /// `dst` must be valid for `ZRAM_PAGE_SIZE` writable bytes.
    unsafe fn zero_page(dst: *mut u8);
}

/// Portable `#![no_std]` SWAR backend using unaligned 64-bit wide operations.
pub struct PortableZramSimd;

impl ZramSimdBackend for PortableZramSimd {
    const ENGINE_NAME: &'static str = "portable-swar-64";

    #[inline]
    fn is_zero_page(page: &[u8; ZRAM_PAGE_SIZE]) -> bool {
        let ptr = page.as_ptr();
        let mut offset = 0usize;
        while offset < ZRAM_PAGE_SIZE {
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

    #[inline]
    unsafe fn common_prefix_len(a: *const u8, b: *const u8, max_len: usize) -> usize {
        let mut i = 0usize;
        while i + 8 <= max_len {
            let va = u64::from_le(unsafe { ptr::read_unaligned(a.add(i) as *const u64) });
            let vb = u64::from_le(unsafe { ptr::read_unaligned(b.add(i) as *const u64) });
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

    #[inline]
    unsafe fn copy_nonoverlapping(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { ptr::copy_nonoverlapping(src, dst, len) };
    }

    #[inline]
    unsafe fn copy_match(mut dst: *mut u8, offset: usize, mut len: usize) {
        if offset == 1 {
            let byte = unsafe { *dst.sub(1) };
            unsafe { ptr::write_bytes(dst, byte, len) };
            return;
        }
        if offset == 2 {
            let pat16 =
                u16::from_le(unsafe { ptr::read_unaligned(dst.sub(2) as *const u16) }) as u64;
            let pat64 = u64::to_le(pat16 * 0x0001_0001_0001_0001);
            while len >= 8 {
                unsafe { ptr::write_unaligned(dst as *mut u64, pat64) };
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
                u32::from_le(unsafe { ptr::read_unaligned(dst.sub(4) as *const u32) }) as u64;
            let pat64 = u64::to_le(pat32 | (pat32 << 32));
            while len >= 8 {
                unsafe { ptr::write_unaligned(dst as *mut u64, pat64) };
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
            unsafe { ptr::copy_nonoverlapping(orig_src, dst, chunk) };
            dst = unsafe { dst.add(chunk) };
            len -= chunk;
            cur_off += chunk;
        }
        let mut src = orig_src;
        while len >= 8 {
            let v = unsafe { ptr::read_unaligned(src as *const u64) };
            unsafe { ptr::write_unaligned(dst as *mut u64, v) };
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

    #[inline]
    unsafe fn zero_page(dst: *mut u8) {
        unsafe { ptr::write_bytes(dst, 0, ZRAM_PAGE_SIZE) };
    }
}

/// Static adapter binding [`ZramSimdBackend`] to any [`kernel_hal::Arch`] implementation.
pub struct HalArchZramSimd<A: Arch>(PhantomData<A>);

impl<A: Arch> ZramSimdBackend for HalArchZramSimd<A> {
    const ENGINE_NAME: &'static str = A::NAME;

    #[inline]
    fn is_zero_page(page: &[u8; ZRAM_PAGE_SIZE]) -> bool {
        A::simd_is_zero_4k(page)
    }

    #[inline]
    unsafe fn common_prefix_len(a: *const u8, b: *const u8, max_len: usize) -> usize {
        unsafe { A::simd_common_prefix_len(a, b, max_len) }
    }

    #[inline]
    unsafe fn copy_nonoverlapping(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { A::fast_copy(dst, src, len) };
    }

    #[inline]
    unsafe fn copy_match(dst: *mut u8, offset: usize, len: usize) {
        unsafe { A::simd_copy_match(dst, offset, len) };
    }

    #[inline]
    unsafe fn zero_page(dst: *mut u8) {
        unsafe { A::fast_zero(dst, ZRAM_PAGE_SIZE) };
    }
}
