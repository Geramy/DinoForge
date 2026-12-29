//! Widest-width x86_64 SIMD Memory Engine: AVX-512 (64B/512-bit) -> AVX2 (32B/256-bit) -> SSE2 (16B).
//!
//! Uses `global_asm!` kernels (zero conflict with `x86_64-unknown-none`'s soft-float ABI) to
//! default automatically to the largest hardware vector move size supported by the exact CPU:
//! - **AVX-512F (64B / 512-bit `zmm0..zmm3`, 256B unrolled)** on AMD Zen 4/5 (Strix Halo) & QEMU `-cpu max`
//! - **AVX2 (32B / 256-bit `ymm0..ymm3`)** on AMD Zen 2/3 & Intel Haswell+
//! - **SSE2 (16B / 128-bit `xmm0`)** on baseline x86_64
//! Plus non-temporal streaming stores (`vmovntdq` + `sfence`) for DMA / framebuffer staging.

mod avx;
mod sse;
mod zram;

pub use zram::{simd_common_prefix_len, simd_copy_match, simd_is_zero_4k};

use core::sync::atomic::{AtomicU8, Ordering};

pub const SIMD_TIER_SSE2: u8 = 16;
pub const SIMD_TIER_AVX2: u8 = 32;
pub const SIMD_TIER_AVX512: u8 = 64;

static ACTIVE_SIMD_WIDTH: AtomicU8 = AtomicU8::new(SIMD_TIER_SSE2);

#[inline]
pub fn set_active_width(bytes: u8) {
    ACTIVE_SIMD_WIDTH.store(bytes, Ordering::Release);
}

#[inline]
pub fn active_width_bytes() -> usize {
    ACTIVE_SIMD_WIDTH.load(Ordering::Acquire) as usize
}

#[inline]
pub fn active_engine_name() -> &'static str {
    match ACTIVE_SIMD_WIDTH.load(Ordering::Acquire) {
        SIMD_TIER_AVX512 => "avx512-64B",
        SIMD_TIER_AVX2 => "avx2-32B",
        _ => "sse2-16B",
    }
}

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    fn df_copy_avx512(dst: *mut u8, src: *const u8, len: usize);
    fn df_stream_copy_avx512(dst: *mut u8, src: *const u8, len: usize);
    fn df_zero_avx512(dst: *mut u8, len: usize);
    fn df_move_back_avx512(dst: *mut u8, src: *const u8, len: usize);

    fn df_copy_avx2(dst: *mut u8, src: *const u8, len: usize);
    fn df_stream_copy_avx2(dst: *mut u8, src: *const u8, len: usize);
    fn df_zero_avx2(dst: *mut u8, len: usize);
    fn df_move_back_avx2(dst: *mut u8, src: *const u8, len: usize);

    fn df_copy_sse2(dst: *mut u8, src: *const u8, len: usize);
    fn df_zero_sse2(dst: *mut u8, len: usize);
    fn df_move_back_sse2(dst: *mut u8, src: *const u8, len: usize);

    pub(super) fn df_is_zero_4k_avx2(page: *const u8) -> u64;
    pub(super) fn df_is_zero_4k_sse2(page: *const u8) -> u64;
    pub(super) fn df_common_prefix_len_avx2(a: *const u8, b: *const u8, max_len: usize) -> usize;
    pub(super) fn df_common_prefix_len_sse2(a: *const u8, b: *const u8, max_len: usize) -> usize;
}

/// Dispatches to widest available hardware vector copy (AVX-512 64B -> AVX2 32B -> SSE2 16B).
///
/// # Safety
/// `dst` and `src` must be valid for `len` bytes and non-overlapping.
pub unsafe fn fast_copy(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    match ACTIVE_SIMD_WIDTH.load(Ordering::Acquire) {
        SIMD_TIER_AVX512 => unsafe { df_copy_avx512(dst, src, len) },
        SIMD_TIER_AVX2 => unsafe { df_copy_avx2(dst, src, len) },
        _ => unsafe { df_copy_sse2(dst, src, len) },
    }
    #[cfg(not(target_arch = "x86_64"))]
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }
}

/// Dispatches overlapping move using widest hardware vector width (forward or backward).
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
    #[cfg(target_arch = "x86_64")]
    match ACTIVE_SIMD_WIDTH.load(Ordering::Acquire) {
        SIMD_TIER_AVX512 => unsafe { df_move_back_avx512(dst, src, len) },
        SIMD_TIER_AVX2 => unsafe { df_move_back_avx2(dst, src, len) },
        _ => unsafe { df_move_back_sse2(dst, src, len) },
    }
    #[cfg(not(target_arch = "x86_64"))]
    unsafe {
        core::ptr::copy(src, dst, len);
    }
}

/// Dispatches to widest available hardware vector zeroing (AVX-512 64B -> AVX2 32B -> SSE2 16B).
///
/// # Safety
/// `dst` must be valid for `len` writable bytes.
pub unsafe fn fast_zero(dst: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    match ACTIVE_SIMD_WIDTH.load(Ordering::Acquire) {
        SIMD_TIER_AVX512 => unsafe { df_zero_avx512(dst, len) },
        SIMD_TIER_AVX2 => unsafe { df_zero_avx2(dst, len) },
        _ => unsafe { df_zero_sse2(dst, len) },
    }
    #[cfg(not(target_arch = "x86_64"))]
    unsafe {
        core::ptr::write_bytes(dst, 0, len);
    }
}

/// Widest-width non-temporal streaming copy (`vmovntdq` + `sfence`) for DMA / framebuffer staging.
///
/// # Safety
/// `dst` and `src` must be valid for `len` bytes and non-overlapping.
pub unsafe fn fast_stream_copy(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    match ACTIVE_SIMD_WIDTH.load(Ordering::Acquire) {
        SIMD_TIER_AVX512 => unsafe { df_stream_copy_avx512(dst, src, len) },
        SIMD_TIER_AVX2 => unsafe { df_stream_copy_avx2(dst, src, len) },
        _ => unsafe { fast_copy(dst, src, len) },
    }
    #[cfg(not(target_arch = "x86_64"))]
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }
}
