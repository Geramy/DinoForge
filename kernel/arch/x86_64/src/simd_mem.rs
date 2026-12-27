//! Widest-width x86_64 SIMD Memory Engine: AVX-512 (64B/512-bit) -> AVX2 (32B/256-bit) -> SSE2 (16B).
//!
//! Uses `global_asm!` kernels (zero conflict with `x86_64-unknown-none`'s soft-float ABI) to
//! default automatically to the largest hardware vector move size supported by the exact CPU:
//! - **AVX-512F (64B / 512-bit `zmm0..zmm3`, 256B unrolled)** on AMD Zen 4/5 (Strix Halo) & QEMU `-cpu max`
//! - **AVX2 (32B / 256-bit `ymm0..ymm3`)** on AMD Zen 2/3 & Intel Haswell+
//! - **SSE2 (16B / 128-bit `xmm0`)** on baseline x86_64
//! Plus non-temporal streaming stores (`vmovntdq` + `sfence`) for DMA / framebuffer staging.

#[cfg(target_arch = "x86_64")]
use core::arch::global_asm;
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
global_asm!(
    r#"
    .section .text

    // void df_copy_avx512(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    // Smart Prologue-Align: aligns dst to 64B boundary using 1 overlapping unaligned head vector,
    // then blasts aligned 512-bit ZMM stores (zero wasted padding required on caller buffers!).
    .global df_copy_avx512
    df_copy_avx512:
        cmp rdx, 128
        jb  3f
        test rdi, 63
        jz  1f
        // Overlapping 64B head vector to reach next 64B dst alignment boundary
        vmovdqu64 zmm0, [rsi]
        vmovdqu64 [rdi], zmm0
        mov rax, rdi
        and rax, 63
        mov rcx, 64
        sub rcx, rax
        add rdi, rcx
        add rsi, rcx
        sub rdx, rcx
    1:  // dst is now guaranteed 64B-aligned! 256B (4 x 512-bit ZMM) unrolled loop
        cmp rdx, 256
        jb  2f
        vmovdqu64 zmm0, [rsi]
        vmovdqu64 zmm1, [rsi + 64]
        vmovdqu64 zmm2, [rsi + 128]
        vmovdqu64 zmm3, [rsi + 192]
        vmovdqa64 [rdi], zmm0
        vmovdqa64 [rdi + 64], zmm1
        vmovdqa64 [rdi + 128], zmm2
        vmovdqa64 [rdi + 192], zmm3
        add rsi, 256
        add rdi, 256
        sub rdx, 256
        jmp 1b
    2:  // 64B-aligned dst 512-bit loop
        cmp rdx, 64
        jb  4f
        vmovdqu64 zmm0, [rsi]
        vmovdqa64 [rdi], zmm0
        add rsi, 64
        add rdi, 64
        sub rdx, 64
        jmp 2b
    3:  // Small (<128B) unaligned 512-bit loop
        cmp rdx, 64
        jb  4f
        vmovdqu64 zmm0, [rsi]
        vmovdqu64 [rdi], zmm0
        add rsi, 64
        add rdi, 64
        sub rdx, 64
        jmp 3b
    4:
        vzeroupper
        mov rcx, rdx
        rep movsb
        ret

    // void df_stream_copy_avx512(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    // Smart Prologue-Align -> 64B-aligned non-temporal vmovntdq streaming stores for ANY dst!
    .global df_stream_copy_avx512
    df_stream_copy_avx512:
        cmp rdx, 128
        jb  df_copy_avx512
        test rdi, 63
        jz  1f
        vmovdqu64 zmm0, [rsi]
        vmovdqu64 [rdi], zmm0
        mov rax, rdi
        and rax, 63
        mov rcx, 64
        sub rcx, rax
        add rdi, rcx
        add rsi, rcx
        sub rdx, rcx
    1:
        cmp rdx, 64
        jb  2f
        vmovdqu64 zmm0, [rsi]
        vmovntdq  [rdi], zmm0
        add rsi, 64
        add rdi, 64
        sub rdx, 64
        jmp 1b
    2:
        sfence
        vzeroupper
        mov rcx, rdx
        rep movsb
        ret

    // void df_zero_avx512(uint8_t* dst=%rdi, size_t len=%rsi)
    .global df_zero_avx512
    df_zero_avx512:
        vpxord zmm0, zmm0, zmm0
        cmp rsi, 128
        jb  2f
        test rdi, 63
        jz  1f
        vmovdqu64 [rdi], zmm0
        mov rax, rdi
        and rax, 63
        mov rcx, 64
        sub rcx, rax
        add rdi, rcx
        sub rsi, rcx
    1:
        cmp rsi, 64
        jb  3f
        vmovdqa64 [rdi], zmm0
        add rdi, 64
        sub rsi, 64
        jmp 1b
    2:
        cmp rsi, 64
        jb  3f
        vmovdqu64 [rdi], zmm0
        add rdi, 64
        sub rsi, 64
        jmp 2b
    3:
        vzeroupper
        xor eax, eax
        mov rcx, rsi
        rep stosb
        ret

    // void df_move_back_avx512(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    .global df_move_back_avx512
    df_move_back_avx512:
    1:
        cmp rdx, 64
        jb  2f
        sub rdx, 64
        vmovdqu64 zmm0, [rsi + rdx]
        vmovdqu64 [rdi + rdx], zmm0
        jmp 1b
    2:
        vzeroupper
    3:
        test rdx, rdx
        jz  4f
        dec rdx
        mov al, [rsi + rdx]
        mov [rdi + rdx], al
        jmp 3b
    4:
        ret

    // void df_copy_avx2(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    // Smart Prologue-Align: aligns dst to 32B boundary, then blasts 128B (4 x 256-bit YMM) aligned stores!
    .global df_copy_avx2
    df_copy_avx2:
        cmp rdx, 64
        jb  2f
        test rdi, 31
        jz  1f
        vmovdqu ymm0, [rsi]
        vmovdqu [rdi], ymm0
        mov rax, rdi
        and rax, 31
        mov rcx, 32
        sub rcx, rax
        add rdi, rcx
        add rsi, rcx
        sub rdx, rcx
    1:  // dst is guaranteed 32B-aligned! 128B unrolled aligned AVX2 loop
        cmp rdx, 128
        jb  11f
        vmovdqu ymm0, [rsi]
        vmovdqu ymm1, [rsi + 32]
        vmovdqu ymm2, [rsi + 64]
        vmovdqu ymm3, [rsi + 96]
        vmovdqa [rdi], ymm0
        vmovdqa [rdi + 32], ymm1
        vmovdqa [rdi + 64], ymm2
        vmovdqa [rdi + 96], ymm3
        add rsi, 128
        add rdi, 128
        sub rdx, 128
        jmp 1b
    11:
        cmp rdx, 32
        jb  3f
        vmovdqu ymm0, [rsi]
        vmovdqa [rdi], ymm0
        add rsi, 32
        add rdi, 32
        sub rdx, 32
        jmp 11b
    2:
        cmp rdx, 32
        jb  3f
        vmovdqu ymm0, [rsi]
        vmovdqu [rdi], ymm0
        add rsi, 32
        add rdi, 32
        sub rdx, 32
        jmp 2b
    3:
        vzeroupper
        mov rcx, rdx
        rep movsb
        ret

    // void df_stream_copy_avx2(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    // Smart Prologue-Align -> 32B-aligned non-temporal vmovntdq streaming stores for ANY dst!
    .global df_stream_copy_avx2
    df_stream_copy_avx2:
        cmp rdx, 64
        jb  df_copy_avx2
        test rdi, 31
        jz  1f
        vmovdqu ymm0, [rsi]
        vmovdqu [rdi], ymm0
        mov rax, rdi
        and rax, 31
        mov rcx, 32
        sub rcx, rax
        add rdi, rcx
        add rsi, rcx
        sub rdx, rcx
    1:
        cmp rdx, 32
        jb  2f
        vmovdqu ymm0, [rsi]
        vmovntdq [rdi], ymm0
        add rsi, 32
        add rdi, 32
        sub rdx, 32
        jmp 1b
    2:
        sfence
        vzeroupper
        mov rcx, rdx
        rep movsb
        ret

    // void df_zero_avx2(uint8_t* dst=%rdi, size_t len=%rsi)
    .global df_zero_avx2
    df_zero_avx2:
        vpxor ymm0, ymm0, ymm0
    1:
        cmp rsi, 32
        jb  2f
        vmovdqu [rdi], ymm0
        add rdi, 32
        sub rsi, 32
        jmp 1b
    2:
        vzeroupper
        xor eax, eax
        mov rcx, rsi
        rep stosb
        ret

    // void df_move_back_avx2(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    .global df_move_back_avx2
    df_move_back_avx2:
    1:
        cmp rdx, 32
        jb  2f
        sub rdx, 32
        vmovdqu ymm0, [rsi + rdx]
        vmovdqu [rdi + rdx], ymm0
        jmp 1b
    2:
        vzeroupper
    3:
        test rdx, rdx
        jz  4f
        dec rdx
        mov al, [rsi + rdx]
        mov [rdi + rdx], al
        jmp 3b
    4:
        ret

    // void df_copy_sse2(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    .global df_copy_sse2
    df_copy_sse2:
    1:
        cmp rdx, 16
        jb  2f
        movdqu xmm0, [rsi]
        movdqu [rdi], xmm0
        add rsi, 16
        add rdi, 16
        sub rdx, 16
        jmp 1b
    2:
        mov rcx, rdx
        rep movsb
        ret

    // void df_zero_sse2(uint8_t* dst=%rdi, size_t len=%rsi)
    .global df_zero_sse2
    df_zero_sse2:
        pxor xmm0, xmm0
    1:
        cmp rsi, 16
        jb  2f
        movdqu [rdi], xmm0
        add rdi, 16
        sub rsi, 16
        jmp 1b
    2:
        xor eax, eax
        mov rcx, rsi
        rep stosb
        ret

    // void df_move_back_sse2(uint8_t* dst=%rdi, const uint8_t* src=%rsi, size_t len=%rdx)
    .global df_move_back_sse2
    df_move_back_sse2:
    1:
        cmp rdx, 16
        jb  2f
        sub rdx, 16
        movdqu xmm0, [rsi + rdx]
        movdqu [rdi + rdx], xmm0
        jmp 1b
    2:
        test rdx, rdx
        jz  3f
        dec rdx
        mov al, [rsi + rdx]
        mov [rdi + rdx], al
        jmp 2b
    3:
        ret
    "#
);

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
